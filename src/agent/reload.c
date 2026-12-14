/* SPDX-License-Identifier: MIT */
/* Copyright (C) 2026 Szymon Wilczek */

#include "reload.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdio.h>
#include <sys/types.h>
#include <syslog.h>

#include "agent.h"
#include "bpf_loader.h"
#include "cli.h"
#include "journal.h"
#include "main_utils.h"
#include "policy_sign.h"
#include "sdnotify.h"
#include "lota.h"

static void copy_path(char dst[PATH_MAX], const char *src)
{
	size_t len = strnlen(src, PATH_MAX - 1);
	memcpy(dst, src, len);
	dst[len] = '\0';
}

static int read_fd_all_bytes(int fd, uint8_t **out_buf, size_t *out_len)
{
	int dup_fd;
	uint8_t *buf = NULL;
	size_t used = 0;
	size_t cap = 0;

	if (fd < 0 || !out_buf || !out_len)
		return -EINVAL;

	*out_buf = NULL;
	*out_len = 0;

	dup_fd = dup(fd);
	if (dup_fd < 0)
		return -errno;

	if (lseek(dup_fd, 0, SEEK_SET) < 0) {
		int err = -errno;
		close(dup_fd);
		return err;
	}

	for (;;) {
		uint8_t tmp[4096];
		ssize_t n = read(dup_fd, tmp, sizeof(tmp));

		if (n == 0)
			break;
		if (n < 0) {
			int err = -errno;
			close(dup_fd);
			free(buf);
			return err;
		}

		if (used + (size_t)n > cap) {
			size_t new_cap = cap ? cap * 2 : 4096;
			while (new_cap < used + (size_t)n)
				new_cap *= 2;

			uint8_t *new_buf = realloc(buf, new_cap);
			if (!new_buf) {
				close(dup_fd);
				free(buf);
				return -ENOMEM;
			}
			buf = new_buf;
			cap = new_cap;
		}

		memcpy(buf + used, tmp, (size_t)n);
		used += (size_t)n;
	}

	close(dup_fd);
	*out_buf = buf;
	*out_len = used;
	return 0;
}

static int
verify_reload_downgrade_authorization_fd(int config_fd, const char *config_path,
					 const struct lota_config *cfg)
{
	const char *cfg_path = (config_path && config_path[0]) ?
				       config_path :
				       LOTA_CONFIG_DEFAULT_PATH;
	char *sig_path;
	size_t sig_path_len;
	uint8_t *cfg_data = NULL;
	size_t cfg_len = 0;
	uint8_t sig[POLICY_SIG_SIZE];
	int sig_fd = -1;
	int ret;

	if (!cfg || cfg->policy_pubkey[0] == '\0') {
		lota_err("Refusing to weaken enforcement on reload: "
			 "policy_pubkey is not configured");
		return -EKEYREJECTED;
	}

	sig_path_len = strlen(cfg_path) + 5; /* .sig + NUL */
	sig_path = malloc(sig_path_len);
	if (!sig_path)
		return -ENOMEM;

	snprintf(sig_path, sig_path_len, "%s.sig", cfg_path);

	ret = read_fd_all_bytes(config_fd, &cfg_data, &cfg_len);
	if (ret < 0) {
		free(sig_path);
		return ret;
	}

	{
		int open_flags = O_RDONLY | O_CLOEXEC;
#ifdef O_NOFOLLOW
		open_flags |= O_NOFOLLOW;
#endif
		sig_fd = open(sig_path, open_flags);
	}
	if (sig_fd < 0) {
		ret = -errno ? -errno : -ENOENT;
		lota_err("Refusing to weaken enforcement on reload: cannot "
			 "open %s (%s)",
			 sig_path, strerror(-ret));
		free(cfg_data);
		free(sig_path);
		return ret;
	}

	ret = policy_sig_read(sig_fd, sig);
	close(sig_fd);
	if (ret < 0) {
		free(cfg_data);
		free(sig_path);
		return ret;
	}

	ret = policy_verify_buffer(cfg_data, cfg_len, cfg->policy_pubkey, sig);
	free(cfg_data);
	free(sig_path);

	if (ret < 0) {
		lota_err("Refusing to weaken enforcement on reload: config "
			 "signature verification failed (%s)",
			 strerror(-ret));
		return ret;
	}

	return 0;
}

/* A second lookup by path could name a file swapped in after the check */
static int resolve_trust_libs(const struct lota_config *new_cfg,
			      struct bpf_trusted_lib_set *keys)
{
	keys->count = 0;
	for (int i = 0; i < new_cfg->trust_lib_count; i++) {
		int ret = bpf_loader_resolve_trusted_lib(new_cfg->trust_libs[i],
							 keys);

		if (ret < 0) {
			lota_err("Cannot resolve trusted lib %s on reload: %s",
				 new_cfg->trust_libs[i], strerror(-ret));
			return ret;
		}
	}
	return 0;
}

static bool reload_weakens_enforcement(const struct lota_config *new_cfg,
				       int mode, int new_mode, bool strict_mmap,
				       bool strict_exec, bool block_ptrace,
				       bool strict_modules,
				       bool block_anon_exec, bool new_trust)
{
	if (mode != LOTA_MODE_ENFORCE)
		return false;

	if (new_mode == LOTA_MODE_MONITOR)
		return true;
	if (strict_mmap && (!new_cfg->strict_mmap || new_trust))
		return true;
	if (strict_exec && !new_cfg->strict_exec)
		return true;
	if (block_ptrace && !new_cfg->block_ptrace)
		return true;
	if (strict_modules && !new_cfg->strict_modules)
		return true;
	return block_anon_exec && !new_cfg->block_anon_exec;
}

static void apply_runtime_flags_transactional(
	const struct lota_config *new_cfg, bool *strict_mmap, bool *strict_exec,
	bool *block_ptrace, bool *strict_modules, bool *block_anon_exec)
{
	bool old_strict_mmap = *strict_mmap;
	bool old_strict_exec = *strict_exec;
	bool old_block_ptrace = *block_ptrace;
	bool old_strict_modules = *strict_modules;
	bool old_block_anon_exec = *block_anon_exec;
	bool want_strict_exec = new_cfg->strict_exec;
	bool want_strict_modules = new_cfg->strict_modules;
	bool runtime_flags_failed = false;

	if (*cli_runtime_allow_verity_count() == 0 &&
	    ((want_strict_exec && !*strict_exec) ||
	     (want_strict_modules && !*strict_modules))) {
		lota_warn("Strict exec/modules requested but no allow_verity "
			  "entries are configured; keeping them off");
		want_strict_exec = want_strict_exec && *strict_exec;
		want_strict_modules = want_strict_modules && *strict_modules;
	}

	if (new_cfg->strict_mmap != *strict_mmap) {
		if (bpf_loader_set_config(&g_agent.bpf_ctx,
					  LOTA_CFG_STRICT_MMAP,
					  new_cfg->strict_mmap ? 1 : 0) == 0) {
			*strict_mmap = new_cfg->strict_mmap;
		} else {
			lota_err("Failed to apply strict mmap on reload");
			runtime_flags_failed = true;
		}
	}

	if (!runtime_flags_failed && new_cfg->block_ptrace != *block_ptrace) {
		if (bpf_loader_set_config(&g_agent.bpf_ctx,
					  LOTA_CFG_BLOCK_PTRACE,
					  new_cfg->block_ptrace ? 1 : 0) == 0) {
			*block_ptrace = new_cfg->block_ptrace;
		} else {
			lota_err("Failed to apply block ptrace on reload");
			runtime_flags_failed = true;
		}
	}

	if (!runtime_flags_failed && want_strict_exec != *strict_exec) {
		if (bpf_loader_set_config(&g_agent.bpf_ctx,
					  LOTA_CFG_STRICT_EXEC,
					  want_strict_exec ? 1 : 0) == 0) {
			*strict_exec = want_strict_exec;
		} else {
			lota_err("Failed to apply strict exec on reload");
			runtime_flags_failed = true;
		}
	}

	if (!runtime_flags_failed && want_strict_modules != *strict_modules) {
		if (bpf_loader_set_config(&g_agent.bpf_ctx,
					  LOTA_CFG_STRICT_MODULES,
					  want_strict_modules ? 1 : 0) == 0) {
			*strict_modules = want_strict_modules;
		} else {
			lota_err("Failed to apply strict modules on reload");
			runtime_flags_failed = true;
		}
	}

	if (!runtime_flags_failed &&
	    new_cfg->block_anon_exec != *block_anon_exec) {
		if (bpf_loader_set_config(
			    &g_agent.bpf_ctx, LOTA_CFG_BLOCK_ANON_EXEC,
			    new_cfg->block_anon_exec ? 1 : 0) == 0) {
			*block_anon_exec = new_cfg->block_anon_exec;
		} else {
			lota_err(
				"Failed to apply block anonymous exec on reload");
			runtime_flags_failed = true;
		}
	}

	if (runtime_flags_failed) {
		if (*strict_mmap != old_strict_mmap) {
			if (bpf_loader_set_config(
				    &g_agent.bpf_ctx, LOTA_CFG_STRICT_MMAP,
				    old_strict_mmap ? 1 : 0) == 0) {
				*strict_mmap = old_strict_mmap;
			} else {
				lota_err("Failed to rollback strict mmap after "
					 "reload error");
			}
		}
		if (*block_ptrace != old_block_ptrace) {
			if (bpf_loader_set_config(
				    &g_agent.bpf_ctx, LOTA_CFG_BLOCK_PTRACE,
				    old_block_ptrace ? 1 : 0) == 0) {
				*block_ptrace = old_block_ptrace;
			} else {
				lota_err("Failed to rollback block ptrace "
					 "after reload error");
			}
		}
		if (*strict_exec != old_strict_exec) {
			if (bpf_loader_set_config(
				    &g_agent.bpf_ctx, LOTA_CFG_STRICT_EXEC,
				    old_strict_exec ? 1 : 0) == 0) {
				*strict_exec = old_strict_exec;
			} else {
				lota_err("Failed to rollback strict exec after "
					 "reload error");
			}
		}
		if (*strict_modules != old_strict_modules) {
			if (bpf_loader_set_config(
				    &g_agent.bpf_ctx, LOTA_CFG_STRICT_MODULES,
				    old_strict_modules ? 1 : 0) == 0) {
				*strict_modules = old_strict_modules;
			} else {
				lota_err("Failed to rollback strict modules "
					 "after reload error");
			}
		}
		if (*block_anon_exec != old_block_anon_exec) {
			if (bpf_loader_set_config(
				    &g_agent.bpf_ctx, LOTA_CFG_BLOCK_ANON_EXEC,
				    old_block_anon_exec ? 1 : 0) == 0) {
				*block_anon_exec = old_block_anon_exec;
			} else {
				lota_err("Failed to rollback block anonymous "
					 "exec after reload error");
			}
		}
		lota_warn("Keeping previous runtime enforcement flags after "
			  "reload errors");
		return;
	}

	if (*strict_mmap != old_strict_mmap)
		lota_info("Strict mmap: %s", *strict_mmap ? "ON" : "OFF");
	if (*strict_exec != old_strict_exec)
		lota_info("Strict exec: %s", *strict_exec ? "ON" : "OFF");
	if (*block_ptrace != old_block_ptrace)
		lota_info("Block ptrace: %s", *block_ptrace ? "ON" : "OFF");
	if (*strict_modules != old_strict_modules)
		lota_info("Strict modules: %s", *strict_modules ? "ON" : "OFF");
	if (*block_anon_exec != old_block_anon_exec)
		lota_info("Block anonymous exec: %s",
			  *block_anon_exec ? "ON" : "OFF");
}

/*
 * A reload applies the file, so turn back on each switch the command line
 * passed. A switch it did not pass stays as the file says.
 */
static void keep_command_line_switches(struct lota_config *new_cfg)
{
	static const struct {
		uint32_t bit;
		const char *name;
		size_t offset;
	} switches[] = {
		{ LOTA_CLI_SWITCH_STRICT_MMAP, "strict_mmap",
		  offsetof(struct lota_config, strict_mmap) },
		{ LOTA_CLI_SWITCH_STRICT_EXEC, "strict_exec",
		  offsetof(struct lota_config, strict_exec) },
		{ LOTA_CLI_SWITCH_BLOCK_PTRACE, "block_ptrace",
		  offsetof(struct lota_config, block_ptrace) },
		{ LOTA_CLI_SWITCH_STRICT_MODULES, "strict_modules",
		  offsetof(struct lota_config, strict_modules) },
		{ LOTA_CLI_SWITCH_BLOCK_ANON_EXEC, "block_anon_exec",
		  offsetof(struct lota_config, block_anon_exec) },
	};
	uint32_t mask = cli_startup_switch_mask();

	for (size_t i = 0; i < sizeof(switches) / sizeof(switches[0]); i++) {
		bool *field;

		if (!(mask & switches[i].bit))
			continue;

		field = (bool *)((char *)new_cfg + switches[i].offset);
		if (*field)
			continue;

		lota_info(
			"Reload keeps %s on: the command line asked for it, and the configuration does not",
			switches[i].name);
		*field = true;
	}
}

/*
 * Add the --trust-lib and --protect-pid entries back into the set the file
 * describes, since the reload paths below apply only @new_cfg.
 */
static void merge_command_line_state(struct lota_config *new_cfg)
{
	const char (*cli_libs)[PATH_MAX] = cli_startup_trust_libs();
	const uint32_t *cli_pids = cli_startup_protect_pids();
	int cli_lib_count = cli_startup_trust_lib_count();
	int cli_pid_count = cli_startup_protect_pid_count();
	int kept_libs = 0;
	int kept_pids = 0;

	for (int i = 0; i < cli_lib_count; i++) {
		bool present = false;

		for (int k = 0; k < new_cfg->trust_lib_count; k++) {
			if (strcmp(new_cfg->trust_libs[k], cli_libs[i]) == 0) {
				present = true;
				break;
			}
		}
		if (present)
			continue;

		if (new_cfg->trust_lib_count >= LOTA_CONFIG_MAX_LIBS) {
			lota_warn("No room to keep trusted library %s asked "
				  "for on the command line (max %d)",
				  cli_libs[i], LOTA_CONFIG_MAX_LIBS);
			break;
		}

		copy_path(new_cfg->trust_libs[new_cfg->trust_lib_count],
			  cli_libs[i]);
		new_cfg->trust_lib_count++;
		kept_libs++;
	}

	for (int i = 0; i < cli_pid_count; i++) {
		bool present = false;

		for (int k = 0; k < new_cfg->protect_pid_count; k++) {
			if (new_cfg->protect_pids[k] == cli_pids[i]) {
				present = true;
				break;
			}
		}
		if (present)
			continue;

		if (new_cfg->protect_pid_count >= LOTA_MAX_PROTECTED_PIDS) {
			lota_warn("No room to keep protected PID %u asked for "
				  "on the command line (max %d)",
				  cli_pids[i], LOTA_MAX_PROTECTED_PIDS);
			break;
		}

		new_cfg->protect_pids[new_cfg->protect_pid_count] = cli_pids[i];
		new_cfg->protect_pid_count++;
		kept_pids++;
	}

	if (kept_libs || kept_pids) {
		lota_info(
			"Reload kept what the command line asked for: %d trusted library entr%s, %d protected PID%s",
			kept_libs, kept_libs == 1 ? "y" : "ies", kept_pids,
			kept_pids == 1 ? "" : "s");
	}
}

static void reload_protected_pids(const struct lota_config *new_cfg,
				  uint32_t **protect_pids,
				  int *protect_pid_count)
{
	int old_protect_pid_count = *protect_pid_count;
	uint32_t *old_protect_pids = *protect_pids;

	for (int k = 0; k < old_protect_pid_count; k++)
		bpf_loader_unprotect_pid(&g_agent.bpf_ctx, old_protect_pids[k]);

	if (new_cfg->protect_pid_count > 0) {
		uint32_t *new_pids = malloc((size_t)new_cfg->protect_pid_count *
					    sizeof(uint32_t));
		if (!new_pids) {
			lota_err("Failed to allocate memory for protected PIDs "
				 "on reload; "
				 "restoring previous PID protection set");
			for (int k = 0; k < old_protect_pid_count; k++) {
				if (bpf_loader_protect_pid(
					    &g_agent.bpf_ctx,
					    old_protect_pids[k]) < 0) {
					lota_err("Failed to restore protected "
						 "PID %u after reload "
						 "allocation failure",
						 old_protect_pids[k]);
				}
			}
			return;
		}

		int applied_pids = 0;
		bool apply_failed = false;
		for (int k = 0; k < new_cfg->protect_pid_count; k++) {
			uint32_t pid = new_cfg->protect_pids[k];
			if (bpf_loader_protect_pid(&g_agent.bpf_ctx, pid) < 0) {
				lota_err("Failed to protect PID %u on reload",
					 pid);
				apply_failed = true;
				break;
			}
			new_pids[applied_pids++] = pid;
		}

		if (apply_failed) {
			for (int k = 0; k < applied_pids; k++)
				bpf_loader_unprotect_pid(&g_agent.bpf_ctx,
							 new_pids[k]);
			for (int k = 0; k < old_protect_pid_count; k++) {
				if (bpf_loader_protect_pid(
					    &g_agent.bpf_ctx,
					    old_protect_pids[k]) < 0) {
					lota_err("Failed to restore protected "
						 "PID %u after reload apply "
						 "failure",
						 old_protect_pids[k]);
				}
			}
			free(new_pids);
			lota_warn("Keeping previous protected PID set after "
				  "reload errors");
			return;
		}

		free(old_protect_pids);
		*protect_pids = new_pids;
		*protect_pid_count = applied_pids;
		return;
	}

	free(old_protect_pids);
	*protect_pids = NULL;
	*protect_pid_count = 0;
}

/* Untrusting by path misses the key of a replaced file */
static void reload_trust_libs(const struct lota_config *new_cfg,
			      const struct bpf_trusted_lib_set *keys,
			      int resolve_ret,
			      char trust_libs[LOTA_CONFIG_MAX_LIBS][PATH_MAX],
			      int *trust_lib_count)
{
	struct bpf_trusted_lib_set *saved;
	int ret;

	if (resolve_ret < 0)
		goto keep;

	saved = calloc(1, sizeof(*saved));
	if (!saved) {
		lota_err("Failed to allocate the trusted-library rollback "
			 "snapshot; keeping the current set");
		return;
	}

	ret = bpf_loader_take_trusted_libs(&g_agent.bpf_ctx, saved);
	if (ret < 0) {
		lota_err("Failed to empty the trusted libraries on reload: %s",
			 strerror(-ret));
	} else {
		ret = bpf_loader_put_trusted_libs(&g_agent.bpf_ctx, keys);
		if (ret < 0) {
			lota_err("Failed to trust the libraries on reload: %s",
				 strerror(-ret));
			bpf_loader_take_trusted_libs(&g_agent.bpf_ctx, NULL);
		}
	}

	if (ret < 0) {
		ret = bpf_loader_put_trusted_libs(&g_agent.bpf_ctx, saved);
		if (ret < 0)
			lota_err("Failed to restore the trusted libraries "
				 "after reload error: %s",
				 strerror(-ret));
		free(saved);
		goto keep;
	}

	for (int k = 0; k < new_cfg->trust_lib_count; k++)
		copy_path(trust_libs[k], new_cfg->trust_libs[k]);
	*trust_lib_count = new_cfg->trust_lib_count;
	free(saved);
	return;

keep:
	lota_warn("Keeping previous trusted library set after reload errors");
}

static void warn_startup_switch(const char *key, bool now, bool next)
{
	if (next != now)
		lota_warn("%s changes on the next start; keeping it %s", key,
			  now ? "on" : "off");
}

static void warn_startup_only(const struct lota_config *cfg,
			      const struct lota_config *new_cfg)
{
	warn_startup_switch("bench", cfg->bench, new_cfg->bench);
	warn_startup_switch("seal_aik_auth", cfg->seal_aik_auth,
			    new_cfg->seal_aik_auth);
	warn_startup_switch("seal_aik_auth_strict", cfg->seal_aik_auth_strict,
			    new_cfg->seal_aik_auth_strict);
	warn_startup_switch("seal_persistent_primary",
			    cfg->seal_persistent_primary,
			    new_cfg->seal_persistent_primary);

	if (strcmp(new_cfg->kernel_path, cfg->kernel_path) != 0)
		lota_warn("kernel_path changes on the next start; keeping "
			  "'%s'",
			  cfg->kernel_path);
	if (new_cfg->policy_pubkey[0] &&
	    strcmp(new_cfg->policy_pubkey, cfg->policy_pubkey) != 0)
		lota_warn("policy_pubkey is read on the next start; verifying "
			  "with '%s'",
			  cfg->policy_pubkey);
	if (new_cfg->aik_handle != cfg->aik_handle)
		lota_warn("aik_handle changes on the next start; keeping "
			  "0x%08x",
			  cfg->aik_handle);
	if (new_cfg->container_listener_uid_count !=
		    cfg->container_listener_uid_count ||
	    memcmp(new_cfg->container_listener_uids,
		   cfg->container_listener_uids,
		   (size_t)cfg->container_listener_uid_count *
			   sizeof(cfg->container_listener_uids[0])) != 0)
		lota_warn("container_listener_uid changes on the next start; "
			  "keeping %d entries",
			  cfg->container_listener_uid_count);
}

static void sync_config_snapshot(
	struct lota_config *cfg, const struct lota_config *new_cfg, int mode,
	bool strict_mmap, bool strict_exec, bool block_ptrace,
	bool strict_modules, bool block_anon_exec, uint32_t *protect_pids,
	int protect_pid_count, char trust_libs[LOTA_CONFIG_MAX_LIBS][PATH_MAX],
	int trust_lib_count)
{
	memcpy(cfg->server, new_cfg->server, sizeof(cfg->server));
	cfg->port = new_cfg->port;
	memcpy(cfg->ca_cert, new_cfg->ca_cert, sizeof(cfg->ca_cert));
	memcpy(cfg->pin_sha256, new_cfg->pin_sha256, sizeof(cfg->pin_sha256));
	memcpy(cfg->bpf_path, new_cfg->bpf_path, sizeof(cfg->bpf_path));
	if (mode == LOTA_MODE_ENFORCE)
		snprintf(cfg->mode, sizeof(cfg->mode), "enforce");
	else
		snprintf(cfg->mode, sizeof(cfg->mode), "monitor");

	cfg->strict_mmap = strict_mmap;
	cfg->strict_exec = strict_exec;
	cfg->block_ptrace = block_ptrace;
	cfg->strict_modules = strict_modules;
	cfg->block_anon_exec = block_anon_exec;
	cfg->attest_interval = new_cfg->attest_interval;
	cfg->daemon = new_cfg->daemon;
	memcpy(cfg->pid_file, new_cfg->pid_file, sizeof(cfg->pid_file));
	cfg->trust_lib_count = trust_lib_count;
	for (int k = 0; k < trust_lib_count; k++) {
		copy_path(cfg->trust_libs[k], trust_libs[k]);
	}

	/* the caller rebuilds the attestation targets from this snapshot */
	memcpy(cfg->profiles, new_cfg->profiles, sizeof(cfg->profiles));
	cfg->profile_count = new_cfg->profile_count;

	/* allow_verity is applied only at startup; keep existing snapshot */
	memcpy(cfg->log_level, new_cfg->log_level, sizeof(cfg->log_level));

	cfg->protect_pid_count = 0;
	if (protect_pid_count > 0) {
		int n = protect_pid_count;

		if (n > LOTA_MAX_PROTECTED_PIDS)
			n = LOTA_MAX_PROTECTED_PIDS;
		memcpy(cfg->protect_pids, protect_pids,
		       (size_t)n * sizeof(uint32_t));
		cfg->protect_pid_count = n;
	}
}

int agent_reload_config(const char *config_path, struct lota_config *cfg,
			int *mode, bool *strict_mmap, bool *strict_exec,
			bool *block_ptrace, bool *strict_modules,
			bool *block_anon_exec, uint32_t **protect_pids,
			int *protect_pid_count,
			char trust_libs[LOTA_CONFIG_MAX_LIBS][PATH_MAX],
			int *trust_lib_count)
{
	struct bpf_trusted_lib_set lib_keys;
	struct lota_config *new_cfg = NULL;
	const char *cfg_path = (config_path && config_path[0]) ?
				       config_path :
				       LOTA_CONFIG_DEFAULT_PATH;
	int cfg_fd;

	{
		int open_flags = O_RDONLY | O_CLOEXEC;
#ifdef O_NOFOLLOW
		open_flags |= O_NOFOLLOW;
#endif
		/* a FIFO reaches the regular-file check, not a wait */
		cfg_fd = open(cfg_path, open_flags | O_NONBLOCK);
	}
	if (cfg_fd < 0) {
		int open_err = -errno;
		if (open_err == -ENOENT) {
			lota_warn("Config file not found on reload, keeping "
				  "current state");
			sdnotify_ready();
			return 0;
		}

		lota_err("Failed to open config on reload: %s",
			 strerror(-open_err));
		sdnotify_ready();
		return open_err;
	}

	new_cfg = config_new();
	if (!new_cfg) {
		lota_err("Failed to allocate config for reload");
		close(cfg_fd);
		sdnotify_ready();
		return -ENOMEM;
	}

	int reload_ret = config_load_from_fd(new_cfg, cfg_fd, cfg_path);

	if (reload_ret < 0) {
		lota_err("Failed to reload config: %s", strerror(-reload_ret));
		close(cfg_fd);
		config_free(new_cfg);
		sdnotify_ready();
		return reload_ret;
	}

	int new_mode = parse_mode(new_cfg->mode);

	keep_command_line_switches(new_cfg);
	merge_command_line_state(new_cfg);

	int resolve_ret = resolve_trust_libs(new_cfg, &lib_keys);
	bool new_trust =
		resolve_ret < 0 ||
		bpf_loader_holds_trusted_libs(&g_agent.bpf_ctx, &lib_keys) != 1;

	if (reload_weakens_enforcement(new_cfg, *mode, new_mode, *strict_mmap,
				       *strict_exec, *block_ptrace,
				       *strict_modules, *block_anon_exec,
				       new_trust)) {
		int auth_ret = verify_reload_downgrade_authorization_fd(
			cfg_fd, cfg_path, cfg);
		if (auth_ret < 0) {
			lota_err("Unauthorized enforcement downgrade on reload "
				 "ignored");
			close(cfg_fd);
			config_free(new_cfg);
			sdnotify_ready();
			return auth_ret;
		}
	}

	close(cfg_fd);

	if (new_mode >= 0 && new_mode != *mode) {
		int mode_ret = bpf_loader_set_mode(&g_agent.bpf_ctx, new_mode);

		if (mode_ret < 0) {
			lota_err("Failed to apply new mode: %s; keeping the "
				 "previous configuration",
				 strerror(-mode_ret));
			config_free(new_cfg);
			sdnotify_ready();
			return mode_ret;
		}
		lota_info("Mode changed: %s -> %s", mode_to_string(*mode),
			  mode_to_string(new_mode));
		*mode = new_mode;
	}

	apply_runtime_flags_transactional(new_cfg, strict_mmap, strict_exec,
					  block_ptrace, strict_modules,
					  block_anon_exec);

	journal_set_level(config_log_priority(new_cfg->log_level));
	if (strcmp(new_cfg->log_level, cfg->log_level) != 0)
		lota_info("Log level changed to %s", new_cfg->log_level);

	reload_protected_pids(new_cfg, protect_pids, protect_pid_count);
	lota_info("Protected PIDs reloaded (%d entries)", *protect_pid_count);

	reload_trust_libs(new_cfg, &lib_keys, resolve_ret, trust_libs,
			  trust_lib_count);
	lota_info("Trusted libs reloaded (%d entries)", *trust_lib_count);

	warn_startup_only(cfg, new_cfg);

	if (new_cfg->allow_verity_count != cfg->allow_verity_count) {
		lota_warn("allow_verity changes require restart; keeping "
			  "previous allowlist");
	} else {
		for (int i = 0; i < new_cfg->allow_verity_count; i++) {
			if (strcmp(new_cfg->allow_verity[i],
				   cfg->allow_verity[i]) != 0) {
				lota_warn(
					"allow_verity changes require restart; "
					"keeping previous allowlist");
				break;
			}
		}
	}

	sync_config_snapshot(cfg, new_cfg, *mode, *strict_mmap, *strict_exec,
			     *block_ptrace, *strict_modules, *block_anon_exec,
			     *protect_pids, *protect_pid_count, trust_libs,
			     *trust_lib_count);

	config_free(new_cfg);

	sdnotify_ready();
	sdnotify_status("Monitoring, mode=%s", mode_to_string(*mode));
	lota_info("Configuration reloaded");

	return 0;
}
