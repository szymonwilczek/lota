/* SPDX-License-Identifier: MIT */
/*
 * Unit tests for what a configuration reload does to enforcement state that
 * came from the command line.
 *
 * --trust-lib and --protect-pid are startup flags: the trusted-library set
 * and the protected set they build live in BPF maps, and the file the daemon
 * re-reads on SIGHUP does not necessarily mention either. A reload that keeps
 * only what the file lists therefore disarms the substitution hooks on a host
 * configured through its unit, and the operator is told a count rather than
 * a removal.
 *
 * The BPF layer is stubbed to record what it was asked to trust and protect,
 * because the assertion is about which entries survive a reload, not about
 * the maps themselves.
 *
 * Copyright (C) 2026 Szymon Wilczek
 */

#include <limits.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "test.h"
#include "../src/agent/agent.h"
#include "../src/agent/bpf_loader.h"
#include "../src/agent/cli.h"
#include "../src/agent/config.h"
#include "../src/agent/journal.h"
#include "../src/agent/main_utils.h"
#include "../src/agent/policy_sign.h"
#include "../src/agent/reload.h"
#include "../src/agent/sdnotify.h"

struct agent_globals g_agent;

/* Trusted keys "<path>#<n>": n is 1 for a file replaced under the path */
static char stub_trusted[LOTA_CONFIG_MAX_LIBS][PATH_MAX];
static int stub_trusted_count;
static uint32_t stub_protected[64];
static int stub_protected_count;
static const char *stub_replaced_lib;
static bool stub_replace_after_lookup;

/* Set keys: dev is the index here plus one */
static char stub_keys[2 * LOTA_CONFIG_MAX_LIBS][PATH_MAX];
static int stub_key_count;

static int stub_key_index(const char *key)
{
	for (int i = 0; i < stub_key_count; i++) {
		if (strcmp(stub_keys[i], key) == 0)
			return i;
	}
	if (stub_key_count >= 2 * LOTA_CONFIG_MAX_LIBS)
		return -1;
	snprintf(stub_keys[stub_key_count], PATH_MAX, "%s", key);
	return stub_key_count++;
}

static bool stub_holds_key(const char *key)
{
	for (int i = 0; i < stub_trusted_count; i++) {
		if (strcmp(stub_trusted[i], key) == 0)
			return true;
	}
	return false;
}

static int stub_add_to_set(struct bpf_trusted_lib_set *set, const char *key)
{
	int idx = stub_key_index(key);

	if (idx < 0 || set->count >= LOTA_MAX_TRUSTED_LIBS)
		return -ENOSPC;
	set->keys[set->count].dev = (uint64_t)idx + 1;
	set->keys[set->count].ino = 1;
	set->count++;
	return 0;
}

int bpf_loader_resolve_trusted_lib(const char *path,
				   struct bpf_trusted_lib_set *set)
{
	char key[PATH_MAX];
	int file = 0;

	if (stub_replaced_lib && strcmp(path, stub_replaced_lib) == 0) {
		if (stub_replace_after_lookup)
			stub_replace_after_lookup = false;
		else
			file = 1;
	}
	if (strlen(path) + 3 > sizeof(key))
		return -ENAMETOOLONG;
	snprintf(key, sizeof(key), "%s#%d", path, file);
	return stub_add_to_set(set, key);
}

int bpf_loader_holds_trusted_libs(struct bpf_loader_ctx *ctx,
				  const struct bpf_trusted_lib_set *set)
{
	(void)ctx;
	for (int i = 0; i < set->count; i++) {
		if (!stub_holds_key(stub_keys[set->keys[i].dev - 1]))
			return 0;
	}
	return 1;
}

int bpf_loader_take_trusted_libs(struct bpf_loader_ctx *ctx,
				 struct bpf_trusted_lib_set *saved)
{
	(void)ctx;
	if (saved) {
		saved->count = 0;
		for (int i = 0; i < stub_trusted_count; i++)
			if (stub_add_to_set(saved, stub_trusted[i]) < 0)
				return -ENOSPC;
	}
	stub_trusted_count = 0;
	return 0;
}

int bpf_loader_put_trusted_libs(struct bpf_loader_ctx *ctx,
				const struct bpf_trusted_lib_set *saved)
{
	(void)ctx;
	for (int i = 0; i < saved->count; i++) {
		const char *key = stub_keys[saved->keys[i].dev - 1];

		if (stub_holds_key(key))
			continue;
		if (stub_trusted_count >= LOTA_CONFIG_MAX_LIBS)
			return -ENOSPC;
		snprintf(stub_trusted[stub_trusted_count++], PATH_MAX, "%s",
			 key);
	}
	return 0;
}

int bpf_loader_protect_pid(struct bpf_loader_ctx *ctx, uint32_t pid)
{
	(void)ctx;
	if (stub_protected_count >=
	    (int)(sizeof(stub_protected) / sizeof(stub_protected[0])))
		return -ENOSPC;
	stub_protected[stub_protected_count++] = pid;
	return 0;
}

int bpf_loader_unprotect_pid(struct bpf_loader_ctx *ctx, uint32_t pid)
{
	(void)ctx;
	for (int i = 0; i < stub_protected_count; i++) {
		if (stub_protected[i] != pid)
			continue;
		for (int k = i; k < stub_protected_count - 1; k++)
			stub_protected[k] = stub_protected[k + 1];
		stub_protected_count--;
		return 0;
	}
	return -ENOENT;
}

static int stub_set_mode_ret;

int bpf_loader_set_mode(struct bpf_loader_ctx *ctx, uint32_t mode)
{
	(void)ctx;
	(void)mode;
	return stub_set_mode_ret;
}

/*
 * The two mode helpers, which live in the daemon's main_utils.c beside the whole
 * start-up path. Linking that here would drag in the IPC listener, D-Bus
 * and the Steam runtime probe, none of which a reload test has any use for.
 */
const char *mode_to_string(int mode)
{
	if (mode == LOTA_MODE_ENFORCE)
		return "enforce";
	return "monitor";
}

int parse_mode(const char *mode_str)
{
	if (!mode_str || !mode_str[0])
		return -1;
	if (strcmp(mode_str, "enforce") == 0)
		return LOTA_MODE_ENFORCE;
	if (strcmp(mode_str, "monitor") == 0)
		return LOTA_MODE_MONITOR;
	return -1;
}

/* Keys this test's stub was asked to turn on */
static uint32_t stub_config_on;
static int stub_allow_verity_count;

int bpf_loader_set_config(struct bpf_loader_ctx *ctx, uint32_t key,
			  uint32_t value)
{
	(void)ctx;
	if (value && key < 32)
		stub_config_on |= 1u << key;
	return 0;
}

int *cli_runtime_allow_verity_count(void)
{
	return &stub_allow_verity_count;
}

int sdnotify_ready(void)
{
	return 0;
}

int sdnotify_reloading(void)
{
	return 0;
}

int sdnotify_status(const char *fmt, ...)
{
	(void)fmt;
	return 0;
}

/*
 * What the command line asked for, as cli.c reports it to a reload.
 * Filled by seed_runtime() so each test states its own starting point.
 */
static char cli_libs[1][PATH_MAX];
static uint32_t cli_pids[1];
static uint32_t cli_switch_mask;

const char (*cli_startup_trust_libs(void))
	[PATH_MAX] { return (const char (*)[PATH_MAX])cli_libs; }

int cli_startup_trust_lib_count(void)
{
	return cli_libs[0][0] ? 1 : 0;
}

const uint32_t *cli_startup_protect_pids(void)
{
	return cli_pids;
}

int cli_startup_protect_pid_count(void)
{
	return cli_pids[0] ? 1 : 0;
}

uint32_t cli_startup_switch_mask(void)
{
	return cli_switch_mask;
}

static const char *const flag_lib = "/usr/local/lib/from-the-command-line.so";
static const uint32_t flag_pid = 4242;

/* A config the daemon would accept, naming no enforcement state of its own */
static int write_config(char *path, size_t pathlen, const char *extra)
{
	FILE *f;
	int fd;

	snprintf(path, pathlen, "/tmp/lota-reload-state-XXXXXX.conf");
	fd = mkstemps(path, 5);
	if (fd < 0)
		return -1;
	f = fdopen(fd, "w");
	if (!f) {
		close(fd);
		unlink(path);
		return -1;
	}
	fprintf(f, "mode = enforce\n");
	fprintf(f, "log_level = error\n");
	if (extra)
		fputs(extra, f);
	return fclose(f) == 0 ? 0 : -1;
}

/*
 * The daemon's runtime state as it stands after startup: whatever the config
 * had, plus what the flags added.
 * Here the flags are the only source.
 */
static void seed_runtime(char trust_libs[LOTA_CONFIG_MAX_LIBS][PATH_MAX],
			 int *trust_lib_count, uint32_t **protect_pids,
			 int *protect_pid_count)
{
	snprintf(trust_libs[0], PATH_MAX, "%s", flag_lib);
	*trust_lib_count = 1;

	*protect_pids = calloc(1, sizeof(**protect_pids));
	(*protect_pids)[0] = flag_pid;
	*protect_pid_count = 1;

	snprintf(cli_libs[0], PATH_MAX, "%s", flag_lib);
	cli_pids[0] = flag_pid;
	cli_switch_mask = 0;

	stub_trusted_count = 0;
	snprintf(stub_trusted[stub_trusted_count++], PATH_MAX, "%s#0",
		 flag_lib);
	stub_protected_count = 0;
	stub_protected[stub_protected_count++] = flag_pid;
}

static bool stub_holds_lib(const char *path)
{
	size_t len = strlen(path);

	for (int i = 0; i < stub_trusted_count; i++) {
		if (strncmp(stub_trusted[i], path, len) == 0 &&
		    stub_trusted[i][len] == '#')
			return true;
	}
	return false;
}

static bool stub_holds_pid(uint32_t pid)
{
	for (int i = 0; i < stub_protected_count; i++) {
		if (stub_protected[i] == pid)
			return true;
	}
	return false;
}

/*
 * A reload must not disarm the host.
 *
 * The library was trusted because the unit said so, and the config file has
 * never mentioned it. Dropping it leaves lota_sb_mount with nothing to refuse,
 * which is the substitution the hook exists to stop -- and the daemon cannot
 * be restarted to put it back, because it burns its boot commitment on shutdown.
 */
static void test_command_line_trust_lib_survives_reload(void)
{
	char trust_libs[LOTA_CONFIG_MAX_LIBS][PATH_MAX] = { { 0 } };
	uint32_t *protect_pids = NULL;
	int trust_lib_count = 0, protect_pid_count = 0;
	struct lota_config *cfg;
	char path[PATH_MAX];
	int mode = LOTA_MODE_ENFORCE;
	bool f = false;

	TEST("a trusted library from the command line survives a reload");

	if (write_config(path, sizeof(path), NULL) < 0) {
		FAIL("cannot write a config under /tmp");
		return;
	}

	cfg = config_new();
	if (!cfg) {
		FAIL("out of memory");
		return;
	}
	snprintf(cfg->mode, sizeof(cfg->mode), "enforce");
	seed_runtime(trust_libs, &trust_lib_count, &protect_pids,
		     &protect_pid_count);

	agent_reload_config(path, cfg, &mode, &f, &f, &f, &f, &f, &protect_pids,
			    &protect_pid_count, trust_libs, &trust_lib_count);

	if (!stub_holds_lib(flag_lib))
		FAIL("the reload dropped it, so the hooks have nothing to refuse");
	else if (trust_lib_count != 1)
		FAIL("the daemon's own count no longer names it");

	config_free(cfg);
	free(protect_pids);
	unlink(path);
}

/*
 * The protected set is the same story:
 * --protect-pid is startup-only (there is no runtime verb), so the command
 * line is the only place it can come from and a reload can only ever empty it.
 */
static void test_command_line_protect_pid_survives_reload(void)
{
	char trust_libs[LOTA_CONFIG_MAX_LIBS][PATH_MAX] = { { 0 } };
	uint32_t *protect_pids = NULL;
	int trust_lib_count = 0, protect_pid_count = 0;
	struct lota_config *cfg;
	char path[PATH_MAX];
	int mode = LOTA_MODE_ENFORCE;
	bool f = false;

	TEST("a protected PID from the command line survives a reload");

	if (write_config(path, sizeof(path), NULL) < 0) {
		FAIL("cannot write a config under /tmp");
		return;
	}

	cfg = config_new();
	if (!cfg) {
		FAIL("out of memory");
		return;
	}
	snprintf(cfg->mode, sizeof(cfg->mode), "enforce");
	seed_runtime(trust_libs, &trust_lib_count, &protect_pids,
		     &protect_pid_count);

	agent_reload_config(path, cfg, &mode, &f, &f, &f, &f, &f, &protect_pids,
			    &protect_pid_count, trust_libs, &trust_lib_count);

	if (!stub_holds_pid(flag_pid))
		FAIL("the reload emptied the protected set");
	else if (protect_pid_count != 1)
		FAIL("the daemon's own count no longer names it");

	config_free(cfg);
	free(protect_pids);
	unlink(path);
}

/*
 * And the file still owns what the file says.
 *
 * Keeping the command line is not the same as never removing anything:
 * a library the operator takes out of the config has to leave the map,
 * or a reload could only ever add.
 */
static void test_config_removal_still_takes_effect(void)
{
	char trust_libs[LOTA_CONFIG_MAX_LIBS][PATH_MAX] = { { 0 } };
	uint32_t *protect_pids = NULL;
	int trust_lib_count = 0, protect_pid_count = 0;
	const char *const file_lib = "/usr/local/lib/from-the-config.so";
	struct lota_config *cfg;
	char path[PATH_MAX];
	int mode = LOTA_MODE_ENFORCE;
	bool f = false;

	TEST("a library dropped from the config leaves the trusted set");

	if (write_config(path, sizeof(path), NULL) < 0) {
		FAIL("cannot write a config under /tmp");
		return;
	}

	cfg = config_new();
	if (!cfg) {
		FAIL("out of memory");
		return;
	}
	snprintf(cfg->mode, sizeof(cfg->mode), "enforce");
	seed_runtime(trust_libs, &trust_lib_count, &protect_pids,
		     &protect_pid_count);

	/* it was in the file at startup and is not in the file now */
	snprintf(trust_libs[trust_lib_count], PATH_MAX, "%s", file_lib);
	trust_lib_count++;
	snprintf(stub_trusted[stub_trusted_count++], PATH_MAX, "%s", file_lib);

	agent_reload_config(path, cfg, &mode, &f, &f, &f, &f, &f, &protect_pids,
			    &protect_pid_count, trust_libs, &trust_lib_count);

	if (stub_holds_lib(file_lib))
		FAIL("a removal in the file did not take effect");
	else if (!stub_holds_lib(flag_lib))
		FAIL("the command-line entry went with it");

	config_free(cfg);
	free(protect_pids);
	unlink(path);
}

/*
 * An enforcement switch the command line turned on is not withdrawn by a reload.
 *
 * strict_exec and strict_modules default to false in the configuration,
 * so a daemon started with the flag and a file that never mentions the key runs
 * with the switch on and would come back from a reload with it off -- a global
 * enforcement setting, changed by a command that says it reloaded
 * the configuration, on a daemon that cannot be restarted to re-read its own
 * arguments.
 */
static void test_command_line_switch_survives_reload(void)
{
	char trust_libs[LOTA_CONFIG_MAX_LIBS][PATH_MAX] = { { 0 } };
	uint32_t *protect_pids = NULL;
	int trust_lib_count = 0, protect_pid_count = 0;
	struct lota_config *cfg;
	char path[PATH_MAX];
	int mode = LOTA_MODE_ENFORCE;
	bool strict_mmap = false, strict_exec = true, block_ptrace = false;
	bool strict_modules = false, block_anon_exec = false;

	TEST("a switch the command line turned on survives a reload");

	if (write_config(path, sizeof(path), NULL) < 0) {
		FAIL("cannot write a config under /tmp");
		return;
	}

	cfg = config_new();
	if (!cfg) {
		FAIL("out of memory");
		return;
	}
	snprintf(cfg->mode, sizeof(cfg->mode), "enforce");
	seed_runtime(trust_libs, &trust_lib_count, &protect_pids,
		     &protect_pid_count);
	cli_switch_mask = LOTA_CLI_SWITCH_STRICT_EXEC;

	agent_reload_config(path, cfg, &mode, &strict_mmap, &strict_exec,
			    &block_ptrace, &strict_modules, &block_anon_exec,
			    &protect_pids, &protect_pid_count, trust_libs,
			    &trust_lib_count);

	if (!strict_exec)
		FAIL("the reload turned strict exec off");

	config_free(cfg);
	free(protect_pids);
	unlink(path);
}

/*
 * And a switch the command line never set still follows the file.
 *
 * Otherwise the fix would freeze the file out and a reload would stop being
 * a way to change anything.
 */
static void test_switch_not_asked_for_follows_the_file(void)
{
	char trust_libs[LOTA_CONFIG_MAX_LIBS][PATH_MAX] = { { 0 } };
	uint32_t *protect_pids = NULL;
	int trust_lib_count = 0, protect_pid_count = 0;
	struct lota_config *cfg;
	char path[PATH_MAX];
	int mode = LOTA_MODE_MONITOR;
	bool strict_mmap = true, strict_exec = true, block_ptrace = true;
	bool strict_modules = false, block_anon_exec = true;

	TEST("a switch nobody asked for still follows the config file");

	if (write_config(path, sizeof(path), "strict_exec = false\n") < 0) {
		FAIL("cannot write a config under /tmp");
		return;
	}

	cfg = config_new();
	if (!cfg) {
		FAIL("out of memory");
		return;
	}
	snprintf(cfg->mode, sizeof(cfg->mode), "monitor");
	seed_runtime(trust_libs, &trust_lib_count, &protect_pids,
		     &protect_pid_count);
	cli_switch_mask = 0;

	agent_reload_config(path, cfg, &mode, &strict_mmap, &strict_exec,
			    &block_ptrace, &strict_modules, &block_anon_exec,
			    &protect_pids, &protect_pid_count, trust_libs,
			    &trust_lib_count);

	if (strict_exec)
		FAIL("the file no longer decides a switch nobody passed");

	config_free(cfg);
	free(protect_pids);
	unlink(path);
}

static void test_fifo_is_refused_without_waiting(void)
{
	char trust_libs[LOTA_CONFIG_MAX_LIBS][PATH_MAX] = { { 0 } };
	uint32_t *protect_pids = NULL;
	int trust_lib_count = 0, protect_pid_count = 0;
	struct lota_config *cfg;
	char path[PATH_MAX];
	int mode = LOTA_MODE_ENFORCE;
	bool f = false;
	int ret;

	TEST("a FIFO at the config path is refused without waiting");

	if (write_config(path, sizeof(path), NULL) < 0) {
		FAIL("cannot write a config under /tmp");
		return;
	}
	unlink(path);
	if (mkfifo(path, 0600) != 0) {
		FAIL("mkfifo failed");
		return;
	}

	cfg = config_new();
	if (!cfg) {
		FAIL("out of memory");
		unlink(path);
		return;
	}

	alarm(10);
	ret = agent_reload_config(path, cfg, &mode, &f, &f, &f, &f, &f,
				  &protect_pids, &protect_pid_count, trust_libs,
				  &trust_lib_count);
	alarm(0);

	if (ret != -EINVAL)
		FAIL("expected -EINVAL");

	config_free(cfg);
	free(protect_pids);
	unlink(path);
}

/* Whether lota_info() still reaches stderr */
static int info_is_logged(void)
{
	char buf[256];
	int saved, fd;
	ssize_t n;

	fd = open("/tmp", O_TMPFILE | O_RDWR, 0600);
	if (fd < 0)
		return -1;
	fflush(stderr);
	saved = dup(STDERR_FILENO);
	if (saved < 0 || dup2(fd, STDERR_FILENO) < 0) {
		close(fd);
		if (saved >= 0)
			close(saved);
		return -1;
	}
	lota_info("probe");
	fflush(stderr);
	dup2(saved, STDERR_FILENO);
	close(saved);
	n = pread(fd, buf, sizeof(buf), 0);
	close(fd);
	return n > 0;
}

static void test_reload_applies_an_unchanged_log_level(void)
{
	char trust_libs[LOTA_CONFIG_MAX_LIBS][PATH_MAX] = { { 0 } };
	uint32_t *protect_pids = NULL;
	int trust_lib_count = 0, protect_pid_count = 0;
	struct lota_config *cfg;
	char path[PATH_MAX];
	int mode = LOTA_MODE_ENFORCE;
	bool f = false;

	TEST("a reload applies log_level even when it did not change");

	if (write_config(path, sizeof(path), NULL) < 0) {
		FAIL("cannot write a config under /tmp");
		return;
	}

	cfg = config_new();
	if (!cfg) {
		FAIL("out of memory");
		unlink(path);
		return;
	}
	snprintf(cfg->mode, sizeof(cfg->mode), "enforce");
	snprintf(cfg->log_level, sizeof(cfg->log_level), "error");
	seed_runtime(trust_libs, &trust_lib_count, &protect_pids,
		     &protect_pid_count);
	journal_set_level(LOG_DEBUG);

	agent_reload_config(path, cfg, &mode, &f, &f, &f, &f, &f, &protect_pids,
			    &protect_pid_count, trust_libs, &trust_lib_count);

	if (info_is_logged() != 0)
		FAIL("log_level = error still lets info through");

	journal_set_level(LOG_DEBUG);
	config_free(cfg);
	free(protect_pids);
	unlink(path);
}

/*
 * strict_exec and strict_modules gate on the allow_verity set, which a reload
 * does not change: with no entry the start refuses them, so a reload keeps
 * them off.
 */
static void test_strict_without_allow_verity_stays_off(void)
{
	static const int counts[] = { 0, 1 };

	TEST("a reload turns strict exec/modules on only with allow_verity");

	for (size_t i = 0; i < sizeof(counts) / sizeof(counts[0]); i++) {
		char trust_libs[LOTA_CONFIG_MAX_LIBS][PATH_MAX] = { { 0 } };
		uint32_t *protect_pids = NULL;
		int trust_lib_count = 0, protect_pid_count = 0;
		struct lota_config *cfg;
		char path[PATH_MAX];
		char log[512] = "";
		int mode = LOTA_MODE_ENFORCE;
		bool strict_mmap = false, strict_exec = false;
		bool block_ptrace = false, strict_modules = false;
		bool block_anon_exec = false;
		bool on = counts[i] > 0;
		int saved, fd;

		if (write_config(path, sizeof(path),
				 "log_level = warn\n"
				 "strict_exec = true\n"
				 "strict_modules = true\n") < 0) {
			FAIL("cannot write a config under /tmp");
			return;
		}
		cfg = config_new();
		fd = open("/tmp", O_TMPFILE | O_RDWR, 0600);
		saved = dup(STDERR_FILENO);
		if (!cfg || fd < 0 || saved < 0) {
			FAIL("setup");
			config_free(cfg);
			unlink(path);
			return;
		}
		snprintf(cfg->mode, sizeof(cfg->mode), "enforce");
		seed_runtime(trust_libs, &trust_lib_count, &protect_pids,
			     &protect_pid_count);
		stub_allow_verity_count = counts[i];
		stub_config_on = 0;

		fflush(stderr);
		dup2(fd, STDERR_FILENO);
		agent_reload_config(path, cfg, &mode, &strict_mmap,
				    &strict_exec, &block_ptrace,
				    &strict_modules, &block_anon_exec,
				    &protect_pids, &protect_pid_count,
				    trust_libs, &trust_lib_count);
		fflush(stderr);
		dup2(saved, STDERR_FILENO);
		close(saved);
		if (pread(fd, log, sizeof(log) - 1, 0) < 0)
			log[0] = '\0';
		close(fd);
		journal_set_level(LOG_DEBUG);
		stub_allow_verity_count = 0;
		config_free(cfg);
		free(protect_pids);
		unlink(path);

		bool asked = stub_config_on & ((1u << LOTA_CFG_STRICT_EXEC) |
					       (1u << LOTA_CFG_STRICT_MODULES));

		if (strict_exec != on || strict_modules != on || asked != on) {
			FAIL("%s",
			     on ? "switches stay off with allow_verity" :
				  "switches turn on without allow_verity");
			return;
		}
		if (!on && !strstr(log, "allow_verity")) {
			FAIL("the switches stay off without a warning");
			return;
		}
	}
}

/* Runs one reload of @extra over a default snapshot and returns its log */
static int reload_log(const char *extra, struct lota_config *cfg, char *log,
		      size_t len)
{
	char trust_libs[LOTA_CONFIG_MAX_LIBS][PATH_MAX] = { { 0 } };
	uint32_t *protect_pids = NULL;
	int trust_lib_count = 0, protect_pid_count = 0;
	char path[PATH_MAX];
	int mode = LOTA_MODE_ENFORCE;
	bool f = false;
	int saved, fd, rc;
	ssize_t n;

	if (write_config(path, sizeof(path), extra) < 0)
		return -1;
	fd = open("/tmp", O_TMPFILE | O_RDWR, 0600);
	saved = dup(STDERR_FILENO);
	if (fd < 0 || saved < 0) {
		if (fd >= 0)
			close(fd);
		if (saved >= 0)
			close(saved);
		unlink(path);
		return -1;
	}
	snprintf(cfg->mode, sizeof(cfg->mode), "enforce");
	seed_runtime(trust_libs, &trust_lib_count, &protect_pids,
		     &protect_pid_count);

	fflush(stderr);
	dup2(fd, STDERR_FILENO);
	rc = agent_reload_config(path, cfg, &mode, &f, &f, &f, &f, &f,
				 &protect_pids, &protect_pid_count, trust_libs,
				 &trust_lib_count);
	fflush(stderr);
	dup2(saved, STDERR_FILENO);
	close(saved);
	n = pread(fd, log, len - 1, 0);
	log[n > 0 ? n : 0] = '\0';
	close(fd);
	journal_set_level(LOG_DEBUG);
	free(protect_pids);
	unlink(path);
	return rc;
}

/*
 * These keys are read once at start; a reload that sees them changed says so
 * and keeps the snapshot at what the daemon runs with.
 */
static void test_startup_only_keys_are_reported(void)
{
	static const char *const keys[] = {
		"kernel_path",
		"aik_handle",
		"seal_aik_auth",
		"seal_aik_auth_strict",
		"seal_persistent_primary",
		"container_listener_uid",
		"bench",
	};
	struct lota_config *cfg;
	char log[4096];
	uint32_t handle;

	TEST("a reload reports the keys that change only on the next start");

	cfg = config_new();
	if (!cfg) {
		FAIL("out of memory");
		return;
	}
	handle = cfg->aik_handle;

	if (reload_log("log_level = warn\n", cfg, log, sizeof(log)) != 0) {
		FAIL("the unchanged file is refused");
		config_free(cfg);
		return;
	}
	for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
		if (strstr(log, keys[i])) {
			FAIL("an unchanged key is reported");
			config_free(cfg);
			return;
		}
	}

	if (reload_log("log_level = warn\n"
		       "kernel_path = /boot/vmlinuz-test\n"
		       "aik_handle = 0x81010003\n"
		       "seal_aik_auth = true\n"
		       "seal_aik_auth_strict = true\n"
		       "seal_persistent_primary = true\n"
		       "container_listener_uid = 1000\n"
		       "bench = true\n",
		       cfg, log, sizeof(log)) != 0) {
		FAIL("the changed file is refused");
		config_free(cfg);
		return;
	}
	for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
		char want[64];

		snprintf(want, sizeof(want), "%s changes on the next start",
			 keys[i]);
		if (!strstr(log, want)) {
			FAIL("%s", keys[i]);
			config_free(cfg);
			return;
		}
	}
	if (cfg->aik_handle != handle) {
		FAIL("the snapshot takes the new aik_handle");
		config_free(cfg);
		return;
	}
	config_free(cfg);
}

/*
 * A downgrade is checked with the key the daemon started with, which need
 * not be named in the file; the snapshot keeps that key after the reload.
 */
static void test_downgrade_uses_the_startup_key(void)
{
	char trust_libs[LOTA_CONFIG_MAX_LIBS][PATH_MAX] = { { 0 } };
	uint32_t *protect_pids = NULL;
	int trust_lib_count = 0, protect_pid_count = 0;
	char dir[] = "/tmp/lota-reload-key-XXXXXX";
	char priv[PATH_MAX], pub[PATH_MAX], other[PATH_MAX],
		other_pub[PATH_MAX];
	char path[PATH_MAX], sig[PATH_MAX + 8];
	struct lota_config *cfg = NULL;
	int mode = LOTA_MODE_ENFORCE;
	bool t = true, f = false;
	int rc;

	TEST("a signed downgrade uses the key resolved at start");

	if (!mkdtemp(dir)) {
		FAIL("mkdtemp");
		return;
	}
	snprintf(priv, sizeof(priv), "%s/k.pem", dir);
	snprintf(pub, sizeof(pub), "%s/k.pub", dir);
	snprintf(other, sizeof(other), "%s/o.pem", dir);
	snprintf(other_pub, sizeof(other_pub), "%s/o.pub", dir);
	if (policy_sign_generate_keypair(priv, pub) < 0 ||
	    policy_sign_generate_keypair(other, other_pub) < 0 ||
	    write_config(path, sizeof(path), "mode = monitor\n") < 0) {
		FAIL("setup");
		goto out;
	}
	snprintf(sig, sizeof(sig), "%s.sig", path);
	cfg = config_new();
	if (!cfg) {
		FAIL("out of memory");
		goto out;
	}
	snprintf(cfg->mode, sizeof(cfg->mode), "enforce");
	snprintf(cfg->policy_pubkey, sizeof(cfg->policy_pubkey), "%s", pub);

	if (policy_sign_file(path, other, sig) < 0) {
		FAIL("sign");
		goto out;
	}
	seed_runtime(trust_libs, &trust_lib_count, &protect_pids,
		     &protect_pid_count);
	rc = agent_reload_config(path, cfg, &mode, &t, &f, &t, &f, &f,
				 &protect_pids, &protect_pid_count, trust_libs,
				 &trust_lib_count);
	free(protect_pids);
	protect_pids = NULL;
	if (rc >= 0 || mode != LOTA_MODE_ENFORCE) {
		FAIL("a signature by another key downgrades");
		goto out;
	}

	if (policy_sign_file(path, priv, sig) < 0) {
		FAIL("sign");
		goto out;
	}
	seed_runtime(trust_libs, &trust_lib_count, &protect_pids,
		     &protect_pid_count);
	rc = agent_reload_config(path, cfg, &mode, &t, &f, &t, &f, &f,
				 &protect_pids, &protect_pid_count, trust_libs,
				 &trust_lib_count);
	if (rc != 0 || mode != LOTA_MODE_MONITOR)
		FAIL("the signed downgrade is refused");
	else if (strcmp(cfg->policy_pubkey, pub) != 0)
		FAIL("the reload replaced the key with the file's");

out:
	journal_set_level(LOG_DEBUG);
	free(protect_pids);
	config_free(cfg);
	unlink(path);
	unlink(sig);
	unlink(priv);
	unlink(pub);
	unlink(other);
	unlink(other_pub);
	rmdir(dir);
}

static void test_switch_off_in_enforce_needs_the_signature(void)
{
	char trust_libs[LOTA_CONFIG_MAX_LIBS][PATH_MAX] = { { 0 } };
	uint32_t *protect_pids = NULL;
	int trust_lib_count = 0, protect_pid_count = 0;
	char dir[] = "/tmp/lota-reload-switch-XXXXXX";
	char priv[PATH_MAX], pub[PATH_MAX];
	char path[PATH_MAX], sig[PATH_MAX + 8];
	struct lota_config *cfg = NULL;
	int mode = LOTA_MODE_ENFORCE;
	bool strict_mmap = true, f = false;
	int rc;

	TEST("turning a switch off in enforce mode needs the signed file");

	path[0] = sig[0] = '\0';
	if (!mkdtemp(dir)) {
		FAIL("mkdtemp");
		return;
	}
	snprintf(priv, sizeof(priv), "%s/k.pem", dir);
	snprintf(pub, sizeof(pub), "%s/k.pub", dir);
	if (policy_sign_generate_keypair(priv, pub) < 0 ||
	    write_config(path, sizeof(path), "strict_mmap = false\n") < 0) {
		FAIL("setup");
		goto out;
	}
	snprintf(sig, sizeof(sig), "%s.sig", path);
	cfg = config_new();
	if (!cfg) {
		FAIL("out of memory");
		goto out;
	}
	snprintf(cfg->mode, sizeof(cfg->mode), "enforce");
	snprintf(cfg->policy_pubkey, sizeof(cfg->policy_pubkey), "%s", pub);

	seed_runtime(trust_libs, &trust_lib_count, &protect_pids,
		     &protect_pid_count);
	rc = agent_reload_config(path, cfg, &mode, &strict_mmap, &f, &f, &f, &f,
				 &protect_pids, &protect_pid_count, trust_libs,
				 &trust_lib_count);
	free(protect_pids);
	protect_pids = NULL;
	if (rc >= 0 || !strict_mmap || mode != LOTA_MODE_ENFORCE) {
		FAIL("an unsigned file turned strict_mmap off");
		goto out;
	}

	if (policy_sign_file(path, priv, sig) < 0) {
		FAIL("sign");
		goto out;
	}
	seed_runtime(trust_libs, &trust_lib_count, &protect_pids,
		     &protect_pid_count);
	rc = agent_reload_config(path, cfg, &mode, &strict_mmap, &f, &f, &f, &f,
				 &protect_pids, &protect_pid_count, trust_libs,
				 &trust_lib_count);
	if (rc != 0 || strict_mmap || mode != LOTA_MODE_ENFORCE)
		FAIL("the signed file did not turn strict_mmap off");

out:
	journal_set_level(LOG_DEBUG);
	free(protect_pids);
	config_free(cfg);
	if (path[0])
		unlink(path);
	if (sig[0])
		unlink(sig);
	unlink(priv);
	unlink(pub);
	rmdir(dir);
}

static int reload_lib_config(const char *path, const char *priv,
			     struct lota_config *cfg, int *mode,
			     bool *strict_mmap,
			     char trust_libs[LOTA_CONFIG_MAX_LIBS][PATH_MAX],
			     int *trust_lib_count, uint32_t **protect_pids,
			     int *protect_pid_count)
{
	char sig[PATH_MAX + 8];
	bool f = false;
	int rc;

	snprintf(sig, sizeof(sig), "%s.sig", path);
	if (priv && policy_sign_file(path, priv, sig) < 0)
		return INT_MIN;
	rc = agent_reload_config(path, cfg, mode, strict_mmap, &f, &f, &f, &f,
				 protect_pids, protect_pid_count, trust_libs,
				 trust_lib_count);
	unlink(sig);
	return rc;
}

static void test_untrusted_lib_under_strict_mmap_needs_the_signature(void)
{
	static const char *const lib = "/usr/lib/from-the-file.so";
	static const char *const swapped_key = "/usr/lib/from-the-file.so#1";
	char trust_libs[LOTA_CONFIG_MAX_LIBS][PATH_MAX] = { { 0 } };
	uint32_t *protect_pids = NULL;
	int trust_lib_count = 0, protect_pid_count = 0;
	char dir[] = "/tmp/lota-reload-lib-XXXXXX";
	char priv[PATH_MAX], pub[PATH_MAX];
	char with_lib[PATH_MAX], without_lib[PATH_MAX];
	struct lota_config *cfg = NULL;
	int mode = LOTA_MODE_ENFORCE;
	bool strict_mmap = false;
	int rc;

	TEST("an untrusted library under strict_mmap needs the signed file");

	with_lib[0] = without_lib[0] = '\0';
	if (!mkdtemp(dir)) {
		FAIL("mkdtemp");
		return;
	}
	snprintf(priv, sizeof(priv), "%s/k.pem", dir);
	snprintf(pub, sizeof(pub), "%s/k.pub", dir);
	if (policy_sign_generate_keypair(priv, pub) < 0 ||
	    write_config(with_lib, sizeof(with_lib),
			 "strict_mmap = true\n"
			 "trust_lib = /usr/lib/from-the-file.so\n") < 0 ||
	    write_config(without_lib, sizeof(without_lib),
			 "strict_mmap = true\n") < 0) {
		FAIL("setup");
		goto out;
	}
	cfg = config_new();
	if (!cfg) {
		FAIL("out of memory");
		goto out;
	}
	snprintf(cfg->mode, sizeof(cfg->mode), "enforce");
	snprintf(cfg->policy_pubkey, sizeof(cfg->policy_pubkey), "%s", pub);

#define RELOAD(path, key)                                                  \
	reload_lib_config(path, key, cfg, &mode, &strict_mmap, trust_libs, \
			  &trust_lib_count, &protect_pids, &protect_pid_count)

	seed_runtime(trust_libs, &trust_lib_count, &protect_pids,
		     &protect_pid_count);
	if (RELOAD(with_lib, NULL) != 0 || !stub_holds_lib(lib)) {
		FAIL("an unsigned library was refused without strict_mmap");
		goto out;
	}

	free(protect_pids);
	seed_runtime(trust_libs, &trust_lib_count, &protect_pids,
		     &protect_pid_count);
	strict_mmap = true;
	if (RELOAD(with_lib, NULL) >= 0 || stub_holds_lib(lib)) {
		FAIL("an unsigned file trusted a new library");
		goto out;
	}
	if (RELOAD(with_lib, priv) != 0 || !stub_holds_lib(lib)) {
		FAIL("the signed file did not trust the library");
		goto out;
	}
	if (RELOAD(with_lib, NULL) != 0) {
		FAIL("an unsigned reload of the same file was refused");
		goto out;
	}

	stub_replaced_lib = lib;
	stub_replace_after_lookup = true;
	if (RELOAD(with_lib, NULL) != 0 || stub_holds_key(swapped_key)) {
		FAIL("an unsigned reload trusted a file swapped in after "
		     "the check");
		goto out;
	}

	if (RELOAD(with_lib, NULL) >= 0) {
		FAIL("an unsigned reload trusted a file replaced under "
		     "a path from the config");
		goto out;
	}

	rc = RELOAD(without_lib, NULL);
	if (rc != 0 || stub_holds_lib(lib)) {
		FAIL("the old file of a dropped library stayed trusted");
		goto out;
	}

	stub_replaced_lib = flag_lib;
	if (RELOAD(without_lib, NULL) >= 0)
		FAIL("an unsigned reload trusted a file replaced under "
		     "a path from the command line");
#undef RELOAD

out:
	stub_replaced_lib = NULL;
	stub_replace_after_lookup = false;
	journal_set_level(LOG_DEBUG);
	free(protect_pids);
	config_free(cfg);
	if (with_lib[0])
		unlink(with_lib);
	if (without_lib[0])
		unlink(without_lib);
	unlink(priv);
	unlink(pub);
	rmdir(dir);
}

/* A mode the BPF layer refuses fails the reload before anything else */
static void test_failed_mode_change_fails_the_reload(void)
{
	char trust_libs[LOTA_CONFIG_MAX_LIBS][PATH_MAX] = { { 0 } };
	uint32_t *protect_pids = NULL;
	int trust_lib_count = 0, protect_pid_count = 0;
	struct lota_config *cfg;
	char path[PATH_MAX];
	int mode = LOTA_MODE_MONITOR;
	bool strict_mmap = false, f = false;
	int rc;

	TEST("a mode change the BPF layer refuses fails the reload");

	if (write_config(path, sizeof(path),
			 "strict_mmap = true\n"
			 "trust_lib = /usr/lib/from-the-file.so\n") < 0) {
		FAIL("cannot write a config under /tmp");
		return;
	}
	cfg = config_new();
	if (!cfg) {
		FAIL("out of memory");
		unlink(path);
		return;
	}
	snprintf(cfg->mode, sizeof(cfg->mode), "monitor");
	seed_runtime(trust_libs, &trust_lib_count, &protect_pids,
		     &protect_pid_count);
	stub_set_mode_ret = -EIO;
	stub_config_on = 0;

	rc = agent_reload_config(path, cfg, &mode, &strict_mmap, &f, &f, &f, &f,
				 &protect_pids, &protect_pid_count, trust_libs,
				 &trust_lib_count);
	stub_set_mode_ret = 0;
	journal_set_level(LOG_DEBUG);

	if (rc != -EIO)
		FAIL("the reload reports success");
	else if (mode != LOTA_MODE_MONITOR || strcmp(cfg->mode, "monitor"))
		FAIL("the mode moved");
	else if (strict_mmap || stub_config_on)
		FAIL("a switch was applied");
	else if (trust_lib_count != 1 ||
		 stub_holds_lib("/usr/lib/from-the-file.so"))
		FAIL("the trusted libraries were reloaded");

	config_free(cfg);
	free(protect_pids);
	unlink(path);
}

int main(void)
{
	test_begin("reload enforcement state");

	test_command_line_trust_lib_survives_reload();
	test_command_line_protect_pid_survives_reload();
	test_config_removal_still_takes_effect();
	test_command_line_switch_survives_reload();
	test_switch_not_asked_for_follows_the_file();
	test_fifo_is_refused_without_waiting();
	test_reload_applies_an_unchanged_log_level();
	test_strict_without_allow_verity_stays_off();
	test_startup_only_keys_are_reported();
	test_downgrade_uses_the_startup_key();
	test_switch_off_in_enforce_needs_the_signature();
	test_untrusted_lib_under_strict_mmap_needs_the_signature();
	test_failed_mode_change_fails_the_reload();

	return test_end();
}
