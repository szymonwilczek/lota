/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Szymon Wilczek
 *
 * lota-install - Stage Table
 */

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>
#include <sys/types.h>

#include "install.h"
#include "probe.h"
#include "run.h"
#include "ui.h"
#include "../include/lota_secure_boot.h"
#include "../include/iommu_types.h"
#include "../src/agent/config.h"
#include "../src/agent/iommu.h"
#include "../src/agent/io_utils.h"
#include "../src/agent/policy_pubkey.h"
#include "../src/agent/profile.h"

static int file_exists(const char *path)
{
	return access(path, F_OK) == 0;
}

static int tool_exists(const char *name)
{
	static const char *const dirs[] = { "/usr/bin/", "/usr/sbin/", "/bin/",
					    "/sbin/" };
	char path[256];
	size_t i;

	for (i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
		snprintf(path, sizeof(path), "%s%s", dirs[i], name);
		if (access(path, X_OK) == 0)
			return 1;
	}
	return 0;
}

/* a missing tool or a spawn failure reads as bare metal */
static int host_is_virtual(void)
{
	const char *const argv[] = { "systemd-detect-virt", "-q", NULL };
	char out[64];

	return run_capture(argv, out, sizeof(out)) == 0;
}

static enum stage_state st_preflight_probe(struct install_ctx *ctx, char *note,
					   size_t cap)
{
	static const char *const tools[] = { "dracut", "grubby", "systemctl",
					     "udevadm", "lsinitrd" };
	size_t i;
	int sb;

	(void)ctx;

	if (!file_exists("/dev/tpmrm0") && !file_exists("/dev/tpm0")) {
		snprintf(note, cap,
			 "No TPM 2.0 device (/dev/tpmrm0). Enable the TPM "
			 "(Intel PTT / AMD fTPM / discrete) in firmware "
			 "setup. LOTA's hardware root of trust cannot exist "
			 "without it.");
		return STAGE_BLOCKED;
	}

	sb = probe_secureboot();
	if (sb == -ENOENT && !probe_firmware_is_uefi()) {
		snprintf(note, cap,
			 "This host booted via legacy BIOS/CSM, not UEFI. "
			 "BIOS is unsupported: it measures neither the "
			 "firmware and Secure Boot state the verifier pins "
			 "nor an EFI variable the event log can carry, so "
			 "the initramfs helper, the agent and the verifier "
			 "each refuse such a host. Switch the firmware to "
			 "UEFI mode and reinstall.");
		return STAGE_BLOCKED;
	}
	if (sb == -ENOENT) {
		if (host_is_virtual())
			snprintf(note, cap,
				 "This guest booted via UEFI, but its firmware "
				 "exposes no Secure Boot variable, so the "
				 "feature is absent from the firmware build. "
				 "Give the VM a "
				 "Secure Boot capable firmware -- on libvirt "
				 "that is an OVMF secboot build with enrolled "
				 "keys -- and boot it again. The verifier pins "
				 "the Secure Boot state, so a guest without it "
				 "cannot attest.");
		else
			snprintf(note, cap,
				 "This host booted via UEFI, but its firmware "
				 "exposes no Secure Boot variable, so the "
				 "feature is absent from this firmware build. "
				 "A firmware update "
				 "from the board vendor is what adds it; there "
				 "is no setting to change on the running "
				 "build. The verifier pins the Secure Boot "
				 "state, so a host without it cannot attest.");
		return STAGE_BLOCKED;
	}
	if (sb == LOTA_SECURE_BOOT_OFF || sb == LOTA_SECURE_BOOT_SETUP_MODE) {
		probe_secureboot_guidance(host_is_virtual(), note, cap);
		return STAGE_BLOCKED;
	}
	if (sb == LOTA_SECURE_BOOT_SHIM_INSECURE) {
		snprintf(note, cap,
			 "Secure Boot is on in the firmware, but shim "
			 "validation is disabled (MokSBStateRT), so the "
			 "kernel boots as if Secure Boot were off. Run "
			 "'mokutil --enable-validation', reboot, confirm "
			 "the request in MokManager, and re-run "
			 "lota-install.");
		return STAGE_BLOCKED;
	}
	if (sb < 0) {
		snprintf(note, cap,
			 "Cannot read the SecureBoot EFI variable "
			 "(%s)",
			 strerror(-sb));
		return STAGE_ERROR;
	}

	for (i = 0; i < sizeof(tools) / sizeof(tools[0]); i++) {
		if (!tool_exists(tools[i])) {
			snprintf(note, cap,
				 "Required tool '%s' is missing. Install it "
				 "with the distribution package manager.",
				 tools[i]);
			return STAGE_BLOCKED;
		}
	}

	snprintf(note, cap, "TPM 2.0 present, Secure Boot on, tooling found");
	return STAGE_DONE;
}

static enum stage_state st_artifacts_probe(struct install_ctx *ctx, char *note,
					   size_t cap)
{
	static const char *const files[] = {
		PATH_AGENT_BIN,	    PATH_BPF_OBJ,      PATH_LOCK_HELPER,
		PATH_AGENT_UNIT,    PATH_AGENT_SOCKET, PATH_UDEV_RULE,
		PATH_DRACUT_MODULE,
	};
	size_t i;

	(void)ctx;

	for (i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
		if (!file_exists(files[i])) {
			snprintf(note, cap,
				 "%s is missing. Install the LOTA package "
				 "first (from a release tree: sudo make "
				 "install), then re-run.",
				 files[i]);
			return STAGE_BLOCKED;
		}
	}
	snprintf(note, cap,
		 "agent, BPF object, units, udev rule and dracut "
		 "module are installed.");
	return STAGE_DONE;
}

const char *installer_trust_key(const char *named, const char *conf_pubkey,
				const char *override_path,
				const char *packaged_path,
				enum trust_key_source *src)
{
	enum trust_key_source got = TRUST_KEY_NONE;
	const char *key;

	if (named) {
		if (src)
			*src = TRUST_KEY_NAMED;
		return named;
	}

	key = policy_pubkey_resolve(conf_pubkey, override_path, packaged_path);
	if (key == conf_pubkey)
		got = TRUST_KEY_CONFIGURED;
	else if (key == override_path)
		got = TRUST_KEY_OVERRIDE;
	else if (key == packaged_path)
		got = TRUST_KEY_PACKAGED;

	if (src)
		*src = got;
	return key;
}

const char *installer_trust_key_source_says(enum trust_key_source src)
{
	switch (src) {
	case TRUST_KEY_NAMED:
		return "named with --policy-pubkey";
	case TRUST_KEY_CONFIGURED:
		return "named by policy_pubkey in " PATH_LOTA_CONF;
	case TRUST_KEY_OVERRIDE:
		return "this host's own operator key";
	case TRUST_KEY_PACKAGED:
		return "the key the agent package shipped";
	case TRUST_KEY_NONE:
		break;
	}
	return "nowhere -- no readable key was found";
}

static int same_file(const char *a, const char *b)
{
	struct stat sa, sb;

	if (stat(a, &sa) != 0 || stat(b, &sb) != 0)
		return strcmp(a, b) == 0;
	return sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino;
}

const char *installer_trust_fallback(const char *key, enum trust_key_source src,
				     const char *conf_pubkey,
				     const char *override_path,
				     const char *packaged_path)
{
	const char *next;

	switch (src) {
	case TRUST_KEY_NAMED:
		next = policy_pubkey_resolve(conf_pubkey, override_path,
					     packaged_path);
		break;
	case TRUST_KEY_CONFIGURED:
		next = policy_pubkey_resolve(NULL, override_path,
					     packaged_path);
		break;
	case TRUST_KEY_OVERRIDE:
		next = policy_pubkey_resolve(NULL, NULL, packaged_path);
		break;
	default:
		return NULL;
	}
	if (!next || !key || same_file(key, next))
		return NULL;
	return next;
}

static const char *trust_fallback_step(enum trust_key_source src)
{
	switch (src) {
	case TRUST_KEY_NAMED:
		return "leave out --policy-pubkey and the agent uses";
	case TRUST_KEY_CONFIGURED:
		return "remove policy_pubkey from " PATH_LOTA_CONF
		       " and the agent falls through to";
	default:
		return "move it out of the way and the agent falls through to";
	}
}

void installer_trust_refusal(char *buf, size_t cap, const char *key,
			     enum trust_key_source src, const char *fallback,
			     const char *obj)
{
	char either[1024];

	if (fallback)
		snprintf(either, sizeof(either),
			 "either this key did not sign the shipped object - "
			 "%s %s -",
			 trust_fallback_step(src), fallback);
	else
		snprintf(either, sizeof(either),
			 "nothing else on this host would verify the object in "
			 "its place, so moving this key aside leaves none. "
			 "Either the object, signature or key changed after "
			 "the package installed them - reinstall the agent "
			 "package to put all three back -");

	snprintf(buf, cap,
		 "The BPF object signature does not verify against "
		 "%s, which is %s and is the key the agent resolves "
		 "for this host. The package ships object, signature "
		 "and key together and replaces all three on an "
		 "upgrade, so this means they no longer belong to each "
		 "other: %s or the fleet signs enforcement itself and has to "
		 "re-sign this object "
		 "(lota-agent --sign-policy %s --signing-key <key>). "
		 "The installer never signs on this host by design.",
		 key, installer_trust_key_source_says(src), either, obj);
}

int installer_conf_pubkey(const char *conf_path, char *key, size_t cap)
{
	struct lota_config *cfg = config_new();
	int rc;

	key[0] = '\0';
	if (!cfg)
		return -ENOMEM;
	rc = config_load(cfg, conf_path);
	if (rc == -ENOENT) {
		rc = 0;
	} else if (rc == 0 && cfg->policy_pubkey[0]) {
		rc = -ENAMETOOLONG;
		if (strlen(cfg->policy_pubkey) < cap) {
			strcpy(key, cfg->policy_pubkey);
			rc = 1;
		}
	}
	config_free(cfg);
	return rc;
}

enum stage_state installer_trust_named(const char *named,
				       const char *conf_pubkey,
				       const char *override_path,
				       const char *packaged_path, char *note,
				       size_t cap)
{
	enum trust_key_source src = TRUST_KEY_NONE;
	const char *used;
	char gone[PATH_MAX + 64] = "";

	if (conf_pubkey && same_file(conf_pubkey, named)) {
		snprintf(note, cap, "Signature verifies, %s names the key",
			 PATH_LOTA_CONF);
		return STAGE_DONE;
	}

	used = installer_trust_key(NULL, conf_pubkey, override_path,
				   packaged_path, &src);
	if (conf_pubkey && used != conf_pubkey)
		snprintf(gone, sizeof(gone),
			 " It names %s, which is not readable.", conf_pubkey);
	if (!used)
		snprintf(note, cap,
			 "Signature verifies against the key you named. %s "
			 "still needs the policy_pubkey line for it, and the "
			 "agent has no key until then.%s",
			 PATH_LOTA_CONF, gone);
	else
		snprintf(note, cap,
			 "Signature verifies against the key you named. %s "
			 "still needs the policy_pubkey line for it, and the "
			 "agent verifies against %s (%s) until then.%s",
			 PATH_LOTA_CONF, used,
			 installer_trust_key_source_says(src), gone);
	return STAGE_PENDING;
}

static enum stage_state st_trust_probe(struct install_ctx *ctx, char *note,
				       size_t cap)
{
	enum trust_key_source src = TRUST_KEY_NONE;
	const char *configured = NULL;
	char conf_key[PATH_MAX];
	const char *key;
	char sig[512];
	char out[4096];
	int rc;

	rc = installer_conf_pubkey(PATH_LOTA_CONF, conf_key, sizeof(conf_key));
	if (rc < 0) {
		snprintf(note, cap,
			 "Cannot load %s (%s), and the agent fails to start on "
			 "it. 'lota-agent --dump-config' names each line it "
			 "refuses.",
			 PATH_LOTA_CONF, strerror(-rc));
		return STAGE_BLOCKED;
	}
	if (rc == 1)
		configured = conf_key;
	key = installer_trust_key(ctx->opts.policy_pubkey, configured,
				  PATH_POLICY_PUB_OVERRIDE,
				  PATH_ENFORCEMENT_PUB, &src);

	snprintf(sig, sizeof(sig), "%s.sig", PATH_BPF_OBJ);

	if (!key || !file_exists(key)) {
		snprintf(note, cap,
			 "No key to verify the enforcement object against. "
			 "One ships with the agent package at %s, beside the "
			 "object whoever built that package signed - the "
			 "installer never generates trust material on this "
			 "machine, since a locally generated key would let "
			 "local malware re-sign a tampered object. A fleet "
			 "that signs enforcement itself puts its key at %s.",
			 PATH_ENFORCEMENT_PUB, PATH_POLICY_PUB_OVERRIDE);
		return STAGE_BLOCKED;
	}
	if (!file_exists(sig)) {
		snprintf(note, cap,
			 "BPF object signature %s is missing. It ships with "
			 "the object; a package built without the signing "
			 "step installs enforcement the agent refuses to "
			 "load.",
			 sig);
		return STAGE_BLOCKED;
	}

	{
		const char *argv[6] = { PATH_AGENT_BIN, "--verify-policy",
					PATH_BPF_OBJ,	NULL,
					NULL,		NULL };

		if (ctx->opts.policy_pubkey) {
			argv[3] = "--policy-pubkey";
			argv[4] = ctx->opts.policy_pubkey;
		}
		rc = run_capture(argv, out, sizeof(out));
	}
	if (rc != 0) {
		installer_trust_refusal(
			note, cap, key, src,
			installer_trust_fallback(key, src, configured,
						 PATH_POLICY_PUB_OVERRIDE,
						 PATH_ENFORCEMENT_PUB),
			PATH_BPF_OBJ);
		return STAGE_BLOCKED;
	}

	if (!ctx->opts.policy_pubkey) {
		snprintf(note, cap, "Signature verifies against %s (%s).", key,
			 installer_trust_key_source_says(src));
		return STAGE_DONE;
	}
	return installer_trust_named(ctx->opts.policy_pubkey, configured,
				     PATH_POLICY_PUB_OVERRIDE,
				     PATH_ENFORCEMENT_PUB, note, cap);
}

/* the new line lands above the first section, where top-level keys go */
static int conf_pubkey_text(const char *conf, const char *key, char *out,
			    size_t cap)
{
	const char *at = conf;
	const char *sep = "";
	size_t n;

	while (*at) {
		const char *p = at + strspn(at, " \t");

		if (*p == '[')
			break;
		at = strchrnul(at, '\n');
		if (*at)
			at++;
	}
	n = (size_t)(at - conf);
	if (!*conf)
		sep = "# LOTA agent configuration (created by lota-install)\n";
	else if (!n)
		sep = "";
	else if (conf[n - 1] != '\n')
		sep = "\n\n";
	else if (n < 2 || conf[n - 2] != '\n')
		sep = "\n";
	if ((size_t)snprintf(out, cap,
			     "%.*s%s# Key the enforcement object's signature "
			     "is verified against.\npolicy_pubkey = %s\n%s%s",
			     (int)n, conf, sep, key, *at ? "\n" : "",
			     at) >= cap)
		return -EOVERFLOW;
	return 0;
}

int installer_conf_set_pubkey(const char *conf_path, const char *key)
{
	const size_t cap = 2 * LOTA_CONFIG_MAX_FILE + PATH_MAX;
	char tmp[PATH_MAX];
	char got[PATH_MAX];
	struct stat sb;
	char *conf;
	char *out;
	size_t len;
	int rc;
	int fd;

	if (snprintf(tmp, sizeof(tmp), "%s.new", conf_path) >= (int)sizeof(tmp))
		return -ENAMETOOLONG;
	conf = calloc(1, LOTA_CONFIG_MAX_FILE + 1);
	out = malloc(cap);
	if (!conf || !out) {
		rc = -ENOMEM;
		goto out;
	}
	rc = lota_read_file_bounded(conf_path, conf, LOTA_CONFIG_MAX_FILE,
				    &len);
	if (rc < 0)
		goto out;
	conf[len] = '\0';
	rc = conf_pubkey_text(conf, key, out, cap);
	if (rc < 0)
		goto out;

	unlink(tmp);
	fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
		  0644);
	if (fd < 0) {
		rc = -errno;
		goto out;
	}
	rc = 0;
	if (stat(conf_path, &sb) == 0 &&
	    (fchown(fd, sb.st_uid, sb.st_gid) != 0 ||
	     fchmod(fd, sb.st_mode & 07777) != 0))
		rc = -errno;
	if (rc == 0)
		rc = lota_write_full(fd, out, strlen(out));
	if (rc == 0 && fsync(fd) != 0)
		rc = -errno;
	close(fd);
	/* the agent reads the line back, or the file stays as it was */
	if (rc == 0 && (installer_conf_pubkey(tmp, got, sizeof(got)) != 1 ||
			strcmp(got, key) != 0))
		rc = -EPROTO;
	if (rc == 0) {
		rc = lota_copy_xattr(conf_path, tmp, "security.selinux");
		if (rc == -ENOENT)
			rc = 0;
	}
	if (rc == 0 && rename(tmp, conf_path) != 0)
		rc = -errno;
	if (rc < 0)
		unlink(tmp);
out:
	free(conf);
	free(out);
	return rc;
}

static int st_trust_apply(struct install_ctx *ctx)
{
	if (!ctx->opts.policy_pubkey)
		return 0;

	if (mkdir(PATH_LOTA_CONF_DIR, 0755) != 0 && errno != EEXIST)
		return -errno;
	return installer_conf_set_pubkey(PATH_LOTA_CONF,
					 ctx->opts.policy_pubkey);
}

/*
 * NULL @image: the running kernel's image. An upgrade replaces the helper on
 * disk only, so an image is current when its copy is byte for byte the same.
 */
static int initrd_has_lock_helper(const char *image)
{
	/* lsinitrd -f names the file without its leading '/' */
	const char *const argv[] = { "lsinitrd", "-f", &PATH_LOCK_HELPER[1],
				     image, NULL };
	struct stat st;
	size_t cap;
	size_t len;
	char *out;
	int rc;

	if (stat(PATH_LOCK_HELPER, &st) < 0)
		return -errno;
	/* one byte past the helper tells a longer copy apart */
	cap = (size_t)st.st_size + 2;
	out = malloc(cap);
	if (!out)
		return -ENOMEM;

	rc = run_capture_len(argv, out, cap, &len);
	if (rc != 0) {
		free(out);
		return -EIO;
	}

	rc = probe_file_equals(PATH_LOCK_HELPER, out, len);
	free(out);
	return rc;
}

static enum stage_state st_initrd_probe(struct install_ctx *ctx, char *note,
					size_t cap)
{
	struct probe_kernel_image kernels[PROBE_MAX_KERNELS];
	size_t count = 0;
	size_t missing = 0;
	char missing_names[256] = { 0 };
	size_t used = 0;

	(void)ctx;

	if (probe_installed_kernels(kernels, PROBE_MAX_KERNELS, &count) < 0 ||
	    count == 0) {
		int has = initrd_has_lock_helper(NULL);

		if (has < 0) {
			snprintf(note, cap,
				 "Cannot compare the current initramfs with "
				 "%s: %s.",
				 PATH_LOCK_HELPER,
				 has == -EIO ? "lsinitrd failed" :
					       strerror(-has));
			return STAGE_ERROR;
		}
		if (has) {
			snprintf(note, cap,
				 "The current kernel's initramfs holds the "
				 "installed lota-pcr14-lock.");
			return STAGE_DONE;
		}
		snprintf(note, cap,
			 "The current initramfs holds no PCR14 lock helper, or "
			 "one other than the installed %s.",
			 PATH_LOCK_HELPER);
		return STAGE_PENDING;
	}

	for (size_t i = 0; i < count; i++) {
		int has = initrd_has_lock_helper(kernels[i].image);

		if (has < 0) {
			snprintf(note, cap, "Cannot compare %s with %s: %s.",
				 kernels[i].image, PATH_LOCK_HELPER,
				 has == -EIO ? "lsinitrd failed" :
					       strerror(-has));
			return STAGE_ERROR;
		}
		if (has)
			continue;

		missing++;
		if (used < sizeof(missing_names) - 1)
			used += (size_t)snprintf(missing_names + used,
						 sizeof(missing_names) - used,
						 "%s%s", used ? ", " : "",
						 kernels[i].release);
	}

	if (missing == 0) {
		snprintf(note, cap,
			 "The initramfs of all %zu installed kernel(s) holds "
			 "the installed lota-pcr14-lock.",
			 count);
		return STAGE_DONE;
	}

	snprintf(note, cap,
		 "%zu of %zu installed kernel(s) have no PCR14 lock helper in "
		 "their initramfs, or one other than the installed %s: %s. "
		 "Booting one with none leaves this machine with no boot "
		 "commitment.",
		 missing, count, PATH_LOCK_HELPER, missing_names);
	return STAGE_PENDING;
}

/* names the stage whose @apply changed the boot chain in this run */
static void boot_changed_by(struct install_ctx *ctx,
			    int (*apply)(struct install_ctx *))
{
	for (int i = 0; i < install_stage_count; i++)
		if (install_stages[i].apply == apply)
			ctx->boot_changed |= 1u << i;
}

static int st_initrd_apply(struct install_ctx *ctx)
{
	const char *const argv[] = { "dracut", "-f", "--regenerate-all", NULL };
	int rc = run_cmd(&ctx->ui,
			 "Regenerating every kernel's initramfs "
			 "(dracut -f --regenerate-all)",
			 argv);

	if (rc != 0)
		return rc > 0 ? -EIO : rc;
	ctx->reboot_needed = 1;
	boot_changed_by(ctx, st_initrd_apply);
	return 0;
}

static int grubby_default_args(char *buf, size_t cap)
{
	char out[8192];
	const char *const argv[] = { "grubby", "--info=DEFAULT", NULL };
	char *line;
	int rc = run_capture(argv, out, sizeof(out));

	if (rc != 0)
		return -EIO;

	line = strstr(out, "args=\"");
	if (!line)
		return -EBADMSG;
	line += 6;
	{
		char *end = strchr(line, '"');

		if (!end)
			return -EBADMSG;
		*end = '\0';
	}
	snprintf(buf, cap, "%s", line);
	return 0;
}

static int same_boot_key(const char *a, const char *b)
{
	size_t n = strcspn(a, "=");

	return n == strcspn(b, "=") && strncmp(a, b, n) == 0;
}

/* the next token of @list into @tok; 0 at its end */
static int next_boot_arg(const char **list, char *tok, size_t cap)
{
	size_t n;

	*list += strspn(*list, " ");
	n = strcspn(*list, " ");
	if (n == 0)
		return 0;
	/* no parameter is that long; a cut one matches nothing */
	snprintf(tok, cap, "%.*s", (int)n, *list);
	*list += n;
	return 1;
}

static int boot_args_add(char *list, size_t cap, const char *arg)
{
	size_t used = strlen(list);

	if (probe_cmdline_has_token(list, arg))
		return 0;
	if (used + strlen(arg) + 2 > cap)
		return -EOVERFLOW;
	snprintf(list + used, cap - used, "%s%s", used ? " " : "", arg);
	return 0;
}

/* appends the values @from has for the key of @arg */
static int boot_args_add_key(char *list, size_t cap, const char *from,
			     const char *arg)
{
	char tok[INSTALLER_BOOT_ARGS_MAX];
	int rc = 0;

	while (rc == 0 && next_boot_arg(&from, tok, sizeof(tok)))
		if (same_boot_key(tok, arg))
			rc = boot_args_add(list, cap, tok);
	return rc;
}

static void boot_args_drop_key(char *list, const char *arg)
{
	char tok[INSTALLER_BOOT_ARGS_MAX];
	char kept[INSTALLER_BOOT_ARGS_MAX] = "";
	const char *at = list;

	while (next_boot_arg(&at, tok, sizeof(tok)))
		if (!same_boot_key(tok, arg))
			boot_args_add(kept, sizeof(kept), tok);
	strcpy(list, kept);
}

/* 1 when @list has a value for the key of @arg that is in @other */
static int boot_key_shares(const char *list, const char *other, const char *arg)
{
	char tok[INSTALLER_BOOT_ARGS_MAX];

	while (next_boot_arg(&list, tok, sizeof(tok)))
		if (same_boot_key(tok, arg) &&
		    probe_cmdline_has_token(other, tok))
			return 1;
	return 0;
}

/* 1 when each value @list has for the key of @arg is in @other or @except */
static int boot_key_within(const char *list, const char *other,
			   const char *except, const char *arg)
{
	char tok[INSTALLER_BOOT_ARGS_MAX];

	while (next_boot_arg(&list, tok, sizeof(tok)))
		if (same_boot_key(tok, arg) &&
		    !probe_cmdline_has_token(other, tok) &&
		    !probe_cmdline_has_token(except, tok))
			return 0;
	return 1;
}

/* 1 when @current has the key of @arg as it was before or after the install */
static int boot_key_untouched(const char *current,
			      const struct installer_boot_args *rec,
			      const char *arg)
{
	int known = boot_key_within(current, rec->had, "", arg);

	if (known && boot_key_within(rec->had, current, "", arg))
		return 1;
	/* grubby --args can leave one of two neighbouring values behind */
	if (boot_key_shares(rec->added, rec->added, arg))
		return boot_key_shares(current, rec->added, arg) &&
		       boot_key_within(current, rec->had, rec->added, arg);
	return known && !boot_key_shares(current, rec->removed, arg) &&
	       boot_key_within(rec->had, current, rec->removed, arg);
}

static int boot_args_write(const char *path,
			   const struct installer_boot_args *rec)
{
	const char *const verbs[] = { "added", "had", "removed" };
	const char *const lists[] = { rec->added, rec->had, rec->removed };
	char tok[INSTALLER_BOOT_ARGS_MAX];
	char text[4 * INSTALLER_BOOT_ARGS_MAX] = "";
	char tmp[PATH_MAX];
	size_t used = 0;
	int rc;
	int fd;

	if (snprintf(tmp, sizeof(tmp), "%s.new", path) >= (int)sizeof(tmp))
		return -ENAMETOOLONG;
	for (size_t i = 0; i < 3; i++) {
		const char *at = lists[i];

		while (next_boot_arg(&at, tok, sizeof(tok))) {
			used += (size_t)snprintf(text + used,
						 sizeof(text) - used, "%s %s\n",
						 verbs[i], tok);
			if (used >= sizeof(text))
				return -EOVERFLOW;
		}
	}

	unlink(tmp);
	fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
		  0600);
	if (fd < 0)
		return -errno;
	rc = lota_write_full(fd, text, used);
	if (rc == 0 && fsync(fd) != 0)
		rc = -errno;
	close(fd);
	if (rc == 0 && rename(tmp, path) != 0)
		rc = -errno;
	if (rc < 0)
		unlink(tmp);
	return rc;
}

int installer_boot_args_record(const char *path, const char *current,
			       const char *add, const char *remove)
{
	const char *const lists[] = { add, remove };
	struct installer_boot_args rec;
	char tok[INSTALLER_BOOT_ARGS_MAX];
	int changed = 0;
	int rc = installer_boot_args_read(path, &rec);

	if (rc == -EBADMSG || rc == -ENOENT)
		memset(&rec, 0, sizeof(rec));
	else if (rc < 0)
		return rc;

	for (size_t i = 0; i < 2; i++) {
		const char *at = lists[i];

		while (next_boot_arg(&at, tok, sizeof(tok))) {
			char *list = i == 0 ? rec.added : rec.removed;

			/* the entry has the parameter and no other value */
			if (i == 0 && boot_key_shares(current, tok, tok) &&
			    boot_key_within(current, tok, "", tok))
				continue;
			/* values from after an earlier run replace its record */
			if (!boot_key_untouched(current, &rec, tok)) {
				boot_args_drop_key(rec.added, tok);
				boot_args_drop_key(rec.had, tok);
				boot_args_drop_key(rec.removed, tok);
				rc = boot_args_add_key(rec.had, sizeof(rec.had),
						       current, tok);
				if (rc < 0)
					return rc;
			}
			rc = boot_args_add(list, INSTALLER_BOOT_ARGS_MAX, tok);
			if (rc < 0)
				return rc;
			changed = 1;
		}
	}
	return changed ? boot_args_write(path, &rec) : 0;
}

int installer_boot_args_read(const char *path, struct installer_boot_args *rec)
{
	char text[4 * INSTALLER_BOOT_ARGS_MAX + 1];
	char *save = NULL;
	size_t len = 0;
	int rc;

	memset(rec, 0, sizeof(*rec));
	/* the bounded read takes a missing file for an empty one */
	if (access(path, F_OK) != 0)
		return -errno;
	rc = lota_read_file_bounded(path, text, sizeof(text) - 1, &len);
	if (rc < 0)
		return rc;
	text[len] = '\0';
	for (char *line = strtok_r(text, "\n", &save); line;
	     line = strtok_r(NULL, "\n", &save)) {
		if (strncmp(line, "added ", 6) == 0)
			rc = boot_args_add(rec->added, sizeof(rec->added),
					   line + 6);
		else if (strncmp(line, "had ", 4) == 0)
			rc = boot_args_add(rec->had, sizeof(rec->had),
					   line + 4);
		else if (strncmp(line, "removed ", 8) == 0)
			rc = boot_args_add(rec->removed, sizeof(rec->removed),
					   line + 8);
		else
			rc = -EBADMSG;
		if (rc < 0)
			return rc;
	}
	return rec->added[0] || rec->had[0] ? 0 : -EBADMSG;
}

int installer_boot_args_undo(const char *current,
			     const struct installer_boot_args *rec,
			     char *remove, char *restore, size_t cap)
{
	const char *const lists[] = { rec->added, rec->had };
	char tok[INSTALLER_BOOT_ARGS_MAX];
	int rc = 0;

	remove[0] = '\0';
	restore[0] = '\0';
	for (size_t i = 0; i < 2; i++) {
		const char *at = lists[i];

		while (rc == 0 && next_boot_arg(&at, tok, sizeof(tok))) {
			int untouched = boot_key_untouched(current, rec, tok);

			if (i == 0 || untouched)
				rc = boot_args_add(remove, cap, tok);
			if (rc == 0 && i == 1 && untouched)
				rc = boot_args_add(restore, cap, tok);
		}
	}
	return rc;
}

static int booted_ima_appraised(void)
{
	return probe_ima_policy_scope(PROBE_IMA_POLICY_PATH, NULL) !=
	       PROBE_IMA_SCOPE_NONE;
}

static void booted_floor(struct probe_floor *st)
{
	char cmdline[4096];

	st->secureboot = probe_secureboot() == LOTA_SECURE_BOOT_ON;
	if (probe_read_text("/proc/cmdline", cmdline, sizeof(cmdline)) < 0)
		cmdline[0] = '\0';
	/* a kernel without appraisal has no mode to set */
	st->ima_built = probe_ima_appraise_built() != 0;
	st->ima_ok = !st->ima_built ||
		     probe_ima_mode_blocking(st->secureboot, cmdline);
	st->sig_ok = probe_module_sig_enforced() == 0;
	st->lockdown_ok = probe_lockdown_restrictive() == 0;
	st->appraised = st->ima_built && booted_ima_appraised();
	st->appraises = probe_ima_policy_appraises(PROBE_IMA_POLICY_PATH) != 0;
	/* the remapping the verifier's require_iommu asks for */
	{
		struct iommu_status iommu;

		st->iommu_off = !iommu_verify_full(&iommu);
	}
	st->iommu_table = probe_iommu_table_at(NULL);
	st->iommu_tried = st->iommu_off && probe_cmdline_iommu_ok(st, cmdline);
}

static enum stage_state st_cmdline_probe(struct install_ctx *ctx, char *note,
					 size_t cap)
{
	struct probe_floor st;
	char args[4096];

	(void)ctx;

	booted_floor(&st);
	if (!st.ima_built && st.sig_ok && st.lockdown_ok && !st.iommu_off) {
		snprintf(note, cap,
			 "Booted kernel has no IMA appraisal, so no "
			 "ima_appraise= mode applies, and carries signed "
			 "modules, lockdown and IOMMU DMA remapping.");
		return STAGE_DONE;
	}
	if (st.ima_ok && st.sig_ok && st.lockdown_ok && !st.iommu_off) {
		snprintf(note, cap,
			 "Booted kernel appraises in a blocking mode%s, and "
			 "carries signed modules, lockdown and IOMMU DMA "
			 "remapping. The rules that mode applies to are the "
			 "next stage.",
			 st.secureboot ? " (its own built-in one: Secure Boot "
					 "makes the kernel ignore "
					 "ima_appraise=)" :
					 "");
		return STAGE_DONE;
	}

	return probe_cmdline_next_boot_stage(
		&st, grubby_default_args(args, sizeof(args)) == 0 ? args : NULL,
		note, cap);
}

/* the default entry's arguments that keep the IOMMU off, into @out */
static void iommu_off_args(char *out, size_t cap)
{
	static const char *const off[] = { PROBE_IOMMU_OFF_ARGS };
	char current[4096];
	size_t used = 0;

	out[0] = '\0';
	if (grubby_default_args(current, sizeof(current)) < 0)
		return;
	for (size_t i = 0; i < sizeof(off) / sizeof(off[0]); i++) {
		int n;

		if (!probe_cmdline_has_token(current, off[i]))
			continue;
		n = snprintf(out + used, cap - used, "%s%s", used ? " " : "",
			     off[i]);
		if (n < 0 || (size_t)n >= cap - used)
			break;
		used += (size_t)n;
	}
}

static int st_cmdline_apply(struct install_ctx *ctx)
{
	struct probe_floor st;
	char args[256] = "";
	char off[128] = "";
	char current[4096];
	int rc;

	booted_floor(&st);

	if (!st.ima_ok && !st.appraises)
		strcat(args, "ima_appraise=enforce ");
	if (!st.sig_ok)
		strcat(args, "module.sig_enforce=1 ");
	if (!st.lockdown_ok)
		strcat(args, "lockdown=integrity ");
	if (st.iommu_off && st.iommu_table == PROBE_IOMMU_TABLE_DMAR)
		strcat(args, "intel_iommu=on ");
	if (st.iommu_off)
		iommu_off_args(off, sizeof(off));

	/* ahead of the change: an unrecorded one is never undone */
	rc = grubby_default_args(current, sizeof(current));
	if (rc == 0)
		rc = installer_boot_args_record(PATH_BOOT_ARGS, current, args,
						off);
	if (rc < 0) {
		ui_error(&ctx->ui,
			 "Cannot record the kernel parameters to change in "
			 "%s: %s",
			 PATH_BOOT_ARGS, strerror(-rc));
		return rc;
	}

	if (off[0]) {
		const char *const argv[] = { "grubby", "--update-kernel=ALL",
					     "--remove-args", off, NULL };

		rc = run_cmd(&ctx->ui,
			     "Removing kernel parameters that keep the IOMMU "
			     "off (grubby)",
			     argv);
		if (rc != 0)
			return rc > 0 ? -EIO : rc;
		ctx->reboot_needed = 1;
		boot_changed_by(ctx, st_cmdline_apply);
	}
	if (args[0] == '\0')
		return 0;
	args[strlen(args) - 1] = '\0';

	{
		const char *const argv[] = { "grubby", "--update-kernel=ALL",
					     "--args", args, NULL };

		rc = run_cmd(&ctx->ui,
			     "Adding kernel floor parameters "
			     "(grubby)",
			     argv);
	}
	if (rc != 0)
		return rc > 0 ? -EIO : rc;
	ctx->reboot_needed = 1;
	boot_changed_by(ctx, st_cmdline_apply);
	return 0;
}

static enum stage_state st_ima_scope_probe(struct install_ctx *ctx, char *note,
					   size_t cap)
{
	struct probe_ima_scope scope = { 0 };

	(void)ctx;

	scope.is_root = geteuid() == 0;
	scope.scope = probe_ima_policy_scope(PROBE_IMA_POLICY_PATH,
					     &scope.policy_signed);
	scope.secureboot = probe_secureboot() == LOTA_SECURE_BOOT_ON;
	scope.no_appraisal = probe_ima_appraise_built() == 0;
	scope.agent_signed = probe_file_ima_signed(PATH_AGENT_BIN) == 1;

	return probe_ima_scope_stage(&scope, note, cap);
}

static int label_ok(const char *path, const char *want)
{
	char lctx[256];
	ssize_t got =
		getxattr(path, "security.selinux", lctx, sizeof(lctx) - 1);

	if (got < 0)
		return errno == ENOTSUP ? 1 : 0;
	lctx[got] = '\0';
	return strstr(lctx, want) != NULL;
}

/* a missing @path passes */
static int label_ok_if_present(const char *path, const char *want)
{
	if (!file_exists(path))
		return 1;
	return label_ok(path, want);
}

static int selinux_module_loaded(void)
{
	char out[16384];
	const char *const argv[] = { "semodule", "-l", NULL };
	char *line;
	int rc;

	if (!tool_exists("semodule"))
		return -ENOENT;
	rc = run_capture(argv, out, sizeof(out));
	if (rc != 0)
		return -EIO;

	for (line = strtok(out, "\n"); line; line = strtok(NULL, "\n")) {
		if (strcmp(line, "lota") == 0 ||
		    strncmp(line, "lota ", 5) == 0 ||
		    strncmp(line, "lota\t", 5) == 0)
			return 1;
	}
	return 0;
}

static void selinux_port_unmet(const struct install_ctx *ctx,
			       struct probe_selinux_unmet *u)
{
	static char out[65536];
	const char *const argv[] = { "semanage", "port", "-l", NULL };
	const char *ca = ctx->opts.ca_port;
	const char *ver = ctx->opts.verifier_port;

	if (!ca && !ver)
		return;
	if (!tool_exists("semanage")) {
		u->port_check = "semanage is not installed";
		return;
	}
	if (run_capture(argv, out, sizeof(out)) != 0) {
		u->port_check = "semanage port -l failed";
		return;
	}
	if (ca && probe_port_needs_label(out, ca) > 0)
		u->ca_port = ca;
	if (ver && probe_port_needs_label(out, ver) > 0)
		u->ver_port = ver;
}

static enum stage_state st_selinux_probe(struct install_ctx *ctx, char *note,
					 size_t cap)
{
	struct probe_selinux_unmet u = { 0 };
	int dev = probe_selinux_tpm_label();

	u.tpm = dev != 0;
	u.agent = !label_ok(PATH_AGENT_BIN, "lota_agent_exec_t");
	u.state = !label_ok_if_present(PATH_LOTA_STATE_DIR, "lota_var_t");
	u.conf = !label_ok_if_present(PATH_LOTA_CONF_DIR, "lota_etc_t");
	selinux_port_unmet(ctx, &u);

	if (probe_selinux_unmet_note(&u, NULL, 0) == 0) {
		snprintf(note, cap,
			 "TPM device, agent binary, state directory and config "
			 "directory carry the LOTA SELinux labels.%s",
			 ctx->opts.selinux_module_named ?
				 " The policy was already in place, so the "
				 "module named by --selinux-module was not "
				 "loaded." :
				 "");
		return STAGE_DONE;
	}
	if (dev == -ENOENT) {
		snprintf(note, cap, "No TPM device node visible.");
		return STAGE_ERROR;
	}
	if (dev < 0 && dev != -EPERM) {
		snprintf(note, cap, "SELinux label probe failed: %s",
			 strerror(-dev));
		return STAGE_ERROR;
	}

	if (selinux_module_loaded() <= 0 &&
	    !file_exists(ctx->opts.selinux_module)) {
		snprintf(note, cap,
			 "LOTA SELinux policy module is not loaded and "
			 "no module package was found at %s. Point "
			 "--selinux-module at the operator-supplied lota.pp",
			 ctx->opts.selinux_module);
		return STAGE_BLOCKED;
	}

	probe_selinux_unmet_note(&u, note, cap);
	return STAGE_PENDING;
}

static int st_selinux_apply(struct install_ctx *ctx)
{
	int rc;

	if (selinux_module_loaded() == 0) {
		const char *const argv[] = { "semodule", "-i",
					     ctx->opts.selinux_module, NULL };

		rc = run_cmd(&ctx->ui,
			     "Loading the LOTA SELinux policy "
			     "module",
			     argv);
		if (rc != 0)
			return rc > 0 ? -EIO : rc;
	}

	{
		const char *const argv[] = { "udevadm", "control",
					     "--reload-rules", NULL };

		rc = run_cmd(&ctx->ui, "Reloading udev rules", argv);
		if (rc != 0)
			return rc > 0 ? -EIO : rc;
	}

	/* SECLABEL applies on an add event; a change event moves no label */
	{
		const char *const argv[] = { "udevadm",	     "trigger",
					     "--action=add", "/dev/tpmrm0",
					     "/dev/tpm0",    NULL };

		rc = run_cmd(&ctx->ui, "Re-labeling the TPM device nodes",
			     argv);
		if (rc != 0)
			return rc > 0 ? -EIO : rc;
	}
	{
		const char *const argv[] = { "restorecon", PATH_AGENT_BIN,
					     NULL };

		rc = run_cmd(&ctx->ui, "Restoring the agent binary label",
			     argv);
		if (rc != 0)
			return rc > 0 ? -EIO : rc;
	}
	{
		static char out[65536];
		const char *const list[] = { "semanage", "port", "-l", NULL };
		const char *const ports[] = { ctx->opts.ca_port,
					      ctx->opts.verifier_port };
		int listed = run_capture(list, out, sizeof(out)) == 0;

		for (size_t i = 0; i < sizeof(ports) / sizeof(ports[0]); i++) {
			const char *const argv[] = { "semanage",    "port",
						     "-a",	    "-t",
						     "lota_port_t", "-p",
						     "tcp",	    ports[i],
						     NULL };

			if (!listed || !ports[i] || !ports[i][0] ||
			    probe_port_needs_label(out, ports[i]) <= 0)
				continue;
			(void)run_cmd(&ctx->ui,
				      "Labelling the attestation port", argv);
		}
	}
	if (file_exists(PATH_LOTA_STATE_DIR)) {
		const char *const argv[] = { "restorecon", "-R",
					     PATH_LOTA_STATE_DIR, NULL };

		rc = run_cmd(&ctx->ui,
			     "Restoring the LOTA state directory labels", argv);
		if (rc != 0)
			return rc > 0 ? -EIO : rc;
	}

	/* new files inherit the directory's type */
	if (file_exists(PATH_LOTA_CONF_DIR)) {
		const char *const argv[] = { "restorecon", "-R",
					     PATH_LOTA_CONF_DIR, NULL };

		rc = run_cmd(&ctx->ui,
			     "Restoring the LOTA config directory labels",
			     argv);
		if (rc != 0)
			return rc > 0 ? -EIO : rc;
	}
	return 0;
}

static int agent_service_active(void)
{
	char out[256];
	const char *const argv[] = { "systemctl", "is-active",
				     "lota-agent.service", NULL };

	return run_capture(argv, out, sizeof(out)) == 0;
}

static int unit_enabled(const char *unit)
{
	char out[256];
	const char *const argv[] = { "systemctl", "is-enabled", unit, NULL };

	return run_capture(argv, out, sizeof(out)) == 0;
}

/* automatic restarts, or a failed unit */
static int agent_start_failed(void)
{
	char out[64];
	const char *const restarts[] = { "systemctl", "show",
					 "--value",   "-p",
					 "NRestarts", "lota-agent.service",
					 NULL };
	const char *const failed[] = { "systemctl", "is-failed",
				       "lota-agent.service", NULL };

	if (run_capture(restarts, out, sizeof(out)) == 0 && atoi(out) > 0)
		return 1;
	return run_capture(failed, out, sizeof(out)) == 0;
}

void install_service_state(struct probe_service_state *s)
{
	s->agent_active = agent_service_active();
	s->agent_enabled = unit_enabled("lota-agent.service");
	s->socket_enabled = unit_enabled("lota-agent.socket");
	s->attest_enabled = unit_enabled("lota-attest.service");
}

static enum stage_state st_barrier_probe(struct install_ctx *ctx, char *note,
					 size_t cap)
{
	int pcr;

	if (ctx->reboot_needed) {
		install_reboot_note(note, cap, ctx);
		return STAGE_REBOOT;
	}

	pcr = probe_pcr14_state();
	if (pcr < 0) {
		snprintf(note, cap, "Cannot read PCR14 from sysfs (%s).",
			 strerror(-pcr));
		return STAGE_ERROR;
	}

	/* a failure before this run's changes says nothing about them */
	return probe_pcr14_barrier_stage(pcr, probe_pcr14_lock_ran(),
					 agent_service_active(),
					 !ctx->applied && agent_start_failed(),
					 probe_agent_paused(), note, cap);
}

static enum stage_state st_agent_probe(struct install_ctx *ctx, char *note,
				       size_t cap)
{
	struct probe_service_state state;

	(void)ctx;

	install_service_state(&state);
	return probe_agent_service_stage(&state, note, cap);
}

static int st_agent_apply(struct install_ctx *ctx)
{
	int rc;

	{
		const char *const argv[] = { "systemctl", "daemon-reload",
					     NULL };

		rc = run_cmd(&ctx->ui, "Reloading systemd units", argv);
		if (rc != 0)
			return rc > 0 ? -EIO : rc;
	}
	{
		const char *const argv[] = { "systemctl",
					     "enable",
					     "--now",
					     "lota-agent.socket",
					     "lota-agent.service",
					     NULL };

		rc = run_cmd(&ctx->ui,
			     "Enabling and starting the LOTA "
			     "agent",
			     argv);
	}
	if (rc != 0 || !agent_service_active()) {
		const char *const argv[] = { "journalctl", "-u",
					     "lota-agent", "-b",
					     "--no-pager", "-n",
					     "15",	   NULL };

		run_cmd(&ctx->ui, "Collecting the agent's startup log", argv);
		return rc != 0 ? (rc > 0 ? -EIO : rc) : -EAGAIN;
	}
	{
		const char *const argv[] = { "systemctl", "enable", "--now",
					     "lota-attest.service", NULL };

		rc = run_cmd(&ctx->ui, "Enabling the attestation loop", argv);
		if (rc != 0)
			return rc > 0 ? -EIO : rc;
	}
	return 0;
}

static int enroll_profile(const struct install_ctx *ctx,
			  struct profile_paths *paths)
{
	if (!ctx->opts.ca_cert)
		return -EINVAL;
	return profile_paths_from_anchor(ctx->opts.ca_cert, paths);
}

/* two profile_paths and the file are too large for one stack frame */
struct profile_recorded_scratch {
	struct profile_paths want;
	struct profile_paths have;
	char buf[LOTA_CONFIG_MAX_FILE + 1];
	char path[PATH_MAX];
};

int installer_profile_recorded(const char *conf_path, const char *anchor)
{
	struct profile_recorded_scratch *s;
	int count;
	int ret = 0;

	if (!conf_path || !anchor)
		return 0;

	s = calloc(1, sizeof(*s));
	if (!s)
		return -ENOMEM;

	if (profile_paths_from_anchor(anchor, &s->want) < 0)
		goto out;
	ret = probe_read_text(conf_path, s->buf, sizeof(s->buf));
	if (ret < 0) {
		if (ret == -ENOENT)
			ret = 0;
		goto out;
	}
	ret = 0;

	count = probe_conf_buf_profile_count(s->buf);
	for (int i = 0; i < count; i++) {
		if (!probe_conf_buf_profile_anchor(s->buf, i, s->path,
						   sizeof(s->path)))
			continue;
		if (profile_paths_from_anchor(s->path, &s->have) < 0)
			continue;
		if (strcmp(s->have.id, s->want.id) == 0) {
			ret = 1;
			break;
		}
	}
out:
	free(s);
	return ret;
}

void installer_add_publisher_argv(const struct install_opts *o,
				  const char *argv[INSTALLER_ADD_PUBLISHER_ARGC])
{
	int n = 0;

	argv[n++] = PATH_AGENT_BIN;
	argv[n++] = "--add-publisher";
	argv[n++] = o->ca_server;
	if (o->ca_port) {
		argv[n++] = "--ca-port";
		argv[n++] = o->ca_port;
	}
	argv[n++] = "--ca-cert";
	argv[n++] = o->ca_cert;
	if (o->verifier && o->verifier[0]) {
		argv[n++] = "--server";
		argv[n++] = o->verifier;
		if (o->verifier_port) {
			argv[n++] = "--port";
			argv[n++] = o->verifier_port;
		}
	}
	argv[n++] = "--reporting";
	argv[n++] = "continuous";
	argv[n] = NULL;
}

static enum stage_state st_enroll_probe(struct install_ctx *ctx, char *note,
					size_t cap)
{
	struct profile_paths paths;
	int days = 0;
	int rc;

	rc = enroll_profile(ctx, &paths);
	if (rc == -EINVAL) {
		snprintf(note, cap,
			 "No attestation CA named, so nothing to enroll with "
			 "here. The agent enrolls with each publisher added "
			 "with lota-agent --add-publisher once it is agreed "
			 "to with --allow-publisher. With --ca-server and "
			 "--ca-cert it enrolls here.");
		return STAGE_DONE;
	}
	if (rc < 0) {
		snprintf(note, cap, "Cannot read the CA trust anchor %s (%s)",
			 ctx->opts.ca_cert, strerror(-rc));
		return STAGE_ERROR;
	}

	rc = probe_cert_days_left(paths.aik_cert, &days);

	if (rc == 0 && days >= 0 && ctx->opts.ca_server) {
		int rec = installer_profile_recorded(PATH_LOTA_CONF,
						     ctx->opts.ca_cert);

		if (rec < 0) {
			snprintf(note, cap, "Cannot read %s (%s)",
				 PATH_LOTA_CONF, strerror(-rec));
			return STAGE_ERROR;
		}
		if (rec == 0) {
			snprintf(note, cap,
				 "Enrolled, but %s names no publisher for this "
				 "CA, so nothing reports to it. Recording it.",
				 PATH_LOTA_CONF);
			return STAGE_PENDING;
		}
	}
	if (rc == 0 && days > 0) {
		snprintf(note, cap,
			 "AIK certificate present, %d day%s "
			 "left.",
			 days, days == 1 ? "" : "s");
		return STAGE_DONE;
	}
	if (rc == 0 && days == 0) {
		snprintf(note, cap,
			 "AIK certificate present, less than a day left "
			 "(auto-renewal refreshes it before expiry).");
		return STAGE_DONE;
	}
	if (rc == 0) {
		snprintf(note, cap,
			 "AIK certificate expired. Guided "
			 "re-enrollment refreshes it.");
		return STAGE_PENDING;
	}
	if (rc != -ENOENT) {
		snprintf(note, cap, "Cannot parse %s (%s)", paths.aik_cert,
			 strerror(-rc));
		return STAGE_ERROR;
	}

	if (!ctx->opts.ca_server) {
		snprintf(note, cap,
			 "A CA trust anchor was given but no --ca-server to "
			 "enroll against. Pass both, or neither and add the "
			 "publisher later with lota-agent --add-publisher.");
		return STAGE_BLOCKED;
	}
	snprintf(note, cap,
		 "Not enrolled yet. TPM will prove its "
		 "identity to the operator's CA, which is then recorded "
		 "as a publisher.");
	return STAGE_PENDING;
}

static int record_fleet_publisher(struct install_ctx *ctx)
{
	const char *argv[INSTALLER_ADD_PUBLISHER_ARGC];
	char out[2048];
	int rc;

	if (!ctx->opts.ca_server)
		return 0;
	rc = installer_profile_recorded(PATH_LOTA_CONF, ctx->opts.ca_cert);
	if (rc != 0)
		return rc < 0 ? rc : 0;

	installer_add_publisher_argv(&ctx->opts, argv);
	rc = run_capture(argv, out, sizeof(out));
	if (rc != 0) {
		ui_text(&ctx->ui, "Recording the publisher in %s failed:\n%s",
			PATH_LOTA_CONF, out);
		return rc > 0 ? -EIO : rc;
	}
	ui_text(&ctx->ui, "Recorded the CA as a publisher in %s, reporting %s.",
		PATH_LOTA_CONF,
		ctx->opts.verifier && ctx->opts.verifier[0] ?
			"continuously to the verifier given" :
			"nothing (no --verifier given)");

	{
		const char *const sv[] = { "systemctl", "show",
					   "-p",	"StatusText",
					   "--value",	"lota-attest.service",
					   NULL };

		/* the self-check waits for a status other than this one */
		if (run_capture(sv, ctx->loop_status_before,
				sizeof(ctx->loop_status_before)) != 0)
			ctx->loop_status_before[0] = '\0';
		ctx->loop_status_before[strcspn(ctx->loop_status_before, "\n")] =
			'\0';
	}
	{
		const char *const rv[] = { "systemctl", "try-reload-or-restart",
					   "lota-agent.service",
					   "lota-attest.service", NULL };

		rc = run_cmd(&ctx->ui, "Reloading the agent", rv);
	}
	return rc == 0 ? 0 : (rc > 0 ? -EIO : rc);
}

static int st_enroll_apply(struct install_ctx *ctx)
{
	const char *argv[12];
	struct profile_paths paths;
	int days = 0;
	int n = 0;
	int rc;

	rc = enroll_profile(ctx, &paths);
	if (rc < 0)
		return rc;

	rc = probe_cert_days_left(paths.aik_cert, &days);
	if (rc == 0 && days >= 0)
		return record_fleet_publisher(ctx);
	if (rc == 0) {
		const char *const rv[] = { PATH_AGENT_BIN,
					   "--reenroll",
					   "--publisher",
					   paths.id,
					   "--ca-cert",
					   ctx->opts.ca_cert,
					   NULL };

		rc = run_cmd(&ctx->ui,
			     "Refreshing the AIK certificate "
			     "(guided re-enrollment)...",
			     rv);
		if (rc != 0)
			return rc > 0 ? -EIO : rc;
		return record_fleet_publisher(ctx);
	}

	argv[n++] = PATH_AGENT_BIN;
	argv[n++] = "--enroll";
	argv[n++] = "--ca-server";
	argv[n++] = ctx->opts.ca_server;
	if (ctx->opts.ca_port) {
		argv[n++] = "--ca-port";
		argv[n++] = ctx->opts.ca_port;
	}
	argv[n++] = "--ca-cert";
	argv[n++] = ctx->opts.ca_cert;
	argv[n] = NULL;

	rc = run_cmd(&ctx->ui,
		     "Enrolling with the attestation CA "
		     "(TPM credential activation)...",
		     argv);
	if (rc != 0)
		return rc > 0 ? -EIO : rc;
	return record_fleet_publisher(ctx);
}

/* covers the first round's retries to a fresh profile */
#define SELFCHECK_LOOP_WAIT_SEC 90
#define SELFCHECK_LOOP_POLL_SEC 2

int installer_loop_reports_expected(const char *conf_path)
{
	const size_t cap = LOTA_CONFIG_MAX_FILE + 1;
	char *conf = calloc(1, cap);
	int rc;

	if (!conf)
		return -ENOMEM;
	rc = probe_read_text(conf_path, conf, cap);
	if (rc >= 0)
		rc = probe_conf_buf_continuous_count(conf);
	else if (rc == -ENOENT)
		rc = 0;
	free(conf);
	return rc < 0 ? rc : rc > 1 ? rc : 1;
}

static int wait_for_loop_report(struct install_ctx *ctx)
{
	const char *const argv[] = { "systemctl", "show",
				     "-p",	  "StatusText",
				     "--value",	  "lota-attest.service",
				     NULL };
	char status[1024] = { 0 };
	int expected = installer_loop_reports_expected(PATH_LOTA_CONF);

	if (expected < 0) {
		ui_text(&ctx->ui, "Cannot read %s (%s)", PATH_LOTA_CONF,
			strerror(-expected));
		return expected;
	}

	ui_text(&ctx->ui,
		"Waiting up to %d s for the attestation loop to report to the "
		"fleet's verifier.",
		SELFCHECK_LOOP_WAIT_SEC);

	for (int waited = 0;; waited += SELFCHECK_LOOP_POLL_SEC) {
		if (run_capture(argv, status, sizeof(status)) == 0) {
			status[strcspn(status, "\n")] = '\0';
			if (probe_attest_status_covers(status,
						       ctx->loop_status_before,
						       expected)) {
				ui_kv(&ctx->ui, "Attestation loop", status);
				return 0;
			}
		}
		if (waited >= SELFCHECK_LOOP_WAIT_SEC)
			break;
		if (ctx->ui.sink && ctx->ui.sink->abort &&
		    ctx->ui.sink->abort(ctx->ui.sink->ud))
			break;
		sleep(SELFCHECK_LOOP_POLL_SEC);
	}

	ui_kv(&ctx->ui, "Attestation loop",
	      status[0] ? status : "no status reported");
	ui_text(&ctx->ui, "The loop has not attested to the fleet's verifier. "
			  "journalctl -u lota-attest -b says why.");
	return -1;
}

const char install_telemetry_summary[] =
	"Every attestation report sent to the operator's verifier "
	"contains:\n"
	"  - TPM PCR values and a TPM-signed quote over them\n"
	"  - AIK public key and AIK certificate, whose subject is the "
	"device pseudonym the attestation CA issued\n"
	"  - Agent hash, kernel measurement digest and the kernel path\n"
	"  - IOMMU state\n"
	"  - Security state flags: TPM quote, IOMMU, boot measurement, Secure "
	"Boot, kernel lockdown, module signatures, IMA appraisal, PCR 14 boot "
	"commitment and initramfs lock, whether the agent's LSM is loaded and "
	"enforcing, which of its mmap, exec, module, anonymous-exec and "
	"ptrace rules are on, bench mode and lost events\n"
	"  - Boot event log (firmware and bootloader measurements, "
	"including the kernel command line, which carries disk UUIDs)\n"
	"  - ESRT system firmware entry, or a mark that the platform has none\n"
	"  - Shim MOK list, empty when it cannot be read\n"
	"At enrollment and at each certificate renewal, the attestation CA "
	"(never the verifier) additionally receives the TPM's EK "
	"certificate to prove the TPM is genuine.\n"
	"No file contents, no browsing or account data leave this "
	"machine.";

enum stage_state install_selfcheck_probe(struct install_ctx *ctx, char *note,
					 size_t cap)
{
	struct probe_floor st;
	struct profile_paths paths;
	int days = 0;
	int rc;

	booted_floor(&st);
	if (!probe_floor_complete(&st)) {
		snprintf(note, cap,
			 "Not ready: the kernel integrity floor or IOMMU DMA "
			 "remapping is missing, so the self-check would fail. "
			 "The floor stages above say which part of it.");
		return STAGE_PENDING;
	}
	if (!agent_service_active()) {
		snprintf(note, cap,
			 "Not ready: lota-agent.service is not running, so "
			 "this host is not attesting.");
		return STAGE_PENDING;
	}

	rc = enroll_profile(ctx, &paths);
	if (rc == -EINVAL) {
		int n = probe_conf_profile_count(PATH_LOTA_CONF);

		if (n < 0 && n != -ENOENT) {
			snprintf(note, cap, "Not ready: %s is not readable: %s",
				 PATH_LOTA_CONF, strerror(-n));
			return STAGE_PENDING;
		}
		if (n > 0)
			snprintf(note, cap,
				 "Ready: floor satisfied, service running, "
				 "%d publisher%s configured - lota-agent "
				 "--list-publishers shows each. The "
				 "attestation round-trip runs during an "
				 "install; this report performs nothing.",
				 n, n == 1 ? "" : "s");
		else
			snprintf(note, cap,
				 "Ready: floor satisfied, service running, "
				 "and no publisher added yet - add one with "
				 "lota-agent --add-publisher. The attestation "
				 "round-trip runs during an install; this "
				 "report performs nothing.");
		return STAGE_DONE;
	}
	if (rc == 0)
		rc = probe_cert_days_left(paths.aik_cert, &days);
	if (rc != 0) {
		snprintf(note, cap,
			 "Not ready: no valid AIK certificate for the CA "
			 "anchor named here, so the round-trip the self-check "
			 "runs would have nothing to present.");
		return STAGE_PENDING;
	}

	snprintf(note, cap,
		 "Ready: floor satisfied, service running, AIK "
		 "certificate valid (%s). The attestation "
		 "round-trip runs during an install; this report performs "
		 "nothing.",
		 days > 0 ? "a day or more left" : "less than a day left");
	return STAGE_DONE;
}

int install_self_check(struct install_ctx *ctx)
{
	struct probe_floor st;
	struct profile_paths paths;
	int days = 0;
	int ok = 1;
	int profiles;
	int rc_cert;
	bool fleet;

	ui_stage_begin(&ctx->ui, install_step_count, install_step_count,
		       install_selfcheck_title);

	booted_floor(&st);
	{
		int floor_ok = st.ima_ok && st.sig_ok && st.lockdown_ok;

		ui_kv(&ctx->ui, "Kernel integrity floor",
		      floor_ok && !st.appraised ?
			      "Satisfied (no exec appraisal LOTA counts; every "
			      "token says so)" :
		      floor_ok ? "Satisfied" :
				 "NOT satisfied");
		if (!floor_ok)
			ok = 0;
	}
	ui_kv(&ctx->ui, "IOMMU DMA remapping",
	      st.iommu_off ? "NOT active" : "Active");
	if (!probe_floor_complete(&st))
		ok = 0;

	ui_kv(&ctx->ui, "agent service",
	      agent_service_active() ? "Active" : "NOT active");
	if (!agent_service_active())
		ok = 0;

	rc_cert = enroll_profile(ctx, &paths);
	if (rc_cert == -EINVAL) {
		int n = probe_conf_profile_count(PATH_LOTA_CONF);
		const char *row = "None yet (no publisher added)";

		if (n > 0)
			row = "Per publisher (lota-agent --list-publishers)";
		else if (n < 0 && n != -ENOENT)
			row = "Unknown (lota.conf NOT readable)";
		ui_kv(&ctx->ui, "AIK certificate", row);
		goto after_cert;
	}
	if (rc_cert == 0)
		rc_cert = probe_cert_days_left(paths.aik_cert, &days);
	if (rc_cert == 0 && days > 0) {
		char buf[64];

		snprintf(buf, sizeof(buf), "Valid, %d day%s left", days,
			 days == 1 ? "" : "s");
		ui_kv(&ctx->ui, "AIK certificate", buf);
	} else if (rc_cert == 0 && days == 0) {
		ui_kv(&ctx->ui, "AIK certificate",
		      "Valid, less than a day left");
	} else {
		ui_kv(&ctx->ui, "AIK certificate", "NOT valid");
		ok = 0;
	}

after_cert:

	ui_kv(&ctx->ui, "Firmware version reporting (ESRT)",
	      probe_esrt_system_firmware_present() ?
		      "present (firmware re-anchor uses the strong path)" :
		      "absent (firmware re-anchor is low-assurance; the first "
		      "one needs operator approval)");

	profiles = probe_conf_profile_count(PATH_LOTA_CONF);
	if (profiles < 0 && profiles != -ENOENT) {
		char why[128];

		snprintf(why, sizeof(why), "NOT readable: %s",
			 strerror(-profiles));
		ui_kv(&ctx->ui, PATH_LOTA_CONF, why);
		ok = 0;
	}
	if (profiles < 0)
		profiles = 0;

	fleet = false;
	if (ctx->opts.ca_server && ctx->opts.ca_cert) {
		int rec = installer_profile_recorded(PATH_LOTA_CONF,
						     ctx->opts.ca_cert);

		if (rec < 0) {
			ui_kv(&ctx->ui, "Fleet publisher", "NOT readable");
			ok = 0;
		}
		fleet = rec == 1;
	}

	switch (probe_selfcheck_plan(ctx->opts.verifier, profiles, fleet)) {
	case SELFCHECK_LOOP_REPORTS:
		if (wait_for_loop_report(ctx) != 0)
			ok = 0;
		break;
	case SELFCHECK_ONE_ROUND: {
		const char *argv[10];
		int n = 0;
		int rc;

		argv[n++] = PATH_AGENT_BIN;
		argv[n++] = "--attest";
		argv[n++] = "--server";
		argv[n++] = ctx->opts.verifier;
		if (ctx->opts.verifier_port) {
			argv[n++] = "--port";
			argv[n++] = ctx->opts.verifier_port;
		}
		if (ctx->opts.ca_cert) {
			argv[n++] = "--ca-cert";
			argv[n++] = ctx->opts.ca_cert;
		}
		argv[n] = NULL;

		rc = run_cmd(&ctx->ui,
			     "Attestation round-trip against the "
			     "operator verifier.",
			     argv);
		if (rc != 0)
			ok = 0;
		break;
	}
	case SELFCHECK_PUBLISHERS_REPORT:
		ui_text(&ctx->ui,
			"Attestation round-trip belongs to the %d publisher(s) "
			"this host answers to: they are the agent's target "
			"list, each with its own verifier and cadence, so no "
			"single verifier stands for them. A publisher whose "
			"titles gate on a session is reported to when one of "
			"their titles runs. %slota-agent --list-publishers "
			"says who they are.",
			profiles,
			ctx->opts.verifier ?
				"The --verifier given here is not used for "
				"that reason. " :
				"");
		break;
	case SELFCHECK_SKIP_NO_VERIFIER:
		ui_text(&ctx->ui, "Attestation round-trip skipped (no "
				  "--verifier given). First game launch "
				  "performs it.");
		break;
	}

	ui_explain(&ctx->ui, install_telemetry_summary);
	return ok ? 0 : -1;
}

static enum stage_state st_firmware_readiness_probe(struct install_ctx *ctx,
						    char *note, size_t cap)
{
	(void)ctx;

	if (probe_esrt_system_firmware_present())
		snprintf(note, cap,
			 "This machine reports its firmware version (ESRT), so "
			 "after a BIOS update the operator's verifier can "
			 "re-establish the baseline automatically.");
	else
		snprintf(
			note, cap,
			"This machine does not report a firmware version "
			"(ESRT) - common on custom builds flashed from a USB "
			"tool. A BIOS update still re-establishes "
			"automatically, on the low-assurance path the operator "
			"reviews after the fact.");
	return STAGE_DONE;
}

/* 'A', 'B' and 'C' */
static void stage_list(char *buf, size_t cap, const int *idx, int n)
{
	size_t used = 0;
	int i;

	buf[0] = '\0';
	for (i = 0; i < n && used < cap; i++) {
		const char *sep = i == 0 ? "" : i == n - 1 ? " and " : ", ";
		int w = snprintf(buf + used, cap - used, "%s'%s'", sep,
				 install_stages[idx[i]].title);

		if (w < 0)
			break;
		used += (size_t)w;
	}
}

int install_unattended_checkpoint(char *buf, size_t cap, const int *deferred,
				  int n)
{
	char left[1024];

	stage_list(left, sizeof(left), deferred, n);

	snprintf(buf, cap,
		 "Host-local setup is done. What is left changes how this "
		 "machine boots, so it waits for a person: %s. Run "
		 "'sudo lota-install' to finish %s. To have a package install "
		 "do it too, create %s (or set LOTA_AUTO_BRINGUP=1) before "
		 "installing.",
		 left, n == 1 ? "it" : "them", PATH_AUTO_BRINGUP);
	return EXIT_INSTALL_DEFERRED;
}

void install_reboot_required(char *buf, size_t cap, const char *note)
{
	size_t len = note ? strlen(note) : 0;
	int stop = len && strchr(".!?", note[len - 1]);

	snprintf(buf, cap,
		 "Reboot is required before the install can continue: %s%s",
		 note ? note : "", stop ? "" : ".");
}

const char *install_resume_start(const struct probe_service_state *s)
{
	if (s->agent_enabled)
		return "After the reboot the agent starts with the boot, "
		       "re-measures into a fresh PCR 14, and attests again. "
		       "Nothing else is needed.";
	if (s->socket_enabled)
		return "After the reboot the agent starts on the first "
		       "connection to lota-agent.socket, re-measures into a "
		       "fresh PCR 14, and attests again.";
	return "Nothing starts the agent after the reboot: neither "
	       "lota-agent.service nor lota-agent.socket is enabled. Run "
	       "'sudo lota-install' to enable it.";
}

void install_stage_waits_reboot(struct install_ctx *ctx, int stage)
{
	ctx->reboot_needed = 1;
	if (stage >= 0 && stage < install_stage_count)
		ctx->reboot_stages |= 1u << stage;
}

void install_reboot_note(char *buf, size_t cap, const struct install_ctx *ctx)
{
	int changed[INSTALL_MAX_TUI_STAGES], waits[INSTALL_MAX_TUI_STAGES];
	char list[1024];
	int i, nc = 0, nw = 0;
	size_t used = 0;

	for (i = 0; i < install_stage_count; i++) {
		if (ctx->boot_changed & (1u << i))
			changed[nc++] = i;
		else if (ctx->reboot_stages & (1u << i))
			waits[nw++] = i;
	}

	buf[0] = '\0';
	if (nc) {
		stage_list(list, sizeof(list), changed, nc);
		used = (size_t)snprintf(
			buf, cap, "This run changed the boot chain: %s.", list);
	}
	if (nw && used < cap) {
		stage_list(list, sizeof(list), waits, nw);
		snprintf(buf + used, cap - used,
			 "%s%s %s configured and %s effect on the next boot.",
			 nc ? " " : "", list, nw == 1 ? "is" : "are",
			 nw == 1 ? "takes" : "take");
	}
	if (!nc && !nw)
		snprintf(buf, cap, "A stage waits for the next boot.");
}

enum ui_result install_stage_result(enum stage_state st, int applied)
{
	switch (st) {
	case STAGE_DONE:
		return applied ? UI_APPLIED : UI_DONE;
	case STAGE_REBOOT:
		return UI_REBOOT;
	case STAGE_SKIP:
		return UI_SKIP;
	case STAGE_PENDING:
		return UI_PENDING;
	case STAGE_BLOCKED:
		return UI_BLOCKED;
	case STAGE_ERROR:
	default:
		return UI_FAIL;
	}
}

enum stage_state install_stage_after_apply(const struct stage *s,
					   const struct install_ctx *ctx,
					   enum stage_state st)
{
	if (st == STAGE_PENDING && s->boot_path && ctx->reboot_needed)
		return STAGE_REBOOT;
	return st;
}

const struct stage install_stages[] = {
	{
		.title = "Preflight: Hardware and Host Requirements",
		.explain = "",
		.probe = st_preflight_probe,
	},
	{
		.title = "LOTA Package Artifacts",
		.explain = "",
		.probe = st_artifacts_probe,
	},
	{
		.title = "Enforcement trust material",
		.explain =
			"The agent only loads a BPF enforcement object it can "
			"verify. Enforcement is host-owned -- one kernel, one "
			"LSM -- so the object is signed by whoever built the "
			"agent package, never by a game publisher.\n"
			"This step records the public key location in "
			"/etc/lota/lota.conf so the agent knows what to verify against."
			" Nothing is downloaded and no key is generated on this machine.",
		.probe = st_trust_probe,
		.apply = st_trust_apply,
	},
	{
		.title = "Boot-time PCR14 lock in the initramfs",
		.explain =
			"LOTA pins TPM PCR 14 very early in boot (inside the "
			"initramfs, before any regular userspace runs) so nothing "
			"can pre-poison the agent's measurement slot. "
			"This step regenerates the initramfs of every installed kernel "
			"with dracut to include the lock helper, matching the next "
			"step's scope: a kernel you can select in the boot menu and that "
			"has no lock boots a machine with no commitment. It rewrites "
			"/boot/initramfs-*.img - the standard file every kernel update "
			"also rewrites - and requires a reboot to take effect. A kernel "
			"installed later picks the helper up from the packaged dracut "
			"module on its own; an upgrade of the helper reaches "
			"an existing initramfs only through this step.",
		.probe = st_initrd_probe,
		.apply = st_initrd_apply,
		.boot_path = 1,
	},
	{
		.title = "Kernel integrity floor on the cmdline",
		.explain =
			"The agent refuses to start unless the kernel enforces "
			"signed kernel modules and lockdown. IMA appraisal in "
			"enforce mode lets a token say KERNEL_APPRAISAL; "
			"without it the agent starts with a warning. "
			"This step appends the missing parameters to the boot "
			"entries via grubby, ima_appraise=enforce only while "
			"the loaded IMA policy has no appraise rule. A "
			"verifier with require_iommu refuses a host whose "
			"IOMMU remaps no DMA: with the IOMMU off, this step "
			"adds intel_iommu=on on Intel and removes iommu=off, "
			"iommu=pt, iommu.passthrough=1 and amd_iommu=off. The "
			"changes appear in /etc/default/grub and take effect "
			"on the next boot. "
			"Undoing them restores the previous behaviour.",
		.probe = st_cmdline_probe,
		.apply = st_cmdline_apply,
		.boot_path = 1,
	},
	{
		.title = "IMA appraisal scope",
		.explain =
			"The previous step set the appraisal *mode*; the "
			"kernel applies that mode only to the rules its "
			"loaded IMA policy carries. Tokens say "
			"KERNEL_APPRAISAL only for an appraise rule on "
			"BPRM_CHECK or one without func=; other rules, such "
			"as MMAP_CHECK, are not counted.\n"
			"This step reads the loaded policy and reports "
			"whether such a rule is there.\n"
			"It loads no rules: an IMA rule cannot name a "
			"path, so the rule that appraises the agent appraises "
			"every executable it matches, and on a Secure Boot "
			"host that happens in enforce whatever the cmdline "
			"asked for -- a host whose files carry no signature "
			"would refuse them all at the next boot. The scope "
			"arrives with the signatures, from IMA-signed "
			"distribution packages or an operator image "
			"pipeline.",
		.probe = st_ima_scope_probe,
	},
	{
		.title = "SELinux fence on the TPM device",
		.explain =
			"udev rule labels /dev/tpm* with a LOTA-specific SELinux "
			"type so only the agent's domain (and root tooling) can "
			"talk to the TPM directly. "
			"This step loads the LOTA SELinux policy module if needed, "
			"re-triggers udev with an add event -- a change event "
			"re-applies no SECLABEL -- and restores the labels on the "
			"agent binary, the state directory and the config "
			"directory. It does not change the SELinux mode "
			"of the system.",
		.probe = st_selinux_probe,
		.apply = st_selinux_apply,
	},
	{
		.title = "Reboot checkpoint",
		.explain = "",
		.probe = st_barrier_probe,
		.barrier = 1,
	},
	{
		.title = "LOTA agent service",
		.explain =
			"Enables and starts lota-agent.service (plus its activation "
			"socket). "
			"The agent loads the signed BPF enforcement object, "
			"measures itself into PCR 14 and exposes a local "
			"socket games use to request attestation tokens. "
			"Note: a running agent cannot be killed, by design - pausing it is "
			"done with 'lota-agent --shutdown' and resuming requires a "
			"reboot.",
		.probe = st_agent_probe,
		.apply = st_agent_apply,
	},
	{
		.title = "Enrollment with a publisher's attestation CA",
		.explain =
			"TPM proves to a publisher's CA that it is a genuine "
			"hardware TPM (credential activation) and receives a "
			"short-lived certificate for its attestation key.\n"
			"The CA sees the TPM's endorsement key certificate at "
			"enrollment, at each certificate renewal, and again "
			"when the TPM no longer holds the key the certificate "
			"names.\n"
			"Game servers only ever see a pseudonym.\n"
			"Each publisher gets its own key, held in the TPM, and "
			"its certificate is kept under "
			"/var/lib/lota/profiles/.\n"
			"Naming a CA here enrolls with it now; naming none "
			"leaves it to the agent, which enrolls with each "
			"publisher added with lota-agent --add-publisher once "
			"it is agreed to with --allow-publisher.",
		.probe = st_enroll_probe,
		.apply = st_enroll_apply,
	},
	{
		.title = "Firmware-update readiness",
		.explain =
			"After install, a later BIOS update changes this machine's "
			"firmware measurements. The operator's verifier can re-establish "
			"the trust baseline on its own when the update keeps Secure Boot "
			"intact (same keys, Secure Boot still on), so you keep playing "
			"without re-running this installer."
			"\nThis step only reports which recovery path your hardware "
			"qualifies for - it changes nothing on the system.",
		.probe = st_firmware_readiness_probe,
	},
};

const int install_stage_count =
	(int)(sizeof(install_stages) / sizeof(install_stages[0]));

_Static_assert(sizeof(install_stages) / sizeof(install_stages[0]) <=
		       INSTALL_MAX_TUI_STAGES,
	       "the stage table outgrew the interactive view's rows");

const char install_selfcheck_title[] = "Self-check & summary";

const int install_step_count =
	(int)(sizeof(install_stages) / sizeof(install_stages[0])) + 1;

/* 1 when @image holds the lock helper of any build; NULL: the running one */
static int initrd_holds_lock(const char *image)
{
	const char *const argv[] = { "lsinitrd", "-f", &PATH_LOCK_HELPER[1],
				     image, NULL };
	char head[8];
	size_t len;

	if (run_capture_len(argv, head, sizeof(head), &len) != 0)
		return -EIO;
	return len >= 4 && memcmp(head, "\177ELF", 4) == 0;
}

static int undo_initrd(struct install_ctx *ctx)
{
	/* the module's check() passes while the package files are in place */
	const char *const argv[] = { "dracut", "-f",   "--regenerate-all",
				     "--omit", "lota", NULL };
	struct probe_kernel_image kernels[PROBE_MAX_KERNELS];
	size_t count = 0;
	int holds = 0;

	if (probe_installed_kernels(kernels, PROBE_MAX_KERNELS, &count) < 0 ||
	    count == 0)
		holds = initrd_holds_lock(NULL);
	/* an image that cannot be read is regenerated too */
	for (size_t i = 0; i < count && !holds; i++)
		holds = initrd_holds_lock(kernels[i].image);
	if (!holds)
		return 0;

	if (run_cmd(&ctx->ui,
		    "Regenerating every kernel's initramfs without the PCR14 "
		    "lock (dracut)",
		    argv) != 0) {
		ui_error(&ctx->ui,
			 "The initramfs still holds the PCR14 lock. Once "
			 "lota-agent is removed, run 'sudo dracut -f "
			 "--regenerate-all'.");
		return -EIO;
	}
	ctx->reboot_needed = 1;
	return 0;
}

static void undo_boot_args_unrecorded(struct install_ctx *ctx)
{
	static const char *const floor[] = { "ima_appraise=enforce",
					     "module.sig_enforce=1",
					     "lockdown=integrity",
					     "intel_iommu=on" };
	char current[4096];
	char found[128] = "";

	if (grubby_default_args(current, sizeof(current)) < 0)
		return;
	for (size_t i = 0; i < sizeof(floor) / sizeof(floor[0]); i++) {
		size_t used = strlen(found);

		if (probe_cmdline_has_token(current, floor[i]))
			snprintf(found + used, sizeof(found) - used, "%s%s",
				 used ? " " : "", floor[i]);
	}
	if (found[0])
		ui_text(&ctx->ui,
			"Kernel parameters left in place: lota-install has no "
			"readable record of adding them. To remove them, run 'sudo "
			"grubby --update-kernel=ALL --remove-args=\"%s\"'.",
			found);
}

static int undo_boot_args(struct install_ctx *ctx)
{
	struct installer_boot_args rec;
	char remove[2 * INSTALLER_BOOT_ARGS_MAX];
	char restore[2 * INSTALLER_BOOT_ARGS_MAX];
	char current[4096];
	const char *argv[7] = { "grubby", "--update-kernel=ALL" };
	size_t n = 2;
	int rc = installer_boot_args_read(PATH_BOOT_ARGS, &rec);

	if (rc < 0) {
		if (rc != -ENOENT)
			ui_error(&ctx->ui, "Cannot read %s: %s", PATH_BOOT_ARGS,
				 strerror(-rc));
		undo_boot_args_unrecorded(ctx);
		return rc == -ENOENT ? 0 : rc;
	}

	rc = grubby_default_args(current, sizeof(current));
	if (rc == 0)
		rc = installer_boot_args_undo(current, &rec, remove, restore,
					      sizeof(remove));
	if (rc == 0) {
		if (remove[0]) {
			argv[n++] = "--remove-args";
			argv[n++] = remove;
		}
		if (restore[0]) {
			argv[n++] = "--args";
			argv[n++] = restore;
		}
		if (n > 2 && run_cmd(&ctx->ui,
				     "Restoring the kernel parameters "
				     "lota-install changed (grubby)",
				     argv) != 0)
			rc = -EIO;
	}
	if (rc < 0) {
		ui_error(&ctx->ui,
			 "The kernel parameters were not restored. %s lists "
			 "what lota-install added and what was there before.",
			 PATH_BOOT_ARGS);
		return rc;
	}
	unlink(PATH_BOOT_ARGS);
	ctx->reboot_needed = 1;
	return 0;
}

/* semodule refuses to remove a module whose type a port record names */
static int undo_selinux_ports(struct install_ctx *ctx)
{
	static char out[65536];
	const char *const list[] = { "semanage", "port", "-l", "-C", NULL };
	const char *at = out;
	char proto[8];
	char port[16];
	int rc = 0;

	if (!tool_exists("semanage"))
		return 0;
	if (run_capture(list, out, sizeof(out)) != 0)
		return -EIO;
	while (probe_next_lota_port(&at, proto, sizeof(proto), port,
				    sizeof(port))) {
		const char *const argv[] = { "semanage", "port",	"-d",
					     "-t",	 "lota_port_t", "-p",
					     proto,	 port,		NULL };

		if (run_cmd(&ctx->ui, "Removing an attestation port label",
			    argv) != 0)
			rc = -EIO;
	}
	return rc;
}

static int undo_selinux(struct install_ctx *ctx)
{
	static const char *const paths[] = { "/dev/tpmrm0", "/dev/tpm0",
					     PATH_AGENT_BIN, PATH_LOTA_CONF_DIR,
					     PATH_LOTA_STATE_DIR };
	const char *const argv[] = { "semodule", "-r", "lota", NULL };
	const char *relabel[2 + sizeof(paths) / sizeof(paths[0]) + 1] = {
		"restorecon", "-R"
	};
	size_t n = 2;
	int loaded = selinux_module_loaded();

	if (loaded == 0 || loaded == -ENOENT)
		return 0;
	if (loaded < 0 || undo_selinux_ports(ctx) < 0 ||
	    run_cmd(&ctx->ui, "Removing the LOTA SELinux policy module",
		    argv) != 0) {
		ui_error(
			&ctx->ui,
			"The LOTA SELinux module may still be loaded. Remove each "
			"lota_port_t record 'sudo semanage port -l -C' lists "
			"with 'sudo semanage port -d', then run 'sudo "
			"semodule -r lota'.");
		return -EIO;
	}

	for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++)
		if (file_exists(paths[i]))
			relabel[n++] = paths[i];
	relabel[n] = NULL;
	if (n > 2 &&
	    run_cmd(&ctx->ui, "Restoring the default labels", relabel) != 0) {
		ui_error(&ctx->ui,
			 "LOTA labels are left on some files. Run 'sudo "
			 "restorecon -R " PATH_LOTA_CONF_DIR
			 " " PATH_LOTA_STATE_DIR "', and on " PATH_AGENT_BIN
			 " while it is installed. The TPM nodes get theirs "
			 "back on the next boot.");
		return -EIO;
	}
	return 0;
}

int install_undo(struct install_ctx *ctx)
{
	const char *const active[] = { "systemctl", "is-active",
				       "lota-agent.service",
				       "lota-attest.service", NULL };
	char out[256];
	int failed = 0;

	if (run_capture(active, out, sizeof(out)) == 0) {
		ui_error(&ctx->ui,
			 "The agent is running. Stop it with 'sudo systemctl "
			 "disable --now lota-agent.service lota-agent.socket "
			 "lota-attest.service' and run --undo again.");
		return -EBUSY;
	}

	failed |= undo_boot_args(ctx) < 0;
	failed |= undo_selinux(ctx) < 0;
	failed |= undo_initrd(ctx) < 0;
	return failed ? -EIO : 0;
}
