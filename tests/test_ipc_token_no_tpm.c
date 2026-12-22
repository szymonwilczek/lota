/* SPDX-License-Identifier: MIT */
/*
 * Unit tests for what the IPC bridge answers when the agent holds nothing.
 *
 * Four refusals share that shape. GET_TOKEN on a host with no TPM is the
 * first.
 *
 * A token nobody signed is not evidence, so the refusal itself is right and stays.
 * What a refusal owes the caller is a reason: every other branch of GET_TOKEN
 * names why it failed, in the log and in the code it sends back, and this one
 * is the only one that reports a TPM failure on a host that has no TPM to have
 * failed. An SDK developer bringing the bridge up without one is left with
 * "Agent returned error" and an empty log.
 *
 * PROTECT_PID is the second: runtime PID policy stands on the startup snapshot,
 * which only the startup policy raises, and a diagnostic server applies none.
 *
 * GET_TOKEN naming no publisher on a host that serves several is the third:
 * any key the agent picks signs another publisher's evidence.
 *
 * GET_BOOT_EVIDENCE is the fourth: with no TPM there is no token to check it
 * against.
 *
 * The GET_TOKEN and PROTECT_PID rate limits stand in front of those refusals,
 * so their budgets are counted here too.
 *
 * These tests drive the real ipc_process() loop over a real socket with no TPM
 * and no enforcement, which is the state --test-ipc runs in.
 *
 * Copyright (C) 2026 Szymon Wilczek
 */
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <sched.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "test.h"
#include "../include/lota_ipc.h"
#include "../src/agent/agent.h"
#include "../src/agent/attest_targets.h"
#include "../src/agent/bpf_loader.h"
#include "../src/agent/dbus.h"
#include "../src/agent/enroll.h"
#include "../src/agent/ipc.h"
#include "../src/agent/journal.h"
#include "../src/agent/profile.h"
#include "../src/agent/runtime_image_measure.h"
#include "../src/agent/tpm.h"
#include "../src/agent/boot_evidence.h"

/*
 * The daemon's state and the layers below the socket.
 *
 * The TPM stubs exist to link: none of them is reached, because the context
 * these tests drive has no TPM bound and that is the whole subject.
 */
struct agent_globals g_agent;

const char *tpm_strerror(int err)
{
	(void)err;
	return "test";
}

bool tpm_is_locked_out(const struct tpm_context *ctx)
{
	(void)ctx;
	return false;
}

/* nothing here latches a lockout; linked only */
void tpm_reset_lockout_state(struct tpm_context *ctx)
{
	(void)ctx;
}

int tpm_quote(struct tpm_context *ctx, const uint8_t *nonce, uint32_t pcr_mask,
	      struct tpm_quote_response *response)
{
	(void)ctx;
	(void)nonce;
	(void)pcr_mask;
	(void)response;
	return -ENOTSUP;
}

int tpm_bind_profile(struct tpm_context *ctx, const struct profile_paths *paths)
{
	(void)ctx;
	(void)paths;
	return -ENOTSUP;
}

/* no TPM: the census refuses, so the bind goes ahead */
int tpm_aik_slot_census(struct tpm_context *ctx, const char *base_dir,
			struct profile_aik_slots *out)
{
	(void)ctx;
	(void)base_dir;
	(void)out;
	return -ENOTSUP;
}

/* no TPM: never reached */
int boot_evidence_collect(struct tpm_context *tpm, uint32_t pcr_mask,
			  uint8_t *out, size_t out_size, size_t *out_len)
{
	(void)tpm;
	(void)pcr_mask;
	(void)out;
	(void)out_size;
	(void)out_len;
	return -ENOTSUP;
}

int bpf_loader_measure_verity_digest(const char *path,
				     struct lota_verity_digest_key *out)
{
	(void)path;
	(void)out;
	return -ENOTSUP;
}

/* the PID the last PROTECT_PID reached the map with */
static uint32_t protect_map_pid;

int bpf_loader_protect_pid(struct bpf_loader_ctx *ctx, uint32_t pid)
{
	(void)ctx;
	protect_map_pid = pid;
	return -ENOTSUP;
}

int bpf_loader_unprotect_pid(struct bpf_loader_ctx *ctx, uint32_t pid)
{
	(void)ctx;
	(void)pid;
	return -ENOTSUP;
}

int bpf_loader_refuse_pid(struct bpf_loader_ctx *ctx, uint32_t pid)
{
	(void)ctx;
	(void)pid;
	return -ENOTSUP;
}

int bpf_loader_born_protected(struct bpf_loader_ctx *ctx, uint32_t pid,
			      uint64_t start_ticks)
{
	(void)ctx;
	(void)pid;
	(void)start_ticks;
	return 0;
}

int bpf_loader_get_refusal(struct bpf_loader_ctx *ctx, int pidfd,
			   uint64_t *at_ns, char *object, size_t len)
{
	(void)ctx;
	(void)pidfd;
	(void)at_ns;
	(void)object;
	(void)len;
	return -ENOENT;
}

int bpf_loader_task_instance(struct bpf_loader_ctx *ctx, int pidfd,
			     uint32_t pid, uint32_t *root_tgid,
			     uint64_t *root_start_ticks)
{
	(void)ctx;
	(void)pidfd;
	(void)pid;
	(void)root_tgid;
	(void)root_start_ticks;
	return 0;
}

int bpf_loader_pid_protected(struct bpf_loader_ctx *ctx, uint32_t pid)
{
	(void)ctx;
	(void)pid;
	return 1;
}

int bpf_loader_instance_stopped_ms(struct bpf_loader_ctx *ctx, uint32_t pid,
				   uint64_t *ms)
{
	(void)ctx;
	(void)pid;
	*ms = 0;
	return 0;
}

int bpf_loader_adopt_instance_member(struct bpf_loader_ctx *ctx, uint32_t pid,
				     struct bpf_instance_member *member)
{
	(void)ctx;
	(void)pid;
	(void)member;
	return 0;
}

int bpf_loader_exec_history(struct bpf_loader_ctx *ctx,
			    int (*alive)(uint32_t tgid, uint64_t start_ticks),
			    struct lota_exec_history_key **keys,
			    struct lota_exec_history_val **vals, size_t *n)
{
	(void)ctx;
	(void)alive;
	*keys = NULL;
	*vals = NULL;
	*n = 0;
	return -ENOENT;
}

int bpf_loader_instance_actors(struct bpf_loader_ctx *ctx,
			       int (*alive)(uint32_t tgid,
					    uint64_t start_ticks),
			       struct lota_instance_actor_key **keys,
			       struct lota_instance_actor_val **vals, size_t *n)
{
	(void)ctx;
	(void)alive;
	*keys = NULL;
	*vals = NULL;
	*n = 0;
	return -ENOENT;
}

int bpf_loader_get_extended_stats(struct bpf_loader_ctx *ctx,
				  struct bpf_extended_stats *stats)
{
	(void)ctx;
	memset(stats, 0, sizeof(*stats));
	return 0;
}

int dbus_get_fd(struct dbus_context *ctx)
{
	(void)ctx;
	return -1;
}

int dbus_process(struct dbus_context *ctx, uint64_t timeout_us)
{
	(void)ctx;
	(void)timeout_us;
	return 0;
}

void dbus_emit_status_changed(struct dbus_context *ctx)
{
	(void)ctx;
}

void dbus_emit_attestation_result(struct dbus_context *ctx, bool success)
{
	(void)ctx;
	(void)success;
}

void dbus_emit_mode_changed(struct dbus_context *ctx, uint8_t mode)
{
	(void)ctx;
	(void)mode;
}

int enroll_state_load_path(const char *path, struct enroll_state *out)
{
	(void)path;
	(void)out;
	return -ENOENT;
}

int lota_runtime_measure_pid_objects(
	pid_t pid, uint8_t out_digest[LOTA_RUNTIME_IMAGE_DIGEST_SIZE],
	struct lota_runtime_measure_coverage *cov,
	struct lota_runtime_measure_failure *fail,
	struct lota_rt_object_record *objs, size_t *n_objs)
{
	(void)pid;
	(void)out_digest;
	(void)cov;
	(void)fail;
	(void)objs;
	if (n_objs)
		*n_objs = 0;
	return -ENOTSUP;
}

void lota_rt_measure_round_begin(void)
{
}

int lota_rt_measure_round_end(size_t *released)
{
	if (released)
		*released = 0;
	return 0;
}

int lota_runtime_coverage_pid(pid_t pid,
			      struct lota_runtime_measure_coverage *cov)
{
	(void)pid;
	(void)cov;
	return -ENOTSUP;
}

void lota_rt_failure_reason(const struct lota_runtime_measure_failure *fail,
			    int err, char *buf, size_t buflen)
{
	(void)fail;
	(void)err;
	if (buf && buflen)
		buf[0] = '\0';
}

static char test_socket[108];
static char test_log[64];

/*
 * A listening socket the tests own, so no root and no /run/lota.
 * ipc_init_activated() is the same entry point socket activation uses.
 */
static int listener_open(void)
{
	struct sockaddr_un addr;
	int fd;

	snprintf(test_socket, sizeof(test_socket), "/tmp/lota-notpm-%d.sock",
		 (int)getpid());
	unlink(test_socket);

	fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -errno;

	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", test_socket);

	if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		int ret = -errno;

		close(fd);
		return ret;
	}

	if (listen(fd, 8) < 0) {
		int ret = -errno;

		close(fd);
		return ret;
	}

	return fd;
}

static int client_open(void)
{
	struct sockaddr_un addr;
	int fd;

	fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -errno;

	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", test_socket);

	if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		int ret = -errno;

		close(fd);
		return ret;
	}

	return fd;
}

static int send_request(int fd, uint32_t cmd, const void *payload, uint32_t len)
{
	struct lota_ipc_request req = {
		.magic = LOTA_IPC_MAGIC,
		.version = LOTA_IPC_VERSION,
		.cmd = cmd,
		.payload_len = len,
	};

	if (write(fd, &req, sizeof(req)) != (ssize_t)sizeof(req))
		return -errno;

	if (len && write(fd, payload, len) != (ssize_t)len)
		return -errno;

	return 0;
}

static int read_frame(struct ipc_context *ctx, int fd,
		      struct lota_ipc_response *resp, uint8_t *payload,
		      size_t payload_max, int passes)
{
	for (int i = 0; i < passes; i++) {
		struct pollfd pfd = { .fd = fd, .events = POLLIN };
		ssize_t n;

		ipc_process(ctx, 10);

		if (poll(&pfd, 1, 0) <= 0)
			continue;

		n = read(fd, resp, sizeof(*resp));
		if (n != (ssize_t)sizeof(*resp))
			return -EIO;

		if (resp->magic != LOTA_IPC_MAGIC)
			return -EBADMSG;

		if (resp->payload_len > payload_max)
			return -EMSGSIZE;

		if (resp->payload_len && read(fd, payload, resp->payload_len) !=
						 (ssize_t)resp->payload_len)
			return -EIO;

		return 0;
	}

	return -ETIMEDOUT;
}

/*
 * The agent's log for one exchange.
 *
 * journal_init() picks stderr when the process is not under systemd,
 * so the capture is of the same lines an operator running the bridge by hand reads.
 */
static int saved_stderr = -1;

static void log_capture_begin(void)
{
	int fd;

	fflush(stderr);
	saved_stderr = dup(STDERR_FILENO);
	fd = open(test_log, O_RDWR | O_CREAT | O_TRUNC, 0600);
	if (fd < 0)
		return;
	dup2(fd, STDERR_FILENO);
	close(fd);
}

static void log_capture_end(char *buf, size_t buflen)
{
	ssize_t n = 0;
	int fd;

	buf[0] = '\0';
	fflush(stderr);
	if (saved_stderr >= 0) {
		dup2(saved_stderr, STDERR_FILENO);
		close(saved_stderr);
		saved_stderr = -1;
	}

	fd = open(test_log, O_RDONLY);
	if (fd < 0)
		return;
	n = read(fd, buf, buflen - 1);
	close(fd);
	buf[n > 0 ? (size_t)n : 0] = '\0';
}

/*
 * One GET_TOKEN against a context with no TPM, and everything it answered.
 *
 * The three assertions below share a single exchange on purpose: GET_TOKEN
 * is rate limited per session and per uid, and three requests would test
 * the limiter rather than the refusal.
 */
static uint32_t refusal_result;
static char refusal_log[4096];

static int probe_refusal(struct ipc_context *ctx)
{
	struct lota_ipc_response resp;
	uint8_t payload[LOTA_IPC_MAX_PAYLOAD];
	int fd, ret;

	fd = client_open();
	if (fd < 0)
		return fd;

	log_capture_begin();
	ret = send_request(fd, LOTA_IPC_CMD_GET_TOKEN, NULL, 0);
	if (ret >= 0)
		ret = read_frame(ctx, fd, &resp, payload, sizeof(payload), 64);
	log_capture_end(refusal_log, sizeof(refusal_log));
	close(fd);

	if (ret < 0)
		return ret;

	refusal_result = resp.result;
	return 0;
}

/*
 * PROTECT_PID against a server that enforces nothing.
 *
 * The runtime PID policy stands on the startup snapshot, which only the startup
 * policy raises -- and a diagnostic server never applies one. The refusal is
 * right; what it must not be is INTERNAL, the status that means the daemon broke,
 * delivered in silence. Every neighbouring refusal in the same handler names
 * itself and logs the uid, the pid and the target.
 */
static uint32_t protect_result = 0xFFFFFFFF;
static char protect_log[8192];

static int probe_protect_pid(struct ipc_context *ctx)
{
	struct lota_ipc_response resp;
	struct lota_ipc_pid_request req = { .pid = 0 };
	uint8_t payload[LOTA_IPC_MAX_PAYLOAD];
	int fd, ret;

	fd = client_open();
	if (fd < 0)
		return fd;

	log_capture_begin();
	ret = send_request(fd, LOTA_IPC_CMD_PROTECT_PID, &req, sizeof(req));
	if (ret >= 0)
		ret = read_frame(ctx, fd, &resp, payload, sizeof(payload), 64);
	log_capture_end(protect_log, sizeof(protect_log));
	close(fd);

	if (ret < 0)
		return ret;

	protect_result = resp.result;
	return 0;
}

static void test_protect_pid_is_not_an_internal_error(void)
{
	TEST("a server enforcing nothing does not call it an internal error");

	if (protect_result == LOTA_IPC_ERR_INTERNAL) {
		FAIL("a structural refusal is reported as a broken daemon");
		return;
	}

	if (protect_result == LOTA_IPC_OK) {
		FAIL("a server with no enforcement accepted a policy change");
		return;
	}
}

static void test_protect_pid_refusal_names_itself(void)
{
	TEST("the refusal names the agent as enforcing nothing");

	if (protect_result != LOTA_IPC_ERR_NO_ENFORCEMENT)
		FAIL("the refusal does not name what is missing");
}

static void test_protect_pid_refusal_is_logged(void)
{
	TEST("the refusal says why in the log");

	if (protect_log[0] == '\0') {
		FAIL("the agent refused silently");
		return;
	}

	if (!strstr(protect_log, "PROTECT_PID")) {
		FAIL("the log does not name the refused command");
		return;
	}
}

/*
 * The agent protects the connected process only: any PID in the request,
 * the caller's own included, is refused before the policy checks.
 */
static void protect_pid_named(struct ipc_context *ctx, uint32_t pid,
			      const char *name)
{
	struct lota_ipc_pid_request req = { .pid = pid };
	struct lota_ipc_response resp;
	uint8_t payload[LOTA_IPC_MAX_PAYLOAD];
	int fd, ret;

	TEST(name);

	fd = client_open();
	if (fd < 0) {
		FAIL("cannot connect");
		return;
	}
	ret = send_request(fd, LOTA_IPC_CMD_PROTECT_PID, &req, sizeof(req));
	if (ret >= 0)
		ret = read_frame(ctx, fd, &resp, payload, sizeof(payload), 64);
	close(fd);

	if (ret < 0)
		FAIL("no answer");
	else if (resp.result != LOTA_IPC_ERR_BAD_REQUEST)
		FAIL("the pid reached the policy checks");
}

static void test_protect_pid_names_no_pid(struct ipc_context *ctx)
{
	protect_pid_named(ctx, (uint32_t)getpid(),
			  "PROTECT_PID naming the caller's own pid is a bad "
			  "request");
	protect_pid_named(ctx, 2,
			  "PROTECT_PID naming another pid is a bad request");
	protect_pid_named(ctx, (uint32_t)INT_MAX + 1,
			  "PROTECT_PID of a pid past INT_MAX is a bad request");
}

/*
 * A caller in a PID namespace of its own is PID 1 there. The agent reaches the
 * map with its PID in the agent's namespace, which fork() returned here.
 */
static void test_protect_pid_nested_namespace(struct ipc_context *ctx)
{
	int pfd[2];
	pid_t child, grandchild = 0;
	int status;

	TEST("PROTECT_PID from a nested PID namespace protects the caller");

	if (pipe(pfd) < 0) {
		FAIL("pipe");
		return;
	}
	child = fork();
	if (child == 0) {
		struct lota_ipc_pid_request req = { .pid = 0 };
		struct lota_ipc_response resp;
		pid_t gc;

		close(pfd[0]);
		if (unshare(CLONE_NEWUSER | CLONE_NEWPID) < 0)
			_exit(77);
		gc = fork();
		if (gc == 0) {
			int fd = client_open();

			if (fd < 0 || getpid() != 1)
				_exit(1);
			if (send_request(fd, LOTA_IPC_CMD_PROTECT_PID, &req,
					 sizeof(req)) < 0)
				_exit(1);
			_exit(read(fd, &resp, sizeof(resp)) ==
					      (ssize_t)sizeof(resp) ?
				      0 :
				      1);
		}
		if (gc < 0 || write(pfd[1], &gc, sizeof(gc)) != sizeof(gc))
			_exit(1);
		_exit(waitpid(gc, &status, 0) == gc && WIFEXITED(status) ?
			      WEXITSTATUS(status) :
			      1);
	}
	close(pfd[1]);
	if (child < 0) {
		close(pfd[0]);
		FAIL("fork");
		return;
	}

	protect_map_pid = 0;
	g_agent.policy_snapshot_set = 1;
	for (int i = 0; i < 300; i++) {
		ipc_process(ctx, 10);
		if (waitpid(child, &status, WNOHANG) == child)
			break;
	}
	g_agent.policy_snapshot_set = 0;
	if (read(pfd[0], &grandchild, sizeof(grandchild)) != sizeof(grandchild))
		grandchild = 0;
	close(pfd[0]);

	if (WIFEXITED(status) && WEXITSTATUS(status) == 77) {
		SKIP("no user and PID namespace here");
	} else if (grandchild <= 0 || protect_map_pid == 0) {
		FAIL("the request never reached the map");
	} else if (protect_map_pid != (uint32_t)grandchild) {
		FAIL("the map got a PID other than the caller's");
	}
}

/* The refusal itself: a host with no TPM must never hand out a token */
static void test_no_tpm_is_refused(void)
{
	TEST("a host with no TPM refuses to issue a token");

	if (refusal_result == LOTA_IPC_OK) {
		FAIL("an unsigned token was issued");
		return;
	}
}

/*
 * A TPM that is absent has not failed.
 *
 * Reporting the absence as LOTA_IPC_ERR_TPM_FAILURE tells a caller to retry
 * or to look at its TPM, and there is nothing there to look at: no retry
 * and no amount of TPM repair will make this agent issue a token.
 */
static void test_absent_tpm_is_not_a_tpm_failure(void)
{
	TEST("the refusal is not reported as a TPM failure");

	if (refusal_result == LOTA_IPC_ERR_TPM_FAILURE) {
		FAIL("a host with no TPM reports one as having failed");
		return;
	}
}

/* Every other refusal in GET_TOKEN says why in the log. This one has to too */
static void test_refusal_is_logged(void)
{
	TEST("the refusal names its reason in the log");

	if (refusal_log[0] == '\0') {
		FAIL("the agent refused silently");
		return;
	}

	if (!strstr(refusal_log, "GET_TOKEN")) {
		FAIL("the log does not name the refused command");
		return;
	}

	if (!strstr(refusal_log, "TPM")) {
		FAIL("the log does not name the missing TPM");
		return;
	}
}

/*
 * What the server says it does has to be what it does.
 *
 * The diagnostic servers print this line, so a banner promising unsigned
 * tokens on a path that refuses them cannot be written without failing here.
 */
static void test_capability_line_promises_no_tokens(struct ipc_context *ctx)
{
	const char *line;

	TEST("a server with no TPM announces that it issues no tokens");

	if (ipc_can_issue_tokens(ctx)) {
		FAIL("a context with no TPM claims it can issue tokens");
		return;
	}

	line = ipc_token_capability_str(ctx);
	if (!line || line[0] == '\0') {
		FAIL("no capability line");
		return;
	}

	if (!strstr(line, "refused")) {
		FAIL("the server does not say the request is refused");
		return;
	}

	if (!strstr(line, "--test-signed")) {
		FAIL("the line does not name the verb that does issue tokens");
		return;
	}
}

/*
 * Publisher list handed over as the attestation loop does; the connection
 * sends no SET_PROFILE, like a title built for a single-publisher machine.
 */
static struct attest_target unnamed_profiles[2];
static uint32_t unnamed_result;
static char unnamed_log[4096];

static void unnamed_profiles_set(struct ipc_context *ctx, size_t count)
{
	memset(unnamed_profiles, 0, sizeof(unnamed_profiles));
	for (size_t i = 0; i < count; i++) {
		unnamed_profiles[i].has_profile = true;
		/* attested, so only the choice of signer is under test */
		unnamed_profiles[i].attested = true;
		unnamed_profiles[i].valid_until = (uint64_t)time(NULL) + 300;
		snprintf(unnamed_profiles[i].paths.id,
			 sizeof(unnamed_profiles[i].paths.id), "%062zu%02zu", i,
			 i);
	}
	ipc_set_profiles(ctx, count ? unnamed_profiles : NULL, count);
}

static int probe_unnamed(struct ipc_context *ctx)
{
	struct lota_ipc_response resp;
	uint8_t payload[LOTA_IPC_MAX_PAYLOAD];
	int fd, ret;

	fd = client_open();
	if (fd < 0)
		return fd;

	log_capture_begin();
	ret = send_request(fd, LOTA_IPC_CMD_GET_TOKEN, NULL, 0);
	if (ret >= 0)
		ret = read_frame(ctx, fd, &resp, payload, sizeof(payload), 64);
	log_capture_end(unnamed_log, sizeof(unnamed_log));
	close(fd);

	if (ret < 0)
		return ret;

	unnamed_result = resp.result;
	return 0;
}

/*
 * Any key picked for an unnamed request on a multi-publisher host signs
 * another publisher's evidence, which the caller's verifier cannot check.
 */
static void test_unnamed_publisher_is_refused(void)
{
	TEST("a host serving several publishers refuses a request naming none");

	if (unnamed_result == LOTA_IPC_OK) {
		FAIL("a token was issued for a publisher nobody named");
		return;
	}

	if (unnamed_result != LOTA_IPC_ERR_UNKNOWN_PROFILE) {
		FAIL("the refusal does not name the missing publisher");
		return;
	}
}

static void test_unnamed_publisher_refusal_is_logged(void)
{
	TEST("the refusal says which publisher is missing in the log");

	if (unnamed_log[0] == '\0') {
		FAIL("the agent refused silently");
		return;
	}

	if (!strstr(unnamed_log, "GET_TOKEN")) {
		FAIL("the log does not name the refused command");
		return;
	}

	if (!strstr(unnamed_log, "SET_PROFILE")) {
		FAIL("the log does not name what the caller has to send");
		return;
	}
}

/* lota_anticheat.h: a title on a single-publisher machine names nobody */
static void test_one_publisher_still_answers_an_unnamed_caller(void)
{
	TEST("a host with one publisher still answers a request naming none");

	if (unnamed_result == LOTA_IPC_ERR_UNKNOWN_PROFILE) {
		FAIL("the only publisher on the host was treated as ambiguous");
		return;
	}

	/* no TPM here, so the request gets that far and no further */
	if (unnamed_result != LOTA_IPC_ERR_NO_TPM) {
		FAIL("the request stopped somewhere other than the TPM");
		return;
	}
}

static void test_boot_evidence_without_tpm(struct ipc_context *ctx)
{
	struct lota_ipc_response resp;
	uint8_t payload[LOTA_IPC_MAX_PAYLOAD];
	int fd, ret;

	TEST("a host with no TPM refuses boot evidence as having none");

	fd = client_open();
	if (fd < 0) {
		FAIL("cannot connect");
		return;
	}
	ret = send_request(fd, LOTA_IPC_CMD_GET_BOOT_EVIDENCE, NULL, 0);
	if (ret >= 0)
		ret = read_frame(ctx, fd, &resp, payload, sizeof(payload), 64);
	close(fd);

	if (ret < 0)
		FAIL("no answer");
	else if (resp.result != LOTA_IPC_ERR_NO_TPM)
		FAIL("the refusal does not say there is no TPM");
}

/*
 * CLOCK_MONOTONIC, moved forward by clock_offset_sec: the rate limiters
 * read it, so a test opens fresh windows without sleeping through them.
 */
static time_t clock_offset_sec;

int __real_clock_gettime(clockid_t clk, struct timespec *ts);
int __wrap_clock_gettime(clockid_t clk, struct timespec *ts);

int __wrap_clock_gettime(clockid_t clk, struct timespec *ts)
{
	int ret = __real_clock_gettime(clk, ts);

	if (ret == 0 && clk == CLOCK_MONOTONIC)
		ts->tv_sec += clock_offset_sec;
	return ret;
}

static void rate_windows_close(void)
{
	clock_offset_sec += TOKEN_RATE_WINDOW_SEC >
					    PROTECT_PID_RATE_WINDOW_SEC ?
				    TOKEN_RATE_WINDOW_SEC :
				    PROTECT_PID_RATE_WINDOW_SEC;
}

/* result of one request on @fd, or a negative errno */
static int64_t request_result(struct ipc_context *ctx, int fd, uint32_t cmd)
{
	struct lota_ipc_response resp;
	struct lota_ipc_pid_request req = { .pid = 0 };
	uint8_t payload[LOTA_IPC_MAX_PAYLOAD];
	int ret;

	if (cmd == LOTA_IPC_CMD_PROTECT_PID)
		ret = send_request(fd, cmd, &req, sizeof(req));
	else
		ret = send_request(fd, cmd, NULL, 0);
	if (ret >= 0)
		ret = read_frame(ctx, fd, &resp, payload, sizeof(payload), 64);
	return ret < 0 ? (int64_t)ret : (int64_t)resp.result;
}

/* how many of @n requests on @fd were answered and not rate limited */
static int requests_passed(struct ipc_context *ctx, int fd, uint32_t cmd, int n)
{
	int passed = 0;

	for (int i = 0; i < n; i++) {
		int64_t res = request_result(ctx, fd, cmd);

		if (res >= 0 && res != LOTA_IPC_ERR_RATE_LIMITED)
			passed++;
	}
	return passed;
}

static void test_token_session_limit(struct ipc_context *ctx)
{
	int fd;

	TEST("one session gets its GET_TOKEN budget and no more");

	rate_windows_close();
	fd = client_open();
	if (fd < 0) {
		FAIL("cannot connect");
		return;
	}

	if (requests_passed(ctx, fd, LOTA_IPC_CMD_GET_TOKEN,
			    TOKEN_RATE_LIMIT_PER_SESSION) !=
	    TOKEN_RATE_LIMIT_PER_SESSION)
		FAIL("a request within the session budget was refused");
	else if (request_result(ctx, fd, LOTA_IPC_CMD_GET_TOKEN) !=
		 LOTA_IPC_ERR_RATE_LIMITED)
		FAIL("a request past the session budget was not refused");
	close(fd);
}

/*
 * The first session spends its budget and is refused five times more. Those
 * refusals must leave the uid ceiling whole for the two sessions after it.
 */
static void test_token_uid_limit(struct ipc_context *ctx)
{
	int fd[4];
	int passed = 0;
	int over = 5;
	int64_t last;
	char log[4096];

	TEST("a uid gets its GET_TOKEN ceiling across sessions and no more");

	rate_windows_close();
	for (int i = 0; i < 4; i++) {
		fd[i] = client_open();
		if (fd[i] < 0) {
			FAIL("cannot connect");
			for (int j = 0; j < i; j++)
				close(fd[j]);
			return;
		}
	}

	passed += requests_passed(ctx, fd[0], LOTA_IPC_CMD_GET_TOKEN,
				  TOKEN_RATE_LIMIT_PER_SESSION + over);
	for (int i = 1; i < 3; i++)
		passed += requests_passed(ctx, fd[i], LOTA_IPC_CMD_GET_TOKEN,
					  TOKEN_RATE_LIMIT_PER_SESSION);

	log_capture_begin();
	last = request_result(ctx, fd[3], LOTA_IPC_CMD_GET_TOKEN);
	log_capture_end(log, sizeof(log));

	for (int i = 0; i < 4; i++)
		close(fd[i]);

	if (passed != TOKEN_RATE_LIMIT)
		FAIL("%d of %d requests within the uid ceiling passed", passed,
		     TOKEN_RATE_LIMIT);
	else if (last != LOTA_IPC_ERR_RATE_LIMITED)
		FAIL("a request past the uid ceiling was not refused");
	else if (!strstr(log, "GET_TOKEN for uid="))
		FAIL("the refusal does not name the uid ceiling");
}

static void test_token_uid_window_reopens(struct ipc_context *ctx)
{
	int fd[4];
	int64_t before, after;

	TEST("the GET_TOKEN uid ceiling reopens after its window");

	rate_windows_close();
	for (int i = 0; i < 4; i++) {
		fd[i] = client_open();
		if (fd[i] < 0) {
			FAIL("cannot connect");
			for (int j = 0; j < i; j++)
				close(fd[j]);
			return;
		}
	}

	for (int i = 0; i < 3; i++)
		requests_passed(ctx, fd[i], LOTA_IPC_CMD_GET_TOKEN,
				TOKEN_RATE_LIMIT_PER_SESSION);
	before = request_result(ctx, fd[3], LOTA_IPC_CMD_GET_TOKEN);
	clock_offset_sec += TOKEN_RATE_WINDOW_SEC;
	after = request_result(ctx, fd[3], LOTA_IPC_CMD_GET_TOKEN);

	for (int i = 0; i < 4; i++)
		close(fd[i]);

	if (before != LOTA_IPC_ERR_RATE_LIMITED)
		FAIL("the ceiling was not reached");
	else if (after < 0 || after == LOTA_IPC_ERR_RATE_LIMITED)
		FAIL("a request in the next window was refused");
}

static void test_protect_pid_limit(struct ipc_context *ctx)
{
	int fd;

	TEST("a uid gets its PROTECT_PID budget and no more");

	rate_windows_close();
	fd = client_open();
	if (fd < 0) {
		FAIL("cannot connect");
		return;
	}

	if (requests_passed(ctx, fd, LOTA_IPC_CMD_PROTECT_PID,
			    PROTECT_PID_RATE_LIMIT) != PROTECT_PID_RATE_LIMIT)
		FAIL("a request within the PROTECT_PID budget was refused");
	else if (request_result(ctx, fd, LOTA_IPC_CMD_PROTECT_PID) !=
		 LOTA_IPC_ERR_RATE_LIMITED)
		FAIL("a request past the PROTECT_PID budget was not refused");
	close(fd);
}

int main(void)
{
	struct ipc_context ctx;
	int listen_fd, ret;

	test_begin("ipc token no tpm");

	/* agent logs to stderr when it is not run under systemd */
	unsetenv("JOURNAL_STREAM");
	unsetenv("INVOCATION_ID");
	journal_init("lota-agent");

	snprintf(test_log, sizeof(test_log), "/tmp/lota-notpm-%d.log",
		 (int)getpid());

	listen_fd = listener_open();
	if (listen_fd < 0) {
		SKIP("cannot create a Unix socket in /tmp (%s)",
		     strerror(-listen_fd));
		return 0;
	}

	if (ipc_init_activated(&ctx, listen_fd) < 0) {
		SKIP("ipc_init_activated failed");
		close(listen_fd);
		unlink(test_socket);
		return 0;
	}

	/*
	 * The state --test-ipc simulates: attested, no TPM, and a policy digest
	 * so the request reaches the TPM question instead of stopping at the
	 * gate above it.
	 */
	ipc_update_status(&ctx, LOTA_STATUS_ATTESTED | LOTA_STATUS_TPM_OK,
			  (uint64_t)time(NULL) + 300);
	memset(g_agent.policy_digest, 0xA5, sizeof(g_agent.policy_digest));
	g_agent.policy_digest_set = 1;

	ret = probe_refusal(&ctx);
	if (ret < 0) {
		SKIP("no answer to GET_TOKEN (%s)", strerror(-ret));
		ipc_cleanup(&ctx);
		unlink(test_socket);
		unlink(test_log);
		return 0;
	}

	test_no_tpm_is_refused();
	test_absent_tpm_is_not_a_tpm_failure();
	test_refusal_is_logged();
	test_capability_line_promises_no_tokens(&ctx);

	ret = probe_protect_pid(&ctx);
	if (ret < 0) {
		SKIP("no answer to PROTECT_PID (%s)", strerror(-ret));
	} else {
		test_protect_pid_is_not_an_internal_error();
		test_protect_pid_refusal_names_itself();
		test_protect_pid_refusal_is_logged();
	}
	test_protect_pid_names_no_pid(&ctx);
	test_protect_pid_nested_namespace(&ctx);

	test_boot_evidence_without_tpm(&ctx);

	/* after the probes above, which need a host with no publishers */
	unnamed_profiles_set(&ctx, 1);
	ret = probe_unnamed(&ctx);
	if (ret < 0)
		SKIP("no answer to GET_TOKEN with one publisher (%s)",
		     strerror(-ret));
	else
		test_one_publisher_still_answers_an_unnamed_caller();

	unnamed_profiles_set(&ctx, 2);
	ret = probe_unnamed(&ctx);
	if (ret < 0) {
		SKIP("no answer to GET_TOKEN with two publishers (%s)",
		     strerror(-ret));
	} else {
		test_unnamed_publisher_is_refused();
		test_unnamed_publisher_refusal_is_logged();
	}

	unnamed_profiles_set(&ctx, 0);

	/*
	 * After the loop has folded the emptied publisher list; with no verdict
	 * to wait for, every GET_TOKEN reaches the rate limiters.
	 */
	ipc_process(&ctx, 0);
	ipc_update_status(&ctx, LOTA_STATUS_TOKEN_ONLY | LOTA_STATUS_TPM_OK, 0);
	test_token_session_limit(&ctx);
	test_token_uid_limit(&ctx);
	test_token_uid_window_reopens(&ctx);
	test_protect_pid_limit(&ctx);

	ipc_cleanup(&ctx);
	unlink(test_socket);
	unlink(test_log);

	return test_end();
}
