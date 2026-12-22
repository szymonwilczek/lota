/* SPDX-License-Identifier: MIT */
/*
 * Unit tests for src/agent/hardening.c
 *
 * Runs in a forked child for every coverage scenario so the parent test
 * driver keeps an unrestricted process state (seccomp is one-way, prctl
 * dumpable/no-new-privs are inherited across fork but not erased).
 *
 * Copyright (C) 2026 Szymon Wilczek
 */

#include <errno.h>
#include <linux/bpf_common.h>

#include "test.h"
#include "../src/agent/hardening.h"
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/*
 * hardening_parse_tracer_pid_buf lives in hardening.c without a public
 * prototype; tests link the symbol directly so the parser branches can
 * be exercised without spinning up a real ptracer.
 */
int hardening_parse_tracer_pid_buf(const char *buf, long *out_tracer);

static void test_tracer_pid_parser_accepts_zero(void)
{
	TEST("parse_tracer_pid: well-formed status with TracerPid: 0");
	static const char buf[] = "Name:\tlota-agent\n"
				  "Umask:\t0022\n"
				  "State:\tR (running)\n"
				  "Tgid:\t12345\n"
				  "TracerPid:\t0\n"
				  "Uid:\t0\t0\t0\t0\n";
	long tracer = 0xDEAD;
	int ret = hardening_parse_tracer_pid_buf(buf, &tracer);
	if (ret != 0 || tracer != 0) {
		FAIL("expected ret=0 tracer=0");
		return;
	}
}

static void test_tracer_pid_parser_returns_pid_on_attach(void)
{
	TEST("parse_tracer_pid: non-zero pid -> -EPERM with the pid");
	static const char buf[] = "Name:\tagent\n"
				  "TracerPid:\t98765\n";
	long tracer = 0;
	int ret = hardening_parse_tracer_pid_buf(buf, &tracer);
	if (ret != -EPERM) {
		FAIL("expected -EPERM");
		return;
	}
	if (tracer != 98765) {
		FAIL("expected tracer=98765");
		return;
	}
}

static void test_tracer_pid_parser_rejects_garbage_suffix(void)
{
	TEST("parse_tracer_pid: '0XYZ' must NOT silently parse as 0");
	static const char buf[] = "Name:\tagent\n"
				  "TracerPid:\t0XYZ\n";
	long tracer = 0;
	int ret = hardening_parse_tracer_pid_buf(buf, &tracer);
	if (ret != -EINVAL) {
		char msg[64];
		snprintf(msg, sizeof(msg), "expected -EINVAL, got %d", ret);
		FAIL("%s", msg);
		return;
	}
}

static void test_tracer_pid_parser_rejects_missing_field(void)
{
	TEST("parse_tracer_pid: kernel without TracerPid: -> -ENOTSUP");
	static const char buf[] = "Name:\tagent\n"
				  "Umask:\t0022\n"
				  "State:\tR\n";
	long tracer = 0;
	int ret = hardening_parse_tracer_pid_buf(buf, &tracer);
	if (ret != -ENOTSUP) {
		FAIL("expected -ENOTSUP");
		return;
	}
}

static void test_tracer_pid_parser_rejects_no_digits(void)
{
	TEST("parse_tracer_pid: 'TracerPid:\\t\\n' (no digits) -> -EINVAL");
	static const char buf[] = "Name:\tagent\n"
				  "TracerPid:\t\n";
	long tracer = 0;
	int ret = hardening_parse_tracer_pid_buf(buf, &tracer);
	if (ret != -EINVAL) {
		FAIL("expected -EINVAL");
		return;
	}
}

static void test_tracer_pid_parser_rejects_overflow(void)
{
	TEST("parse_tracer_pid: pid above INT32_MAX -> -ERANGE");
	static const char buf[] = "Name:\tagent\n"
				  "TracerPid:\t9999999999\n";
	long tracer = 0;
	int ret = hardening_parse_tracer_pid_buf(buf, &tracer);
	if (ret != -ERANGE) {
		FAIL("expected -ERANGE");
		return;
	}
}

static void test_tracer_pid_parser_finds_field_after_dense_prefix(void)
{
	TEST("parse_tracer_pid: long prefix before TracerPid: still parses");
	/*
	 * Synthesise a dense /proc/self/status-like prefix to verify the
	 * parser does not depend on TracerPid: landing in the first 200
	 * bytes. The prefix mirrors what a host with many supplementary
	 * groups + dense Cpus_allowed bitmap would emit.
	 */
	char buf[16 * 1024];
	size_t off = 0;
	off += (size_t)snprintf(buf + off, sizeof(buf) - off, "Name:\tagent\n");
	while (off < sizeof(buf) - 256) {
		off += (size_t)snprintf(
			buf + off, sizeof(buf) - off,
			"Cpus_allowed:\tffffffff,ffffffff,ffffffff\n");
	}
	snprintf(buf + off, sizeof(buf) - off, "TracerPid:\t0\n");
	long tracer = 0xDEAD;
	int ret = hardening_parse_tracer_pid_buf(buf, &tracer);
	if (ret != 0 || tracer != 0) {
		FAIL("expected ret=0 tracer=0 across the dense prefix");
		return;
	}
}

/* run @body in a forked child, exit code 0 == success, non-zero == failure */
static int run_in_child(int (*body)(void))
{
	pid_t pid = fork();
	if (pid < 0)
		return -errno;

	if (pid == 0) {
		int rc = body();
		_exit(rc == 0 ? 0 : 1);
	}

	int status = 0;
	if (waitpid(pid, &status, 0) < 0)
		return -errno;

	if (!WIFEXITED(status))
		return -EIO;

	return WEXITSTATUS(status);
}

static int child_refuse_if_traced_untraced(void)
{
	return hardening_refuse_if_traced() == 0 ? 0 : 1;
}

/* by pid, as the agent reads a process it is asked to protect */
static int child_read_tracer_pid_untraced(void)
{
	long tracer = -1;

	if (hardening_read_tracer_pid(getpid(), &tracer) != 0 || tracer != 0)
		return 1;
	return 0;
}

/* above the default pid_max, so nothing runs there */
static int child_read_tracer_pid_gone(void)
{
	long tracer = -1;

	return hardening_read_tracer_pid(0x3fffffff, &tracer) == -ENOENT ? 0 :
									   1;
}

/* the tracer of a process seized from outside is named */
static int child_read_tracer_pid_seized(void)
{
	long tracer = 0;
	pid_t target;
	int ret;

	target = fork();
	if (target < 0)
		return 2;
	if (target == 0) {
		pause();
		_exit(0);
	}

	if (ptrace(PTRACE_SEIZE, target, NULL, NULL) != 0) {
		kill(target, SIGKILL);
		return 3;
	}

	ret = hardening_read_tracer_pid(target, &tracer);
	kill(target, SIGKILL);
	waitpid(target, NULL, 0);

	return ret == -EPERM && tracer == getpid() ? 0 : 1;
}

static void *idle_thread(void *arg)
{
	pid_t tid = gettid();

	if (write(*(int *)arg, &tid, sizeof(tid)) != sizeof(tid))
		_exit(1);
	pause();
	return NULL;
}

/* the main thread is free, a side thread is held: the process has a tracer */
static int child_read_any_tracer_pid_side_thread(void)
{
	long tracer = 0;
	pid_t target, tid = 0;
	int fds[2];
	int ret = 1;

	if (pipe(fds) != 0)
		return 2;
	target = fork();
	if (target < 0)
		return 2;
	if (target == 0) {
		pthread_t t;

		if (pthread_create(&t, NULL, idle_thread, &fds[1]) != 0)
			_exit(1);
		pause();
		_exit(0);
	}
	if (read(fds[0], &tid, sizeof(tid)) != sizeof(tid)) {
		ret = 3;
		goto out;
	}
	if (hardening_read_any_tracer_pid(target, &tracer) != 0 ||
	    tracer != 0) {
		ret = 4;
		goto out;
	}
	if (ptrace(PTRACE_SEIZE, tid, NULL, NULL) != 0) {
		ret = 5;
		goto out;
	}
	if (hardening_read_tracer_pid(target, &tracer) == 0 &&
	    hardening_read_any_tracer_pid(target, &tracer) == -EPERM &&
	    tracer == getpid())
		ret = 0;
out:
	kill(target, SIGKILL);
	/* a held thread is reaped by its tracer before the process can be */
	if (tid > 0)
		waitpid(tid, NULL, __WALL);
	waitpid(target, NULL, 0);
	return ret;
}

#define BRIEF_THREADS 30
#define BRIEF_ROUNDS 100

struct brief_shared {
	volatile int go;
};

struct brief_arg {
	struct brief_shared *shared;
	int nr;
};

/* ends a little after the thread before it */
static void *brief_thread(void *arg)
{
	struct brief_arg *a = arg;

	while (!a->shared->go)
		usleep(50);
	for (volatile int i = 0; i < a->nr * 300; i++)
		;
	return NULL;
}

/* threads that end while the list is read hide the held one behind them */
static void brief_target(struct brief_shared *shared, int fd)
{
	static struct brief_arg args[BRIEF_THREADS];
	pthread_attr_t attr;
	pthread_t t;

	pthread_attr_init(&attr);
	pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
	for (int i = 0; i < BRIEF_THREADS; i++) {
		args[i] = (struct brief_arg){ .shared = shared, .nr = i };
		if (pthread_create(&t, &attr, brief_thread, &args[i]) != 0)
			_exit(1);
	}
	if (pthread_create(&t, &attr, idle_thread, &fd) != 0)
		_exit(1);
	for (;;)
		pause();
}

static int child_read_any_tracer_pid_threads_ending(void)
{
	struct brief_shared *shared;
	int ret = 0;

	shared = mmap(NULL, sizeof(*shared), PROT_READ | PROT_WRITE,
		      MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (shared == MAP_FAILED)
		return 2;

	for (int round = 0; round < BRIEF_ROUNDS && ret == 0; round++) {
		pid_t target, tid = 0;
		long tracer = 0;
		int fds[2];

		if (pipe(fds) != 0)
			return 2;
		shared->go = 0;
		target = fork();
		if (target < 0)
			return 2;
		if (target == 0)
			brief_target(shared, fds[1]);
		close(fds[1]);
		if (read(fds[0], &tid, sizeof(tid)) != sizeof(tid)) {
			ret = 3;
		} else if (ptrace(PTRACE_SEIZE, tid, NULL, NULL) != 0) {
			ret = 4;
		} else {
			shared->go = 1;
			usleep((useconds_t)(round * 3 % 150));
			if (hardening_read_any_tracer_pid(target, &tracer) !=
				    -EPERM ||
			    tracer != getpid())
				ret = 5;
		}
		kill(target, SIGKILL);
		if (tid > 0)
			waitpid(tid, NULL, __WALL);
		waitpid(target, NULL, 0);
		close(fds[0]);
	}
	munmap(shared, sizeof(*shared));
	return ret;
}

#define CROWD_THREADS 1000
#define CROWD_CHURNERS 4
/* a reading takes this many times the time of a quiet one at most */
#define CROWD_READINGS 20

static void *no_thread(void *arg)
{
	return arg;
}

static void *churn_thread(void *arg)
{
	struct brief_shared *shared = arg;
	pthread_attr_t attr;
	pthread_t t;

	pthread_attr_init(&attr);
	pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
	while (!shared->go)
		usleep(50);
	for (;;)
		(void)pthread_create(&t, &attr, no_thread, NULL);
	return NULL;
}

static void crowd_target(struct brief_shared *shared, int fd)
{
	pthread_attr_t attr;
	pthread_t t;

	pthread_attr_init(&attr);
	pthread_attr_setstacksize(&attr, 32768);
	for (int i = 0; i < CROWD_CHURNERS; i++) {
		if (pthread_create(&t, &attr, churn_thread, shared) != 0)
			_exit(1);
	}
	for (int i = 0; i < CROWD_THREADS; i++) {
		if (pthread_create(&t, &attr, idle_thread, &fd) != 0)
			_exit(1);
	}
	for (;;)
		pause();
}

static uint64_t test_clock_ms(void)
{
	struct timespec now;

	clock_gettime(CLOCK_MONOTONIC, &now);
	return (uint64_t)now.tv_sec * 1000 + (uint64_t)now.tv_nsec / 1000000;
}

/* the process that asks does not choose how long the agent reads */
static int child_read_any_tracer_pid_bounded(void)
{
	struct brief_shared *shared;
	uint64_t quiet, busy = 0;
	long tracer = 0;
	pid_t target, tid;
	int fds[2];
	int ret = 0;

	shared = mmap(NULL, sizeof(*shared), PROT_READ | PROT_WRITE,
		      MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (shared == MAP_FAILED || pipe(fds) != 0)
		return 2;
	target = fork();
	if (target < 0)
		return 2;
	if (target == 0)
		crowd_target(shared, fds[1]);
	close(fds[1]);
	for (int i = 0; i < CROWD_THREADS && ret == 0; i++) {
		if (read(fds[0], &tid, sizeof(tid)) != sizeof(tid))
			ret = 3;
	}

	quiet = test_clock_ms();
	if (ret == 0 && hardening_read_any_tracer_pid(target, &tracer) != 0)
		ret = 4;
	quiet = test_clock_ms() - quiet + 1;

	shared->go = 1;
	for (int i = 0; i < 3 && ret == 0; i++) {
		uint64_t start = test_clock_ms();
		int got = hardening_read_any_tracer_pid(target, &tracer);

		start = test_clock_ms() - start;
		if (start > busy)
			busy = start;
		if (got != 0 && got != -EAGAIN)
			ret = 5;
	}
	if (ret == 0 && busy > 100 + CROWD_READINGS * quiet)
		ret = 6;

	kill(target, SIGKILL);
	waitpid(target, NULL, 0);
	close(fds[0]);
	munmap(shared, sizeof(*shared));
	return ret;
}

static int child_read_any_tracer_pid_gone(void)
{
	long tracer = -1;

	return hardening_read_any_tracer_pid(0x3fffffff, &tracer) == -ENOENT ?
		       0 :
		       1;
}

static int child_no_new_privs_sets_flag(void)
{
	if (hardening_apply_no_new_privs() != 0)
		return 1;

	int v = prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0);
	return v == 1 ? 0 : 1;
}

static int child_no_dumpable_sets_flag(void)
{
	if (hardening_apply_no_dumpable() != 0)
		return 1;

	int v = prctl(PR_GET_DUMPABLE, 0, 0, 0, 0);
	return v == 0 ? 0 : 1;
}

/*
 * Each denied-syscall child runs in its own fork because
 * SCMP_ACT_KILL_PROCESS terminates the calling process; a single
 * fork that probed multiple denied syscalls in sequence would only
 * exercise the first. The body installs no_new_privs + seccomp,
 * issues exactly one denied syscall, and never returns: a parent
 * observing WIFEXITED means the kernel let the syscall through
 * (test failure), WIFSIGNALED with WTERMSIG == SIGSYS means the
 * filter killed as designed.
 */
static int child_seccomp_kills_on_mount(void)
{
	if (hardening_apply_no_new_privs() != 0)
		return 1;
	if (hardening_apply_seccomp() != 0)
		return 1;
	syscall(SYS_mount, "none", "/tmp/lota_should_never_mount", "tmpfs", 0,
		"");
	return 0; /* unreachable when SCMP_ACT_KILL_PROCESS fires */
}

static int child_seccomp_kills_on_ptrace_self(void)
{
	if (hardening_apply_no_new_privs() != 0)
		return 1;
	if (hardening_apply_seccomp() != 0)
		return 1;
	syscall(SYS_ptrace, 0 /* PTRACE_TRACEME */, 0, 0, 0);
	return 0;
}

static int child_seccomp_kills_on_io_uring_setup(void)
{
	if (hardening_apply_no_new_privs() != 0)
		return 1;
	if (hardening_apply_seccomp() != 0)
		return 1;
	syscall(SYS_io_uring_setup, 1, 0);
	return 0;
}

static int child_seccomp_kills_on_userfaultfd(void)
{
	if (hardening_apply_no_new_privs() != 0)
		return 1;
	if (hardening_apply_seccomp() != 0)
		return 1;
	syscall(SYS_userfaultfd, 0);
	return 0;
}

/* TERMINATE_PROTECTED signals its target through the pidfd it opened */
static int child_seccomp_allows_pidfd_send_signal(void)
{
	if (hardening_apply_no_new_privs() != 0)
		return 1;
	if (hardening_apply_seccomp() != 0)
		return 1;
	if (syscall(SYS_pidfd_send_signal, -1, 0, NULL, 0) != -1)
		return 1;
	return errno == EBADF ? 0 : 1;
}

#ifdef SYS_modify_ldt
static int child_seccomp_kills_on_modify_ldt(void)
{
	if (hardening_apply_no_new_privs() != 0)
		return 1;
	if (hardening_apply_seccomp() != 0)
		return 1;
	syscall(SYS_modify_ldt, 0, 0, 0);
	return 0;
}
#endif

/*
 * TSYNC propagation: after hardening_apply_seccomp() installs the
 * filter with SCMP_FLTATR_CTL_TSYNC enabled, a thread spawned later
 * inherits the filter. Issuing a denied syscall from that thread
 * therefore must terminate the whole process via SIGSYS; without
 * TSYNC the thread would start unfiltered and the call would return
 * to userspace, the thread exit, and the parent observe WIFEXITED.
 */
static void *tsync_thread_denied_syscall(void *arg)
{
	(void)arg;
	syscall(SYS_mount, "none", "/tmp/lota_tsync_should_never_mount",
		"tmpfs", 0, "");
	return NULL;
}

static int child_seccomp_tsync_kills_spawned_thread(void)
{
	if (hardening_apply_basics() != 0)
		return 1;
	if (hardening_apply_daemon() != 0)
		return 1;

	pthread_t t;
	if (pthread_create(&t, NULL, tsync_thread_denied_syscall, NULL) != 0)
		return 1;
	pthread_join(t, NULL);
	return 0; /* unreachable: SCMP_ACT_KILL_PROCESS terminates the group */
}

static int child_seccomp_kills_on_personality(void)
{
	if (hardening_apply_no_new_privs() != 0)
		return 1;
	if (hardening_apply_seccomp() != 0)
		return 1;
	syscall(SYS_personality, (long)0xFFFFFFFF);
	return 0;
}

static int child_seccomp_allows_benign_syscalls(void)
{
	if (hardening_apply_no_new_privs() != 0)
		return 1;
	if (hardening_apply_seccomp() != 0)
		return 1;

	/* getpid + write should remain allowed by the blocklist policy */
	pid_t p = getpid();
	if (p <= 0)
		return 1;

	const char msg[] = "ok\n";
	ssize_t n = write(STDOUT_FILENO, msg, sizeof(msg) - 1);
	if (n != (ssize_t)(sizeof(msg) - 1))
		return 1;

	return 0;
}

static int child_apply_all_succeeds(void)
{
	if (hardening_apply_basics() < 0)
		return 1;
	return hardening_apply_daemon() == 0 ? 0 : 1;
}

/*
 * hardening_apply_basics must enable the prctl guards but leave the
 * seccomp blocklist uninstalled, so a diagnostic CLI mode invoked
 * after this step can still issue calls (e.g. mount, ptrace) the
 * daemon path would refuse.
 */
static int child_apply_basics_no_seccomp(void)
{
	/*
	 * Capture the seccomp mode the process inherited before any
	 * hardening runs. A bare runner starts at SECCOMP_MODE_DISABLED
	 * (0); the Fedora CI matrix entries execute inside a container
	 * runtime that installs its own default filter, so they start at
	 * SECCOMP_MODE_FILTER (2). The invariant under test is that
	 * apply_basics does not change the seccomp mode, not that the mode
	 * is a fixed value: PR_GET_SECCOMP cannot count stacked filters,
	 * so an absolute "== 0" check is environment-dependent and wrong.
	 */
	int seccomp_before = prctl(PR_GET_SECCOMP, 0, 0, 0, 0);
	if (seccomp_before < 0)
		return 1;

	if (hardening_apply_basics() != 0)
		return 1;
	if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1)
		return 1;
	if (prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) != 0)
		return 1;

	/*
	 * The blocklist belongs to apply_daemon, so apply_basics must
	 * leave the seccomp state exactly as it found it. Comparing
	 * against the inherited baseline holds both on a bare host and
	 * inside a container that already carries a default profile.
	 */
	if (prctl(PR_GET_SECCOMP, 0, 0, 0, 0) != seccomp_before)
		return 1;

	return 0;
}

/*
 * hardening_apply_daemon, run after basics, completes the lockdown:
 * seccomp is installed (PR_GET_SECCOMP returns SECCOMP_MODE_FILTER).
 * The kill-case tests above prove the filter actually fires on a
 * denied syscall; this body is non-fatal because issuing a denied
 * syscall here would terminate the child via SIGSYS and the
 * run_child_case driver only inspects WIFEXITED status.
 */
static int child_apply_daemon_installs_seccomp(void)
{
	if (hardening_apply_basics() != 0)
		return 1;
	if (hardening_apply_daemon() != 0)
		return 1;
	if (prctl(PR_GET_SECCOMP, 0, 0, 0, 0) != 2)
		return 1; /* expected SECCOMP_MODE_FILTER */
	return 0;
}

static void run_child_case(const char *name, int (*body)(void))
{
	TEST(name);

	int rc = run_in_child(body);
	if (rc != 0) {
		char buf[64];
		snprintf(buf, sizeof(buf), "child exit=%d", rc);
		FAIL("%s", buf);
		return;
	}
}

/*
 * run_kill_case forks, runs body (which is expected to never
 * return because SCMP_ACT_KILL_PROCESS fires), and asserts the
 * child terminated via SIGSYS. A normal exit means seccomp let
 * the denied syscall through, which is a test failure.
 */
static void run_kill_case(const char *name, int (*body)(void))
{
	TEST(name);

	pid_t pid = fork();
	if (pid < 0) {
		FAIL("fork");
		return;
	}
	if (pid == 0) {
		/*
		 * This child is meant to die on SIGSYS, so its core dump
		 * carries no information -- but the kernel still writes one,
		 * and on a systemd host core_pattern is a pipe into
		 * systemd-coredump, which stores it and reports a service
		 * failure.
		 *
		 * RLIMIT_CORE does not help. The kernel ignores it when
		 * core_pattern is a pipe, so the limit has to be expressed as
		 * "this process is not dumpable" instead, which suppresses the
		 * dump whatever the pattern is.
		 *
		 * It changes nothing about the syscall being tested
		 * or the signal it earns.
		 */
		prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
		body();
		_exit(77); /* sentinel: reached only when seccomp did NOT kill */
	}

	int status = 0;
	if (waitpid(pid, &status, 0) < 0) {
		FAIL("waitpid");
		return;
	}
	if (WIFSIGNALED(status) && WTERMSIG(status) == SIGSYS) {
		return;
	}
	if (WIFEXITED(status)) {
		char buf[80];
		snprintf(
			buf, sizeof(buf),
			"seccomp did NOT kill on denied syscall (child exit=%d)",
			WEXITSTATUS(status));
		FAIL("%s", buf);
		return;
	}
	FAIL("unexpected child termination");
}

/*
 * Probe whether environment can load a seccomp filter at all.
 * QEMU user-mode emulation and some restricted container runtimes return
 * EOPNOTSUPP/ENOSYS for SECCOMP_SET_MODE_FILTER (and -1 for PR_GET_SECCOMP),
 * so the seccomp enforcement tests below cannot run there and are skipped
 * instead reported as failures.
 * A real kernel -- including a real aarch64 host -- still runs them.
 * seccomp is one-way, so the probe runs in a throwaway child.
 */
static bool seccomp_filter_supported(void)
{
	pid_t pid = fork();
	if (pid < 0)
		return true; /* cannot tell; let the tests run and decide */
	if (pid == 0) {
		struct sock_filter insns[] = {
			BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
		};
		struct sock_fprog prog = {
			.len = (unsigned short)(sizeof(insns) /
						sizeof(insns[0])),
			.filter = insns,
		};
		if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
			_exit(1);
		if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog) !=
		    0)
			_exit(1);
		_exit(0);
	}
	int status = 0;
	if (waitpid(pid, &status, 0) < 0)
		return true;
	return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

int main(void)
{
	test_begin("hardening");

	test_tracer_pid_parser_accepts_zero();
	test_tracer_pid_parser_rejects_garbage_suffix();
	test_tracer_pid_parser_rejects_missing_field();
	test_tracer_pid_parser_returns_pid_on_attach();
	test_tracer_pid_parser_rejects_no_digits();
	test_tracer_pid_parser_rejects_overflow();
	test_tracer_pid_parser_finds_field_after_dense_prefix();

	run_child_case("refuse_if_traced: clean process returns 0",
		       child_refuse_if_traced_untraced);
	run_child_case("read_tracer_pid: an untraced process reads 0",
		       child_read_tracer_pid_untraced);
	run_child_case("read_tracer_pid: a process that is gone is -ENOENT",
		       child_read_tracer_pid_gone);
	run_child_case("read_tracer_pid: a seized process names its tracer",
		       child_read_tracer_pid_seized);
	run_child_case("read_any_tracer_pid: a seized side thread is found",
		       child_read_any_tracer_pid_side_thread);
	run_child_case("read_any_tracer_pid: threads ending do not hide it",
		       child_read_any_tracer_pid_threads_ending);
	run_child_case("read_any_tracer_pid: the reading has a time limit",
		       child_read_any_tracer_pid_bounded);
	run_child_case("read_any_tracer_pid: a process that is gone is -ENOENT",
		       child_read_any_tracer_pid_gone);
	run_child_case("apply_no_new_privs: PR_GET_NO_NEW_PRIVS == 1",
		       child_no_new_privs_sets_flag);
	run_child_case("apply_no_dumpable: PR_GET_DUMPABLE == 0",
		       child_no_dumpable_sets_flag);
	if (seccomp_filter_supported()) {
		run_kill_case("seccomp kills on mount() with SIGSYS",
			      child_seccomp_kills_on_mount);
		run_kill_case("seccomp kills on ptrace() with SIGSYS",
			      child_seccomp_kills_on_ptrace_self);
		run_kill_case("seccomp kills on io_uring_setup with SIGSYS",
			      child_seccomp_kills_on_io_uring_setup);
		run_kill_case("seccomp kills on userfaultfd with SIGSYS",
			      child_seccomp_kills_on_userfaultfd);
		run_child_case(
			"seccomp lets pidfd_send_signal reach the kernel",
			child_seccomp_allows_pidfd_send_signal);
#ifdef SYS_modify_ldt
		run_kill_case("seccomp kills on modify_ldt with SIGSYS",
			      child_seccomp_kills_on_modify_ldt);
#endif
		run_kill_case("seccomp kills on personality with SIGSYS",
			      child_seccomp_kills_on_personality);
		run_kill_case(
			"seccomp TSYNC kills denied syscall in spawned thread",
			child_seccomp_tsync_kills_spawned_thread);
		run_child_case("seccomp keeps getpid/write available",
			       child_seccomp_allows_benign_syscalls);
		run_child_case("apply_all returns 0 in a clean child",
			       child_apply_all_succeeds);
		run_child_case(
			"apply_basics: prctl guards set, seccomp mode unchanged",
			child_apply_basics_no_seccomp);
		run_child_case(
			"apply_daemon after basics installs seccomp filter",
			child_apply_daemon_installs_seccomp);
	} else {
		TEST("seccomp enforcement");
		SKIP("filter load is unsupported here (e.g. QEMU user-mode "
		     "emulation); a real kernel runs it");
	}

	return test_end();
}
