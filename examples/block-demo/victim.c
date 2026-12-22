/* SPDX-License-Identifier: MIT */
/* Copyright (C) 2026 Szymon Wilczek */
/*
 * LOTA block-demo: a protected process that dlopen()s an object
 * outside the trust set, or with --traceme asks to be traced by its parent.
 *
 * Exit status: 0 the mapping or the trace was refused once the process was
 * protected, 1 it succeeded, 2 the demo could not run.
 */

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <linux/sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <lota/lota_gaming.h>

static int evil_path_beside_self(char *buf, size_t len)
{
	static const char name[] = "evil.so";
	ssize_t n = readlink("/proc/self/exe", buf, len);
	char *slash;

	if (n < 0)
		return -1;
	if ((size_t)n >= len) {
		errno = ENAMETOOLONG;
		return -1;
	}
	buf[n] = '\0';
	slash = strrchr(buf, '/');
	if (!slash || (size_t)(slash + 1 - buf) + sizeof(name) > len) {
		errno = ENAMETOOLONG;
		return -1;
	}
	memcpy(slash + 1, name, sizeof(name));
	return 0;
}

/* 0, or the errno of an executable mapping of @path while unprotected */
static int exec_map_error(const char *path)
{
	long page = sysconf(_SC_PAGESIZE);
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	void *p;
	int err = 0;

	if (fd < 0)
		return errno;
	p = mmap(NULL, (size_t)page, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
	if (p == MAP_FAILED)
		err = errno;
	else
		munmap(p, (size_t)page);
	close(fd);
	return err;
}

/*
 * A clone the kernel gives up on after security_task_alloc(): PID 1 is taken.
 * Without CAP_CHECKPOINT_RESTORE it fails at the same place with EPERM.
 */
static int failing_clone(void)
{
	pid_t taken = 1;
	struct clone_args args = {
		.exit_signal = SIGCHLD,
		.set_tid = (uintptr_t)&taken,
		.set_tid_size = 1,
	};
	long pid = syscall(SYS_clone3, &args, sizeof(args));

	if (pid == 0)
		_exit(0);
	return pid < 0 && (errno == EEXIST || errno == EPERM) ? 0 : -1;
}

static void *exec_image(void *arg)
{
	execl("/proc/self/exe", "block_victim", "--image", (char *)NULL);
	_exit(127);
	return arg;
}

/* A child whose side thread execs this program again; its PID, or -1 */
static pid_t thread_exec_child(void)
{
	pthread_t t;
	pid_t pid = fork();

	if (pid != 0)
		return pid;
	if (pthread_create(&t, NULL, exec_image, NULL) != 0)
		_exit(127);
	for (;;)
		pause();
}

int main(int argc, char *argv[])
{
	int sleep_mode = 0;
	int traceme_mode = 0;
	int clone_mode = 0;
	int exec_mode = 0;
	pid_t child = -1;
	char evil_path[PATH_MAX];
	struct lota_client *client;
	int ret;
	void *handle;
	const char *err;

	/* the image --thread-exec leaves behind, until its parent ends it */
	if (argc == 2 && !strcmp(argv[1], "--image")) {
		printf("[victim] image pid=%d\n", (int)getpid());
		fflush(stdout);
		for (;;)
			pause();
	}

	if (argc == 2 && !strcmp(argv[1], "--sleep"))
		sleep_mode = 1;
	else if (argc == 2 && !strcmp(argv[1], "--failed-clone"))
		sleep_mode = clone_mode = 1;
	else if (argc == 2 && !strcmp(argv[1], "--thread-exec"))
		sleep_mode = exec_mode = 1;
	else if (argc == 2 && !strcmp(argv[1], "--traceme"))
		traceme_mode = 1;
	else if (argc != 1) {
		fprintf(stderr,
			"usage: %s [--sleep | --failed-clone | --thread-exec | "
			"--traceme]\n",
			argv[0]);
		return 2;
	}
	if (evil_path_beside_self(evil_path, sizeof(evil_path)) < 0) {
		fprintf(stderr, "[victim] cannot locate evil.so: %s\n",
			strerror(errno));
		return 2;
	}

	if (sleep_mode || traceme_mode)
		printf("[victim] pid=%d mode=%s\n", (int)getpid(),
		       sleep_mode ? "sleep" : "traceme");
	else
		printf("[victim] pid=%d evil=%s\n", (int)getpid(), evil_path);

	if (!sleep_mode && !traceme_mode) {
		int map_err = exec_map_error(evil_path);

		if (map_err) {
			fprintf(stderr,
				"[victim] %s cannot be mapped executable "
				"even unprotected: %s\n",
				evil_path, strerror(map_err));
			return 2;
		}
	}

	client = lota_connect();
	if (!client) {
		fprintf(stderr,
			"[victim] lota_connect failed (is the agent up?)\n");
		return 2;
	}

	ret = lota_protect_self(client);
	if (ret != LOTA_OK) {
		fprintf(stderr, "[victim] lota_protect_self: %s\n",
			lota_strerror(ret));
		lota_disconnect(client);
		return 2;
	}
	printf("[victim] registered self into protected_pids\n");
	fflush(stdout);

	if (clone_mode) {
		if (failing_clone() < 0) {
			fprintf(stderr, "[victim] the clone did not fail as "
					"asked\n");
			lota_disconnect(client);
			return 2;
		}
		printf("[victim] clone failed\n");
		fflush(stdout);
	}

	if (exec_mode) {
		child = thread_exec_child();
		if (child < 0) {
			fprintf(stderr, "[victim] fork: %s\n", strerror(errno));
			lota_disconnect(client);
			return 2;
		}
	}

	/*
	 * --sleep holds a protected process for the ptrace and signal stages
	 * of tests/integration/test_bpf_gates.sh until stdin closes.
	 */
	if (sleep_mode) {
		char c;
		ssize_t n;

		do {
			n = read(STDIN_FILENO, &c, 1);
		} while (n > 0 || (n < 0 && errno == EINTR));
		if (child > 0)
			kill(child, SIGKILL);
		lota_disconnect(client);
		return 0;
	}

	if (traceme_mode) {
		int err_traceme;

		errno = 0;
		ret = (int)ptrace(PTRACE_TRACEME, 0, NULL, NULL);
		err_traceme = errno;
		lota_disconnect(client);
		if (ret == 0) {
			fprintf(stderr, "[victim] FAIL: PTRACE_TRACEME "
					"succeeded\n");
			return 1;
		}
		if (err_traceme != EPERM) {
			fprintf(stderr, "[victim] PTRACE_TRACEME: %s\n",
				strerror(err_traceme));
			return 2;
		}
		printf("[victim] PTRACE_TRACEME blocked\n");
		return 0;
	}

	/* enforce, strict_mmap: exec segment refused, no constructor runs */
	handle = dlopen(evil_path, RTLD_NOW);
	if (!handle) {
		err = dlerror();
		lota_disconnect(client);
		if (err && strstr(err, "failed to map segment")) {
			printf("[victim] dlopen blocked: %s\n", err);
			return 0;
		}
		fprintf(stderr, "[victim] dlopen failed: %s\n",
			err ? err : "(no dlerror)");
		return 2;
	}

	fprintf(stderr,
		"[victim] FAIL: dlopen succeeded, evil.so constructor ran\n");
	dlclose(handle);
	lota_disconnect(client);
	return 1;
}
