/* SPDX-License-Identifier: MIT */
/* Copyright (C) 2026 Szymon Wilczek */
/*
 * A libbpf call that returns NULL need not set errno, and `return -errno` then
 * reads as success. The calls are wrapped to fail with errno clear; a refusal
 * must still be negative.
 *
 * The map calls are wrapped over a table in memory, so the walks over the
 * per-process maps are checked without a kernel too.
 */

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "../src/agent/bpf_loader.h"
#include "../src/agent/policy_sign.h"

#include "test.h"

/* --wrap targets need external linkage */
int __wrap_policy_verify_buffer(const uint8_t *data, size_t data_len,
				const char *pubkey_pem_path,
				const uint8_t *sig);
struct bpf_object *
__wrap_bpf_object__open_mem(const void *obj_buf, size_t obj_buf_sz,
			    const struct bpf_object_open_opts *opts);
struct bpf_program *
__wrap_bpf_object__next_program(const struct bpf_object *obj,
				struct bpf_program *prog);
enum bpf_prog_type __wrap_bpf_program__type(const struct bpf_program *prog);
const char *__wrap_bpf_program__name(const struct bpf_program *prog);
struct bpf_link *__wrap_bpf_program__attach(const struct bpf_program *prog);
int __wrap_bpf_link_detach(int link_fd);
struct ring_buffer *
__wrap_ring_buffer__new(int map_fd, ring_buffer_sample_fn sample_cb, void *ctx,
			const struct ring_buffer_opts *opts);
int __wrap_bpf_map_get_next_key(int fd, const void *key, void *next_key);
int __wrap_bpf_map_lookup_elem(int fd, const void *key, void *value);
int __wrap_bpf_map_lookup_elem_flags(int fd, const void *key, void *value,
				     __u64 flags);
int __wrap_bpf_map_delete_elem(int fd, const void *key);
int __wrap_bpf_map_update_elem(int fd, const void *key, const void *value,
			       __u64 flags);

int __wrap_policy_verify_buffer(const uint8_t *data, size_t data_len,
				const char *pubkey_pem_path, const uint8_t *sig)
{
	(void)data;
	(void)data_len;
	(void)pubkey_pem_path;
	(void)sig;
	return 0;
}

struct bpf_object *
__wrap_bpf_object__open_mem(const void *obj_buf, size_t obj_buf_sz,
			    const struct bpf_object_open_opts *opts)
{
	(void)obj_buf;
	(void)obj_buf_sz;
	(void)opts;
	errno = 0;
	return NULL;
}

/* one program in the object, then the end of the walk */
static int g_fake_prog;

struct bpf_program *
__wrap_bpf_object__next_program(const struct bpf_object *obj,
				struct bpf_program *prog)
{
	(void)obj;
	if (prog)
		return NULL;
	return (struct bpf_program *)&g_fake_prog;
}

enum bpf_prog_type __wrap_bpf_program__type(const struct bpf_program *prog)
{
	(void)prog;
	return BPF_PROG_TYPE_LSM;
}

const char *__wrap_bpf_program__name(const struct bpf_program *prog)
{
	(void)prog;
	return "lota_bprm_check_security";
}

struct bpf_link *__wrap_bpf_program__attach(const struct bpf_program *prog)
{
	(void)prog;
	errno = 0;
	return NULL;
}

/* shared with a child that crashes */
static volatile int *g_detach_calls;

int __wrap_bpf_link_detach(int link_fd)
{
	(void)link_fd;
	(*g_detach_calls)++;
	errno = EBADF;
	return -EBADF;
}

struct ring_buffer *__wrap_ring_buffer__new(int map_fd,
					    ring_buffer_sample_fn sample_cb,
					    void *ctx,
					    const struct ring_buffer_opts *opts)
{
	(void)map_fd;
	(void)sample_cb;
	(void)ctx;
	(void)opts;
	errno = 0;
	return NULL;
}

/* one hash map in memory, under whichever fd the context names */
#define FAKE_MAP_FD 7
#define FAKE_MAP_SLOTS 300

/* a task storage map: the key is a pidfd the loader opens for itself */
#define FAKE_TASK_FD 8
static int g_task_marked;

/* exe_hash_slots answers with g_pin_answer; mapped_exec counts */
#define FAKE_SLOT_FD 9
#define FAKE_PIN_FD 10
static struct lota_exe_hash_slot g_pin_answer;
static int g_pin_updates;

/* lota_refusal, as the gate lays its value out; one pidfd holds an entry */
#define FAKE_REFUSAL_FD 11
static struct {
	uint32_t lock;
	uint32_t pad;
	uint64_t at_ns;
	char object[256];
} g_refusal;
static int g_refusal_pidfd = -1;
static __u64 g_refusal_flags;

/* instance_stops with room for one record, or for none */
#define FAKE_STOPS_FD 12
struct fake_root {
	uint64_t start_ticks;
	uint32_t tgid;
	uint32_t pad;
};
struct fake_stops {
	uint32_t lock;
	uint32_t stopped_threads;
	uint64_t since_ns;
	uint64_t total_ns;
	uint64_t made_ns;
	uint32_t inherited;
	uint32_t root_tgid;
};
static struct fake_root g_stops_root;
static struct fake_stops g_stops;
static int g_stops_held;
static int g_stops_full;

static struct {
	size_t ksz;
	size_t vsz;
	size_t n;
	uint8_t keys[FAKE_MAP_SLOTS][64];
	uint8_t vals[FAKE_MAP_SLOTS][256];
	int gone[FAKE_MAP_SLOTS];
	int deletes;
} g_map;

static int fake_map_find(const void *key)
{
	for (size_t i = 0; i < g_map.n; i++) {
		if (!g_map.gone[i] &&
		    memcmp(g_map.keys[i], key, g_map.ksz) == 0)
			return (int)i;
	}
	return -1;
}

int __wrap_bpf_map_get_next_key(int fd, const void *key, void *next_key)
{
	size_t i = 0;

	if (fd != FAKE_MAP_FD)
		return -EBADF;
	if (key) {
		int at = fake_map_find(key);

		if (at < 0)
			return -ENOENT;
		i = (size_t)at + 1;
	}
	for (; i < g_map.n; i++) {
		if (!g_map.gone[i]) {
			memcpy(next_key, g_map.keys[i], g_map.ksz);
			return 0;
		}
	}
	return -ENOENT;
}

int __wrap_bpf_map_lookup_elem(int fd, const void *key, void *value)
{
	int at = fd == FAKE_MAP_FD ? fake_map_find(key) : -1;

	if (fd == FAKE_SLOT_FD) {
		memcpy(value, &g_pin_answer, sizeof(g_pin_answer));
		return 0;
	}
	if (fd == FAKE_TASK_FD) {
		if (g_task_marked)
			return 0;
		errno = ENOENT;
		return -ENOENT;
	}
	if (at < 0) {
		errno = ENOENT;
		return -ENOENT;
	}
	memcpy(value, g_map.vals[at], g_map.vsz);
	return 0;
}

int __wrap_bpf_map_lookup_elem_flags(int fd, const void *key, void *value,
				     __u64 flags)
{
	g_refusal_flags = flags;
	if (fd == FAKE_STOPS_FD && g_stops_held &&
	    memcmp(key, &g_stops_root, sizeof(g_stops_root)) == 0) {
		memcpy(value, &g_stops, sizeof(g_stops));
		return 0;
	}
	if (fd == FAKE_MAP_FD)
		return __wrap_bpf_map_lookup_elem(fd, key, value);
	if (fd != FAKE_REFUSAL_FD || *(const int *)key != g_refusal_pidfd) {
		errno = ENOENT;
		return -ENOENT;
	}
	memcpy(value, &g_refusal, sizeof(g_refusal));
	return 0;
}

int __wrap_bpf_map_delete_elem(int fd, const void *key)
{
	int at = fd == FAKE_MAP_FD ? fake_map_find(key) : -1;

	if (fd == FAKE_TASK_FD) {
		g_task_marked = 0;
		return 0;
	}
	if (fd == FAKE_STOPS_FD && g_stops_held &&
	    memcmp(key, &g_stops_root, sizeof(g_stops_root)) == 0) {
		g_stops_held = 0;
		return 0;
	}
	if (at < 0)
		return -ENOENT;
	g_map.gone[at] = 1;
	g_map.deletes++;
	return 0;
}

int __wrap_bpf_map_update_elem(int fd, const void *key, const void *value,
			       __u64 flags)
{
	if (fd == FAKE_STOPS_FD) {
		if (flags == BPF_NOEXIST && (g_stops_held || g_stops_full)) {
			errno = g_stops_held ? EEXIST : E2BIG;
			return -errno;
		}
		memcpy(&g_stops_root, key, sizeof(g_stops_root));
		memcpy(&g_stops, value, sizeof(g_stops));
		g_stops_held = 1;
		return 0;
	}
	if (fd == FAKE_MAP_FD && g_map.n < FAKE_MAP_SLOTS) {
		int at = fake_map_find(key);

		if (at >= 0)
			g_map.gone[at] = 1;
		memcpy(g_map.keys[g_map.n], key, g_map.ksz);
		memcpy(g_map.vals[g_map.n], value, g_map.vsz);
		g_map.n++;
		return 0;
	}
	if (fd == FAKE_SLOT_FD)
		return 0;
	if (fd == FAKE_PIN_FD) {
		g_pin_updates++;
		return 0;
	}
	errno = EBADF;
	return -EBADF;
}

static void fake_map_reset(size_t ksz, size_t vsz)
{
	memset(&g_map, 0, sizeof(g_map));
	g_map.ksz = ksz;
	g_map.vsz = vsz;
}

static void fake_map_put(const void *key, const void *val)
{
	memcpy(g_map.keys[g_map.n], key, g_map.ksz);
	memcpy(g_map.vals[g_map.n], val, g_map.vsz);
	g_map.n++;
}

/* odd PIDs run, and only at start time 100 */
static int fake_alive(uint32_t tgid, uint64_t start_ticks)
{
	return (tgid & 1) && start_ticks == 100;
}

static void test_exec_history_walk(void)
{
	struct lota_exec_history_key key;
	struct lota_exec_history_val val;
	struct lota_exec_history_key *keys = NULL;
	struct lota_exec_history_val *vals = NULL;
	struct bpf_loader_ctx ctx;
	size_t n = 99;
	int ret;

	memset(&ctx, 0, sizeof(ctx));
	ctx.exec_history_fd = -1;
	ret = bpf_loader_exec_history(&ctx, fake_alive, &keys, &vals, &n);
	TEST("an object without the exec history reports it missing");
	if (!(ret == -ENOENT && n == 0 && !keys && !vals))
		FAIL("expected: ret == -ENOENT && n == 0 && !keys && !vals");

	fake_map_reset(sizeof(key), sizeof(val));
	for (uint32_t tgid = 1; tgid <= 4; tgid++) {
		memset(&key, 0, sizeof(key));
		memset(&val, 'x', sizeof(val));
		key.tgid = tgid;
		key.start_ticks = tgid == 3 ? 200 : 100;
		key.ino = 10 + tgid;
		val.size = tgid;
		fake_map_put(&key, &val);
	}

	ctx.exec_history_fd = FAKE_MAP_FD;
	ret = bpf_loader_exec_history(&ctx, fake_alive, &keys, &vals, &n);
	TEST("the exec history keeps only the processes still running");
	if (!(ret == 0 && n == 1))
		FAIL("expected: ret == 0 && n == 1");
	TEST("a kept entry keeps its key and value together");
	if (!(n == 1 && keys[0].tgid == 1 && keys[0].ino == 11 &&
	      vals[0].size == 1))
		FAIL("expected: n == 1 && keys[0].tgid == 1 && keys[0].ino == "
		     "11 && vals[0].size == 1");
	TEST("a kept name is terminated");
	if (!(n == 1 && vals[0].name[sizeof(vals[0].name) - 1] == '\0'))
		FAIL("expected: n == 1 && vals[0].name[sizeof(vals[0].name) - "
		     "1] == '\\0'");
	TEST("an exited process and a reused PID lose their entries");
	if (!(g_map.deletes == 3 && g_map.gone[1] && g_map.gone[2] &&
	      g_map.gone[3]))
		FAIL("expected: g_map.deletes == 3 && g_map.gone[1] && "
		     "g_map.gone[2] && g_map.gone[3]");
	free(keys);
	free(vals);
}

static void test_exec_history_past_first_buffer(void)
{
	struct lota_exec_history_key key;
	struct lota_exec_history_val val;
	struct lota_exec_history_key *keys = NULL;
	struct lota_exec_history_val *vals = NULL;
	struct bpf_loader_ctx ctx;
	bool together = true;
	size_t n = 0;
	int ret;

	fake_map_reset(sizeof(key), sizeof(val));
	for (uint32_t i = 0; i < FAKE_MAP_SLOTS; i++) {
		memset(&key, 0, sizeof(key));
		memset(&val, 0, sizeof(val));
		key.tgid = 1;
		key.start_ticks = 100;
		key.ino = i;
		val.size = i;
		fake_map_put(&key, &val);
	}

	memset(&ctx, 0, sizeof(ctx));
	ctx.exec_history_fd = FAKE_MAP_FD;
	ret = bpf_loader_exec_history(&ctx, fake_alive, &keys, &vals, &n);
	TEST("a history longer than the first buffer is read whole");
	if (!(ret == 0 && n == FAKE_MAP_SLOTS))
		FAIL("expected: ret == 0 && n == FAKE_MAP_SLOTS");
	for (size_t i = 0; i < n; i++)
		together = together && keys[i].ino == i && vals[i].size == i;
	TEST("growing keeps keys and values together");
	if (!together)
		FAIL("expected: together");
	free(keys);
	free(vals);
}

static uint64_t own_start_ticks(void)
{
	unsigned long long ticks = 0;
	char buf[1024];
	char *p;
	FILE *f;

	f = fopen("/proc/self/stat", "r");
	if (!f)
		return 0;
	p = fgets(buf, sizeof(buf), f);
	fclose(f);
	p = p ? strrchr(buf, ')') : NULL;
	if (!p || sscanf(p + 1,
			 " %*c %*d %*d %*d %*d %*d %*u %*u %*u %*u %*u "
			 "%*u %*u %*d %*d %*d %*d %*d %*d %llu",
			 &ticks) != 1)
		return 0;
	return ticks;
}

static void test_born_protected(void)
{
	struct bpf_loader_ctx ctx;
	uint32_t pid = (uint32_t)getpid();
	uint64_t ticks = own_start_ticks();
	uint64_t val = 0;

	memset(&ctx, 0, sizeof(ctx));
	ctx.loaded = true;
	ctx.born_protected_fd = FAKE_TASK_FD;
	ctx.instance_stops_fd = -1;
	ctx.protected_pids_fd = FAKE_MAP_FD;

	g_task_marked = 0;
	TEST("a process without the mark did not start under protection");
	if (bpf_loader_born_protected(&ctx, pid, ticks) != 0)
		FAIL("expected: bpf_loader_born_protected(&ctx, pid, ticks) "
		     "== 0");

	g_task_marked = 1;
	TEST("the mark is read for the process it was asked about");
	if (bpf_loader_born_protected(&ctx, pid, ticks) != 1)
		FAIL("expected: bpf_loader_born_protected(&ctx, pid, ticks) "
		     "== 1");
	TEST("a successor on the same PID does not lend its mark");
	if (bpf_loader_born_protected(&ctx, pid, ticks + 1) != 0)
		FAIL("expected: bpf_loader_born_protected(&ctx, pid, ticks + "
		     "1) == 0");
	TEST("an unread start time claims nothing");
	if (bpf_loader_born_protected(&ctx, pid, 0) != 0)
		FAIL("expected: bpf_loader_born_protected(&ctx, pid, 0) == 0");

	ctx.born_protected_fd = -1;
	TEST("without the map nothing is claimed");
	if (bpf_loader_born_protected(&ctx, pid, ticks) != 0)
		FAIL("expected: bpf_loader_born_protected(&ctx, pid, ticks) "
		     "== 0");
	ctx.born_protected_fd = FAKE_TASK_FD;

	fake_map_reset(sizeof(pid), sizeof(val));
	fake_map_put(&pid, &val);
	TEST("withdrawing protection takes the mark with it");
	if (!(bpf_loader_unprotect_pid(&ctx, pid) == 0 && g_task_marked == 0 &&
	      bpf_loader_born_protected(&ctx, pid, ticks) == 0))
		FAIL("expected: bpf_loader_unprotect_pid(&ctx, pid) == 0 && "
		     "g_task_marked == 0 && bpf_loader_born_protected(&ctx, "
		     "pid, ticks) == 0");
}

/* the agent and the LSM agree on which process an entry names */
static void test_pid_protected(void)
{
	struct bpf_loader_ctx ctx;
	uint32_t pid = (uint32_t)getpid();
	uint64_t ticks = own_start_ticks();
	uint64_t earlier = ticks - 1;

	memset(&ctx, 0, sizeof(ctx));
	ctx.loaded = true;
	ctx.protected_pids_fd = FAKE_MAP_FD;

	fake_map_reset(sizeof(pid), sizeof(ticks));
	TEST("a PID without an entry is not protected");
	if (bpf_loader_pid_protected(&ctx, pid) != 0)
		FAIL("expected: bpf_loader_pid_protected(&ctx, pid) == 0");

	fake_map_put(&pid, &earlier);
	TEST("an entry of an earlier process does not protect a successor");
	if (bpf_loader_pid_protected(&ctx, pid) != 0)
		FAIL("expected: bpf_loader_pid_protected(&ctx, pid) == 0");

	fake_map_reset(sizeof(pid), sizeof(ticks));
	fake_map_put(&pid, &ticks);
	TEST("an entry under the process's start time protects it");
	if (bpf_loader_pid_protected(&ctx, pid) != 1)
		FAIL("expected: bpf_loader_pid_protected(&ctx, pid) == 1");
}

/* the stopped time is read under the name an exec from any thread keeps */
static void test_stopped_ms(void)
{
	struct fake_root root = { own_start_ticks() - 1, (uint32_t)getpid(),
				  0 };
	struct fake_stops stops = { .total_ns = 1100000000ULL };
	struct bpf_loader_ctx ctx;
	uint64_t ms = 1;

	memset(&ctx, 0, sizeof(ctx));
	ctx.loaded = true;
	ctx.instance_fd = FAKE_TASK_FD;
	ctx.instance_stops_fd = FAKE_MAP_FD;
	g_task_marked = 0;

	fake_map_reset(sizeof(root), sizeof(stops));
	fake_map_put(&root, &stops);
	TEST("the stopped time of an earlier process is not a successor's");
	if (bpf_loader_instance_stopped_ms(&ctx, root.tgid, &ms) != 0 ||
	    ms != 0)
		FAIL("expected: 0 ms, got %llu", (unsigned long long)ms);

	fake_map_reset(sizeof(root), sizeof(stops));
	root.start_ticks++;
	fake_map_put(&root, &stops);
	g_refusal_flags = 0;
	TEST("a root's stopped time is read under its PID and start time");
	if (bpf_loader_instance_stopped_ms(&ctx, root.tgid, &ms) != 0 ||
	    ms != 1100 || g_refusal_flags != BPF_F_LOCK)
		FAIL("expected: 1100 ms under the lock, got %llu",
		     (unsigned long long)ms);
}

/* a refused process leaves nothing in instance_stops, whatever it did there */
static void test_stops_record(void)
{
	uint32_t pid = (uint32_t)getpid();
	uint64_t earlier = own_start_ticks() - 1;
	struct bpf_loader_ctx ctx;

	memset(&ctx, 0, sizeof(ctx));
	ctx.loaded = true;
	ctx.born_protected_fd = -1;
	ctx.instance_fd = FAKE_TASK_FD;
	ctx.instance_stops_fd = FAKE_STOPS_FD;
	ctx.protected_pids_fd = FAKE_MAP_FD;

	fake_map_reset(sizeof(pid), sizeof(earlier));
	g_stops_held = 0;
	g_stops_full = 1;
	TEST("no room to count the stopped time refuses the protection");
	if (bpf_loader_protect_pid(&ctx, pid) != -E2BIG ||
	    bpf_loader_pid_protected(&ctx, pid) != 0)
		FAIL("expected: -E2BIG and no entry");

	g_stops_full = 0;
	TEST("protecting a process makes its stopped-time record");
	if (bpf_loader_protect_pid(&ctx, pid) != 1 || !g_stops_held ||
	    g_stops.made_ns == 0 || g_stops.root_tgid != pid ||
	    bpf_loader_pid_protected(&ctx, pid) != 1)
		FAIL("expected: 1, a named record and an entry");

	g_stops.stopped_threads = 1;
	TEST("refusing it takes the record of a thread standing stopped");
	if (bpf_loader_refuse_pid(&ctx, pid) != 0 || g_stops_held ||
	    bpf_loader_pid_protected(&ctx, pid) != 0)
		FAIL("expected: 0, no record and no entry");

	(void)bpf_loader_protect_pid(&ctx, pid);
	g_stops.inherited = 1;
	g_stops.stopped_threads = 1;
	TEST("a record another process was born under outlives a refusal");
	if (bpf_loader_refuse_pid(&ctx, pid) != 0 || !g_stops_held ||
	    g_stops.stopped_threads != 1)
		FAIL("expected: 0 and the record as it was");

	g_stops.inherited = 0;
	g_stops.total_ns = 5;
	TEST("a record from before is found, not made");
	if (bpf_loader_protect_pid(&ctx, pid) != 0 || g_stops.total_ns != 5)
		FAIL("expected: 0 and the total kept");

	TEST("withdrawing leaves the count to the thread that stands");
	if (bpf_loader_unprotect_pid(&ctx, pid) != 0 || !g_stops_held ||
	    g_stops.stopped_threads != 1 || g_stops.total_ns != 5)
		FAIL("expected: 0 and the record as it was");

	fake_map_put(&pid, &earlier);
	g_stops_root = (struct fake_root){ earlier, pid, 0 };
	TEST("withdrawing from a process that has gone takes its record");
	if (bpf_loader_unprotect_pid(&ctx, pid) != 0 || g_stops_held)
		FAIL("expected: 0 and no record");
}

static void test_refusal(void)
{
	struct bpf_loader_ctx ctx;
	char object[256];
	char small[8];
	uint64_t at_ns = 0;

	memset(&ctx, 0, sizeof(ctx));
	ctx.loaded = true;
	ctx.refusal_fd = -1;
	memcpy(object, "untouched", 10);
	TEST("without the map no refusal is named");
	if (!(bpf_loader_get_refusal(&ctx, 3, &at_ns, object, sizeof(object)) ==
		      -ENOENT &&
	      at_ns == 0 && strcmp(object, "untouched") == 0))
		FAIL("expected: bpf_loader_get_refusal(&ctx, 3, &at_ns, "
		     "object, sizeof(object)) == -ENOENT && at_ns == 0 && "
		     "strcmp(object, \"untouched\") == 0");

	ctx.refusal_fd = FAKE_REFUSAL_FD;
	g_refusal_pidfd = 5;
	g_refusal.at_ns = 1234;
	memset(g_refusal.object, 'a', sizeof(g_refusal.object));
	TEST("another process's pidfd gets none of the refusal");
	if (!(bpf_loader_get_refusal(&ctx, 4, &at_ns, object, sizeof(object)) ==
		      -ENOENT &&
	      at_ns == 0 && strcmp(object, "untouched") == 0))
		FAIL("expected: bpf_loader_get_refusal(&ctx, 4, &at_ns, "
		     "object, sizeof(object)) == -ENOENT && at_ns == 0 && "
		     "strcmp(object, \"untouched\") == 0");

	TEST("the refusal is read whole under the lock and terminated");
	if (!(bpf_loader_get_refusal(&ctx, 5, &at_ns, object, sizeof(object)) ==
		      0 &&
	      at_ns == 1234 && strlen(object) == 255 &&
	      g_refusal_flags == BPF_F_LOCK))
		FAIL("expected: bpf_loader_get_refusal(&ctx, 5, &at_ns, "
		     "object, sizeof(object)) == 0 && at_ns == 1234 && "
		     "strlen(object) == 255 && g_refusal_flags == BPF_F_LOCK");

	TEST("a short buffer takes the start of the object");
	if (!(bpf_loader_get_refusal(&ctx, 5, &at_ns, small, sizeof(small)) ==
		      0 &&
	      strcmp(small, "aaaaaaa") == 0))
		FAIL("expected: bpf_loader_get_refusal(&ctx, 5, &at_ns, "
		     "small, sizeof(small)) == 0 && strcmp(small, "
		     "\"aaaaaaa\") == 0");
}

static int pin_once(struct bpf_loader_ctx *ctx, const char *path,
		    const struct stat *st, uint32_t guard, uint32_t seen,
		    uint32_t writers)
{
	int guarded = -1;

	memset(&g_pin_answer, 0, sizeof(g_pin_answer));
	g_pin_answer.state = LOTA_EXE_HASH_ANSWERED;
	g_pin_answer.guard = guard;
	g_pin_answer.dev = 64;
	g_pin_answer.ino = 1000;
	g_pin_answer.seen = seen;
	g_pin_answer.writers = writers;

	if (bpf_loader_pin_mapped_object(ctx, path, (uint64_t)st->st_dev,
					 (uint64_t)st->st_ino, &guarded) != 0)
		return -1;
	return guarded;
}

static void test_pin_answer(void)
{
	char path[] = "/tmp/lota_test_pin_XXXXXX";
	struct bpf_loader_ctx ctx;
	struct stat st;
	int fd;

	fd = mkstemp(path);
	if (fd < 0 || fstat(fd, &st) < 0) {
		TEST("a file to pin exists");
		if (!0)
			FAIL("expected: 0");
		return;
	}
	close(fd);

	memset(&ctx, 0, sizeof(ctx));
	ctx.loaded = true;
	ctx.exe_hash_slots_fd = FAKE_SLOT_FD;
	ctx.mapped_exec_fd = FAKE_PIN_FD;
	g_pin_updates = 0;

	TEST("an unwritten mapped file is pinned and guarded");
	if (!(pin_once(&ctx, path, &st, 0, LOTA_EXE_MAP_SEEN_OK, 0) == 1 &&
	      g_pin_updates == 1 && ctx.pin_count == 1))
		FAIL("expected: pin_once(&ctx, path, &st, 0, "
		     "LOTA_EXE_MAP_SEEN_OK, 0) == 1 && g_pin_updates == 1 && "
		     "ctx.pin_count == 1");
	TEST("a file open for write is not pinned");
	if (!(pin_once(&ctx, path, &st, 0, LOTA_EXE_MAP_SEEN_OK, 1) == 0 &&
	      g_pin_updates == 1))
		FAIL("expected: pin_once(&ctx, path, &st, 0, "
		     "LOTA_EXE_MAP_SEEN_OK, 1) == 0 && g_pin_updates == 1");

	TEST("a pin an earlier round set guards an unwritten file");
	if (pin_once(&ctx, path, &st, 1, LOTA_EXE_MAP_SEEN_OK, 0) != 1)
		FAIL("expected: pin_once(&ctx, path, &st, 1, "
		     "LOTA_EXE_MAP_SEEN_OK, 0) == 1");
	TEST("a pin does not guard a file an earlier descriptor writes");
	if (pin_once(&ctx, path, &st, 1, LOTA_EXE_MAP_SEEN_OK, 1) != 0)
		FAIL("expected: pin_once(&ctx, path, &st, 1, "
		     "LOTA_EXE_MAP_SEEN_OK, 1) == 0");
	TEST("a pin does not guard a file written since it was mapped");
	if (pin_once(&ctx, path, &st, 1, LOTA_EXE_MAP_SEEN_CHANGED, 0) != 0)
		FAIL("expected: pin_once(&ctx, path, &st, 1, "
		     "LOTA_EXE_MAP_SEEN_CHANGED, 0) == 0");
	TEST("an unguarded earlier pin stays recorded for this round");
	if (!(g_pin_updates == 1 && ctx.pin_count == 1 &&
	      ctx.pins[0].round == ctx.pin_round))
		FAIL("expected: g_pin_updates == 1 && ctx.pin_count == 1 && "
		     "ctx.pins[0].round == ctx.pin_round");

	free(ctx.pins);
	unlink(path);
}

static void test_instance_actors_walk(void)
{
	struct lota_instance_actor_key key;
	struct lota_instance_actor_val val;
	struct lota_instance_actor_key *keys = NULL;
	struct lota_instance_actor_val *vals = NULL;
	struct bpf_loader_ctx ctx;
	size_t n = 99;
	int ret;

	memset(&ctx, 0, sizeof(ctx));
	ctx.instance_actors_fd = -1;
	ret = bpf_loader_instance_actors(&ctx, fake_alive, &keys, &vals, &n);
	TEST("an object without the actor record reports it missing");
	if (!(ret == -ENOENT && n == 0 && !keys && !vals))
		FAIL("expected: ret == -ENOENT && n == 0 && !keys && !vals");

	/* the root decides whether an actor stays, not the actor */
	fake_map_reset(sizeof(key), sizeof(val));
	for (uint32_t root = 1; root <= 4; root++) {
		memset(&key, 0, sizeof(key));
		memset(&val, 'x', sizeof(val));
		key.root_tgid = root;
		key.root_start_ticks = root == 3 ? 200 : 100;
		key.actor_tgid = 2;
		key.actor_start_ticks = 7;
		key.kind = 1;
		val.count = root;
		fake_map_put(&key, &val);
	}

	ctx.instance_actors_fd = FAKE_MAP_FD;
	ret = bpf_loader_instance_actors(&ctx, fake_alive, &keys, &vals, &n);
	TEST("the actor record keeps only instances still running");
	if (!(ret == 0 && n == 1))
		FAIL("expected: ret == 0 && n == 1");
	TEST("a kept actor keeps its key and value together");
	if (!(n == 1 && keys[0].root_tgid == 1 && keys[0].actor_tgid == 2 &&
	      vals[0].count == 1))
		FAIL("expected: n == 1 && keys[0].root_tgid == 1 && "
		     "keys[0].actor_tgid == 2 && vals[0].count == 1");
	TEST("kept actor names are terminated");
	if (!(n == 1 && vals[0].comm[sizeof(vals[0].comm) - 1] == '\0' &&
	      vals[0].owner_comm[sizeof(vals[0].owner_comm) - 1] == '\0'))
		FAIL("expected: n == 1 && vals[0].comm[sizeof(vals[0].comm) - "
		     "1] == '\\0' && vals[0].owner_comm[sizeof(vals[0].owner_comm) "
		     "- 1] == '\\0'");
	TEST("an exited root and a reused root PID lose their actors");
	if (!(g_map.deletes == 3 && g_map.gone[1] && g_map.gone[2] &&
	      g_map.gone[3]))
		FAIL("expected: g_map.deletes == 3 && g_map.gone[1] && "
		     "g_map.gone[2] && g_map.gone[3]");
	free(keys);
	free(vals);
}

static void write_file(const char *path, const void *data, size_t len)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	FILE *f;

	if (fd < 0) {
		FAIL("open %s: %s", path, strerror(errno));
		exit(1);
	}
	f = fdopen(fd, "wb");
	if (!f) {
		close(fd);
		FAIL("fdopen %s: %s", path, strerror(errno));
		exit(1);
	}
	if (len && fwrite(data, 1, len, f) != len) {
		FAIL("fwrite %s", path);
		fclose(f);
		exit(1);
	}
	fclose(f);
}

static int sample_handler(void *ctx, void *data, size_t len)
{
	(void)ctx;
	(void)data;
	(void)len;
	return 0;
}

/* the agent asks lota_bpf to end what it protects, on its way out */
static void test_end_protected(void)
{
	static const int crashes[] = { SIGSEGV, SIGABRT, SIGQUIT };
	const struct rlimit no_core = { 0, 0 };
	struct bpf_loader_ctx ctx;
	int status;
	pid_t pid;

	g_detach_calls = mmap(NULL, sizeof(*g_detach_calls),
			      PROT_READ | PROT_WRITE,
			      MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	TEST("a counter shared with a child");
	if (g_detach_calls == MAP_FAILED) {
		FAIL("mmap: %s", strerror(errno));
		return;
	}

	memset(&ctx, 0, sizeof(ctx));
	bpf_loader_cleanup(&ctx);
	TEST("a cleanup with nothing attached ends nothing");
	if (*g_detach_calls != 0)
		FAIL("%d calls", *g_detach_calls);

	memset(&ctx, 0, sizeof(ctx));
	ctx.attached = true;
	bpf_loader_cleanup(&ctx);
	TEST("a cleanup of attached programs ends the protected processes");
	if (*g_detach_calls != 1)
		FAIL("%d calls", *g_detach_calls);

	for (size_t i = 0; i < sizeof(crashes) / sizeof(crashes[0]); i++) {
		*g_detach_calls = 0;
		pid = fork();
		if (pid == 0) {
			(void)setrlimit(RLIMIT_CORE, &no_core);
			if (bpf_loader_end_protected_on_crash() < 0)
				_exit(1);
			raise(crashes[i]);
			_exit(0);
		}
		status = 0;
		TEST("a crash ends them and stays a crash");
		if (pid < 0 || waitpid(pid, &status, 0) != pid)
			FAIL("child: %s", strerror(errno));
		else if (!WIFSIGNALED(status) || WTERMSIG(status) != crashes[i])
			FAIL("signal %d, status %x", crashes[i],
			     (unsigned int)status);
		else if (*g_detach_calls != 1)
			FAIL("%d calls", *g_detach_calls);
	}
}

int main(void)
{
	test_begin("bpf loader open fails closed");
	const char *obj_path = "/tmp/lota_test_open_fails_closed.o";
	const char *sig_path = "/tmp/lota_test_open_fails_closed.o.sig";
	const char *pubkey_path = "dummy-pubkey.pem";
	static const char obj_bytes[] = "VERIFIED-BPF-OBJECT-BYTES";
	uint8_t sig[POLICY_SIG_SIZE] = { 0 };
	struct bpf_loader_ctx ctx;
	int ret;

	write_file(obj_path, obj_bytes, sizeof(obj_bytes) - 1);
	write_file(sig_path, sig, sizeof(sig));

	memset(&ctx, 0, sizeof(ctx));
	errno = 0;
	ret = bpf_loader_load(&ctx, obj_path, pubkey_path);
	TEST("an object the library refused to open is a failure");
	if (ret >= 0)
		FAIL("expected: ret < 0");
	TEST("a refused open leaves the context reporting nothing loaded");
	if (ctx.loaded)
		FAIL("expected: !ctx.loaded");
	TEST("a refused open leaves no object behind");
	if (ctx.obj != NULL)
		FAIL("expected: ctx.obj == NULL");

	/* context as a successful load leaves it; the attach is refused */
	memset(&ctx, 0, sizeof(ctx));
	ctx.obj = (struct bpf_object *)&g_fake_prog;
	ctx.loaded = true;
	errno = 0;
	ret = bpf_loader_attach(&ctx);
	TEST("a program the library refused to attach is a failure");
	if (ret >= 0)
		FAIL("expected: ret < 0");
	TEST("a refused attach leaves the context reporting nothing attached");
	if (ctx.attached)
		FAIL("expected: !ctx.attached");

	memset(&ctx, 0, sizeof(ctx));
	ctx.loaded = true;
	ctx.ringbuf_fd = 3;
	errno = 0;
	ret = bpf_loader_setup_ringbuf(&ctx, sample_handler, NULL);
	TEST("a ring buffer the library refused to make is a failure");
	if (ret >= 0)
		FAIL("expected: ret < 0");

	unlink(obj_path);
	unlink(sig_path);

	test_exec_history_walk();
	test_exec_history_past_first_buffer();
	test_instance_actors_walk();
	test_born_protected();
	test_pid_protected();
	test_stopped_ms();
	test_stops_record();
	test_refusal();
	test_pin_answer();
	test_end_protected();

	return test_end();
}
