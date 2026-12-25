// SPDX-License-Identifier: GPL-2.0
/*
 * P13 + P77 (G71-P1-35): Linux 6.x / 7.3+ CO-RE eBPF 5-Stage FUSE Kernel
 * Latency & Stage Tracer keyed by `struct fuse_req *` pointer across all 5
 * stages (start -> init -> issue -> finish -> end).
 *
 * Compile (optional CO-RE object for libbpf mode):
 *   clang -O2 -g -target bpf -D__TARGET_ARCH_arm64 \
 *     -c tools/fuse_latency_5stage.bpf.c -o fuse_latency_5stage.bpf.o
 */

#include <linux/bpf.h>
#include <linux/types.h>

#ifndef SEC
#define SEC(NAME) __attribute__((section(NAME), used))
#endif

/* Portable kernel pt_regs argument / return-value accessors (x86_64 & arm64)
 * without requiring external vmlinux.h. */
#if defined(__TARGET_ARCH_arm64) || defined(__aarch64__)
struct ossfs_pt_regs {
  __u64 regs[31];
  __u64 sp;
  __u64 pc;
  __u64 pstate;
};
#define OSSFS_PT_REGS_PARM1(x) (((const struct ossfs_pt_regs *)(x))->regs[0])
#define OSSFS_PT_REGS_PARM2(x) (((const struct ossfs_pt_regs *)(x))->regs[1])
#define OSSFS_PT_REGS_RC(x)    (((const struct ossfs_pt_regs *)(x))->regs[0])
#else
struct ossfs_pt_regs {
  __u64 r15, r14, r13, r12, bp, bx;
  __u64 r11, r10, r9, r8, ax, cx, dx, si, di;
  __u64 orig_ax, ip, cs, flags, sp, ss;
};
#define OSSFS_PT_REGS_PARM1(x) (((const struct ossfs_pt_regs *)(x))->di)
#define OSSFS_PT_REGS_PARM2(x) (((const struct ossfs_pt_regs *)(x))->si)
#define OSSFS_PT_REGS_RC(x)    (((const struct ossfs_pt_regs *)(x))->ax)
#endif

#define OSSFS_IS_VALID_KADDR(ptr) ((ptr) != 0ULL && (ptr) < (0xfffffffffffff000ULL))

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *val,
                                   __u64 flags) = (void *)2;
static long (*bpf_map_delete_elem)(void *map, const void *key) = (void *)3;
static __u64 (*bpf_ktime_get_ns)(void) = (void *)5;
static __u64 (*bpf_get_current_pid_tgid)(void) = (void *)14;

struct stage_ts_entry {
  __u64 t_start_ns;
  __u64 t_init_ns;
  __u64 t_issue_ns;
  __u64 t_finish_ns;
};

/* Primary 5-stage timestamp table keyed by `struct fuse_req *` pointer. */
struct {
  __u32 (*type)[BPF_MAP_TYPE_HASH];
  __u32 (*max_entries)[16384];
  __u64 *key;
  struct stage_ts_entry *value;
} fuse_stage_ts SEC(".maps");

/* Per-TID transient bridges:
 *  - fuse_alloc_ts : kprobe/fuse_get_req -> kretprobe/fuse_get_req
 *  - fuse_reply_ts : kprobe/fuse_dev_do_write -> kprobe/fuse_request_end
 *  - fuse_simple_ts: kprobe/fuse_simple_request -> kretprobe/fuse_simple_request
 */
struct {
  __u32 (*type)[BPF_MAP_TYPE_HASH];
  __u32 (*max_entries)[8192];
  __u64 *key;
  __u64 *value;
} fuse_alloc_ts SEC(".maps");

struct {
  __u32 (*type)[BPF_MAP_TYPE_HASH];
  __u32 (*max_entries)[8192];
  __u64 *key;
  __u64 *value;
} fuse_reply_ts SEC(".maps");

struct {
  __u32 (*type)[BPF_MAP_TYPE_HASH];
  __u32 (*max_entries)[8192];
  __u64 *key;
  __u64 *value;
} fuse_simple_ts SEC(".maps");

/*
 * Index layout (matches NativeEbpfFuseCollector::kStat*):
 *   0: simple_req_enter
 *   1: simple_req_exit
 *   2: total_latency_ns_sum
 *   3: max_latency_ns
 *   4: dispatch_count (fuse_dev_do_read / fuse_uring_queue_fuse_req / __fuse_request_send)
 *   5: request_end_count (fuse_request_end)
 *   6: reply_count (fuse_dev_do_write)
 *   8..31: 24 log2(us) latency histogram buckets
 */
struct {
  __u32 (*type)[BPF_MAP_TYPE_ARRAY];
  __u32 (*max_entries)[32];
  __u32 *key;
  __u64 *value;
} fuse_stage_stats SEC(".maps");

/*
 * Per-stage nanosecond accumulation counters:
 *   0: start_to_init_ns_sum
 *   1: init_to_issue_ns_sum
 *   2: issue_to_finish_ns_sum
 *   3: finish_to_end_ns_sum
 *   4: completed_5stage_samples
 */
struct {
  __u32 (*type)[BPF_MAP_TYPE_ARRAY];
  __u32 (*max_entries)[8];
  __u32 *key;
  __u64 *value;
} fuse_stage_breakdown SEC(".maps");

static __always_inline void bump_stat(__u32 idx, __u64 delta) {
  __u64 *v = bpf_map_lookup_elem(&fuse_stage_stats, &idx);
  if (v) __sync_fetch_and_add(v, delta);
}

static __always_inline void bump_stage(__u32 idx, __u64 delta) {
  __u64 *v = bpf_map_lookup_elem(&fuse_stage_breakdown, &idx);
  if (v) __sync_fetch_and_add(v, delta);
}

static __always_inline __u32 log2_bucket_us(__u64 us) {
  __u32 b = 0;
  if (us >= 4096) { b += 12; us >>= 12; }
  if (us >= 64)   { b += 6;  us >>= 6;  }
  if (us >= 8)    { b += 3;  us >>= 3;  }
  if (us >= 2)    { b += 1;  us >>= 1;  }
  if (us >= 2)    { b += 1; }
  return b > 23 ? 23 : b;
}

static __always_inline void record_issue_for_req(__u64 req_ptr) {
  if (!OSSFS_IS_VALID_KADDR(req_ptr)) return;
  __u64 now = bpf_ktime_get_ns();
  struct stage_ts_entry *e = bpf_map_lookup_elem(&fuse_stage_ts, &req_ptr);
  if (e) {
    e->t_issue_ns = now;
  } else {
    struct stage_ts_entry fresh = {
        .t_start_ns = now,
        .t_init_ns = now,
        .t_issue_ns = now,
        .t_finish_ns = 0,
    };
    bpf_map_update_elem(&fuse_stage_ts, &req_ptr, &fresh, BPF_ANY);
  }
}

SEC("kprobe/fuse_get_req")
int kp_fuse_get_req(void *ctx) {
  (void)ctx;
  __u64 tid = bpf_get_current_pid_tgid();
  __u64 now = bpf_ktime_get_ns();
  bpf_map_update_elem(&fuse_alloc_ts, &tid, &now, BPF_ANY);
  return 0;
}

SEC("kretprobe/fuse_get_req")
int krp_fuse_get_req(void *ctx) {
  __u64 tid = bpf_get_current_pid_tgid();
  __u64 req_ptr = OSSFS_PT_REGS_RC(ctx);
  __u64 now = bpf_ktime_get_ns();
  __u64 *start_p = bpf_map_lookup_elem(&fuse_alloc_ts, &tid);
  __u64 start_ns = start_p ? *start_p : now;
  if (start_p) {
    bpf_map_delete_elem(&fuse_alloc_ts, &tid);
  }
  if (!OSSFS_IS_VALID_KADDR(req_ptr)) return 0;
  struct stage_ts_entry e = {
      .t_start_ns = start_ns,
      .t_init_ns = now,
      .t_issue_ns = 0,
      .t_finish_ns = 0,
  };
  bpf_map_update_elem(&fuse_stage_ts, &req_ptr, &e, BPF_ANY);
  return 0;
}

SEC("kprobe/fuse_simple_request")
int kp_fuse_simple_request(void *ctx) {
  (void)ctx;
  __u64 tid = bpf_get_current_pid_tgid();
  __u64 now = bpf_ktime_get_ns();
  bpf_map_update_elem(&fuse_simple_ts, &tid, &now, BPF_ANY);
  bump_stat(0, 1);
  return 0;
}

SEC("kretprobe/fuse_simple_request")
int krp_fuse_simple_request(void *ctx) {
  (void)ctx;
  __u64 tid = bpf_get_current_pid_tgid();
  __u64 *start_p = bpf_map_lookup_elem(&fuse_simple_ts, &tid);
  if (!start_p) return 0;
  __u64 start = *start_p;
  bpf_map_delete_elem(&fuse_simple_ts, &tid);
  __u64 now = bpf_ktime_get_ns();
  if (now <= start) return 0;
  __u64 delta_ns = now - start;
  bump_stat(1, 1);
  bump_stat(2, delta_ns);
  __u32 max_k = 3;
  __u64 *cur_max = bpf_map_lookup_elem(&fuse_stage_stats, &max_k);
  if (cur_max && delta_ns > *cur_max) {
    *cur_max = delta_ns;
  }
  __u32 b = log2_bucket_us(delta_ns >> 10);
  bump_stat(8 + b, 1);
  return 0;
}

SEC("kprobe/__fuse_request_send")
int kp_fuse_request_send(void *ctx) {
  __u64 req_ptr = OSSFS_PT_REGS_PARM1(ctx);
  record_issue_for_req(req_ptr);
  bump_stat(4, 1);
  return 0;
}

SEC("kprobe/fuse_dev_do_read")
int kp_fuse_dev_do_read(void *ctx) {
  (void)ctx;
  bump_stat(4, 1);
  return 0;
}

SEC("kprobe/fuse_uring_queue_fuse_req")
int kp_fuse_uring_queue_fuse_req(void *ctx) {
  __u64 req_ptr = OSSFS_PT_REGS_PARM2(ctx);
  record_issue_for_req(req_ptr);
  bump_stat(4, 1);
  return 0;
}

SEC("kprobe/fuse_uring_queue_bq_req")
int kp_fuse_uring_queue_bq_req(void *ctx) {
  __u64 req_ptr = OSSFS_PT_REGS_PARM1(ctx);
  record_issue_for_req(req_ptr);
  bump_stat(4, 1);
  return 0;
}

SEC("kprobe/fuse_dev_do_write")
int kp_fuse_dev_do_write(void *ctx) {
  (void)ctx;
  __u64 tid = bpf_get_current_pid_tgid();
  __u64 now = bpf_ktime_get_ns();
  bpf_map_update_elem(&fuse_reply_ts, &tid, &now, BPF_ANY);
  bump_stat(6, 1);
  return 0;
}

SEC("kprobe/fuse_request_end")
int kp_fuse_request_end(void *ctx) {
  __u64 req_ptr = OSSFS_PT_REGS_PARM1(ctx);
  __u64 now = bpf_ktime_get_ns();
  __u64 tid = bpf_get_current_pid_tgid();
  bump_stat(5, 1);

  __u64 finish_ns = now;
  __u64 *reply_p = bpf_map_lookup_elem(&fuse_reply_ts, &tid);
  if (reply_p) {
    finish_ns = *reply_p;
    bpf_map_delete_elem(&fuse_reply_ts, &tid);
  }

  if (!OSSFS_IS_VALID_KADDR(req_ptr)) return 0;
  struct stage_ts_entry *e = bpf_map_lookup_elem(&fuse_stage_ts, &req_ptr);
  if (!e) return 0;

  e->t_finish_ns = finish_ns;
  __u64 t_start = e->t_start_ns;
  __u64 t_init = e->t_init_ns ? e->t_init_ns : t_start;
  __u64 t_issue = e->t_issue_ns ? e->t_issue_ns : t_init;
  __u64 t_finish = e->t_finish_ns ? e->t_finish_ns : now;
  bpf_map_delete_elem(&fuse_stage_ts, &req_ptr);

  if (t_init >= t_start)   bump_stage(0, t_init - t_start);
  if (t_issue >= t_init)   bump_stage(1, t_issue - t_init);
  if (t_finish >= t_issue) bump_stage(2, t_finish - t_issue);
  if (now >= t_finish)     bump_stage(3, now - t_finish);
  bump_stage(4, 1);
  return 0;
}

char LICENSE[] SEC("license") = "GPL";
