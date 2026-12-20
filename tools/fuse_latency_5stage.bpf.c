// SPDX-License-Identifier: GPL-2.0
/*
 * P13: Linux 6.x / 7.3+ CO-RE eBPF 5-Stage FUSE Kernel Latency & Stage Tracer
 * (replaces external bpftrace dependency; loaded by NativeEbpfFuseCollector
 *  via dynamic libbpf CO-RE or paired with the built-in bpf(2) bytecode loader).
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

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *val,
                                   __u64 flags) = (void *)2;
static long (*bpf_map_delete_elem)(void *map, const void *key) = (void *)3;
static __u64 (*bpf_ktime_get_ns)(void) = (void *)5;
static __u64 (*bpf_get_current_pid_tgid)(void) = (void *)14;

struct bpf_map_def_btf {
  __u32 type;
  __u32 key_size;
  __u32 value_size;
  __u32 max_entries;
  __u32 map_flags;
};

struct stage_ts_entry {
  __u64 t_start_ns;
  __u64 t_issue_ns;
  __u64 t_finish_ns;
};

struct {
  __u32 (*type)[BPF_MAP_TYPE_HASH];
  __u32 (*max_entries)[16384];
  __u64 *key;
  struct stage_ts_entry *value;
} fuse_stage_ts SEC(".maps");

/*
 * Index layout (matches NativeEbpfFuseCollector::kStat*):
 *   0: simple_req_enter
 *   1: simple_req_exit
 *   2: total_latency_ns_sum
 *   3: max_latency_ns
 *   4: dispatch_count (fuse_dev_do_read / fuse_uring_queue_fuse_req)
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

static __always_inline void bump_stat(__u32 idx, __u64 delta) {
  __u64 *v = bpf_map_lookup_elem(&fuse_stage_stats, &idx);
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

SEC("kprobe/fuse_simple_request")
int kp_fuse_simple_request(void *ctx) {
  (void)ctx;
  __u64 tid = bpf_get_current_pid_tgid();
  struct stage_ts_entry e = {
      .t_start_ns = bpf_ktime_get_ns(),
      .t_issue_ns = 0,
      .t_finish_ns = 0,
  };
  bpf_map_update_elem(&fuse_stage_ts, &tid, &e, BPF_ANY);
  bump_stat(0, 1);
  return 0;
}

SEC("kretprobe/fuse_simple_request")
int krp_fuse_simple_request(void *ctx) {
  (void)ctx;
  __u64 tid = bpf_get_current_pid_tgid();
  struct stage_ts_entry *e = bpf_map_lookup_elem(&fuse_stage_ts, &tid);
  if (!e) return 0;
  __u64 now = bpf_ktime_get_ns();
  __u64 start = e->t_start_ns;
  bpf_map_delete_elem(&fuse_stage_ts, &tid);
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

SEC("kprobe/fuse_dev_do_read")
int kp_fuse_dev_do_read(void *ctx) {
  (void)ctx;
  bump_stat(4, 1);
  return 0;
}

SEC("kprobe/fuse_uring_queue_fuse_req")
int kp_fuse_uring_queue_fuse_req(void *ctx) {
  (void)ctx;
  bump_stat(4, 1);
  return 0;
}

SEC("kprobe/fuse_request_end")
int kp_fuse_request_end(void *ctx) {
  (void)ctx;
  bump_stat(5, 1);
  return 0;
}

SEC("kprobe/fuse_dev_do_write")
int kp_fuse_dev_do_write(void *ctx) {
  (void)ctx;
  bump_stat(6, 1);
  return 0;
}

char LICENSE[] SEC("license") = "GPL";
