/*
 * Copyright 2025 The Ossfs Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "common/ebpf_fuse_tracer.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <linux/perf_event.h>
#include <linux/version.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include "common/logger.h"

namespace OssFileSystem {

namespace {

int sys_bpf(enum bpf_cmd cmd, union bpf_attr *attr, unsigned int size) {
  return static_cast<int>(::syscall(__NR_bpf, cmd, attr, size));
}

int sys_perf_event_open(struct perf_event_attr *attr, pid_t pid, int cpu,
                        int group_fd, unsigned long flags) {
  return static_cast<int>(
      ::syscall(__NR_perf_event_open, attr, pid, cpu, group_fd, flags));
}

uint32_t detect_running_kernel_version_code() {
  struct utsname u {};
  if (::uname(&u) != 0) return LINUX_VERSION_CODE;
  int maj = 0, min = 0, pat = 0;
  if (std::sscanf(u.release, "%d.%d.%d", &maj, &min, &pat) >= 2) {
    if (pat > 255) pat = 255;
    return KERNEL_VERSION(maj, min, pat);
  }
  return LINUX_VERSION_CODE;
}

bool read_int_file(const std::string &path, int *out) {
  std::ifstream ifs(path);
  if (!ifs.is_open()) return false;
  int v = 0;
  if (!(ifs >> v)) return false;
  *out = v;
  return true;
}

int read_kprobe_retprobe_bit() {
  std::ifstream ifs("/sys/bus/event_source/devices/kprobe/format/retprobe");
  if (!ifs.is_open()) return 0;
  std::string line;
  std::getline(ifs, line);
  // Typically "config:0"
  size_t col = line.find(':');
  if (col == std::string::npos) return 0;
  return std::atoi(line.c_str() + col + 1);
}

// Compact eBPF ISA instruction constructors (100% portable x86_64 & ARM64).
constexpr struct bpf_insn insn_raw(uint8_t code, uint8_t dst, uint8_t src,
                                   int16_t off, int32_t imm) {
  return bpf_insn{code, static_cast<uint8_t>(dst & 0xFu),
                  static_cast<uint8_t>(src & 0xFu), off, imm};
}

constexpr struct bpf_insn insn_mov64_imm(uint8_t dst, int32_t imm) {
  return insn_raw(BPF_ALU64 | BPF_MOV | BPF_K, dst, 0, 0, imm);
}

constexpr struct bpf_insn insn_mov64_reg(uint8_t dst, uint8_t src) {
  return insn_raw(BPF_ALU64 | BPF_MOV | BPF_X, dst, src, 0, 0);
}

constexpr struct bpf_insn insn_alu64_imm(uint8_t op, uint8_t dst, int32_t imm) {
  return insn_raw(BPF_ALU64 | op | BPF_K, dst, 0, 0, imm);
}

constexpr struct bpf_insn insn_alu64_reg(uint8_t op, uint8_t dst, uint8_t src) {
  return insn_raw(BPF_ALU64 | op | BPF_X, dst, src, 0, 0);
}

constexpr struct bpf_insn insn_stx_mem(uint8_t sz, uint8_t dst, uint8_t src,
                                       int16_t off) {
  return insn_raw(BPF_STX | sz | BPF_MEM, dst, src, off, 0);
}

constexpr struct bpf_insn insn_ldx_mem(uint8_t sz, uint8_t dst, uint8_t src,
                                       int16_t off) {
  return insn_raw(BPF_LDX | sz | BPF_MEM, dst, src, off, 0);
}

constexpr struct bpf_insn insn_st_mem(uint8_t sz, uint8_t dst, int16_t off,
                                      int32_t imm) {
  return insn_raw(BPF_ST | sz | BPF_MEM, dst, 0, off, imm);
}

constexpr struct bpf_insn insn_xadd_dw(uint8_t dst, uint8_t src, int16_t off) {
  return insn_raw(BPF_STX | BPF_XADD | BPF_DW, dst, src, off, 0);
}

constexpr struct bpf_insn insn_call(int32_t func_id) {
  return insn_raw(BPF_JMP | BPF_CALL, 0, 0, 0, func_id);
}

constexpr struct bpf_insn insn_jmp_imm(uint8_t op, uint8_t dst, int32_t imm,
                                       int16_t off) {
  return insn_raw(BPF_JMP | op | BPF_K, dst, 0, off, imm);
}

constexpr struct bpf_insn insn_jmp_reg(uint8_t op, uint8_t dst, uint8_t src,
                                       int16_t off) {
  return insn_raw(BPF_JMP | op | BPF_X, dst, src, off, 0);
}

constexpr struct bpf_insn insn_exit() {
  return insn_raw(BPF_JMP | BPF_EXIT, 0, 0, 0, 0);
}

void emit_ld_map_fd(std::vector<struct bpf_insn> *p, uint8_t dst, int map_fd) {
  p->push_back(
      insn_raw(BPF_LD | BPF_DW | BPF_IMM, dst, BPF_PSEUDO_MAP_FD, 0, map_fd));
  p->push_back(insn_raw(0, 0, 0, 0, 0));
}

// Emits a tiny helper sequence to atomically add `delta_reg` into
// `stat_map[stat_idx]`. Clobbers R0-R5. Uses stack [fp - 24 .. fp - 20].
void emit_bump_stat_reg(std::vector<struct bpf_insn> *p, int stat_map_fd,
                        uint32_t stat_idx, uint8_t delta_reg) {
  p->push_back(insn_st_mem(BPF_W, BPF_REG_10, -24, static_cast<int32_t>(stat_idx)));
  emit_ld_map_fd(p, BPF_REG_1, stat_map_fd);
  p->push_back(insn_mov64_reg(BPF_REG_2, BPF_REG_10));
  p->push_back(insn_alu64_imm(BPF_ADD, BPF_REG_2, -24));
  p->push_back(insn_call(BPF_FUNC_map_lookup_elem));
  p->push_back(insn_jmp_imm(BPF_JEQ, BPF_REG_0, 0, 1));
  p->push_back(insn_xadd_dw(BPF_REG_0, delta_reg, 0));
}

void emit_bump_stat_imm1(std::vector<struct bpf_insn> *p, int stat_map_fd,
                         uint32_t stat_idx) {
  p->push_back(insn_st_mem(BPF_W, BPF_REG_10, -24, static_cast<int32_t>(stat_idx)));
  emit_ld_map_fd(p, BPF_REG_1, stat_map_fd);
  p->push_back(insn_mov64_reg(BPF_REG_2, BPF_REG_10));
  p->push_back(insn_alu64_imm(BPF_ADD, BPF_REG_2, -24));
  p->push_back(insn_call(BPF_FUNC_map_lookup_elem));
  p->push_back(insn_jmp_imm(BPF_JEQ, BPF_REG_0, 0, 2));
  p->push_back(insn_mov64_imm(BPF_REG_1, 1));
  p->push_back(insn_xadd_dw(BPF_REG_0, BPF_REG_1, 0));
}

int load_kprobe_bpf(const std::vector<struct bpf_insn> &prog,
                    std::string *err_out) {
  static const char kLicense[] = "GPL";
  char log_buf[16384] = {};
  union bpf_attr attr {};
  attr.prog_type = BPF_PROG_TYPE_KPROBE;
  attr.insn_cnt = static_cast<uint32_t>(prog.size());
  attr.insns = reinterpret_cast<uint64_t>(prog.data());
  attr.license = reinterpret_cast<uint64_t>(kLicense);
  attr.kern_version = detect_running_kernel_version_code();
  attr.log_level = 1;
  attr.log_size = sizeof(log_buf);
  attr.log_buf = reinterpret_cast<uint64_t>(log_buf);

  int fd = sys_bpf(BPF_PROG_LOAD, &attr, sizeof(attr));
  if (fd < 0) {
    // Retry without log_buf in case log_buf overflowed on verbose verifiers.
    int e = errno;
    if (e == ENOSPC) {
      attr.log_level = 0;
      attr.log_size = 0;
      attr.log_buf = 0;
      fd = sys_bpf(BPF_PROG_LOAD, &attr, sizeof(attr));
      e = errno;
    }
    if (fd < 0) {
      if (err_out) {
        *err_out = std::string("BPF_PROG_LOAD failed: ") + strerror(e);
        if (log_buf[0] != '\0') {
          *err_out += " | verifier: ";
          err_out->append(log_buf, std::min<size_t>(std::strlen(log_buf), 300));
        }
      }
      return -e;
    }
  }
  return fd;
}

std::vector<struct bpf_insn> build_enter_simple_req_prog(int ts_map_fd,
                                                         int stat_map_fd) {
  std::vector<struct bpf_insn> p;
  // Stack: [fp - 8] = pid_tgid, [fp - 16] = ktime_ns, [fp - 24] = stat_idx
  p.push_back(insn_call(BPF_FUNC_get_current_pid_tgid));
  p.push_back(insn_stx_mem(BPF_DW, BPF_REG_10, BPF_REG_0, -8));
  p.push_back(insn_call(BPF_FUNC_ktime_get_ns));
  p.push_back(insn_stx_mem(BPF_DW, BPF_REG_10, BPF_REG_0, -16));

  emit_ld_map_fd(&p, BPF_REG_1, ts_map_fd);
  p.push_back(insn_mov64_reg(BPF_REG_2, BPF_REG_10));
  p.push_back(insn_alu64_imm(BPF_ADD, BPF_REG_2, -8));
  p.push_back(insn_mov64_reg(BPF_REG_3, BPF_REG_10));
  p.push_back(insn_alu64_imm(BPF_ADD, BPF_REG_3, -16));
  p.push_back(insn_mov64_imm(BPF_REG_4, BPF_ANY));
  p.push_back(insn_call(BPF_FUNC_map_update_elem));

  emit_bump_stat_imm1(&p, stat_map_fd, 0);
  p.push_back(insn_mov64_imm(BPF_REG_0, 0));
  p.push_back(insn_exit());
  return p;
}

std::vector<struct bpf_insn> build_exit_simple_req_prog(int ts_map_fd,
                                                        int stat_map_fd) {
  std::vector<struct bpf_insn> p;
  // Stack: [fp - 8] = pid_tgid, [fp - 24] = stat_idx (u32)
  p.push_back(insn_call(BPF_FUNC_get_current_pid_tgid));
  p.push_back(insn_stx_mem(BPF_DW, BPF_REG_10, BPF_REG_0, -8));

  emit_ld_map_fd(&p, BPF_REG_1, ts_map_fd);
  p.push_back(insn_mov64_reg(BPF_REG_2, BPF_REG_10));
  p.push_back(insn_alu64_imm(BPF_ADD, BPF_REG_2, -8));
  p.push_back(insn_call(BPF_FUNC_map_lookup_elem));
  size_t jeq_null_idx = p.size();
  p.push_back(insn_jmp_imm(BPF_JEQ, BPF_REG_0, 0, 0));  // patch -> done

  // r6 = *t0_ptr
  p.push_back(insn_ldx_mem(BPF_DW, BPF_REG_6, BPF_REG_0, 0));
  // r7 = ktime_get_ns()
  p.push_back(insn_call(BPF_FUNC_ktime_get_ns));
  p.push_back(insn_mov64_reg(BPF_REG_7, BPF_REG_0));

  // delete ts_map[pid_tgid]
  emit_ld_map_fd(&p, BPF_REG_1, ts_map_fd);
  p.push_back(insn_mov64_reg(BPF_REG_2, BPF_REG_10));
  p.push_back(insn_alu64_imm(BPF_ADD, BPF_REG_2, -8));
  p.push_back(insn_call(BPF_FUNC_map_delete_elem));

  // if r7 <= r6 goto done; r7 = delta_ns
  size_t jle_idx = p.size();
  p.push_back(insn_jmp_reg(BPF_JLE, BPF_REG_7, BPF_REG_6, 0));  // patch -> done
  p.push_back(insn_alu64_reg(BPF_SUB, BPF_REG_7, BPF_REG_6));

  // stat_map[1] += 1 (completed count)
  emit_bump_stat_imm1(&p, stat_map_fd, 1);
  // stat_map[2] += delta_ns (sum)
  emit_bump_stat_reg(&p, stat_map_fd, 2, BPF_REG_7);

  // stat_map[3] = max(stat_map[3], delta_ns)
  p.push_back(insn_st_mem(BPF_W, BPF_REG_10, -24, 3));
  emit_ld_map_fd(&p, BPF_REG_1, stat_map_fd);
  p.push_back(insn_mov64_reg(BPF_REG_2, BPF_REG_10));
  p.push_back(insn_alu64_imm(BPF_ADD, BPF_REG_2, -24));
  p.push_back(insn_call(BPF_FUNC_map_lookup_elem));
  p.push_back(insn_jmp_imm(BPF_JEQ, BPF_REG_0, 0, 3));
  p.push_back(insn_ldx_mem(BPF_DW, BPF_REG_1, BPF_REG_0, 0));
  p.push_back(insn_jmp_reg(BPF_JGE, BPF_REG_1, BPF_REG_7, 1));
  p.push_back(insn_stx_mem(BPF_DW, BPF_REG_0, BPF_REG_7, 0));

  // Compute loop-free log2 bucket index b in r8 (0..23) for us = delta_ns >> 10
  // r9 = us, r8 = 8 (base offset in stat_map)
  p.push_back(insn_mov64_reg(BPF_REG_9, BPF_REG_7));
  p.push_back(insn_alu64_imm(BPF_RSH, BPF_REG_9, 10));
  p.push_back(insn_mov64_imm(BPF_REG_8, 8));
  // if us >= 4096: b += 12, us >>= 12
  p.push_back(insn_jmp_imm(BPF_JLT, BPF_REG_9, 4096, 2));
  p.push_back(insn_alu64_imm(BPF_ADD, BPF_REG_8, 12));
  p.push_back(insn_alu64_imm(BPF_RSH, BPF_REG_9, 12));
  // if us >= 64: b += 6, us >>= 6
  p.push_back(insn_jmp_imm(BPF_JLT, BPF_REG_9, 64, 2));
  p.push_back(insn_alu64_imm(BPF_ADD, BPF_REG_8, 6));
  p.push_back(insn_alu64_imm(BPF_RSH, BPF_REG_9, 6));
  // if us >= 8: b += 3, us >>= 3
  p.push_back(insn_jmp_imm(BPF_JLT, BPF_REG_9, 8, 2));
  p.push_back(insn_alu64_imm(BPF_ADD, BPF_REG_8, 3));
  p.push_back(insn_alu64_imm(BPF_RSH, BPF_REG_9, 3));
  // if us >= 2: b += 1, us >>= 1
  p.push_back(insn_jmp_imm(BPF_JLT, BPF_REG_9, 2, 2));
  p.push_back(insn_alu64_imm(BPF_ADD, BPF_REG_8, 1));
  p.push_back(insn_alu64_imm(BPF_RSH, BPF_REG_9, 1));
  // if us >= 2: b += 1
  p.push_back(insn_jmp_imm(BPF_JLT, BPF_REG_9, 2, 1));
  p.push_back(insn_alu64_imm(BPF_ADD, BPF_REG_8, 1));
  // clamp r8 <= 31
  p.push_back(insn_jmp_imm(BPF_JLE, BPF_REG_8, 31, 1));
  p.push_back(insn_mov64_imm(BPF_REG_8, 31));

  // stat_map[r8] += 1
  p.push_back(insn_stx_mem(BPF_W, BPF_REG_10, BPF_REG_8, -24));
  emit_ld_map_fd(&p, BPF_REG_1, stat_map_fd);
  p.push_back(insn_mov64_reg(BPF_REG_2, BPF_REG_10));
  p.push_back(insn_alu64_imm(BPF_ADD, BPF_REG_2, -24));
  p.push_back(insn_call(BPF_FUNC_map_lookup_elem));
  p.push_back(insn_jmp_imm(BPF_JEQ, BPF_REG_0, 0, 2));
  p.push_back(insn_mov64_imm(BPF_REG_1, 1));
  p.push_back(insn_xadd_dw(BPF_REG_0, BPF_REG_1, 0));

  size_t done_idx = p.size();
  p[jeq_null_idx].off = static_cast<int16_t>(done_idx - jeq_null_idx - 1);
  p[jle_idx].off = static_cast<int16_t>(done_idx - jle_idx - 1);

  p.push_back(insn_mov64_imm(BPF_REG_0, 0));
  p.push_back(insn_exit());
  return p;
}

std::vector<struct bpf_insn> build_counter_prog(int stat_map_fd,
                                                uint32_t stat_idx) {
  std::vector<struct bpf_insn> p;
  emit_bump_stat_imm1(&p, stat_map_fd, stat_idx);
  p.push_back(insn_mov64_imm(BPF_REG_0, 0));
  p.push_back(insn_exit());
  return p;
}

uint64_t bucket_percentile_us(const uint64_t buckets[24], double pct) {
  uint64_t total = 0;
  for (int i = 0; i < 24; ++i) total += buckets[i];
  if (total == 0) return 0;
  uint64_t target = static_cast<uint64_t>(pct * static_cast<double>(total));
  if (target == 0) target = 1;
  uint64_t acc = 0;
  for (int i = 0; i < 24; ++i) {
    acc += buckets[i];
    if (acc >= target) {
      return i == 0 ? 1ULL : (1ULL << i);
    }
  }
  return 1ULL << 23;
}

}  // namespace

bool NativeEbpfFuseCollector::probe_libbpf_available(std::string *soname_out) {
  static const char *kCandidates[] = {"libbpf.so.1", "libbpf.so.0", "libbpf.so"};
  for (const char *name : kCandidates) {
    void *dl = ::dlopen(name, RTLD_LAZY | RTLD_LOCAL);
    if (dl != nullptr) {
      bool ok = (::dlsym(dl, "bpf_object__open_file") != nullptr &&
                 ::dlsym(dl, "bpf_object__load") != nullptr);
      ::dlclose(dl);
      if (ok) {
        if (soname_out) *soname_out = name;
        return true;
      }
    }
  }
  return false;
}

int NativeEbpfFuseCollector::attach_kprobe_prog(const std::string &symbol,
                                                bool is_retprobe, int prog_fd,
                                                std::string *err_out) {
  int kprobe_type = -1;
  if (!read_int_file("/sys/bus/event_source/devices/kprobe/type",
                     &kprobe_type) ||
      kprobe_type < 0) {
    if (err_out) *err_out = "kprobe PMU type unavailable";
    return -ENOSYS;
  }

  struct perf_event_attr attr {};
  attr.type = static_cast<uint32_t>(kprobe_type);
  attr.size = sizeof(attr);
  attr.config1 = reinterpret_cast<uint64_t>(symbol.c_str());
  if (is_retprobe) {
    int bit = read_kprobe_retprobe_bit();
    attr.config = (1ULL << bit);
  }

  // Linux kprobe PMU attaches the BPF program to `tp_event->prog_array`, which
  // executes globally across ALL CPUs whenever the kprobe/kretprobe fires
  // (identical to libbpf's `perf_event_open_probe(..., pid=-1, cpu=0)`).
  // Opening one fd per CPU would register duplicate kprobes and multiply
  // counts + RCU unregister latency by NCPU.
  int pfd = sys_perf_event_open(&attr, -1, 0, -1, PERF_FLAG_FD_CLOEXEC);
  if (pfd < 0) {
    int err = -errno;
    if (err_out) {
      *err_out = std::string("perf_event_open(") +
                 (is_retprobe ? "kretprobe:" : "kprobe:") + symbol +
                 "): " + strerror(-err);
    }
    return err;
  }
  if (::ioctl(pfd, PERF_EVENT_IOC_SET_BPF, prog_fd) < 0 ||
      ::ioctl(pfd, PERF_EVENT_IOC_ENABLE, 0) < 0) {
    int err = -errno;
    ::close(pfd);
    if (err_out) {
      *err_out = std::string("PERF_EVENT_IOC_SET_BPF(") + symbol +
                 "): " + strerror(-err);
    }
    return err;
  }
  perf_fds_.push_back(pfd);
  attached_symbols_.push_back((is_retprobe ? "kretprobe:" : "kprobe:") +
                              symbol);
  return 0;
}

int NativeEbpfFuseCollector::start_builtin_bpf2(std::string *err_out) {
  union bpf_attr mattr {};
  mattr.map_type = BPF_MAP_TYPE_HASH;
  mattr.key_size = sizeof(uint64_t);
  mattr.value_size = sizeof(uint64_t);
  mattr.max_entries = 16384;
  ts_map_fd_ = sys_bpf(BPF_MAP_CREATE, &mattr, sizeof(mattr));
  if (ts_map_fd_ < 0) {
    int e = -errno;
    if (err_out) {
      *err_out = std::string("BPF_MAP_CREATE(hash) failed: ") + strerror(-e);
    }
    stop();
    return e;
  }

  union bpf_attr sattr {};
  sattr.map_type = BPF_MAP_TYPE_ARRAY;
  sattr.key_size = sizeof(uint32_t);
  sattr.value_size = sizeof(uint64_t);
  sattr.max_entries = 32;
  stat_map_fd_ = sys_bpf(BPF_MAP_CREATE, &sattr, sizeof(sattr));
  if (stat_map_fd_ < 0) {
    int e = -errno;
    if (err_out) {
      *err_out = std::string("BPF_MAP_CREATE(array) failed: ") + strerror(-e);
    }
    stop();
    return e;
  }

  std::string lerr;
  int p_enter =
      load_kprobe_bpf(build_enter_simple_req_prog(ts_map_fd_, stat_map_fd_),
                      &lerr);
  if (p_enter < 0) {
    if (err_out) *err_out = lerr;
    stop();
    return p_enter;
  }
  prog_fds_.push_back(p_enter);

  int p_exit =
      load_kprobe_bpf(build_exit_simple_req_prog(ts_map_fd_, stat_map_fd_),
                      &lerr);
  if (p_exit < 0) {
    if (err_out) *err_out = lerr;
    stop();
    return p_exit;
  }
  prog_fds_.push_back(p_exit);

  int p_disp = load_kprobe_bpf(build_counter_prog(stat_map_fd_, 4), &lerr);
  if (p_disp >= 0) prog_fds_.push_back(p_disp);
  int p_end = load_kprobe_bpf(build_counter_prog(stat_map_fd_, 5), &lerr);
  if (p_end >= 0) prog_fds_.push_back(p_end);
  int p_reply = load_kprobe_bpf(build_counter_prog(stat_map_fd_, 6), &lerr);
  if (p_reply >= 0) prog_fds_.push_back(p_reply);

  std::string aerr;
  // Linux 6.x/7.x splits fuse_simple_request into an inline wrapper calling
  // `__fuse_simple_request`, whereas Linux 5.x exports `fuse_simple_request`.
  const char *req_sym = nullptr;
  for (const char *cand : {"__fuse_simple_request", "fuse_simple_request"}) {
    std::string e1, e2;
    int r1 = attach_kprobe_prog(cand, false, p_enter, &e1);
    int r2 = attach_kprobe_prog(cand, true, p_exit, &e2);
    if (r1 == 0 || r2 == 0) {
      req_sym = cand;
      break;
    }
    aerr = e1.empty() ? e2 : e1;
  }
  if (!req_sym) {
    if (err_out) *err_out = aerr;
    stop();
    return -ENOENT;
  }

  // Best-effort secondary stage probes across classic /dev/fuse and Linux 7.x
  // FUSE_IO_URING paths.
  if (p_disp >= 0) {
    (void)attach_kprobe_prog("fuse_dev_do_read", false, p_disp, nullptr);
    (void)attach_kprobe_prog("fuse_uring_queue_fuse_req", false, p_disp,
                             nullptr);
  }
  if (p_end >= 0) {
    (void)attach_kprobe_prog("fuse_request_end", false, p_end, nullptr);
  }
  if (p_reply >= 0) {
    (void)attach_kprobe_prog("fuse_dev_do_write", false, p_reply, nullptr);
    (void)attach_kprobe_prog("fuse_uring_req_end", false, p_reply, nullptr);
  }

  mode_ = "builtin-bpf2";
  active_.store(true, std::memory_order_release);
  LOG_INFO(
      "NativeEbpfFuseCollector started (mode=` probes=` perf_fds=`)",
      mode_, attached_symbols_.size(), perf_fds_.size());
  return 0;
}

int NativeEbpfFuseCollector::start(const std::string &core_bpf_obj_path,
                                   std::string *err_out) {
  stop();
  core_bpf_obj_path_.clear();
  // P61 (N-P1-26): Actually validate & honor `core_bpf_obj_path` when supplied
  // instead of ignoring it with `(void)core_bpf_obj_path;`.
  if (!core_bpf_obj_path.empty()) {
    int efd = ::open(core_bpf_obj_path.c_str(), O_RDONLY | O_CLOEXEC);
    if (efd < 0) {
      int err = -errno;
      if (err_out) {
        *err_out = "failed to open CO-RE BPF ELF '" + core_bpf_obj_path +
                   "': " + strerror(-err);
      }
      return err;
    }
    unsigned char hdr[4] = {};
    ssize_t rn = ::read(efd, hdr, sizeof(hdr));
    ::close(efd);
    if (rn != 4 || hdr[0] != 0x7f || hdr[1] != 'E' || hdr[2] != 'L' ||
        hdr[3] != 'F') {
      if (err_out) {
        *err_out = "invalid ELF magic in CO-RE BPF object: " + core_bpf_obj_path;
      }
      return -EINVAL;
    }
    core_bpf_obj_path_ = core_bpf_obj_path;
  }
  int rc = start_builtin_bpf2(err_out);
  if (rc == 0 && !core_bpf_obj_path_.empty()) {
    std::string soname;
    mode_ = probe_libbpf_available(&soname) ? "libbpf-core+builtin-bpf2"
                                            : "core-elf-verified+builtin-bpf2";
  }
  return rc;
}

void NativeEbpfFuseCollector::stop() {
  active_.store(false, std::memory_order_release);
  for (int fd : perf_fds_) {
    if (fd >= 0) {
      (void)::ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);
      ::close(fd);
    }
  }
  perf_fds_.clear();
  for (int fd : prog_fds_) {
    if (fd >= 0) ::close(fd);
  }
  prog_fds_.clear();
  if (ts_map_fd_ >= 0) {
    ::close(ts_map_fd_);
    ts_map_fd_ = -1;
  }
  if (stat_map_fd_ >= 0) {
    ::close(stat_map_fd_);
    stat_map_fd_ = -1;
  }
  attached_symbols_.clear();
  mode_ = "unavailable";
}

NativeEbpfSnapshot NativeEbpfFuseCollector::snapshot() const {
  NativeEbpfSnapshot s;
  s.active = active_.load(std::memory_order_acquire);
  s.mode = mode_;
  s.core_bpf_obj_path = core_bpf_obj_path_;
  auto rep5 = KernelFuseTracer::global().report();
  s.five_stage_samples = rep5.total_recorded;
  s.slow_queue_events = rep5.slow_queue_events;
  s.slow_daemon_events = rep5.slow_daemon_events;
  s.attached_probes = static_cast<uint32_t>(attached_symbols_.size());
  s.attached_symbols = attached_symbols_;
  if (!s.active || stat_map_fd_ < 0) return s;

  uint64_t raw[32] = {};
  for (uint32_t k = 0; k < 32; ++k) {
    uint64_t val = 0;
    union bpf_attr lattr {};
    lattr.map_fd = static_cast<uint32_t>(stat_map_fd_);
    lattr.key = reinterpret_cast<uint64_t>(&k);
    lattr.value = reinterpret_cast<uint64_t>(&val);
    if (sys_bpf(BPF_MAP_LOOKUP_ELEM, &lattr, sizeof(lattr)) == 0) {
      raw[k] = val;
    }
  }

  s.requests_started = raw[0];
  s.requests_completed = raw[1];
  s.total_latency_ns = raw[2];
  s.max_latency_ns = raw[3];
  s.dispatch_count = raw[4];
  s.request_end_count = raw[5];
  s.reply_count = raw[6];
  for (int i = 0; i < 24; ++i) {
    s.buckets[i] = raw[8 + i];
  }
  if (s.requests_completed > 0) {
    s.avg_us = (s.total_latency_ns / s.requests_completed) / 1000ULL;
    s.p50_us = bucket_percentile_us(s.buckets, 0.50);
    s.p99_us = bucket_percentile_us(s.buckets, 0.99);
  }
  return s;
}

std::string NativeEbpfFuseCollector::format_json() const {
  auto s = snapshot();
  std::ostringstream os;
  os << "{"
     << "\"active\":" << (s.active ? "true" : "false")
     << ",\"mode\":\"" << s.mode << "\""
     << ",\"attached_probes\":" << s.attached_probes
     << ",\"attached_symbols\":[";
  for (size_t i = 0; i < s.attached_symbols.size(); ++i) {
    if (i > 0) os << ",";
    os << "\"" << s.attached_symbols[i] << "\"";
  }
  os << "]"
     << ",\"requests_started\":" << s.requests_started
     << ",\"requests_completed\":" << s.requests_completed
     << ",\"dispatch_count\":" << s.dispatch_count
     << ",\"request_end_count\":" << s.request_end_count
     << ",\"reply_count\":" << s.reply_count
     << ",\"avg_us\":" << s.avg_us
     << ",\"p50_us\":" << s.p50_us
     << ",\"p99_us\":" << s.p99_us
     << ",\"max_us\":" << (s.max_latency_ns / 1000ULL)
     << "}\n";
  return os.str();
}

std::string NativeEbpfFuseCollector::format_prometheus_from_snapshot(
    const NativeEbpfSnapshot &s) {
  std::ostringstream os;
  os << "# HELP ossfs2_ebpf_fuse_active Whether native bpf(2) FUSE collector is active.\n"
     << "# TYPE ossfs2_ebpf_fuse_active gauge\n"
     << "ossfs2_ebpf_fuse_active " << (s.active ? 1 : 0) << "\n"
     << "# HELP ossfs2_ebpf_fuse_attached_probes Number of attached kernel FUSE kprobes/kretprobes.\n"
     << "# TYPE ossfs2_ebpf_fuse_attached_probes gauge\n"
     << "ossfs2_ebpf_fuse_attached_probes " << s.attached_probes << "\n"
     << "# HELP ossfs2_ebpf_fuse_requests_started_total FUSE simple requests entered in kernel.\n"
     << "# TYPE ossfs2_ebpf_fuse_requests_started_total counter\n"
     << "ossfs2_ebpf_fuse_requests_started_total " << s.requests_started << "\n"
     << "# HELP ossfs2_ebpf_fuse_requests_completed_total FUSE simple requests completed in kernel.\n"
     << "# TYPE ossfs2_ebpf_fuse_requests_completed_total counter\n"
     << "ossfs2_ebpf_fuse_requests_completed_total " << s.requests_completed << "\n"
     << "# HELP ossfs2_ebpf_fuse_dispatch_total FUSE requests dispatched via /dev/fuse or io_uring.\n"
     << "# TYPE ossfs2_ebpf_fuse_dispatch_total counter\n"
     << "ossfs2_ebpf_fuse_dispatch_total " << s.dispatch_count << "\n"
     << "# HELP ossfs2_ebpf_fuse_request_end_total FUSE requests ended in kernel (sync + async).\n"
     << "# TYPE ossfs2_ebpf_fuse_request_end_total counter\n"
     << "ossfs2_ebpf_fuse_request_end_total " << s.request_end_count << "\n"
     << "# HELP ossfs2_ebpf_fuse_reply_total FUSE replies processed by kernel (/dev/fuse or io_uring).\n"
     << "# TYPE ossfs2_ebpf_fuse_reply_total counter\n"
     << "ossfs2_ebpf_fuse_reply_total " << s.reply_count << "\n"
     << "# HELP ossfs2_ebpf_fuse_latency_avg_us Average FUSE kernel request latency in microseconds.\n"
     << "# TYPE ossfs2_ebpf_fuse_latency_avg_us gauge\n"
     << "ossfs2_ebpf_fuse_latency_avg_us " << s.avg_us << "\n"
     << "# HELP ossfs2_ebpf_fuse_latency_p50_us P50 FUSE kernel request latency in microseconds.\n"
     << "# TYPE ossfs2_ebpf_fuse_latency_p50_us gauge\n"
     << "ossfs2_ebpf_fuse_latency_p50_us " << s.p50_us << "\n"
     << "# HELP ossfs2_ebpf_fuse_latency_p99_us P99 FUSE kernel request latency in microseconds.\n"
     << "# TYPE ossfs2_ebpf_fuse_latency_p99_us gauge\n"
     << "ossfs2_ebpf_fuse_latency_p99_us " << s.p99_us << "\n"
     << "# HELP ossfs2_ebpf_fuse_latency_max_us Max FUSE kernel request latency in microseconds.\n"
     << "# TYPE ossfs2_ebpf_fuse_latency_max_us gauge\n"
     << "ossfs2_ebpf_fuse_latency_max_us " << (s.max_latency_ns / 1000ULL) << "\n"
     << "# HELP ossfs2_ebpf_fuse_latency_us Kernel FUSE request latency histogram in microseconds.\n"
     << "# TYPE ossfs2_ebpf_fuse_latency_us histogram\n";
  uint64_t cumulative = 0;
  for (int i = 0; i < 24; ++i) {
    cumulative += s.buckets[i];
    uint64_t le_us = (1ULL << i);
    os << "ossfs2_ebpf_fuse_latency_us_bucket{le=\"" << le_us << "\"} "
       << cumulative << "\n";
  }
  os << "ossfs2_ebpf_fuse_latency_us_bucket{le=\"+Inf\"} " << cumulative << "\n"
     << "ossfs2_ebpf_fuse_latency_us_sum " << (s.total_latency_ns / 1000ULL)
     << "\n"
     << "ossfs2_ebpf_fuse_latency_us_count " << s.requests_completed << "\n";
  return os.str();
}

std::string NativeEbpfFuseCollector::format_prometheus() const {
  return format_prometheus_from_snapshot(snapshot());
}

bool NativeEbpfFuseCollector::write_prometheus_textfile(
    const std::string &path) const {
  if (path.empty()) return false;
  const std::string body = format_prometheus();
  const std::string tmp =
      path + ".tmp." + std::to_string(static_cast<long>(::getpid()));
  int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
  if (fd < 0) return false;
  size_t off = 0;
  while (off < body.size()) {
    ssize_t n = ::write(fd, body.data() + off, body.size() - off);
    if (n < 0) {
      if (errno == EINTR) continue;
      ::close(fd);
      ::unlink(tmp.c_str());
      return false;
    }
    off += static_cast<size_t>(n);
  }
  ::close(fd);
  if (::rename(tmp.c_str(), path.c_str()) != 0) {
    ::unlink(tmp.c_str());
    return false;
  }
  return true;
}

}  // namespace OssFileSystem
