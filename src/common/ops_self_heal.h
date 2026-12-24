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

#pragma once

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <ctime>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include "fs/node_table_budget.h"

namespace OssFileSystem {

// P19 (P2-5) + P48-2a: Production Ops Self-Healing & Offline Diagnostics Suite:
//   1. NodeTableReclaimer: periodic hysteresis eviction sweep over NodeTableBudget.
//   2. LogCleaner: multi-dimensional log rotation (total bytes + max age +
//      minimum preserved files per severity level).
//   3. RestartEventCollector: parses kernel dmesg OOM / segfault / crash events.
//   4. PrefixMountOptionsCodec: compact CRC16-verified mount-option audit tag.
//   5. OfflineCacheInspector: offline validator & repair tool for DiskCache
//      framed dual-CRC pages, UnlinkIntentJournal WAL, MmapPersistSlotTable,
//      GlobalMetaStore (OSGMETA1), OpLogStore (OSOPLOG1), PersistedDirCursorStore
//      (OSDIRCUR), and MmapNodeTable v2 (OSNDTBL1 + NodeSlotAB).

class NodeTableReclaimer {
 public:
  using ReclaimFn =
      std::function<std::pair<uint64_t, uint64_t>(uint64_t target_nodes,
                                                  uint64_t target_bytes)>;

  struct Stats {
    uint64_t sweeps = 0;
    uint64_t skipped_interval = 0;
    uint64_t reclaimed_nodes = 0;
    uint64_t reclaimed_bytes = 0;
  };

  explicit NodeTableReclaimer(NodeTableBudget *budget = nullptr,
                              uint64_t min_interval_ms = 5000,
                              double high_pct = 0.85, double low_pct = 0.70);

  bool maybe_sweep(const ReclaimFn &reclaim_fn, uint64_t override_now_ms = 0);
  Stats stats() const;

 private:
  static uint64_t now_ms();

  NodeTableBudget *budget_;
  uint64_t min_interval_ms_;
  double high_pct_;
  double low_pct_;
  std::atomic<uint64_t> last_sweep_ms_{0};
  std::atomic<uint64_t> sweeps_{0};
  std::atomic<uint64_t> skipped_interval_{0};
  std::atomic<uint64_t> reclaimed_nodes_{0};
  std::atomic<uint64_t> reclaimed_bytes_{0};
};

class LogCleaner {
 public:
  struct Policy {
    uint64_t max_total_bytes = 512ULL * 1024 * 1024;
    uint64_t max_age_sec = 72ULL * 3600;
    size_t min_files_per_severity = 2;
    size_t max_file_count = 0;
    bool prefer_prune_low_severity = true;
    std::string active_log_basename = "ossfs2.log";
  };

  struct Report {
    size_t files_scanned = 0;
    size_t files_deleted = 0;
    size_t preserved_by_min_keep = 0;
    uint64_t bytes_freed = 0;
  };

  static std::string classify_severity(std::string_view fname);
  static int severity_prune_priority(const std::string &sev);
  static Report clean_directory(const std::string &dir_path,
                                const Policy &policy,
                                time_t override_now_sec = 0);
};

class RestartEventCollector {
 public:
  struct Event {
    std::string kind;  // "oom_kill" / "segfault" / "signal" / "clean"
    int64_t pid = 0;
    std::string raw_line;
  };

  static std::vector<Event> parse_dmesg(std::string_view dmesg_text,
                                        std::string_view proc_name = "ossfs2");
  static std::string format_events_json(const std::vector<Event> &events);

 private:
  static int64_t extract_pid_after(std::string_view s, std::string_view key);
  static int64_t extract_pid_bracket(std::string_view s);
};

class PrefixMountOptionsCodec {
 public:
  static constexpr size_t kMaxEncodedTagBytes = 512;
  static constexpr size_t kMaxKvPairs = 64;

  static uint16_t crc16_ccitt(std::string_view s);
  static std::string encode(const std::map<std::string, std::string> &opts);
  static bool persist_to_file(const std::string &path,
                              const std::string &encoded_tag);
  static bool decode(std::string_view tag,
                     std::map<std::string, std::string> *out);
};

class OfflineCacheInspector {
 public:
  enum class Mode : uint8_t {
    kInspect = 0,
    kVerify = 1,
    kRepair = 2,
    kSeal = 3,
    kAbandon = 4,
    kExport = 5,
  };

  struct RunOptions {
    bool offline = false;
    bool authorize_abandon = false;
    std::string export_path;
    std::string expected_etag;
    uint64_t expected_crc64 = 0;
    bool has_expected_crc64 = false;
  };

  struct Report {
    std::string kind;
    std::string mode = "inspect";
    bool ok = false;
    bool healthy = false;
    bool sealed = false;
    bool abandoned = false;
    std::string format_magic;
    uint32_t format_version = 0;
    uint64_t total_records = 0;
    uint64_t valid_records = 0;
    uint64_t corrupt_records = 0;
    uint64_t valid_slots = 0;
    uint64_t corrupt_slots = 0;
    uint64_t dual_corrupt_slots = 0;
    uint64_t torn_copies = 0;
    uint64_t repaired_bytes = 0;
    std::string detail;
  };

  static const char *mode_name(Mode m);
  static bool parse_mode(std::string_view s, Mode *out);
  static bool is_locked_by_live_daemon(const std::string &path);
  static Report run_mode(const std::string &path, Mode mode);
  static Report run_mode(const std::string &path, Mode mode,
                         const RunOptions &opts);
  static uint64_t crc64_ecma(const void *data, size_t len, uint64_t crc = 0);
  static Report inspect_file(const std::string &path, bool repair = false);
  static Report inspect_dir(const std::string &dir_path, bool repair = false);
  static std::string format_report_json(const Report &r);
  static Report inspect_slot_table(const std::string &bytes);
  static Report inspect_unlink_wal(const std::string &bytes);
  static Report inspect_global_meta(const std::string &bytes);
  static Report inspect_oplog_table(const std::string &bytes);
  static Report inspect_dir_cursor_store(const std::string &bytes);
  static Report inspect_mmap_nodetable(const std::string &bytes);
  static Report inspect_nodetable_wal(const std::string &bytes);
  static std::string dump_records_json(const std::string &path,
                                       size_t max_records = 1024);

 private:
  static bool is_valid_json_object_line(const std::string &line);
  static Report inspect_cd_journal(const std::string &bytes);
  static Report export_verified_framed_pages(const std::string &src_path,
                                             const std::string &dst_path);
  static bool verify_remote_reconcile(const std::string &path,
                                      const RunOptions &opts, Report *rep);
  static Report run_directory_mode(const std::string &dir_path, Mode mode,
                                   const RunOptions &opts);
  static Report inspect_framed_pages(const std::string &path,
                                     const std::string &bytes, bool repair);
  static Report inspect_crc_sidecar(const std::string &path,
                                    const std::string &bytes, bool repair);
  static uint32_t compute_ieee_crc32(const uint8_t *data, size_t len);
  static bool validate_slot_copy_crc(const uint8_t *copy_bytes,
                                     uint64_t *seq_out, uint32_t *flags_out);
};

inline uint64_t stable_report_phase_sec(std::string_view mount_id,
                                        uint64_t interval_sec) {
  if (interval_sec <= 1) return 0;
  uint64_t h = 14695981039346656037ULL;
  for (unsigned char c : mount_id) {
    h ^= static_cast<uint64_t>(c);
    h *= 1099511628211ULL;
  }
  return h % interval_sec;
}

template <typename T>
class RangeValidatedFlag {
 public:
  RangeValidatedFlag(std::string name, T initial, T min_v, T max_v)
      : name_(std::move(name)),
        val_(initial),
        min_v_(min_v),
        max_v_(max_v) {}

  bool set(T v, std::string *err_out = nullptr) {
    if (v < min_v_ || v > max_v_) {
      if (err_out) {
        *err_out = name_ + " out of range [" + std::to_string(min_v_) + ", " +
                   std::to_string(max_v_) + "]";
      }
      return false;
    }
    val_.store(v, std::memory_order_release);
    return true;
  }
  T get() const { return val_.load(std::memory_order_acquire); }
  T min_val() const { return min_v_; }
  T max_val() const { return max_v_; }
  const std::string &name() const { return name_; }

 private:
  std::string name_;
  std::atomic<T> val_;
  T min_v_;
  T max_v_;
};

class PeriodicTaskScheduler {
 public:
  struct TaskState {
    std::string name;
    uint64_t interval_ms = 1000;
    uint64_t next_run_ms = 0;
    std::function<void()> fn;
    uint64_t runs = 0;
    bool cancelled = false;
    uint32_t running_count = 0;
    std::thread::id running_tid{};
    std::mutex state_mu;
    std::condition_variable state_cv;
  };

  class Handle {
   public:
    Handle() = default;
    Handle(std::shared_ptr<TaskState> st, bool auto_cancel)
        : st_(std::move(st)), auto_cancel_(auto_cancel) {}
    Handle(Handle &&o) noexcept
        : st_(std::move(o.st_)), auto_cancel_(o.auto_cancel_) {
      o.auto_cancel_ = false;
    }
    Handle &operator=(Handle &&o) noexcept {
      if (this != &o) {
        if (auto_cancel_) cancel_and_wait();
        st_ = std::move(o.st_);
        auto_cancel_ = o.auto_cancel_;
        o.auto_cancel_ = false;
      }
      return *this;
    }
    Handle(const Handle &) = delete;
    Handle &operator=(const Handle &) = delete;
    ~Handle() {
      if (auto_cancel_) cancel_and_wait();
    }

    void cancel();
    void cancel_and_wait();
    void update_interval(uint64_t new_interval_ms, uint64_t now_ms = 0);
    bool valid() const { return st_ != nullptr; }

   private:
    std::shared_ptr<TaskState> st_;
    bool auto_cancel_ = false;
  };

  Handle add_scoped_task(std::string name, uint64_t interval_ms,
                         std::function<void()> fn, uint64_t phase_offset_ms = 0,
                         uint64_t start_now_ms = 0);
  Handle add_task(std::string name, uint64_t interval_ms,
                  std::function<void()> fn, uint64_t phase_offset_ms = 0,
                  uint64_t start_now_ms = 0);
  size_t tick(uint64_t now_ms);
  size_t task_count() const;

 private:
  mutable std::mutex mu_;
  std::vector<std::shared_ptr<TaskState>> tasks_;
};

class SubprocessRunner {
 public:
  struct Result {
    int exit_code = -1;
    int spawn_errno = 0;
    bool timed_out = false;
    bool truncated = false;
    std::string output;
  };

  static std::string utf8_safe_tail_truncate(std::string_view raw,
                                             size_t max_bytes,
                                             bool *truncated_out = nullptr);
  static Result run(const std::vector<std::string> &argv,
                    uint64_t timeout_ms = 5000,
                    size_t max_output_bytes = 65536);
};

}  // namespace OssFileSystem
