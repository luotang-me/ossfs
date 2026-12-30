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

#include <time.h>

#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "cd_cancel_token.h"
#include "cd_oauth.h"
#include "cd_util.h"

namespace OssFileSystem {
namespace clouddrive {

class UploadSource;

enum class JournalState {
  kUploading = 0,
  kRetryPending,
  kConflict,
  kFailed,
};

const char *journal_state_name(JournalState state);
JournalState parse_journal_state(std::string_view s);

// Progress checkpoint emitted by a provider's upload implementation whenever
// a resumable session is created, advanced, or reset.
struct UploadCheckpoint {
  std::string session_url;
  uint64_t committed_offset = 0;
  std::vector<uint64_t> uploaded_parts;
  // Provider-specific upload host affinity bound to this session_url (e.g.
  // Baidu locateupload server bound to a single uploadid).
  std::string upload_base;
  // Hex-encoded 24-byte CloudDriveCrypt file header (magic + IV) bound to
  // this resumable session so restarts reuse the exact same CTR IV.
  std::string crypt_header;
};

// Persisted record for a single dirty upload. Stored as:
//   <journal_dir>/<entry_id>.json  (atomic metadata, mode 0600)
//   <journal_dir>/<entry_id>.data  (full file payload, mode 0600)
struct UploadJournalEntry {
  std::string entry_id;
  Provider provider = Provider::kUnknown;
  std::string path;        // normalized mount path ("/a/b")
  std::string target_id;   // existing remote item ID (empty for new file)
  std::string parent_id;   // remote parent folder ID
  std::string name;        // final remote entry name
  std::string expected_version;
  std::string remote_version;
  uint64_t file_size = 0;
  std::string content_sha256;

  std::string session_url;
  uint64_t committed_offset = 0;
  std::vector<uint64_t> uploaded_parts;
  std::string upload_base;
  std::string crypt_header;

  JournalState state = JournalState::kUploading;
  uint32_t attempts = 0;
  int last_error = 0;
  time_t created_at = 0;
  time_t updated_at = 0;
  time_t next_retry_at = 0;
  // Optional deferred futimens/utimensat timestamp applied immediately after
  // the queued upload commits on the cloud provider (0 = unset).
  time_t desired_mtime_sec = 0;
  // True when enqueued as a brand-new file into a known-absent path
  // (IdPathCache::kNegative with no prior active journal entry), allowing
  // attempt 1 on duplicate-name drives to skip the remote existence pre-check.
  bool known_new = false;
};

struct RecoveryReport {
  size_t scanned = 0;
  size_t recovered = 0;
  size_t conflicts = 0;
  size_t retry_pending = 0;
  size_t failed = 0;
};

// Derives a mount-isolated journal directory from config and base_temp_dir.
// Returns an empty string when neither is set (journal disabled).
std::string derive_journal_dir(const CloudDriveConfig &cfg,
                               const std::string &base_temp_dir);

// Computes the lowercase hex SHA-256 of an UploadSource.
int compute_source_sha256(UploadSource *src, std::string *hex_out);

// Computes the lowercase hex SHA-256 of a local file descriptor [0, size).
int compute_fd_sha256(int fd, uint64_t size, std::string *hex_out);

// Process-wide persistent upload journal shared across all per-vCPU
// CloudDriveStore instances.
//
// Thread safety: mu_ guards only in-memory maps and fast local disk updates;
// it is never held across network I/O.
class UploadJournal {
 public:
  static constexpr uint32_t kDefaultMaxRetryAttempts = 20;

  UploadJournal(std::string dir, Provider provider,
                uint64_t min_free_bytes = 64ULL * 1024 * 1024,
                uint64_t max_failed_entries = 100,
                bool fast_fingerprint = false);
  ~UploadJournal();

  int check_free_space(uint64_t needed_bytes) const;

  const std::string &dir() const {
    return dir_;
  }

  std::string data_path(const std::string &entry_id) const;
  std::string meta_path(const std::string &entry_id) const;

  // Ensures dir exists (mode 0700), cleans stale .tmp files and orphaned
  // .data files, and loads persisted entries. Any kUploading entry left by a
  // previous crash is promoted to kRetryPending (immediately due).
  int init();

  // Begins (or resumes) an upload for norm_path.
  // If an existing non-conflict entry for norm_path matches file_size,
  // target_id, expected_version, and content_sha256 (with intact .data), it
  // is claimed in-place so its saved session_url / committed_offset /
  // uploaded_parts are reused. Otherwise a fresh durable .data + .json
  // snapshot is written and any older non-conflict entry for norm_path is
  // superseded.
  int begin_upload(const std::string &norm_path, const std::string &target_id,
                   const std::string &parent_id, const std::string &name,
                   const std::string &expected_version, UploadSource *src,
                   UploadJournalEntry *out_entry, bool *reused = nullptr);

  // Durably persists a fresh payload directly in kRetryPending state for
  // background async writeback. When delay_sec > 0, defers upload eligibility
  // by delay_sec seconds so rapid bursts of writes to the same path coalesce
  // into a single upload. Supersedes any older queued entry for norm_path while
  // leaving any currently in-flight upload intact.
  int enqueue_async_upload(const std::string &norm_path,
                           const std::string &target_id,
                           const std::string &parent_id,
                           const std::string &name,
                           const std::string &expected_version,
                           UploadSource *src, UploadJournalEntry *out_entry,
                           uint64_t delay_sec = 0, bool known_new = false);

  // Immediately makes all delayed kRetryPending entries due (used on clean
  // unmount so debounced writes flush without waiting for delay timers).
  void promote_all_delayed_entries();

  // Updates session progress for an in-flight entry and persists atomically.
  int update_checkpoint(const std::string &entry_id,
                        const UploadCheckpoint &cp);

  // Removes a committed entry (both .json and .data) from disk and memory.
  void complete(const std::string &entry_id);

  // Atomically checks whether a newer deferred desired_mtime_sec was recorded
  // on entry_id after applied_mtime_sec while the upload/set_mtime was in
  // flight. If so, leaves the entry active, sets *newer_mtime_sec_out, and
  // returns false; otherwise completes and removes entry_id and returns true.
  bool complete_or_take_newer_mtime(const std::string &entry_id,
                                    time_t applied_mtime_sec,
                                    time_t *newer_mtime_sec_out);

  // Marks an entry for retry after a transient failure, preserving .data and
  // any resumable session checkpoint.
  void mark_retry_pending(const std::string &entry_id, int err,
                          uint64_t retry_delay_sec = 0);

  // Preserves local dirty data on a remote version conflict (-ESTALE).
  // Deduplicates against an identical existing kConflict entry so repeated
  // fsync + release does not create duplicate copies.
  void mark_conflict(const std::string &entry_id,
                     const std::string &remote_version, int err);

  // Marks an entry permanently failed (not auto-retried; local .data kept).
  void mark_failed(const std::string &entry_id, int err);

  // Discards any non-conflict pending entry for norm_path (e.g. after unlink).
  // When non-null, *removed_unsynced_new is set if a queued new-file entry
  // (empty target_id) was removed, and *was_in_flight is set if an upload for
  // norm_path is currently in flight.
  void discard_pending_for_path(const std::string &norm_path,
                                bool *removed_unsynced_new = nullptr,
                                bool *was_in_flight = nullptr);

  // Zero-RTT local re-keying of a queued (kRetryPending, not in-flight)
  // unsynced new-file entry (target_id empty, session_url empty) on rename
  // (e.g. editor atomic save `.file.tmp` -> `file`). Supersedes any older
  // queued entry at new_path. Returns true if re-keyed locally.
  bool rekey_queued_new_entry(const std::string &old_path,
                              const std::string &new_path,
                              const std::string &new_parent_id,
                              const std::string &new_name,
                              const std::string &dst_target_id = {},
                              const std::string &dst_expected_version = {},
                              UploadJournalEntry *out = nullptr);

  // Read-your-own-writes lookup: returns the latest active (kRetryPending or
  // kUploading) entry for norm_path.
  bool find_active_for_path(const std::string &norm_path,
                            UploadJournalEntry *out);
  bool has_active_for_path(const std::string &norm_path);
  bool has_active_under_prefix(const std::string &dir_prefix);
  bool has_in_flight_under_prefix(const std::string &dir_prefix);
  std::vector<UploadJournalEntry> list_all_active();

  // Registers an active HTTP CancelToken for an in-flight entry so delete /
  // rename / overwrite can abort obsolete uploads promptly instead of waiting.
  void register_cancel_token(const std::string &entry_id, CancelTokenPtr token);
  void cancel_in_flight_for_path(const std::string &norm_path);
  void cancel_in_flight_under_prefix(const std::string &dir_prefix);

  // Claims ALL kRetryPending entries under dir_prefix (regardless of
  // next_retry_at / debounce timers) whose paths are not in flight.
  std::vector<UploadJournalEntry> claim_entries_under_prefix(
      const std::string &dir_prefix);

  // Returns all active (kRetryPending / kUploading) entries whose immediate
  // parent path equals dir_path (for overlaying in list_dir).
  std::vector<UploadJournalEntry> list_active_under_dir(
      const std::string &dir_path);

  // Whether entry_id is still the latest active entry for its path.
  bool is_latest_for_path(const std::string &entry_id);

  // Propagates a newly created remote item ID into any newer queued entry for
  // norm_path so it replaces in-place instead of creating duplicates.
  void update_target_id_for_path(const std::string &norm_path,
                                 const std::string &target_id);

  // Records a deferred futimens/utimensat timestamp on the active journal
  // entry for norm_path so it is applied right after upload commit.
  bool set_desired_mtime_for_path(const std::string &norm_path,
                                  time_t mtime_sec);

  // Admin control plane resolution for kConflict / kFailed entries:
  // retry=false discards the entry and deletes its .data/.json files;
  // retry=true requeues the entry as kRetryPending (clearing expected_version
  // for conflicts so forced overwrite proceeds). Returns 0 or negative errno.
  int resolve_conflict(const std::string &entry_id, bool retry);

  // Fast check used by periodic health check to avoid work when idle.
  bool has_due_pending(time_t now = 0);

  bool has_in_flight_for_path(const std::string &norm_path);
  uint64_t pending_bytes();
  size_t active_count();

  struct JournalStats {
    size_t pending_count = 0;
    size_t uploading_count = 0;
    uint64_t pending_bytes = 0;
    uint64_t staged_bytes = 0;
    uint64_t uploading_bytes = 0;
    uint64_t confirmed_count = 0;
    uint64_t confirmed_bytes = 0;
    uint64_t retry_count = 0;
    size_t conflict_count = 0;
    size_t failed_count = 0;
  };
  JournalStats stats();

  // Atomically claims all kRetryPending entries with next_retry_at <= now
  // whose paths are not currently in flight, marking them kUploading.
  std::vector<UploadJournalEntry> claim_due_entries(time_t now = 0);

  // Claims the oldest single due kRetryPending entry whose path is not
  // currently in flight (used by concurrent async writeback workers).
  // When max_file_size > 0, restricts selection to entries <= max_file_size.
  bool claim_one_due_entry(UploadJournalEntry *out, time_t now = 0,
                           uint64_t max_file_size = 0);

  // Small-file anti-starvation threshold: when concurrency >= 2, at most
  // (total_workers - 1) large (> 4 MiB) uploads run concurrently so at least
  // one worker slot stays immediately available for small files.
  static constexpr uint64_t kSmallFileThresholdBytes = 4ULL * 1024 * 1024;
  // Minimum file size eligible for largest-first preemption under journal byte
  // backpressure (avoids breaking FIFO order when all queued files are tiny).
  static constexpr uint64_t kBytePressureLargeMinBytes = 256ULL * 1024;
  // When byte_pressure_threshold > 0 and unclaimed staged bytes reach or exceed
  // byte_pressure_threshold, dedicates up to 1-2 worker slots (never starving
  // small-file lanes) to largest-first uploads so giant queued files drain
  // immediately and relieve foreground FLUSH backpressure.
  bool claim_one_due_entry_fair(UploadJournalEntry *out, size_t total_workers,
                                time_t now = 0,
                                uint64_t byte_pressure_threshold = 0);

  // Claims the latest queued kRetryPending entry for norm_path if its path is
  // not currently in flight (used to flush before rename/delete).
  bool claim_entry_for_path(const std::string &norm_path,
                            UploadJournalEntry *out);

  static std::string synthetic_etag_for_sha(std::string_view sha) {
    return "local:" + std::string(sha.substr(0, std::min<size_t>(16, sha.size())));
  }

  // Snapshot of all tracked entries (for diagnostics and tests).
  std::vector<UploadJournalEntry> list_entries();

  // Backoff delay (seconds) for the N-th failed recovery attempt.
  static uint64_t retry_backoff_sec(uint32_t attempts);

 private:
  int persist_entry_locked(const UploadJournalEntry &entry);
  int persist_entry_serialized(const std::string &entry_id,
                               const std::string &serialized_json,
                               uint64_t seq_num);
  void add_in_flight_path_locked(const std::string &path) {
    in_flight_paths_[path]++;
  }
  void remove_in_flight_path_locked(const std::string &path) {
    auto it = in_flight_paths_.find(path);
    if (it == in_flight_paths_.end()) return;
    if (it->second <= 1) {
      in_flight_paths_.erase(it);
    } else {
      it->second--;
    }
  }
  void sync_fast_counts_locked() {
    active_path_count_.store(path_to_id_.size() + in_flight_paths_.size(),
                             std::memory_order_release);
    in_flight_path_count_.store(in_flight_paths_.size(),
                                std::memory_order_release);
  }
  void remove_files(const std::string &entry_id);
  std::string next_entry_id_locked();
  bool verify_data_file(const UploadJournalEntry &entry) const;
  void collect_excess_terminal_locked(std::vector<std::string> *to_remove);

  static std::string serialize_entry(const UploadJournalEntry &entry);
  static bool parse_entry(std::string_view text, UploadJournalEntry *out);

  const std::string dir_;
  const Provider provider_;
  const uint64_t min_free_bytes_;
  const uint64_t max_failed_entries_;
  const bool fast_fingerprint_;
  int lock_fd_ = -1;

  std::mutex mu_;
  // Serializes off-lock atomic meta writes (fsync + fsync_dir) so foreground
  // hot-read/stat queries on mu_ never stall on disk sync latency (H5).
  std::mutex disk_io_mu_;
  std::atomic<uint64_t> seq_{0};
  std::atomic<size_t> active_path_count_{0};
  std::atomic<size_t> in_flight_path_count_{0};
  std::unordered_map<std::string, UploadJournalEntry> entries_;
  // Active non-conflict entry per normalized path.
  std::unordered_map<std::string, std::string> path_to_id_;
  std::unordered_set<std::string> in_flight_;
  // Reference-counted in-flight paths so concurrent attempts on the same path
  // cannot prematurely clear tracking when one finishes (H19).
  std::unordered_map<std::string, uint32_t> in_flight_paths_;
  std::atomic<uint64_t> confirmed_count_{0};
  std::atomic<uint64_t> confirmed_bytes_{0};
  std::atomic<uint64_t> retry_count_{0};
  std::unordered_map<std::string, CancelTokenPtr> cancel_tokens_;
};

}  // namespace clouddrive
}  // namespace OssFileSystem
