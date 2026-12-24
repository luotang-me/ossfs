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

#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <functional>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace OssFileSystem {

namespace premount_detail {

inline uint32_t crc32c(const void *data, size_t len) {
  const auto *p = static_cast<const uint8_t *>(data);
  uint32_t crc = 0xFFFFFFFFu;
  for (size_t i = 0; i < len; ++i) {
    crc ^= p[i];
    for (int b = 0; b < 8; ++b) {
      crc = (crc >> 1) ^ (0x82F63B78u & (0u - (crc & 1u)));
    }
  }
  return ~crc;
}

inline void put_le32(uint8_t *dst, uint32_t v) {
  dst[0] = static_cast<uint8_t>(v & 0xFFu);
  dst[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
  dst[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
  dst[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

inline void put_le64(uint8_t *dst, uint64_t v) {
  for (int i = 0; i < 8; ++i) {
    dst[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFFu);
  }
}

inline uint32_t get_le32(const uint8_t *src) {
  return static_cast<uint32_t>(src[0]) |
         (static_cast<uint32_t>(src[1]) << 8) |
         (static_cast<uint32_t>(src[2]) << 16) |
         (static_cast<uint32_t>(src[3]) << 24);
}

inline uint64_t get_le64(const uint8_t *src) {
  uint64_t v = 0;
  for (int i = 0; i < 8; ++i) {
    v |= (static_cast<uint64_t>(src[i]) << (i * 8));
  }
  return v;
}

}  // namespace premount_detail

// P39-3 + P47-4 (ByteFuse premount_raw_fuse.cc): Wire-level finite-cycle
// bijective NodeID proxy with duplicate-target rejection (-EINVAL), retired-ID
// fence (-ESTALE), and CRC32C-verified crash/hot-upgrade persistence.
//
// Invariant:
//   - Root NodeID `1` is always fixed (`1 <-> 1`).
//   - Binding `(wire_id -> backend_id)` constructs/maintains a finite
//     permutation cycle: if `backend_id` was previously mapped from another
//     wire ID implicitly or occupies `wire_id`'s domain, cycles are closed
//     cleanly so both `wire_to_backend(w)` and `backend_to_wire(b)` are strict
//     bijections for ALL live `id >= 1`.
//   - Binding two distinct wire IDs explicitly to the SAME `backend_id` (or
//     binding a retired wire ID) is strictly rejected with `-EINVAL`.
//   - Retired wire IDs remain fenced in `retired_wire_ids_` and fail ingress
//     translation with `-ESTALE`.
class PremountNodeIdProxy {
 public:
  static constexpr uint64_t kRootNodeId = 1;
  static constexpr uint64_t kSynthWireBase = (1ULL << 61);
  static constexpr char kPersistMagic[8] = {'O', 'S', 'P', 'M',
                                            'P', 'R', 'X', '1'};
  static constexpr uint32_t kPersistVersion = 1;
  static constexpr size_t kPersistHeaderBytes = 32;
  static constexpr size_t kMaxPersistBytes = 16ULL * 1024 * 1024;

  PremountNodeIdProxy() = default;

  // Binds `wire_ino` to `backend_ino` as a strict bijection, rejecting 0,
  // root mismatches, retired wire IDs, and duplicate backend target mappings
  // with `-EINVAL`. Returns 0 on success.
  int bind_checked(uint64_t wire_ino, uint64_t backend_ino) {
    if (wire_ino == 0 || backend_ino == 0) return -EINVAL;
    if ((wire_ino == kRootNodeId) != (backend_ino == kRootNodeId)) {
      return -EINVAL;
    }
    if (wire_ino == kRootNodeId) return 0;

    std::unique_lock<std::shared_mutex> lk(mu_);
    if (retired_wire_ids_.count(wire_ino) != 0) {
      return -EINVAL;
    }
    auto ewit = explicit_w2b_.find(wire_ino);
    if (ewit != explicit_w2b_.end()) {
      return (ewit->second == backend_ino) ? 0 : -EINVAL;
    }
    auto ebit = explicit_b2w_.find(backend_ino);
    if (ebit != explicit_b2w_.end() && ebit->second != wire_ino) {
      // P47-4: Reject duplicate backend target mappings from two distinct wire
      // IDs so placeholder directories never alias the same backend inode.
      return -EINVAL;
    }

    uint64_t cur_b = wire_to_backend_locked(wire_ino);
    if (cur_b != backend_ino) {
      // Standard transposition on the finite permutation: swap the images of
      // `wire_ino` and `prev_w = backend_to_wire(backend_ino)` so every node
      // remains uniquely invertible with zero collisions.
      uint64_t prev_w = backend_to_wire_locked(backend_ino);
      set_pair_locked(wire_ino, backend_ino);
      set_pair_locked(prev_w, cur_b);
    }
    explicit_w2b_[wire_ino] = backend_ino;
    explicit_b2w_[backend_ino] = wire_ino;
    update_has_mappings_locked();
    return 0;
  }

  bool bind(uint64_t wire_ino, uint64_t backend_ino) {
    return bind_checked(wire_ino, backend_ino) == 0;
  }

  // Retires `wire_ino` into `retired_wire_ids_` so future ingress calls on that
  // wire ID fail with `-ESTALE`, while keeping the remaining bijection intact
  // and ensuring `to_wire()` never hands out a retired wire ID.
  bool retire_wire_id(uint64_t wire_ino) {
    if (wire_ino <= kRootNodeId) return false;
    std::unique_lock<std::shared_mutex> lk(mu_);
    auto ewit = explicit_w2b_.find(wire_ino);
    if (ewit != explicit_w2b_.end()) {
      explicit_b2w_.erase(ewit->second);
      explicit_w2b_.erase(ewit);
    }
    const uint64_t cur_b = wire_to_backend_locked(wire_ino);
    const uint64_t prev_w = backend_to_wire_locked(wire_ino);
    if (cur_b != wire_ino || prev_w != wire_ino) {
      if (prev_w != wire_ino && explicit_w2b_.count(prev_w) == 0) {
        // `prev_w` is an implicit cycle closure node; splice `wire_ino` out.
        set_pair_locked(wire_ino, wire_ino);
        set_pair_locked(prev_w, cur_b);
      } else {
        // `prev_w` explicitly targets backend `wire_ino`: keep `prev_w ->
        // wire_ino`, drop wire `wire_ino` from ingress, and reassign `cur_b`'s
        // wire ID to a fresh non-retired synthetic ID if `cur_b != wire_ino`.
        w2b_.erase(wire_ino);
        if (cur_b != wire_ino) {
          uint64_t fresh_w = alloc_fresh_wire_locked();
          w2b_[fresh_w] = cur_b;
          b2w_[cur_b] = fresh_w;
        }
      }
    }
    retired_wire_ids_.insert(wire_ino);
    update_has_mappings_locked();
    return true;
  }

  bool is_wire_id_retired(uint64_t wire_ino) const {
    if (wire_ino <= kRootNodeId || !has_mappings()) return false;
    std::shared_lock<std::shared_mutex> lk(mu_);
    return retired_wire_ids_.count(wire_ino) != 0;
  }

  size_t retired_count() const {
    std::shared_lock<std::shared_mutex> lk(mu_);
    return retired_wire_ids_.size();
  }

  // Checked ingress translation: returns `-ESTALE` for retired wire IDs, and
  // `0` with passthrough or mapped backend ID otherwise.
  int translate_wire_to_backend_checked(uint64_t wire_id,
                                        uint64_t *backend_id_out) const {
    if (!backend_id_out) return -EINVAL;
    if (wire_id <= kRootNodeId) {
      *backend_id_out = wire_id;
      return 0;
    }
    if (!has_mappings_.load(std::memory_order_acquire)) {
      *backend_id_out = wire_id;
      return 0;
    }
    std::shared_lock<std::shared_mutex> lk(mu_);
    if (retired_wire_ids_.count(wire_id) != 0) {
      return -ESTALE;
    }
    *backend_id_out = wire_to_backend_locked(wire_id);
    return 0;
  }

  uint64_t to_backend(uint64_t wire_ino) const {
    if (wire_ino <= kRootNodeId ||
        !has_mappings_.load(std::memory_order_acquire)) {
      return wire_ino;
    }
    std::shared_lock<std::shared_mutex> lk(mu_);
    return wire_to_backend_locked(wire_ino);
  }

  uint64_t to_wire(uint64_t backend_ino) const {
    if (backend_ino <= kRootNodeId ||
        !has_mappings_.load(std::memory_order_acquire)) {
      return backend_ino;
    }
    std::shared_lock<std::shared_mutex> lk(mu_);
    return backend_to_wire_locked(backend_ino);
  }

  bool has_mappings() const {
    return has_mappings_.load(std::memory_order_relaxed);
  }

  size_t mapped_entries() const {
    std::shared_lock<std::shared_mutex> lk(mu_);
    return w2b_.size();
  }

  void clear_bindings_keep_retired() {
    std::unique_lock<std::shared_mutex> lk(mu_);
    w2b_.clear();
    b2w_.clear();
    explicit_w2b_.clear();
    explicit_b2w_.clear();
    update_has_mappings_locked();
  }

  void reset() {
    std::unique_lock<std::shared_mutex> lk(mu_);
    w2b_.clear();
    b2w_.clear();
    explicit_w2b_.clear();
    explicit_b2w_.clear();
    retired_wire_ids_.clear();
    synth_wire_seq_ = 1;
    update_has_mappings_locked();
  }

  // P47-4: Crash/hot-upgrade atomic persistence with magic header + CRC32C.
  int save_to_file(const std::string &path) const {
    if (path.empty()) return -EINVAL;
    std::vector<std::pair<uint64_t, uint64_t>> exp_vec;
    std::vector<std::pair<uint64_t, uint64_t>> w2b_vec;
    std::vector<uint64_t> ret_vec;
    {
      std::shared_lock<std::shared_mutex> lk(mu_);
      exp_vec.assign(explicit_w2b_.begin(), explicit_w2b_.end());
      w2b_vec.assign(w2b_.begin(), w2b_.end());
      ret_vec.assign(retired_wire_ids_.begin(), retired_wire_ids_.end());
    }
    std::sort(exp_vec.begin(), exp_vec.end());
    std::sort(w2b_vec.begin(), w2b_vec.end());
    std::sort(ret_vec.begin(), ret_vec.end());

    const size_t total_bytes =
        kPersistHeaderBytes + (exp_vec.size() + w2b_vec.size()) * 16u +
        ret_vec.size() * 8u;
    if (total_bytes > kMaxPersistBytes) return -EFBIG;
    std::vector<uint8_t> buf(total_bytes, 0);
    std::memcpy(buf.data(), kPersistMagic, 8);
    premount_detail::put_le32(buf.data() + 8, kPersistVersion);
    premount_detail::put_le32(buf.data() + 12, 0u);
    premount_detail::put_le32(buf.data() + 16,
                              static_cast<uint32_t>(exp_vec.size()));
    premount_detail::put_le32(buf.data() + 20,
                              static_cast<uint32_t>(w2b_vec.size()));
    premount_detail::put_le32(buf.data() + 24,
                              static_cast<uint32_t>(ret_vec.size()));
    premount_detail::put_le32(buf.data() + 28, 0u);

    size_t off = kPersistHeaderBytes;
    for (const auto &kv : exp_vec) {
      premount_detail::put_le64(buf.data() + off, kv.first);
      premount_detail::put_le64(buf.data() + off + 8, kv.second);
      off += 16;
    }
    for (const auto &kv : w2b_vec) {
      premount_detail::put_le64(buf.data() + off, kv.first);
      premount_detail::put_le64(buf.data() + off + 8, kv.second);
      off += 16;
    }
    for (uint64_t r : ret_vec) {
      premount_detail::put_le64(buf.data() + off, r);
      off += 8;
    }
    const uint32_t crc = premount_detail::crc32c(buf.data(), buf.size());
    premount_detail::put_le32(buf.data() + 28, crc);

    static std::atomic<uint64_t> tmp_seq{1};
    const std::string tmp =
        path + ".tmp." + std::to_string(::getpid()) + "." +
        std::to_string(tmp_seq.fetch_add(1, std::memory_order_relaxed));
    int fd = ::open(tmp.c_str(),
                    O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return -errno;
    size_t pos = 0;
    while (pos < buf.size()) {
      ssize_t wn = ::write(fd, buf.data() + pos, buf.size() - pos);
      if (wn < 0) {
        if (errno == EINTR) continue;
        int err = -errno;
        ::close(fd);
        ::unlink(tmp.c_str());
        return err;
      }
      pos += static_cast<size_t>(wn);
    }
    if (::fsync(fd) != 0) {
      int err = -errno;
      ::close(fd);
      ::unlink(tmp.c_str());
      return err;
    }
    ::close(fd);
    if (::rename(tmp.c_str(), path.c_str()) != 0) {
      int err = -errno;
      ::unlink(tmp.c_str());
      return err;
    }
    return 0;
  }

  int load_from_file(const std::string &path) {
    if (path.empty()) return -EINVAL;
    int fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -errno;
    struct stat st {};
    if (::fstat(fd, &st) != 0) {
      int err = -errno;
      ::close(fd);
      return err;
    }
    if (!S_ISREG(st.st_mode) || st.st_size < static_cast<off_t>(kPersistHeaderBytes) ||
        static_cast<size_t>(st.st_size) > kMaxPersistBytes) {
      ::close(fd);
      return -EILSEQ;
    }
    std::vector<uint8_t> buf(static_cast<size_t>(st.st_size), 0);
    size_t got = 0;
    while (got < buf.size()) {
      ssize_t rn = ::read(fd, buf.data() + got, buf.size() - got);
      if (rn < 0) {
        if (errno == EINTR) continue;
        int err = -errno;
        ::close(fd);
        return err;
      }
      if (rn == 0) break;
      got += static_cast<size_t>(rn);
    }
    ::close(fd);
    if (got != buf.size()) return -EILSEQ;
    if (std::memcmp(buf.data(), kPersistMagic, 8) != 0) return -EILSEQ;
    const uint32_t ver = premount_detail::get_le32(buf.data() + 8);
    if (ver != kPersistVersion) return -EILSEQ;
    const uint32_t exp_cnt = premount_detail::get_le32(buf.data() + 16);
    const uint32_t w2b_cnt = premount_detail::get_le32(buf.data() + 20);
    const uint32_t ret_cnt = premount_detail::get_le32(buf.data() + 24);
    const uint32_t stored_crc = premount_detail::get_le32(buf.data() + 28);
    premount_detail::put_le32(buf.data() + 28, 0u);
    if (premount_detail::crc32c(buf.data(), buf.size()) != stored_crc) {
      return -EILSEQ;
    }
    const uint64_t expected_sz =
        static_cast<uint64_t>(kPersistHeaderBytes) +
        (static_cast<uint64_t>(exp_cnt) + static_cast<uint64_t>(w2b_cnt)) * 16ULL +
        static_cast<uint64_t>(ret_cnt) * 8ULL;
    if (expected_sz != buf.size()) return -EILSEQ;

    std::unordered_map<uint64_t, uint64_t> new_exp_w2b;
    std::unordered_map<uint64_t, uint64_t> new_exp_b2w;
    std::unordered_map<uint64_t, uint64_t> new_w2b;
    std::unordered_map<uint64_t, uint64_t> new_b2w;
    std::unordered_set<uint64_t> new_ret;
    new_exp_w2b.reserve(exp_cnt);
    new_exp_b2w.reserve(exp_cnt);
    new_w2b.reserve(w2b_cnt);
    new_b2w.reserve(w2b_cnt);
    new_ret.reserve(ret_cnt);

    size_t off = kPersistHeaderBytes;
    for (uint32_t i = 0; i < exp_cnt; ++i) {
      uint64_t w = premount_detail::get_le64(buf.data() + off);
      uint64_t b = premount_detail::get_le64(buf.data() + off + 8);
      off += 16;
      if (w <= kRootNodeId || b <= kRootNodeId) return -EILSEQ;
      if (!new_exp_w2b.emplace(w, b).second ||
          !new_exp_b2w.emplace(b, w).second) {
        return -EILSEQ;
      }
    }
    uint64_t max_synth = 0;
    for (uint32_t i = 0; i < w2b_cnt; ++i) {
      uint64_t w = premount_detail::get_le64(buf.data() + off);
      uint64_t b = premount_detail::get_le64(buf.data() + off + 8);
      off += 16;
      if (w <= kRootNodeId || b <= kRootNodeId || w == b) return -EILSEQ;
      if (!new_w2b.emplace(w, b).second || !new_b2w.emplace(b, w).second) {
        return -EILSEQ;
      }
      if (w >= kSynthWireBase) {
        max_synth = std::max<uint64_t>(max_synth, w - kSynthWireBase + 1ULL);
      }
    }
    for (uint32_t i = 0; i < ret_cnt; ++i) {
      uint64_t r = premount_detail::get_le64(buf.data() + off);
      off += 8;
      if (r <= kRootNodeId) return -EILSEQ;
      if (new_exp_w2b.count(r) != 0) return -EILSEQ;
      new_ret.insert(r);
    }

    std::unique_lock<std::shared_mutex> lk(mu_);
    explicit_w2b_ = std::move(new_exp_w2b);
    explicit_b2w_ = std::move(new_exp_b2w);
    w2b_ = std::move(new_w2b);
    b2w_ = std::move(new_b2w);
    retired_wire_ids_ = std::move(new_ret);
    synth_wire_seq_ = std::max<uint64_t>(1ULL, max_synth + 1ULL);
    update_has_mappings_locked();
    return 0;
  }

 private:
  uint64_t wire_to_backend_locked(uint64_t w) const {
    auto it = w2b_.find(w);
    return (it != w2b_.end()) ? it->second : w;
  }

  uint64_t backend_to_wire_locked(uint64_t b) const {
    auto it = b2w_.find(b);
    return (it != b2w_.end()) ? it->second : b;
  }

  void set_pair_locked(uint64_t w, uint64_t b) {
    if (w == b) {
      w2b_.erase(w);
      b2w_.erase(b);
    } else {
      w2b_[w] = b;
      b2w_[b] = w;
    }
  }

  uint64_t alloc_fresh_wire_locked() {
    while (true) {
      uint64_t cand = kSynthWireBase + (synth_wire_seq_++);
      if (w2b_.count(cand) == 0 && b2w_.count(cand) == 0 &&
          explicit_w2b_.count(cand) == 0 &&
          retired_wire_ids_.count(cand) == 0) {
        return cand;
      }
    }
  }

  void update_has_mappings_locked() {
    const bool active = !w2b_.empty() || !explicit_w2b_.empty() ||
                        !retired_wire_ids_.empty();
    has_mappings_.store(active, std::memory_order_release);
  }

  mutable std::shared_mutex mu_;
  std::atomic<bool> has_mappings_{false};
  std::unordered_map<uint64_t, uint64_t> w2b_;
  std::unordered_map<uint64_t, uint64_t> b2w_;
  std::unordered_map<uint64_t, uint64_t> explicit_w2b_;
  std::unordered_map<uint64_t, uint64_t> explicit_b2w_;
  std::unordered_set<uint64_t> retired_wire_ids_;
  uint64_t synth_wire_seq_ = 1;
};

// P39-3 + P47-4 (ByteFuse premount_guard.cc): Warm-pool PreMountGuardFs with
// placeholder directory persistence, live FUSE/VDUSE interception helpers, and
// two-phase freeze -> activate/rollback handoff to a real backend filesystem.
//
// Lifecycle:
//   0. `kInactive`: default state for ordinary mounts (zero overhead; single
//      relaxed atomic check in `is_intercepting()`).
//   1. `kGuardActive`: serves root (ino=1) and pre-created placeholder
//      subdirectories (e.g., `/data`, `/models`) cleanly in-memory before any
//      bucket/credentials are bound (zero remote RPCs during sandbox cold boot).
//   2. `begin_freeze()`: transitions `kGuardActive -> kFreezing`, quiescing
//      placeholder mutations (live FUSE/VDUSE ops return `-EAGAIN`) and
//      exporting all persisted placeholder paths `(wire_nodeid, rel_path)`.
//   3. `activate_backend(resolver_fn)`: binds every placeholder `wire_nodeid`
//      to its real backend `backend_nodeid` inside `PremountNodeIdProxy` and
//      atomically transitions `kFreezing -> kBackendActive` (`kActivated`).
//      On any error (including duplicate backend target `-EINVAL`),
//      `rollback_freeze()` restores `kGuardActive` and clears partial bindings.
class PreMountGuardFs {
 public:
  enum class Phase : uint8_t {
    kInactive = 0,
    kGuardActive = 1,
    kFreezing = 2,
    kActivated = 3,
    kBackendActive = 3,
  };

  // Root node ID (FUSE_ROOT_ID = 1).
  static constexpr uint64_t kRootNodeId = PremountNodeIdProxy::kRootNodeId;

  // High-bit tag identifying synthetic placeholder directory FHs returned while
  // in `kGuardActive`, disjoint from real pointers and bridge synthetic FHs.
  static constexpr uint64_t kPlaceholderDirFhTag = (1ULL << 63);

  struct PlaceholderDir {
    uint64_t wire_nodeid = 0;
    uint64_t parent_wire_nodeid = 1;
    std::string name;
    std::string rel_path;  // e.g. "models" or "a/b"
    mode_t mode = S_IFDIR | 0755;
    uint64_t lookup_cnt = 1;
  };

  using BackendResolveFn =
      std::function<int(const std::string &rel_path, uint64_t *backend_ino_out)>;

  PreMountGuardFs() {
    PlaceholderDir root;
    root.wire_nodeid = 1;
    root.parent_wire_nodeid = 1;
    root.name = "/";
    root.rel_path = "";
    root.mode = S_IFDIR | 0755;
    root.lookup_cnt = 1;
    nodes_[1] = std::move(root);
  }

  Phase phase() const { return phase_.load(std::memory_order_acquire); }

  // Fast-path check for live FUSE / VDUSE ingress & egress: ordinary mounts
  // without a premount guard stay in `kInactive` with an empty proxy and pay a
  // single predicted-not-taken relaxed atomic load.
  bool is_intercepting() const {
    return phase_.load(std::memory_order_relaxed) != Phase::kInactive ||
           proxy_.has_mappings();
  }

  int enable_guard() {
    std::unique_lock<std::shared_mutex> lk(mu_);
    Phase cur = phase_.load(std::memory_order_acquire);
    if (cur == Phase::kInactive || cur == Phase::kGuardActive) {
      phase_.store(Phase::kGuardActive, std::memory_order_release);
      return 0;
    }
    return -EBUSY;
  }

  void disable_guard() {
    std::unique_lock<std::shared_mutex> lk(mu_);
    if (phase_.load(std::memory_order_acquire) == Phase::kGuardActive) {
      phase_.store(Phase::kInactive, std::memory_order_release);
    }
  }

  // Translates incoming wire `nodeid` to backend `nodeid`:
  //   - `kFreezing`: `-EAGAIN`
  //   - `kGuardActive`: `-EROFS` (guard ops should use placeholder helpers)
  //   - `kBackendActive`/`kInactive`: checks retired-ID `-ESTALE` fence + maps
  //     wire -> backend bijectively.
  int translate_in_nodeid(uint64_t wire_ino, uint64_t *backend_ino) const {
    if (!backend_ino) return -EINVAL;
    const Phase p = phase_.load(std::memory_order_acquire);
    if (p == Phase::kFreezing) return -EAGAIN;
    if (p == Phase::kGuardActive) return -EROFS;
    return proxy_.translate_wire_to_backend_checked(wire_ino, backend_ino);
  }

  // Translates outgoing backend `nodeid` back to kernel-facing wire `nodeid`.
  uint64_t translate_out_nodeid(uint64_t backend_ino) const {
    if (backend_ino <= PremountNodeIdProxy::kRootNodeId) return backend_ino;
    return proxy_.to_wire(backend_ino);
  }

  // Creates (or returns existing) placeholder directory under `parent_wire_ino`.
  // Automatically transitions `kInactive -> kGuardActive` on first placeholder.
  int mkdir_placeholder(uint64_t parent_wire_ino, std::string_view name,
                        mode_t mode, uint64_t *wire_ino_out = nullptr) {
    if (name.empty() || name == "." || name == ".." ||
        name.find('/') != std::string_view::npos) {
      return -EINVAL;
    }
    std::unique_lock<std::shared_mutex> lk(mu_);
    Phase cur = phase_.load(std::memory_order_acquire);
    if (cur == Phase::kInactive) {
      phase_.store(Phase::kGuardActive, std::memory_order_release);
    } else if (cur != Phase::kGuardActive) {
      return -EBUSY;
    }
    auto pit = nodes_.find(parent_wire_ino);
    if (pit == nodes_.end()) return -ENOENT;
    auto &children = children_[parent_wire_ino];
    std::string nm(name);
    auto cit = children.find(nm);
    if (cit != children.end()) {
      if (wire_ino_out) *wire_ino_out = cit->second;
      return -EEXIST;
    }
    const uint64_t nid = next_wire_ino_++;
    PlaceholderDir d;
    d.wire_nodeid = nid;
    d.parent_wire_nodeid = parent_wire_ino;
    d.name = nm;
    d.rel_path = pit->second.rel_path.empty()
                     ? nm
                     : (pit->second.rel_path + "/" + nm);
    d.mode = S_IFDIR | (mode & 07777);
    d.lookup_cnt = 1;
    nodes_[nid] = std::move(d);
    children[nm] = nid;
    if (wire_ino_out) *wire_ino_out = nid;
    return 0;
  }

  // Removes an empty placeholder directory and retires its wire ID into
  // `PremountNodeIdProxy` so any stale kernel reference gets `-ESTALE`.
  int rmdir_placeholder(uint64_t parent_wire_ino, std::string_view name) {
    if (name.empty() || name == "." || name == ".." ||
        name.find('/') != std::string_view::npos) {
      return -EINVAL;
    }
    std::unique_lock<std::shared_mutex> lk(mu_);
    if (phase_.load(std::memory_order_acquire) != Phase::kGuardActive) {
      return -EBUSY;
    }
    auto pit = children_.find(parent_wire_ino);
    if (pit == children_.end()) return -ENOENT;
    std::string nm(name);
    auto cit = pit->second.find(nm);
    if (cit == pit->second.end()) return -ENOENT;
    const uint64_t child_id = cit->second;
    auto gcit = children_.find(child_id);
    if (gcit != children_.end() && !gcit->second.empty()) {
      return -ENOTEMPTY;
    }
    pit->second.erase(cit);
    children_.erase(child_id);
    nodes_.erase(child_id);
    (void)proxy_.retire_wire_id(child_id);
    return 0;
  }

  int lookup_placeholder(uint64_t parent_wire_ino, std::string_view name,
                         PlaceholderDir *out) {
    std::unique_lock<std::shared_mutex> lk(mu_);
    auto it = children_.find(parent_wire_ino);
    if (it == children_.end()) return -ENOENT;
    auto cit = it->second.find(std::string(name));
    if (cit == it->second.end()) return -ENOENT;
    auto nit = nodes_.find(cit->second);
    if (nit == nodes_.end()) return -ENOENT;
    nit->second.lookup_cnt++;
    if (out) *out = nit->second;
    return 0;
  }

  int getattr_placeholder(uint64_t wire_ino, struct stat *st_out) const {
    if (!st_out) return -EINVAL;
    std::shared_lock<std::shared_mutex> lk(mu_);
    auto it = nodes_.find(wire_ino);
    if (it == nodes_.end()) return -ENOENT;
    std::memset(st_out, 0, sizeof(*st_out));
    st_out->st_ino = it->second.wire_nodeid;
    st_out->st_mode = it->second.mode;
    size_t child_cnt = 0;
    auto cit = children_.find(wire_ino);
    if (cit != children_.end()) child_cnt = cit->second.size();
    st_out->st_nlink = static_cast<nlink_t>(2 + child_cnt);
    st_out->st_blksize = 4096;
    return 0;
  }

  int opendir_placeholder(uint64_t wire_ino) const {
    std::shared_lock<std::shared_mutex> lk(mu_);
    return (nodes_.find(wire_ino) != nodes_.end()) ? 0 : -ENOENT;
  }

  uint64_t parent_placeholder_ino(uint64_t wire_ino) const {
    std::shared_lock<std::shared_mutex> lk(mu_);
    auto it = nodes_.find(wire_ino);
    return (it != nodes_.end()) ? it->second.parent_wire_nodeid : 1ULL;
  }

  int statfs_placeholder(struct statvfs *st_out) const {
    if (!st_out) return -EINVAL;
    std::memset(st_out, 0, sizeof(*st_out));
    st_out->f_bsize = 4096;
    st_out->f_frsize = 4096;
    st_out->f_blocks = 1024ULL * 1024ULL;
    st_out->f_bfree = 1024ULL * 1024ULL;
    st_out->f_bavail = 1024ULL * 1024ULL;
    st_out->f_files = 1024ULL * 1024ULL;
    st_out->f_ffree = 1024ULL * 1024ULL;
    st_out->f_namemax = 255;
    return 0;
  }

  std::vector<PlaceholderDir> list_children(uint64_t parent_wire_ino) const {
    std::vector<PlaceholderDir> out;
    std::shared_lock<std::shared_mutex> lk(mu_);
    auto it = children_.find(parent_wire_ino);
    if (it == children_.end()) return out;
    out.reserve(it->second.size());
    for (const auto &kv : it->second) {
      auto nit = nodes_.find(kv.second);
      if (nit != nodes_.end()) out.push_back(nit->second);
    }
    std::sort(out.begin(), out.end(),
              [](const PlaceholderDir &a, const PlaceholderDir &b) {
                return a.name < b.name;
              });
    return out;
  }

  // Phase 1 of two-phase handoff: freezes placeholder mutations and snapshots
  // all persisted placeholder directories (excluding root=1).
  int begin_freeze(std::vector<PlaceholderDir> *persisted_out = nullptr) {
    std::unique_lock<std::shared_mutex> lk(mu_);
    if (phase_.load(std::memory_order_acquire) != Phase::kGuardActive) {
      return -EBUSY;
    }
    phase_.store(Phase::kFreezing, std::memory_order_release);
    if (persisted_out) {
      persisted_out->clear();
      for (const auto &kv : nodes_) {
        if (kv.first != PremountNodeIdProxy::kRootNodeId) {
          persisted_out->push_back(kv.second);
        }
      }
      std::sort(persisted_out->begin(), persisted_out->end(),
                [](const PlaceholderDir &a, const PlaceholderDir &b) {
                  return a.rel_path < b.rel_path;
                });
    }
    return 0;
  }

  void rollback_freeze() {
    std::unique_lock<std::shared_mutex> lk(mu_);
    if (phase_.load(std::memory_order_acquire) == Phase::kFreezing) {
      proxy_.clear_bindings_keep_retired();
      phase_.store(Phase::kGuardActive, std::memory_order_release);
    }
  }

  // Phase 2 of two-phase handoff: resolves every placeholder directory on the
  // newly bound real backend and populates `PremountNodeIdProxy` bijectively.
  // Rejects duplicate backend targets with `-EINVAL` and rolls back cleanly to
  // `kGuardActive` on any failure.
  int activate_backend(BackendResolveFn resolve_fn) {
    if (!resolve_fn) return -EINVAL;
    std::vector<PlaceholderDir> dirs;
    {
      std::shared_lock<std::shared_mutex> lk(mu_);
      if (phase_.load(std::memory_order_acquire) != Phase::kFreezing) {
        return -EINVAL;
      }
      for (const auto &kv : nodes_) {
        if (kv.first != PremountNodeIdProxy::kRootNodeId) {
          dirs.push_back(kv.second);
        }
      }
    }
    // Resolve shallowest parent directories before nested descendants.
    std::sort(dirs.begin(), dirs.end(),
              [](const PlaceholderDir &a, const PlaceholderDir &b) {
                auto depth = [](const std::string &s) {
                  return std::count(s.begin(), s.end(), '/');
                };
                auto da = depth(a.rel_path);
                auto db = depth(b.rel_path);
                if (da != db) return da < db;
                return a.rel_path < b.rel_path;
              });

    std::vector<std::pair<uint64_t, uint64_t>> bindings;
    std::unordered_set<uint64_t> seen_backend_inos;
    bindings.reserve(dirs.size());
    seen_backend_inos.reserve(dirs.size());
    for (const auto &d : dirs) {
      uint64_t backend_ino = 0;
      int rc = resolve_fn(d.rel_path, &backend_ino);
      if (rc != 0 || backend_ino <= PremountNodeIdProxy::kRootNodeId) {
        rollback_freeze();
        return rc != 0 ? rc : -EIO;
      }
      if (!seen_backend_inos.insert(backend_ino).second) {
        rollback_freeze();
        return -EINVAL;
      }
      bindings.emplace_back(d.wire_nodeid, backend_ino);
    }
    std::unique_lock<std::shared_mutex> lk(mu_);
    if (phase_.load(std::memory_order_acquire) != Phase::kFreezing) {
      return -EBUSY;
    }
    proxy_.clear_bindings_keep_retired();
    for (const auto &kv : bindings) {
      int brc = proxy_.bind_checked(kv.first, kv.second);
      if (brc != 0) {
        proxy_.clear_bindings_keep_retired();
        phase_.store(Phase::kGuardActive, std::memory_order_release);
        return brc;
      }
    }
    phase_.store(Phase::kBackendActive, std::memory_order_release);
    return 0;
  }

  int save_proxy_to_file(const std::string &path) const {
    return proxy_.save_to_file(path);
  }

  int load_proxy_from_file(const std::string &path) {
    int rc = proxy_.load_from_file(path);
    if (rc == 0 && proxy_.has_mappings()) {
      std::unique_lock<std::shared_mutex> lk(mu_);
      if (phase_.load(std::memory_order_acquire) == Phase::kInactive) {
        phase_.store(Phase::kBackendActive, std::memory_order_release);
      }
    }
    return rc;
  }

  const PremountNodeIdProxy &node_id_proxy() const { return proxy_; }
  PremountNodeIdProxy &node_id_proxy() { return proxy_; }

 private:
  std::atomic<Phase> phase_{Phase::kInactive};
  mutable std::shared_mutex mu_;
  uint64_t next_wire_ino_ = 2;
  std::unordered_map<uint64_t, PlaceholderDir> nodes_;
  std::unordered_map<uint64_t, std::unordered_map<std::string, uint64_t>>
      children_;
  PremountNodeIdProxy proxy_;
};

}  // namespace OssFileSystem
