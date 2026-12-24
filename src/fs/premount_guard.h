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
#include <sys/stat.h>

#include <atomic>
#include <cstdint>
#include <cstring>
#include <functional>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace OssFileSystem {

// P39-3 (ByteFuse premount_raw_fuse.cc): Wire-level finite-cycle bijective
// NodeID proxy. Guarantees a 1-to-1 bijection between kernel-facing wire
// NodeIDs (`wire_ino`) and backend NodeIDs (`backend_ino`) across warm-pool
// pre-mount activation, so pre-mounted placeholder directories transition to
// real backend directories with ZERO NodeID collisions and ZERO `-ESTALE`.
//
// Invariant:
//   - Root NodeID `1` is always fixed (`1 <-> 1`).
//   - Binding `(wire_id -> backend_id)` constructs/maintains a finite
//     permutation cycle: if `backend_id` was previously mapped from another
//     wire ID or occupies `wire_id`'s domain, cycles are closed cleanly so
//     both `wire_to_backend(w)` and `backend_to_wire(b)` are strict bijections
//     for ALL `id >= 1`.
class PremountNodeIdProxy {
 public:
  static constexpr uint64_t kRootNodeId = 1;

  PremountNodeIdProxy() = default;

  // Binds `wire_ino` to `backend_ino` as a strict bijection, preserving
  // finite-cycle permutation closure across all previously bound IDs.
  // Returns false only if either ID is 0 or one is root (1) while the other isn't.
  bool bind(uint64_t wire_ino, uint64_t backend_ino) {
    if (wire_ino == 0 || backend_ino == 0) return false;
    if ((wire_ino == kRootNodeId) != (backend_ino == kRootNodeId)) return false;
    if (wire_ino == kRootNodeId) return true;

    std::unique_lock<std::shared_mutex> lk(mu_);
    uint64_t cur_b = wire_to_backend_locked(wire_ino);
    if (cur_b == backend_ino) return true;
    // Standard transposition on the finite permutation: swap the images of
    // `wire_ino` and `prev_w = backend_to_wire(backend_ino)` so every node
    // remains uniquely invertible with zero collisions.
    uint64_t prev_w = backend_to_wire_locked(backend_ino);
    set_pair_locked(wire_ino, backend_ino);
    set_pair_locked(prev_w, cur_b);
    return true;
  }

  uint64_t to_backend(uint64_t wire_ino) const {
    if (wire_ino <= kRootNodeId) return wire_ino;
    std::shared_lock<std::shared_mutex> lk(mu_);
    return wire_to_backend_locked(wire_ino);
  }

  uint64_t to_wire(uint64_t backend_ino) const {
    if (backend_ino <= kRootNodeId) return backend_ino;
    std::shared_lock<std::shared_mutex> lk(mu_);
    return backend_to_wire_locked(backend_ino);
  }

  size_t mapped_entries() const {
    std::shared_lock<std::shared_mutex> lk(mu_);
    return w2b_.size();
  }

  void reset() {
    std::unique_lock<std::shared_mutex> lk(mu_);
    w2b_.clear();
    b2w_.clear();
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

  mutable std::shared_mutex mu_;
  std::unordered_map<uint64_t, uint64_t> w2b_;
  std::unordered_map<uint64_t, uint64_t> b2w_;
};

// P39-3 (ByteFuse premount_guard.cc): Warm-pool PreMountGuardFs with
// placeholder directory persistence and two-phase freeze -> activate/rollback
// handoff to a real backend filesystem.
//
// Lifecycle:
//   1. `kGuardActive`: serves root (ino=1) and pre-created placeholder
//      subdirectories (e.g., `/data`, `/models`) cleanly in-memory before any
//      bucket/credentials are bound (zero remote RPCs during sandbox cold boot).
//   2. `begin_freeze()`: transitions `kGuardActive -> kFreezing`, quiescing
//      placeholder mutations and exporting all persisted placeholder paths
//      `(wire_nodeid, rel_path)` so the real backend can resolve/bind them.
//   3. `activate_backend(resolver_fn)`: binds every placeholder `wire_nodeid`
//      to its real backend `backend_nodeid` inside `PremountNodeIdProxy` and
//      atomically transitions `kFreezing -> kActivated`. On any error,
//      `rollback_freeze()` restores `kGuardActive` and clears partial mappings.
class PreMountGuardFs {
 public:
  enum class Phase : uint8_t {
    kGuardActive = 0,
    kFreezing = 1,
    kActivated = 2,
  };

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

  // Creates (or returns existing) placeholder directory under `parent_wire_ino`.
  int mkdir_placeholder(uint64_t parent_wire_ino, std::string_view name,
                        mode_t mode, uint64_t *wire_ino_out = nullptr) {
    if (name.empty() || name == "." || name == ".." ||
        name.find('/') != std::string_view::npos) {
      return -EINVAL;
    }
    std::unique_lock<std::shared_mutex> lk(mu_);
    if (phase_.load(std::memory_order_acquire) != Phase::kGuardActive) {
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
    st_out->st_nlink = 2;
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
    }
    return 0;
  }

  void rollback_freeze() {
    std::unique_lock<std::shared_mutex> lk(mu_);
    if (phase_.load(std::memory_order_acquire) == Phase::kFreezing) {
      proxy_.reset();
      phase_.store(Phase::kGuardActive, std::memory_order_release);
    }
  }

  // Phase 2 of two-phase handoff: resolves every placeholder directory on the
  // newly bound real backend and populates `PremountNodeIdProxy` bijectively.
  // Rolls back cleanly to `kGuardActive` on any failure.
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
    std::vector<std::pair<uint64_t, uint64_t>> bindings;
    bindings.reserve(dirs.size());
    for (const auto &d : dirs) {
      uint64_t backend_ino = 0;
      int rc = resolve_fn(d.rel_path, &backend_ino);
      if (rc != 0 || backend_ino <= PremountNodeIdProxy::kRootNodeId) {
        rollback_freeze();
        return rc != 0 ? rc : -EIO;
      }
      bindings.emplace_back(d.wire_nodeid, backend_ino);
    }
    std::unique_lock<std::shared_mutex> lk(mu_);
    if (phase_.load(std::memory_order_acquire) != Phase::kFreezing) {
      return -EBUSY;
    }
    proxy_.reset();
    for (const auto &kv : bindings) {
      if (!proxy_.bind(kv.first, kv.second)) {
        proxy_.reset();
        phase_.store(Phase::kGuardActive, std::memory_order_release);
        return -EIO;
      }
    }
    phase_.store(Phase::kActivated, std::memory_order_release);
    return 0;
  }

  const PremountNodeIdProxy &node_id_proxy() const { return proxy_; }
  PremountNodeIdProxy &node_id_proxy() { return proxy_; }

 private:
  std::atomic<Phase> phase_{Phase::kGuardActive};
  mutable std::shared_mutex mu_;
  uint64_t next_wire_ino_ = 2;
  std::unordered_map<uint64_t, PlaceholderDir> nodes_;
  std::unordered_map<uint64_t, std::unordered_map<std::string, uint64_t>>
      children_;
  PremountNodeIdProxy proxy_;
};

}  // namespace OssFileSystem
