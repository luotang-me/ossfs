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

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace OssFileSystem {

// P32-2: True Non-Blocking Continuation Ancestor Path Lock
// (aligned with ByteFuse `RunWithPathsAsync` + `CallWithoutNodeContext`).
//
// Properties:
//   1. ZERO parked OS threads or condition_variable waits: contended requests
//      enqueue a lightweight continuation closure and return immediately.
//   2. `CallWithoutNodeContext`: continuations are ALWAYS invoked completely
//      outside the internal lock-table mutex, eliminating lock-inversion
//      deadlocks and allowing re-entrant path operations cleanly.
//   3. `FUSE_INTERRUPT` queued cancellation: `cancel_waiter(id)` cancels a
//      queued continuation atomically and delivers `-EINTR` exactly once.
//   4. Ancestor cycle detection (`-ELOOP`): detects parent-pointer cycles or
//      depth > kMaxPathDepth without infinite loops.
class AsyncContinuationPathLock {
 public:
  static constexpr uint64_t kRootNodeId = 1;
  static constexpr size_t kMaxPathDepth = 4096;

  enum class LockMode : uint8_t {
    kRead = 0,
    kWrite = 1,
  };

  struct LockTarget {
    uint64_t nodeid = 0;
    LockMode mode = LockMode::kRead;
    // P35-2: Expected node generation/binding epoch (0 = skip check) and
    // FORGET exemption flag so FUSE_FORGET never stalls behind write locks.
    uint64_t expected_generation = 0;
    bool is_forget_exempt = false;
  };

  using ParentResolver = std::function<bool(uint64_t nodeid, uint64_t *parent_out,
                                            std::string *name_out)>;
  using GenerationResolver = std::function<bool(uint64_t nodeid, uint64_t *gen_out)>;

  struct Grant {
    uint64_t grant_id = 0;
    std::vector<uint64_t> read_nodes;
    std::vector<uint64_t> write_nodes;
    std::vector<std::string> resolved_paths;
  };

  // Callback invoked with `(err, grant)`. When `err == 0`, the caller owns
  // `grant` and MUST call `release(grant)` when finished (or wrap in ScopedGrant).
  using Continuation = std::function<void(int err, Grant grant)>;

  class ScopedGrant {
   public:
    ScopedGrant(AsyncContinuationPathLock *lock, Grant g)
        : lock_(lock), grant_(std::move(g)), active_(lock != nullptr && g.grant_id != 0) {}
    ~ScopedGrant() { reset(); }
    ScopedGrant(const ScopedGrant &) = delete;
    ScopedGrant &operator=(const ScopedGrant &) = delete;
    ScopedGrant(ScopedGrant &&o) noexcept
        : lock_(o.lock_), grant_(std::move(o.grant_)), active_(o.active_) {
      o.active_ = false;
    }
    void reset() {
      if (active_ && lock_) {
        active_ = false;
        lock_->release(grant_);
      }
    }
    const Grant &grant() const { return grant_; }

   private:
    AsyncContinuationPathLock *lock_ = nullptr;
    Grant grant_;
    bool active_ = false;
  };

  struct Stats {
    uint64_t immediate_grants = 0;
    uint64_t queued_grants = 0;
    uint64_t interrupted_waiters = 0;
    uint64_t eloop_rejections = 0;
    size_t current_queued = 0;
    size_t active_grants = 0;
  };

  // Submits a non-blocking path lock acquisition for one or two target nodes
  // (e.g. `rename(src, dst)`). Returns:
  //   - `0` if the continuation was already executed synchronously (outside mu_)
  //   - `waiter_id > 0` if contended and queued asynchronously (zero thread block!)
  // Pass `out_queued != nullptr` to distinguish queued vs immediate execution.
  uint64_t run_with_paths_async(const std::vector<LockTarget> &targets,
                                ParentResolver resolver,
                                Continuation continuation,
                                bool *out_queued = nullptr,
                                GenerationResolver gen_resolver = nullptr) {
    if (out_queued) *out_queued = false;
    if (!continuation) return 0;

    Grant immediate_grant;
    int immediate_err = 0;
    uint64_t queued_id = 0;
    {
      std::lock_guard<std::mutex> lk(mu_);
      immediate_err =
          try_acquire_locked(targets, resolver, gen_resolver, &immediate_grant);
      if (immediate_err == 0) {
        immediate_grants_++;
      } else if (immediate_err == -EAGAIN) {
        auto w = std::make_shared<Waiter>();
        w->waiter_id = next_waiter_id_++;
        w->targets = targets;
        w->resolver = std::move(resolver);
        w->gen_resolver = std::move(gen_resolver);
        w->continuation = std::move(continuation);
        waiters_.push_back(w);
        waiter_index_[w->waiter_id] = w;
        queued_id = w->waiter_id;
        if (out_queued) *out_queued = true;
        return queued_id;
      } else if (immediate_err == -ELOOP) {
        eloop_rejections_++;
      }
    }
    // CallWithoutNodeContext: execute continuation strictly OUTSIDE mu_!
    call_without_node_context(std::move(continuation), immediate_err,
                              std::move(immediate_grant));
    return 0;
  }

  // Cancels a queued continuation on FUSE_INTERRUPT; invokes it exactly once
  // with `-EINTR` outside mu_. Returns true if cancelled before grant.
  bool cancel_waiter(uint64_t waiter_id) {
    Continuation cb;
    {
      std::lock_guard<std::mutex> lk(mu_);
      auto it = waiter_index_.find(waiter_id);
      if (it == waiter_index_.end()) return false;
      auto w = it->second;
      if (w->completed) return false;
      w->completed = true;
      cb = std::move(w->continuation);
      waiter_index_.erase(it);
      interrupted_waiters_++;
    }
    if (cb) {
      call_without_node_context(std::move(cb), -EINTR, Grant{});
    }
    return true;
  }

  // Releases a previously granted lock set and wakes any newly unblocked
  // continuations (all executed outside mu_ via CallWithoutNodeContext).
  void release(const Grant &grant) {
    if (grant.grant_id == 0) return;
    struct ReadyDispatch {
      Continuation cb;
      int err = 0;
      Grant grant;
    };
    std::vector<ReadyDispatch> ready;
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (active_grants_.erase(grant.grant_id) == 0) return;
      for (uint64_t nid : grant.write_nodes) {
        auto it = states_.find(nid);
        if (it != states_.end()) {
          it->second.writers =
              it->second.writers > 0 ? it->second.writers - 1 : 0;
          if (it->second.readers == 0 && it->second.writers == 0) {
            states_.erase(it);
          }
        }
      }
      for (uint64_t nid : grant.read_nodes) {
        auto it = states_.find(nid);
        if (it != states_.end()) {
          it->second.readers =
              it->second.readers > 0 ? it->second.readers - 1 : 0;
          if (it->second.readers == 0 && it->second.writers == 0) {
            states_.erase(it);
          }
        }
      }

      // FIFO fairness scan: attempt to satisfy queued waiters in order.
      std::deque<std::shared_ptr<Waiter>> remaining;
      while (!waiters_.empty()) {
        auto w = std::move(waiters_.front());
        waiters_.pop_front();
        if (w->completed) continue;
        Grant g;
        int err = try_acquire_locked(w->targets, w->resolver, w->gen_resolver, &g);
        if (err == -EAGAIN) {
          remaining.push_back(std::move(w));
          continue;
        }
        w->completed = true;
        waiter_index_.erase(w->waiter_id);
        if (err == 0) {
          queued_grants_++;
        } else if (err == -ELOOP) {
          eloop_rejections_++;
        }
        ready.push_back(ReadyDispatch{std::move(w->continuation), err, std::move(g)});
      }
      waiters_ = std::move(remaining);
    }

    // CallWithoutNodeContext: fire all ready continuations outside mu_!
    for (auto &d : ready) {
      if (d.cb) {
        call_without_node_context(std::move(d.cb), d.err, std::move(d.grant));
      }
    }
  }

  // Verifies whether the current thread is inside CallWithoutNodeContext
  // (never holding mu_) — useful for invariants & tests.
  static bool in_detached_continuation_context() {
    return tls_in_continuation();
  }

  Stats stats() const {
    std::lock_guard<std::mutex> lk(mu_);
    return Stats{immediate_grants_,    queued_grants_,
                 interrupted_waiters_, eloop_rejections_,
                 waiter_index_.size(), active_grants_.size()};
  }

 private:
  struct NodeLockState {
    uint32_t readers = 0;
    uint32_t writers = 0;
  };

  struct Waiter {
    uint64_t waiter_id = 0;
    std::vector<LockTarget> targets;
    ParentResolver resolver;
    GenerationResolver gen_resolver;
    Continuation continuation;
    bool completed = false;
  };

  static bool &tls_in_continuation() {
    thread_local bool inside = false;
    return inside;
  }

  static void call_without_node_context(Continuation cb, int err, Grant g) {
    bool prev = tls_in_continuation();
    tls_in_continuation() = true;
    cb(err, std::move(g));
    tls_in_continuation() = prev;
  }

  // Resolves full ancestor chain for each target, checks for cycles (-ELOOP),
  // deduplicates read/write nodes (upgrading read+write on same node -> write),
  // validates expected generation (-ESTALE), exempts FORGET targets, and
  // either acquires all atomically or returns -EAGAIN with zero side effects.
  int try_acquire_locked(const std::vector<LockTarget> &targets,
                         const ParentResolver &resolver,
                         const GenerationResolver &gen_resolver, Grant *out) {
    if (!resolver) return -EINVAL;
    std::unordered_set<uint64_t> want_write;
    std::unordered_set<uint64_t> want_read;
    std::vector<std::string> resolved_paths;
    resolved_paths.reserve(targets.size());

    for (const auto &t : targets) {
      if (t.nodeid == 0) return -ENOENT;
      if (t.expected_generation != 0 && gen_resolver) {
        uint64_t actual_gen = 0;
        if (!gen_resolver(t.nodeid, &actual_gen) ||
            actual_gen != t.expected_generation) {
          return -ESTALE;
        }
      }
      if (t.is_forget_exempt) {
        resolved_paths.emplace_back();
        continue;
      }
      if (t.mode == LockMode::kWrite) {
        want_write.insert(t.nodeid);
      } else {
        want_read.insert(t.nodeid);
      }

      std::unordered_set<uint64_t> visited;
      std::vector<std::string> comps;
      uint64_t cur = t.nodeid;
      size_t depth = 0;
      while (cur != kRootNodeId) {
        if (!visited.insert(cur).second || ++depth > kMaxPathDepth) {
          return -ELOOP;
        }
        uint64_t parent = 0;
        std::string name;
        if (!resolver(cur, &parent, &name)) {
          return -ESTALE;
        }
        if (!name.empty()) comps.push_back(std::move(name));
        if (parent != kRootNodeId && parent != 0) {
          want_read.insert(parent);
        }
        if (parent == 0) return -ESTALE;
        cur = parent;
      }

      if (comps.empty()) {
        resolved_paths.emplace_back("/");
      } else {
        std::string full;
        for (auto it = comps.rbegin(); it != comps.rend(); ++it) {
          full.push_back('/');
          full.append(*it);
        }
        resolved_paths.push_back(std::move(full));
      }
    }

    // Any node requested for both read and write is acquired exclusively as write.
    for (uint64_t wn : want_write) {
      want_read.erase(wn);
    }

    // Conflict check (all-or-nothing, zero partial lock leaks).
    for (uint64_t wn : want_write) {
      auto it = states_.find(wn);
      if (it != states_.end() && (it->second.readers > 0 || it->second.writers > 0)) {
        return -EAGAIN;
      }
    }
    for (uint64_t rn : want_read) {
      auto it = states_.find(rn);
      if (it != states_.end() && it->second.writers > 0) {
        return -EAGAIN;
      }
    }

    // Commit acquisition!
    Grant g;
    g.grant_id = next_grant_id_++;
    g.read_nodes.assign(want_read.begin(), want_read.end());
    g.write_nodes.assign(want_write.begin(), want_write.end());
    g.resolved_paths = std::move(resolved_paths);
    for (uint64_t wn : g.write_nodes) {
      states_[wn].writers++;
    }
    for (uint64_t rn : g.read_nodes) {
      states_[rn].readers++;
    }
    active_grants_.insert(g.grant_id);
    if (out) *out = std::move(g);
    return 0;
  }

  mutable std::mutex mu_;
  std::unordered_map<uint64_t, NodeLockState> states_;
  std::deque<std::shared_ptr<Waiter>> waiters_;
  std::unordered_map<uint64_t, std::shared_ptr<Waiter>> waiter_index_;
  std::unordered_set<uint64_t> active_grants_;
  uint64_t next_waiter_id_ = 1;
  uint64_t next_grant_id_ = 1;
  uint64_t immediate_grants_ = 0;
  uint64_t queued_grants_ = 0;
  uint64_t interrupted_waiters_ = 0;
  uint64_t eloop_rejections_ = 0;
};

}  // namespace OssFileSystem
