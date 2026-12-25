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
enum class ContinuationLockMode : uint8_t {
  kRead = 0,
  kWrite = 1,
};

struct ContinuationLockTarget {
  uint64_t nodeid = 0;
  ContinuationLockMode mode = ContinuationLockMode::kRead;
  // P35-2: Expected node generation/binding epoch (0 = skip check) and
  // FORGET exemption flag so FUSE_FORGET never stalls behind write locks.
  uint64_t expected_generation = 0;
  bool is_forget_exempt = false;
  // P42-8: Optional leaf child name under `nodeid` (parent dir). When set,
  // `nodeid` and all ancestors are locked in SHARED READ mode while the
  // leaf key `(nodeid, leaf_name)` is locked exclusively — unlocking full
  // sibling concurrency within the same directory!
  std::string leaf_name;
};

struct ContinuationGrant {
  uint64_t grant_id = 0;
  std::vector<uint64_t> read_nodes;
  std::vector<uint64_t> write_nodes;
  std::vector<std::string> leaf_write_keys;
  std::vector<std::string> resolved_paths;
};

class ContinuationScopedGrant;

class AsyncContinuationPathLock {
 public:
  static constexpr uint64_t kRootNodeId = 1;
  static constexpr size_t kMaxPathDepth = 4096;

  using LockMode = ContinuationLockMode;
  using LockTarget = ContinuationLockTarget;
  using ParentResolver = std::function<bool(uint64_t nodeid, uint64_t *parent_out,
                                            std::string *name_out)>;
  using GenerationResolver = std::function<bool(uint64_t nodeid, uint64_t *gen_out)>;
  using Grant = ContinuationGrant;
  using Continuation = std::function<void(int err, Grant grant)>;
  using ScopedGrant = ContinuationScopedGrant;

  struct Stats {
    uint64_t immediate_grants = 0;
    uint64_t queued_grants = 0;
    uint64_t interrupted_waiters = 0;
    uint64_t eloop_rejections = 0;
    size_t current_queued = 0;
    size_t active_grants = 0;
  };

  explicit AsyncContinuationPathLock(size_t max_waiters = 8192)
      : max_waiters_(std::max<size_t>(1, max_waiters)) {}

  // P42-8: Closes the path lock table and wakes all queued waiters with
  // `-ESHUTDOWN` strictly outside `mu_`.
  size_t close() {
    std::vector<Continuation> drained;
    {
      std::lock_guard<std::mutex> lk(mu_);
      closed_ = true;
      for (auto &w : waiters_) {
        if (w && !w->completed) {
          w->completed = true;
          waiter_index_.erase(w->waiter_id);
          if (w->continuation) drained.push_back(std::move(w->continuation));
        }
      }
      waiters_.clear();
      waiter_index_.clear();
    }
    for (auto &cb : drained) {
      call_without_node_context(std::move(cb), -ESHUTDOWN, Grant{});
    }
    return drained.size();
  }

  bool is_closed() const {
    std::lock_guard<std::mutex> lk(mu_);
    return closed_;
  }

  // G71-P2-05: Owning RAII barrier acquired by `try_acquire_idle()` /
  // `try_acquire_idle_guard()`. Prevents TOCTOU races by blocking new grants
  // (queuing them cleanly) until the guard is released.
  class IdleGuard {
   public:
    IdleGuard() = default;
    IdleGuard(AsyncContinuationPathLock *owner, bool acquired)
        : owner_(owner), acquired_(acquired) {}
    ~IdleGuard() { reset(); }
    IdleGuard(const IdleGuard &) = delete;
    IdleGuard &operator=(const IdleGuard &) = delete;
    IdleGuard(IdleGuard &&o) noexcept
        : owner_(o.owner_), acquired_(o.acquired_) {
      o.owner_ = nullptr;
      o.acquired_ = false;
    }
    IdleGuard &operator=(IdleGuard &&o) noexcept {
      if (this != &o) {
        reset();
        owner_ = o.owner_;
        acquired_ = o.acquired_;
        o.owner_ = nullptr;
        o.acquired_ = false;
      }
      return *this;
    }
    explicit operator bool() const { return acquired_; }
    bool acquired() const { return acquired_; }
    void reset() {
      if (acquired_ && owner_) {
        acquired_ = false;
        AsyncContinuationPathLock *own = owner_;
        owner_ = nullptr;
        own->release_idle_barrier();
      }
    }

   private:
    AsyncContinuationPathLock *owner_ = nullptr;
    bool acquired_ = false;
  };

  // Read-only snapshot check for diagnostics.
  bool is_idle() const {
    std::lock_guard<std::mutex> lk(mu_);
    return active_grants_.empty() && waiter_index_.empty() &&
           !idle_barrier_held_;
  }

  // P53 (P2-19) + G71-P2-05: Atomically acquires an exclusive idle barrier
  // iff the table has zero active grants, zero queued waiters, and no existing
  // idle barrier. Returns a bool-convertible owning `IdleGuard`.
  IdleGuard try_acquire_idle() {
    std::lock_guard<std::mutex> lk(mu_);
    if (!active_grants_.empty() || !waiter_index_.empty() ||
        idle_barrier_held_) {
      return IdleGuard{};
    }
    idle_barrier_held_ = true;
    return IdleGuard(this, true);
  }

  IdleGuard try_acquire_idle_guard() { return try_acquire_idle(); }

  // G71-P2-05: Register an optional callback executed atomically under `mu_`
  // immediately before transitioning from active to completely idle.
  void set_before_idle_callback(std::function<void()> cb) {
    std::lock_guard<std::mutex> lk(mu_);
    before_idle_cb_ = std::move(cb);
  }

  // Submits a non-blocking path lock acquisition for one or two target nodes
  // (e.g. `rename(src, dst)`). Resolvers are ALWAYS invoked strictly OUTSIDE
  // `mu_` (eliminating lock inversion with `inodes_map_lck_`), and queued
  // continuations are bounded by `max_waiters_` (-ENOMEM on overflow).
  uint64_t run_with_paths_async(const std::vector<LockTarget> &targets,
                                ParentResolver resolver,
                                Continuation continuation,
                                bool *out_queued = nullptr,
                                GenerationResolver gen_resolver = nullptr) {
    if (out_queued) *out_queued = false;
    if (!continuation) return 0;

    // P42-8: Resolve ancestor chains & generations strictly OUTSIDE mu_!
    ResolvedPlan plan;
    int resolve_err = resolve_targets_unlocked(targets, resolver, gen_resolver,
                                               &plan);

    Grant immediate_grant;
    int immediate_err = 0;
    uint64_t queued_id = 0;
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (closed_) {
        immediate_err = -ESHUTDOWN;
      } else if (resolve_err != 0) {
        immediate_err = resolve_err;
        if (immediate_err == -ELOOP) eloop_rejections_++;
      } else {
        immediate_err = try_commit_plan_locked(plan, &immediate_grant);
        if (immediate_err == 0) {
          immediate_grants_++;
        } else if (immediate_err == -EAGAIN) {
          if (waiter_index_.size() >= max_waiters_) {
            immediate_err = -ENOMEM;
          } else {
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
          }
        }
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
      if (active_grants_.empty() && waiter_index_.empty() &&
          !idle_barrier_held_ && before_idle_cb_) {
        before_idle_cb_();
      }
    }
    if (cb) {
      call_without_node_context(std::move(cb), -EINTR, Grant{});
    }
    return true;
  }

  // Releases a previously granted lock set and wakes any newly unblocked
  // continuations strictly outside mu_ via an iterative off-stack trampoline
  // (preventing stack overflow under deep release-chain cascades!).
  // Optional `before_idle` (and any registered `before_idle_cb_`) executes
  // atomically under `mu_` right as the lock transitions to idle.
  void release(const Grant &grant,
               std::function<void()> before_idle = nullptr) {
    if (grant.grant_id == 0) return;
    std::vector<std::shared_ptr<Waiter>> candidates;
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (active_grants_.erase(grant.grant_id) == 0) return;
      for (const auto &lk_key : grant.leaf_write_keys) {
        leaf_writers_.erase(lk_key);
      }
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
      // Snapshot non-completed queued waiters to resolve OUTSIDE mu_.
      candidates.reserve(waiters_.size());
      for (auto &w : waiters_) {
        if (w && !w->completed) candidates.push_back(w);
      }
      if (candidates.empty()) {
        if (active_grants_.empty() && waiter_index_.empty() &&
            !idle_barrier_held_) {
          if (before_idle) before_idle();
          if (before_idle_cb_) before_idle_cb_();
        }
        return;
      }
    }

    drain_candidates_unlocked(candidates, std::move(before_idle));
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

  struct ResolvedPlan {
    std::unordered_set<uint64_t> want_write;
    std::unordered_set<uint64_t> want_read;
    std::unordered_set<std::string> want_leaf_writes;
    std::vector<std::string> resolved_paths;
  };

  static std::string make_leaf_key(uint64_t parent_nid,
                                   std::string_view leaf_name) {
    std::string k = std::to_string(parent_nid);
    k.push_back('\x1f');
    k.append(leaf_name.data(), leaf_name.size());
    return k;
  }

  // P42-8: Resolves full ancestor chain & generations strictly OUTSIDE mu_!
  static int resolve_targets_unlocked(const std::vector<LockTarget> &targets,
                                      const ParentResolver &resolver,
                                      const GenerationResolver &gen_resolver,
                                      ResolvedPlan *plan) {
    if (!resolver) return -EINVAL;
    plan->want_write.clear();
    plan->want_read.clear();
    plan->want_leaf_writes.clear();
    plan->resolved_paths.clear();
    plan->resolved_paths.reserve(targets.size());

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
        plan->resolved_paths.emplace_back();
        continue;
      }
      if (!t.leaf_name.empty()) {
        // Leaf-keyed lock: lock parent dir + ancestors in SHARED READ mode,
        // and lock only `(parent_nodeid, leaf_name)` exclusively!
        if (t.nodeid != kRootNodeId) {
          plan->want_read.insert(t.nodeid);
        }
        plan->want_leaf_writes.insert(make_leaf_key(t.nodeid, t.leaf_name));
      } else if (t.mode == LockMode::kWrite) {
        plan->want_write.insert(t.nodeid);
      } else {
        plan->want_read.insert(t.nodeid);
      }

      std::unordered_set<uint64_t> visited;
      std::vector<std::string> comps;
      if (!t.leaf_name.empty()) comps.push_back(t.leaf_name);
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
          plan->want_read.insert(parent);
        }
        if (parent == 0) return -ESTALE;
        cur = parent;
      }

      if (comps.empty()) {
        plan->resolved_paths.emplace_back("/");
      } else {
        std::string full;
        for (auto it = comps.rbegin(); it != comps.rend(); ++it) {
          full.push_back('/');
          full.append(*it);
        }
        plan->resolved_paths.push_back(std::move(full));
      }
    }

    // Any node requested for both read and write is acquired exclusively as write.
    for (uint64_t wn : plan->want_write) {
      plan->want_read.erase(wn);
    }
    return 0;
  }

  int try_commit_plan_locked(const ResolvedPlan &plan, Grant *out) {
    if (idle_barrier_held_) {
      return -EAGAIN;
    }
    // Conflict check (all-or-nothing, zero partial lock leaks).
    for (const auto &lk_key : plan.want_leaf_writes) {
      if (leaf_writers_.count(lk_key) != 0) {
        return -EAGAIN;
      }
    }
    for (uint64_t wn : plan.want_write) {
      auto it = states_.find(wn);
      if (it != states_.end() &&
          (it->second.readers > 0 || it->second.writers > 0)) {
        return -EAGAIN;
      }
    }
    for (uint64_t rn : plan.want_read) {
      auto it = states_.find(rn);
      if (it != states_.end() && it->second.writers > 0) {
        return -EAGAIN;
      }
    }

    // Commit acquisition!
    Grant g;
    g.grant_id = next_grant_id_++;
    g.read_nodes.assign(plan.want_read.begin(), plan.want_read.end());
    g.write_nodes.assign(plan.want_write.begin(), plan.want_write.end());
    g.leaf_write_keys.assign(plan.want_leaf_writes.begin(),
                             plan.want_leaf_writes.end());
    g.resolved_paths = plan.resolved_paths;
    for (const auto &lk_key : g.leaf_write_keys) {
      leaf_writers_.insert(lk_key);
    }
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

  void release_idle_barrier() {
    std::vector<std::shared_ptr<Waiter>> candidates;
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (!idle_barrier_held_) return;
      idle_barrier_held_ = false;
      candidates.reserve(waiters_.size());
      for (auto &w : waiters_) {
        if (w && !w->completed) candidates.push_back(w);
      }
      if (candidates.empty()) {
        if (active_grants_.empty() && waiter_index_.empty() &&
            before_idle_cb_) {
          before_idle_cb_();
        }
        return;
      }
    }
    drain_candidates_unlocked(candidates, nullptr);
  }

  void drain_candidates_unlocked(
      const std::vector<std::shared_ptr<Waiter>> &candidates,
      std::function<void()> before_idle) {
    struct ReadyDispatch {
      Continuation cb;
      int err = 0;
      Grant grant;
    };
    struct ResolvedCandidate {
      std::shared_ptr<Waiter> w;
      int resolve_err = 0;
      ResolvedPlan plan;
    };
    std::vector<ResolvedCandidate> resolved;
    resolved.reserve(candidates.size());
    for (auto &w : candidates) {
      ResolvedCandidate rc;
      rc.w = w;
      rc.resolve_err =
          resolve_targets_unlocked(w->targets, w->resolver, w->gen_resolver,
                                   &rc.plan);
      resolved.push_back(std::move(rc));
    }

    std::vector<ReadyDispatch> ready;
    {
      std::lock_guard<std::mutex> lk(mu_);
      for (auto &rc : resolved) {
        auto &w = rc.w;
        if (w->completed) continue;
        if (closed_) {
          w->completed = true;
          waiter_index_.erase(w->waiter_id);
          ready.push_back(ReadyDispatch{std::move(w->continuation), -ESHUTDOWN,
                                        Grant{}});
          continue;
        }
        Grant g;
        int err = rc.resolve_err;
        if (err == 0) {
          err = try_commit_plan_locked(rc.plan, &g);
        }
        if (err == -EAGAIN) continue;
        w->completed = true;
        waiter_index_.erase(w->waiter_id);
        if (err == 0) {
          queued_grants_++;
        } else if (err == -ELOOP) {
          eloop_rejections_++;
        }
        ready.push_back(
            ReadyDispatch{std::move(w->continuation), err, std::move(g)});
      }
      while (!waiters_.empty() &&
             (!waiters_.front() || waiters_.front()->completed)) {
        waiters_.pop_front();
      }
      if (waiters_.size() > waiter_index_.size() * 2 + 64) {
        std::deque<std::shared_ptr<Waiter>> compact;
        for (auto &w : waiters_) {
          if (w && !w->completed) compact.push_back(std::move(w));
        }
        waiters_ = std::move(compact);
      }
      if (active_grants_.empty() && waiter_index_.empty() &&
          !idle_barrier_held_) {
        if (before_idle) before_idle();
        if (before_idle_cb_) before_idle_cb_();
      }
    }

    // P42-8: Iterative off-stack trampoline prevents stack overflow if a
    // continuation calls release() re-entrantly on the same thread!
    thread_local std::deque<ReadyDispatch> tl_trampoline;
    thread_local bool tl_draining = false;
    for (auto &d : ready) {
      if (d.cb) tl_trampoline.push_back(std::move(d));
    }
    if (tl_draining) return;
    tl_draining = true;
    struct DrainReset {
      bool *flag;
      ~DrainReset() { *flag = false; }
    } dr{&tl_draining};
    while (!tl_trampoline.empty()) {
      auto d = std::move(tl_trampoline.front());
      tl_trampoline.pop_front();
      if (d.cb) {
        call_without_node_context(std::move(d.cb), d.err, std::move(d.grant));
      }
    }
  }

  mutable std::mutex mu_;
  size_t max_waiters_ = 8192;
  bool closed_ = false;
  bool idle_barrier_held_ = false;
  std::function<void()> before_idle_cb_;
  std::unordered_map<uint64_t, NodeLockState> states_;
  std::unordered_set<std::string> leaf_writers_;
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

class ContinuationScopedGrant {
 public:
  ContinuationScopedGrant(AsyncContinuationPathLock *lock, ContinuationGrant g)
      : lock_(lock),
        grant_(std::move(g)),
        active_(lock != nullptr && g.grant_id != 0) {}
  ~ContinuationScopedGrant() { reset(); }
  ContinuationScopedGrant(const ContinuationScopedGrant &) = delete;
  ContinuationScopedGrant &operator=(const ContinuationScopedGrant &) = delete;
  ContinuationScopedGrant(ContinuationScopedGrant &&o) noexcept
      : lock_(o.lock_), grant_(std::move(o.grant_)), active_(o.active_) {
    o.active_ = false;
  }
  void reset() {
    if (active_ && lock_) {
      active_ = false;
      lock_->release(grant_);
    }
  }
  const ContinuationGrant &grant() const { return grant_; }

 private:
  AsyncContinuationPathLock *lock_ = nullptr;
  ContinuationGrant grant_;
  bool active_ = false;
};

}  // namespace OssFileSystem
