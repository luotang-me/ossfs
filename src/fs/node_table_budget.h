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

#include <atomic>
#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <string>

namespace OssFileSystem {

// P16-C2 (ByteFuse NodeTableBudget + NodeAdmissionQueue):
// Process-wide lock-free dual-dimension (inode count + estimated RAM bytes)
// inode table budget across all co-located mounts:
//   - Reserves 10% headroom exclusively for AdmissionClass::kReaddir so
//     bulk directory listing / traversal is never starved by point-lookup floods.
//   - Two-phase `ReservePending` -> `CommitPending` / `CancelPending` prevents
//     over-admission under high concurrency while keeping the hot path lock-free.
//   - Non-blocking `NodeAdmissionQueue` queues deferred waiter callbacks when
//     budget is temporarily saturated and wakes them strictly FIFO on release.
enum class NodeAdmissionClass : uint8_t {
  kOrdinary = 0,
  kReaddir = 1,  // Allowed into the final 10% reserved headroom
};

struct NodeBudgetReservation {
  uint64_t count = 0;
  uint64_t bytes = 0;
  bool active = false;
};

class NodeTableBudget {
 public:
  static constexpr uint64_t kDefaultMaxNodes = 1000000;
  static constexpr uint64_t kDefaultMaxBytes = 512ULL * 1024 * 1024;
  static constexpr uint64_t kReaddirReservePct = 10;

  struct Snapshot {
    uint64_t max_nodes = 0;
    uint64_t max_bytes = 0;
    uint64_t active_nodes = 0;
    uint64_t active_bytes = 0;
    uint64_t pending_nodes = 0;
    uint64_t pending_bytes = 0;
    uint64_t reserved_hits = 0;
    uint64_t ordinary_rejects = 0;
    uint64_t readdir_rejects = 0;
    uint64_t commits = 0;
    uint64_t cancels = 0;
  };

  explicit NodeTableBudget(uint64_t max_nodes = kDefaultMaxNodes,
                           uint64_t max_bytes = kDefaultMaxBytes)
      : max_nodes_(max_nodes), max_bytes_(max_bytes) {}

  static NodeTableBudget &global() {
    static NodeTableBudget inst;
    return inst;
  }

  void configure(uint64_t max_nodes, uint64_t max_bytes) {
    max_nodes_.store(max_nodes, std::memory_order_release);
    max_bytes_.store(max_bytes, std::memory_order_release);
  }

  // Lock-free atomic reservation (`ReservePending`).
  // kOrdinary requests respect the 90% ceiling (preserving 10% for kReaddir).
  // kReaddir requests may use up to 100% of max_nodes / max_bytes.
  bool reserve_pending(uint64_t count, uint64_t bytes,
                       NodeAdmissionClass cls,
                       NodeBudgetReservation *res_out) {
    if (res_out) *res_out = NodeBudgetReservation{};
    if (count == 0 && bytes == 0) return true;

    const uint64_t mn = max_nodes_.load(std::memory_order_acquire);
    const uint64_t mb = max_bytes_.load(std::memory_order_acquire);
    const uint64_t eff_nodes =
        (cls == NodeAdmissionClass::kReaddir || mn == 0)
            ? mn
            : ((mn * (100ULL - kReaddirReservePct)) / 100ULL);
    const uint64_t eff_bytes =
        (cls == NodeAdmissionClass::kReaddir || mb == 0)
            ? mb
            : ((mb * (100ULL - kReaddirReservePct)) / 100ULL);

    // CAS loop on pending_nodes_ (paired with active_nodes_) and then
    // pending_bytes_ (rolling back pending_nodes_ if bytes exceed ceiling).
    if (mn > 0 && count > 0) {
      uint64_t cur_pn = pending_nodes_.load(std::memory_order_relaxed);
      while (true) {
        uint64_t act_n = active_nodes_.load(std::memory_order_acquire);
        if (act_n + cur_pn + count > eff_nodes) {
          if (cls == NodeAdmissionClass::kReaddir) {
            readdir_rejects_.fetch_add(1, std::memory_order_relaxed);
          } else {
            ordinary_rejects_.fetch_add(1, std::memory_order_relaxed);
          }
          return false;
        }
        if (pending_nodes_.compare_exchange_weak(cur_pn, cur_pn + count,
                                                 std::memory_order_acq_rel,
                                                 std::memory_order_relaxed)) {
          break;
        }
      }
    } else if (count > 0) {
      pending_nodes_.fetch_add(count, std::memory_order_acq_rel);
    }

    if (mb > 0 && bytes > 0) {
      uint64_t cur_pb = pending_bytes_.load(std::memory_order_relaxed);
      while (true) {
        uint64_t act_b = active_bytes_.load(std::memory_order_acquire);
        if (act_b + cur_pb + bytes > eff_bytes) {
          if (count > 0) {
            pending_nodes_.fetch_sub(count, std::memory_order_acq_rel);
          }
          if (cls == NodeAdmissionClass::kReaddir) {
            readdir_rejects_.fetch_add(1, std::memory_order_relaxed);
          } else {
            ordinary_rejects_.fetch_add(1, std::memory_order_relaxed);
          }
          return false;
        }
        if (pending_bytes_.compare_exchange_weak(cur_pb, cur_pb + bytes,
                                                 std::memory_order_acq_rel,
                                                 std::memory_order_relaxed)) {
          break;
        }
      }
    } else if (bytes > 0) {
      pending_bytes_.fetch_add(bytes, std::memory_order_acq_rel);
    }

    if (cls == NodeAdmissionClass::kReaddir && mn > 0) {
      uint64_t used_n = active_nodes_.load(std::memory_order_relaxed) +
                        pending_nodes_.load(std::memory_order_relaxed);
      if (used_n > (mn * (100ULL - kReaddirReservePct)) / 100ULL) {
        reserved_hits_.fetch_add(1, std::memory_order_relaxed);
      }
    }
    if (res_out) {
      res_out->count = count;
      res_out->bytes = bytes;
      res_out->active = true;
    }
    return true;
  }

  // Transitions a pending reservation into active committed usage (`CommitPending`).
  void commit_pending(NodeBudgetReservation *res) {
    if (!res || !res->active) return;
    if (res->count > 0) {
      active_nodes_.fetch_add(res->count, std::memory_order_acq_rel);
      pending_nodes_.fetch_sub(res->count, std::memory_order_acq_rel);
    }
    if (res->bytes > 0) {
      active_bytes_.fetch_add(res->bytes, std::memory_order_acq_rel);
      pending_bytes_.fetch_sub(res->bytes, std::memory_order_acq_rel);
    }
    res->active = false;
    commits_.fetch_add(1, std::memory_order_relaxed);
  }

  // Cancels an unused pending reservation (`CancelPending`).
  void cancel_pending(NodeBudgetReservation *res) {
    if (!res || !res->active) return;
    if (res->count > 0) {
      pending_nodes_.fetch_sub(res->count, std::memory_order_acq_rel);
    }
    if (res->bytes > 0) {
      pending_bytes_.fetch_sub(res->bytes, std::memory_order_acq_rel);
    }
    res->active = false;
    cancels_.fetch_add(1, std::memory_order_relaxed);
  }

  // Direct accounting for already-created / destroyed inodes.
  void account_added(uint64_t count, uint64_t bytes) {
    if (count > 0) active_nodes_.fetch_add(count, std::memory_order_relaxed);
    if (bytes > 0) active_bytes_.fetch_add(bytes, std::memory_order_relaxed);
  }

  void release_active(uint64_t count, uint64_t bytes) {
    if (count > 0) {
      uint64_t cur = active_nodes_.load(std::memory_order_relaxed);
      while (cur > 0) {
        uint64_t next = (cur > count) ? (cur - count) : 0;
        if (active_nodes_.compare_exchange_weak(cur, next,
                                                std::memory_order_acq_rel,
                                                std::memory_order_relaxed)) {
          break;
        }
      }
    }
    if (bytes > 0) {
      uint64_t cur = active_bytes_.load(std::memory_order_relaxed);
      while (cur > 0) {
        uint64_t next = (cur > bytes) ? (cur - bytes) : 0;
        if (active_bytes_.compare_exchange_weak(cur, next,
                                                std::memory_order_acq_rel,
                                                std::memory_order_relaxed)) {
          break;
        }
      }
    }
  }

  // P38-6: Per-mount lightweight Account view (ByteFuse NodeTableBudget::Account)
  // that tracks a single mount's active nodes/bytes alongside the global budget
  // and supports two-step `reserve_pending_after_reclaim()` admission.
  class Account {
   public:
    explicit Account(NodeTableBudget *parent = nullptr, uint64_t mount_id = 0)
        : parent_(parent), mount_id_(mount_id) {}

    bool reserve_pending(uint64_t count, uint64_t bytes,
                         NodeAdmissionClass cls,
                         NodeBudgetReservation *res_out) {
      if (!parent_) return true;
      return parent_->reserve_pending(count, bytes, cls, res_out);
    }

    template <typename ReclaimFn>
    bool reserve_pending_after_reclaim(uint64_t count, uint64_t bytes,
                                       NodeAdmissionClass cls,
                                       NodeBudgetReservation *res_out,
                                       ReclaimFn &&reclaim_fn) {
      if (!parent_) return true;
      return parent_->reserve_pending_after_reclaim(
          count, bytes, cls, res_out, std::forward<ReclaimFn>(reclaim_fn));
    }

    void commit_pending(NodeBudgetReservation *res) {
      if (!res || !res->active) return;
      const uint64_t c = res->count;
      const uint64_t b = res->bytes;
      if (parent_) parent_->commit_pending(res);
      active_nodes_.fetch_add(c, std::memory_order_relaxed);
      active_bytes_.fetch_add(b, std::memory_order_relaxed);
    }

    void cancel_pending(NodeBudgetReservation *res) {
      if (parent_) parent_->cancel_pending(res);
    }

    void release_active(uint64_t count, uint64_t bytes) {
      if (parent_) parent_->release_active(count, bytes);
      sub_clamped(active_nodes_, count);
      sub_clamped(active_bytes_, bytes);
    }

    uint64_t mount_id() const { return mount_id_; }
    uint64_t active_nodes() const {
      return active_nodes_.load(std::memory_order_acquire);
    }
    uint64_t active_bytes() const {
      return active_bytes_.load(std::memory_order_acquire);
    }

   private:
    static void sub_clamped(std::atomic<uint64_t> &a, uint64_t delta) {
      uint64_t cur = a.load(std::memory_order_relaxed);
      while (cur > 0) {
        uint64_t next = (cur > delta) ? (cur - delta) : 0;
        if (a.compare_exchange_weak(cur, next, std::memory_order_acq_rel,
                                    std::memory_order_relaxed)) {
          break;
        }
      }
    }

    NodeTableBudget *parent_ = nullptr;
    uint64_t mount_id_ = 0;
    std::atomic<uint64_t> active_nodes_{0};
    std::atomic<uint64_t> active_bytes_{0};
  };

  template <typename ReclaimFn>
  bool reserve_pending_after_reclaim(uint64_t count, uint64_t bytes,
                                     NodeAdmissionClass cls,
                                     NodeBudgetReservation *res_out,
                                     ReclaimFn &&reclaim_fn) {
    if (reserve_pending(count, bytes, cls, res_out)) return true;
    reclaim_fn();
    return reserve_pending(count, bytes, cls, res_out);
  }

  Snapshot snapshot() const {
    return Snapshot{
        max_nodes_.load(std::memory_order_acquire),
        max_bytes_.load(std::memory_order_acquire),
        active_nodes_.load(std::memory_order_acquire),
        active_bytes_.load(std::memory_order_acquire),
        pending_nodes_.load(std::memory_order_acquire),
        pending_bytes_.load(std::memory_order_acquire),
        reserved_hits_.load(std::memory_order_relaxed),
        ordinary_rejects_.load(std::memory_order_relaxed),
        readdir_rejects_.load(std::memory_order_relaxed),
        commits_.load(std::memory_order_relaxed),
        cancels_.load(std::memory_order_relaxed),
    };
  }

  void reset_for_test() {
    active_nodes_.store(0, std::memory_order_release);
    active_bytes_.store(0, std::memory_order_release);
    pending_nodes_.store(0, std::memory_order_release);
    pending_bytes_.store(0, std::memory_order_release);
    reserved_hits_.store(0, std::memory_order_relaxed);
    ordinary_rejects_.store(0, std::memory_order_relaxed);
    readdir_rejects_.store(0, std::memory_order_relaxed);
    commits_.store(0, std::memory_order_relaxed);
    cancels_.store(0, std::memory_order_relaxed);
  }

 private:
  std::atomic<uint64_t> max_nodes_;
  std::atomic<uint64_t> max_bytes_;
  alignas(64) std::atomic<uint64_t> active_nodes_{0};
  alignas(64) std::atomic<uint64_t> active_bytes_{0};
  alignas(64) std::atomic<uint64_t> pending_nodes_{0};
  alignas(64) std::atomic<uint64_t> pending_bytes_{0};
  std::atomic<uint64_t> reserved_hits_{0};
  std::atomic<uint64_t> ordinary_rejects_{0};
  std::atomic<uint64_t> readdir_rejects_{0};
  std::atomic<uint64_t> commits_{0};
  std::atomic<uint64_t> cancels_{0};
};

// Non-blocking callback-driven admission queue paired with NodeTableBudget:
// never parks threads in sleep loops; dispatches queued waiters FIFO as soon
// as capacity frees up via on_capacity_released().
class NodeAdmissionQueue {
 public:
  using AdmittedCb = std::function<void(NodeBudgetReservation)>;
  using RejectedCb = std::function<void(int)>;

  explicit NodeAdmissionQueue(NodeTableBudget *budget, size_t max_waiters = 4096)
      : budget_(budget), max_waiters_(max_waiters) {}

  // Immediately invokes `on_admitted` if capacity is available; otherwise
  // enqueues non-blockingly (returns false if closed or max_waiters_ exceeded).
  // P34-8: Optional `timeout_ms` + `on_rejected(errno)` support deadline expiry
  // (-ENOMEM) and `close()` shutdown drain (-ESHUTDOWN).
  bool try_admit_or_enqueue(uint64_t count, uint64_t bytes,
                            NodeAdmissionClass cls, AdmittedCb on_admitted,
                            uint64_t *ticket_out = nullptr,
                            RejectedCb on_rejected = nullptr,
                            uint64_t timeout_ms = 0,
                            uint64_t override_now_ms = 0) {
    if (ticket_out) *ticket_out = 0;
    if (!budget_ || !on_admitted) return false;
    if (closed_.load(std::memory_order_acquire)) {
      if (on_rejected) on_rejected(-ESHUTDOWN);
      return false;
    }
    NodeBudgetReservation res;
    if (budget_->reserve_pending(count, bytes, cls, &res)) {
      on_admitted(res);
      return true;
    }
    bool admitted_now = false;
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (closed_.load(std::memory_order_acquire)) {
        if (on_rejected) on_rejected(-ESHUTDOWN);
        return false;
      }
      if (waiters_.size() >= max_waiters_) {
        rejected_overflow_.fetch_add(1, std::memory_order_relaxed);
        if (on_rejected) on_rejected(-ENOMEM);
        return false;
      }
      // Re-check once under queue lock to avoid missed wakeups.
      if (budget_->reserve_pending(count, bytes, cls, &res)) {
        admitted_now = true;
      } else {
        uint64_t tid = ++next_ticket_;
        uint64_t now = override_now_ms > 0 ? override_now_ms : now_ms();
        uint64_t deadline = (timeout_ms > 0) ? (now + timeout_ms) : 0;
        waiters_.push_back(Waiter{tid, count, bytes, cls, deadline,
                                  std::move(on_admitted),
                                  std::move(on_rejected)});
        if (ticket_out) *ticket_out = tid;
        enqueued_.fetch_add(1, std::memory_order_relaxed);
      }
    }
    // P29 (P0-16): Always invoke callback OUTSIDE `mu_` so re-entrant
    // cancel_waiter() or admission calls never self-deadlock!
    if (admitted_now) {
      on_admitted(res);
    }
    return true;
  }

  // P34-8: Expires timed-out waiters with -ENOMEM outside `mu_`.
  size_t expire_waiters(uint64_t override_now_ms = 0) {
    const uint64_t now = override_now_ms > 0 ? override_now_ms : now_ms();
    std::vector<RejectedCb> timed_out;
    {
      std::lock_guard<std::mutex> lk(mu_);
      for (auto it = waiters_.begin(); it != waiters_.end();) {
        if (it->deadline_ms > 0 && now >= it->deadline_ms) {
          if (it->on_rejected) timed_out.push_back(std::move(it->on_rejected));
          it = waiters_.erase(it);
        } else {
          ++it;
        }
      }
    }
    for (auto &cb : timed_out) cb(-ENOMEM);
    expired_.fetch_add(timed_out.size(), std::memory_order_relaxed);
    return timed_out.size();
  }

  // P34-8: Marks queue closed and wakes all queued waiters with -ESHUTDOWN.
  size_t close() {
    std::vector<RejectedCb> drained;
    size_t count = 0;
    {
      std::lock_guard<std::mutex> lk(mu_);
      closed_.store(true, std::memory_order_release);
      count = waiters_.size();
      for (auto &w : waiters_) {
        if (w.on_rejected) drained.push_back(std::move(w.on_rejected));
      }
      waiters_.clear();
    }
    for (auto &cb : drained) cb(-ESHUTDOWN);
    return count;
  }

  // Removes a waiter by ticket so callers that stop waiting never leave zombie
  // entries accumulating in the queue under sustained pressure.
  bool cancel_waiter(uint64_t ticket) {
    if (ticket == 0) return false;
    std::lock_guard<std::mutex> lk(mu_);
    for (auto it = waiters_.begin(); it != waiters_.end(); ++it) {
      if (it->ticket == ticket) {
        waiters_.erase(it);
        return true;
      }
    }
    return false;
  }

  // Wakes as many queued waiters as can now reserve capacity, strictly
  // prioritizing kReaddir waiters in pass 1, then FIFO kOrdinary waiters in pass 2.
  size_t on_capacity_released() {
    if (!budget_) return 0;
    std::vector<std::pair<AdmittedCb, NodeBudgetReservation>> ready;
    {
      std::lock_guard<std::mutex> lk(mu_);
      for (int pass = 0; pass < 2; ++pass) {
        const NodeAdmissionClass want =
            (pass == 0) ? NodeAdmissionClass::kReaddir
                        : NodeAdmissionClass::kOrdinary;
        for (auto it = waiters_.begin(); it != waiters_.end();) {
          if (it->cls != want) {
            ++it;
            continue;
          }
          NodeBudgetReservation res;
          if (budget_->reserve_pending(it->count, it->bytes, it->cls, &res)) {
            ready.emplace_back(std::move(it->cb), res);
            it = waiters_.erase(it);
          } else {
            ++it;
          }
        }
      }
    }
    for (auto &item : ready) {
      woken_.fetch_add(1, std::memory_order_relaxed);
      item.first(item.second);
    }
    return ready.size();
  }

  size_t waiting_count() const {
    std::lock_guard<std::mutex> lk(mu_);
    return waiters_.size();
  }
  uint64_t enqueued() const { return enqueued_.load(std::memory_order_relaxed); }
  uint64_t woken() const { return woken_.load(std::memory_order_relaxed); }
  uint64_t expired() const { return expired_.load(std::memory_order_relaxed); }
  bool is_closed() const { return closed_.load(std::memory_order_acquire); }
  uint64_t rejected_overflow() const {
    return rejected_overflow_.load(std::memory_order_relaxed);
  }

 private:
  struct Waiter {
    uint64_t ticket = 0;
    uint64_t count = 0;
    uint64_t bytes = 0;
    NodeAdmissionClass cls = NodeAdmissionClass::kOrdinary;
    uint64_t deadline_ms = 0;
    AdmittedCb cb;
    RejectedCb on_rejected;
  };

  static uint64_t now_ms() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
  }

  NodeTableBudget *budget_;
  size_t max_waiters_;
  mutable std::mutex mu_;
  uint64_t next_ticket_ = 0;
  std::deque<Waiter> waiters_;
  std::atomic<bool> closed_{false};
  std::atomic<uint64_t> enqueued_{0};
  std::atomic<uint64_t> woken_{0};
  std::atomic<uint64_t> expired_{0};
  std::atomic<uint64_t> rejected_overflow_{0};
};

}  // namespace OssFileSystem
