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

#include "cd_curl_pool.h"

#include <algorithm>
#include <chrono>
#include <cstdlib>

namespace OssFileSystem {
namespace clouddrive {

std::string SharedCurlPoolKey::canonical_key() const {
  std::string out = proto + "|" + host + "|" + std::to_string(port) + "|" +
                    (tls_verify ? "verify1" : "verify0") + "|" + dns_policy;
  if (!ca_file_hash.empty() || !proxy.empty()) {
    out += "|" + ca_file_hash + "|" + proxy;
  }
  return out;
}

SharedCurlPoolKey SharedCurlPoolKey::from_url(
    std::string_view url, bool tls_verify, std::string_view dns_policy,
    std::string_view ca_file_hash, std::string_view proxy) {
  SharedCurlPoolKey k;
  k.tls_verify = tls_verify;
  k.dns_policy = std::string(dns_policy.empty() ? "dual" : dns_policy);
  k.ca_file_hash = std::string(ca_file_hash);
  k.proxy = std::string(proxy);
  size_t sp = url.find("://");
  std::string_view rest = url;
  if (sp != std::string_view::npos) {
    k.proto.assign(url.data(), sp);
    for (char &c : k.proto) {
      if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    rest = url.substr(sp + 3);
  } else {
    k.proto = "https";
  }
  size_t auth_end = rest.find_first_of("/?#");
  std::string_view auth =
      (auth_end == std::string_view::npos) ? rest : rest.substr(0, auth_end);
  size_t at = auth.rfind('@');
  if (at != std::string_view::npos) auth = auth.substr(at + 1);
  uint16_t def_port = (k.proto == "http") ? 80u : 443u;
  k.port = def_port;
  if (!auth.empty() && auth.front() == '[') {
    size_t cb = auth.find(']');
    if (cb != std::string_view::npos) {
      k.host.assign(auth.data(), cb + 1);
      if (cb + 1 < auth.size() && auth[cb + 1] == ':') {
        unsigned long p = std::strtoul(
            std::string(auth.substr(cb + 2)).c_str(), nullptr, 10);
        if (p > 0 && p <= 65535) k.port = static_cast<uint16_t>(p);
      }
    }
  } else {
    size_t colon = auth.rfind(':');
    if (colon != std::string_view::npos) {
      k.host.assign(auth.data(), colon);
      unsigned long p = std::strtoul(
          std::string(auth.substr(colon + 1)).c_str(), nullptr, 10);
      if (p > 0 && p <= 65535) k.port = static_cast<uint16_t>(p);
    } else {
      k.host.assign(auth.data(), auth.size());
    }
  }
  for (char &c : k.host) {
    if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
  }
  return k;
}

SharedCurlPool &SharedCurlPool::global() {
  static SharedCurlPool inst;
  return inst;
}

SharedCurlPool::SharedCurlPool(size_t max_per_partition)
    : max_per_partition_(std::clamp<size_t>(max_per_partition, 1, 65536)) {}

size_t SharedCurlPool::ensure_min_per_partition(size_t min_cap) {
  const size_t clamped = std::clamp<size_t>(min_cap, 1, 65536);
  bool grew = false;
  size_t cur = 0;
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (clamped > max_per_partition_) {
      max_per_partition_ = clamped;
      grew = true;
    }
    cur = max_per_partition_;
  }
  if (grew) cv_.notify_all();
  return cur;
}

size_t SharedCurlPool::max_per_partition() const {
  std::lock_guard<std::mutex> lk(mu_);
  return max_per_partition_;
}

void SharedCurlPool::register_client() {
  client_count_.fetch_add(1, std::memory_order_relaxed);
}

void SharedCurlPool::unregister_client() {
  uint64_t prev = client_count_.load(std::memory_order_relaxed);
  while (prev > 0 &&
         !client_count_.compare_exchange_weak(prev, prev - 1,
                                              std::memory_order_relaxed)) {
  }
}

bool SharedCurlPool::acquire_slot(const SharedCurlPoolKey &key,
                                  uint64_t *handle_id_out, bool *reused_out,
                                  uint64_t wait_us_recorded) {
  if (reused_out) *reused_out = false;
  const std::string pkey = key.canonical_key();
  std::lock_guard<std::mutex> lk(mu_);
  if (wait_us_recorded > 0) {
    record_wait_locked(wait_us_recorded);
  }
  auto &part = partitions_[pkey];
  if (!part.idle_ids.empty()) {
    uint64_t id = part.idle_ids.back();
    part.idle_ids.pop_back();
    part.active++;
    active_leases_++;
    idle_handles_--;
    reuse_hits_++;
    if (handle_id_out) *handle_id_out = id;
    if (reused_out) *reused_out = true;
    return true;
  }
  if (part.active >= max_per_partition_) {
    saturation_events_++;
    acquire_unavailable_count_++;
    return false;
  }
  uint64_t id = next_handle_id_++;
  part.active++;
  active_leases_++;
  new_creations_++;
  if (handle_id_out) *handle_id_out = id;
  return true;
}

bool SharedCurlPool::acquire_slot_blocking(const SharedCurlPoolKey &key,
                                           uint64_t timeout_ms,
                                           uint64_t *handle_id_out,
                                           bool *reused_out,
                                           const CancelToken *cancel_token,
                                           bool *cancelled_out,
                                           uint64_t *waited_us_out) {
  if (reused_out) *reused_out = false;
  if (cancelled_out) *cancelled_out = false;
  if (waited_us_out) *waited_us_out = 0;
  const std::string pkey = key.canonical_key();
  std::unique_lock<std::mutex> lk(mu_);
  if (cancel_token && cancel_token->is_cancelled()) {
    acquire_cancel_count_++;
    if (cancelled_out) *cancelled_out = true;
    return false;
  }
  auto try_take_locked = [&]() -> bool {
    auto &part = partitions_[pkey];
    if (!part.idle_ids.empty()) {
      uint64_t id = part.idle_ids.back();
      part.idle_ids.pop_back();
      part.active++;
      active_leases_++;
      idle_handles_--;
      reuse_hits_++;
      if (handle_id_out) *handle_id_out = id;
      if (reused_out) *reused_out = true;
      return true;
    }
    if (part.active < max_per_partition_) {
      uint64_t id = next_handle_id_++;
      part.active++;
      active_leases_++;
      new_creations_++;
      if (handle_id_out) *handle_id_out = id;
      return true;
    }
    return false;
  };
  if (try_take_locked()) return true;
  if (timeout_ms == 0) {
    saturation_events_++;
    acquire_timeout_count_++;
    return false;
  }
  waiting_requests_.fetch_add(1, std::memory_order_relaxed);
  struct WaitingGuard {
    std::atomic<uint64_t> *cnt;
    ~WaitingGuard() { cnt->fetch_sub(1, std::memory_order_relaxed); }
  } waiting_guard{&waiting_requests_};

  const auto t0 = std::chrono::steady_clock::now();
  const auto deadline = t0 + std::chrono::milliseconds(timeout_ms);
  bool got = false;
  bool was_cancelled = false;
  if (is_on_photon_thread()) {
    // P42-1: Never park a Photon vCPU on std::condition_variable::wait_until.
    while (true) {
      if (cancel_token && cancel_token->is_cancelled()) {
        was_cancelled = true;
        break;
      }
      lk.unlock();
      sleep_us(1000);
      lk.lock();
      if (cancel_token && cancel_token->is_cancelled()) {
        was_cancelled = true;
        break;
      }
      if (try_take_locked()) {
        got = true;
        break;
      }
      if (std::chrono::steady_clock::now() >= deadline) break;
    }
  } else {
    while (true) {
      if (cancel_token && cancel_token->is_cancelled()) {
        was_cancelled = true;
        break;
      }
      if (try_take_locked()) {
        got = true;
        break;
      }
      const auto now = std::chrono::steady_clock::now();
      if (now >= deadline) break;
      auto slice_end = deadline;
      if (cancel_token != nullptr) {
        const auto cap = now + std::chrono::milliseconds(20);
        if (cap < slice_end) slice_end = cap;
      }
      bool woke_taken = false;
      (void)cv_.wait_until(lk, slice_end, [&]() {
        if (cancel_token && cancel_token->is_cancelled()) {
          was_cancelled = true;
          return true;
        }
        if (try_take_locked()) {
          woke_taken = true;
          return true;
        }
        return false;
      });
      if (woke_taken) {
        got = true;
        break;
      }
      if (was_cancelled) break;
    }
  }
  const uint64_t waited_us = static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now() - t0)
          .count());
  if (waited_us_out) *waited_us_out = waited_us;
  record_wait_locked(waited_us);
  if (!got) {
    if (was_cancelled) {
      acquire_cancel_count_++;
      if (cancelled_out) *cancelled_out = true;
    } else {
      saturation_events_++;
      acquire_timeout_count_++;
    }
  }
  return got;
}

void SharedCurlPool::release_slot(const SharedCurlPoolKey &key,
                                  uint64_t handle_id, bool keep_reusable) {
  const std::string pkey = key.canonical_key();
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = partitions_.find(pkey);
    if (it == partitions_.end()) return;
    if (it->second.active > 0) {
      it->second.active--;
      if (active_leases_ > 0) active_leases_--;
    }
    if (keep_reusable && handle_id != 0 &&
        it->second.idle_ids.size() < max_per_partition_) {
      it->second.idle_ids.push_back(handle_id);
      idle_handles_++;
    }
  }
  cv_.notify_all();
}

void *SharedCurlPool::acquire_shared_easy(const std::string &partition_key,
                                          bool *reused_out) {
  if (reused_out) *reused_out = false;
  std::lock_guard<std::mutex> lk(mu_);
  auto it = shared_easy_pools_.find(partition_key);
  if (it != shared_easy_pools_.end() && !it->second.empty()) {
    void *h = it->second.back();
    it->second.pop_back();
    if (shared_easy_total_ > 0) shared_easy_total_--;
    if (it->second.empty()) shared_easy_pools_.erase(it);
    shared_easy_reuse_hits_++;
    if (reused_out) *reused_out = true;
    return h;
  }
  shared_easy_creations_++;
  return nullptr;
}

bool SharedCurlPool::release_shared_easy(const std::string &partition_key,
                                         void *handle, size_t max_per_part,
                                         size_t max_total) {
  if (!handle) return true;
  std::lock_guard<std::mutex> lk(mu_);
  auto &vec = shared_easy_pools_[partition_key];
  if (vec.size() < max_per_part && shared_easy_total_ < max_total) {
    vec.push_back(handle);
    shared_easy_total_++;
    return true;
  }
  return false;
}

void SharedCurlPool::drain_shared_easy(void (*cleanup_fn)(void *)) {
  std::vector<void *> to_free;
  {
    std::lock_guard<std::mutex> lk(mu_);
    for (auto &kv : shared_easy_pools_) {
      for (void *h : kv.second) to_free.push_back(h);
    }
    shared_easy_pools_.clear();
    shared_easy_total_ = 0;
  }
  if (cleanup_fn) {
    for (void *h : to_free) cleanup_fn(h);
  }
}

void *SharedCurlPool::acquire_shared_multi(const std::string &partition_key,
                                           bool *reused_out) {
  if (reused_out) *reused_out = false;
  std::lock_guard<std::mutex> lk(mu_);
  auto it = shared_multi_pools_.find(partition_key);
  if (it != shared_multi_pools_.end() && !it->second.empty()) {
    void *h = it->second.back();
    it->second.pop_back();
    if (shared_multi_total_ > 0) shared_multi_total_--;
    if (it->second.empty()) shared_multi_pools_.erase(it);
    reuse_hits_++;
    if (reused_out) *reused_out = true;
    return h;
  }
  new_creations_++;
  return nullptr;
}

bool SharedCurlPool::release_shared_multi(const std::string &partition_key,
                                          void *handle, size_t max_per_part,
                                          size_t max_total) {
  if (!handle) return true;
  std::lock_guard<std::mutex> lk(mu_);
  auto &vec = shared_multi_pools_[partition_key];
  if (vec.size() < max_per_part && shared_multi_total_ < max_total) {
    vec.push_back(handle);
    shared_multi_total_++;
    return true;
  }
  return false;
}

void SharedCurlPool::drain_shared_multi(void (*cleanup_fn)(void *)) {
  std::vector<void *> to_free;
  {
    std::lock_guard<std::mutex> lk(mu_);
    for (auto &kv : shared_multi_pools_) {
      for (void *h : kv.second) to_free.push_back(h);
    }
    shared_multi_pools_.clear();
    shared_multi_total_ = 0;
  }
  if (cleanup_fn) {
    for (void *h : to_free) cleanup_fn(h);
  }
}

void SharedCurlPool::record_acquire_unavailable() {
  std::lock_guard<std::mutex> lk(mu_);
  acquire_unavailable_count_++;
}

ConnectionPoolStats SharedCurlPool::stats() const {
  std::lock_guard<std::mutex> lk(mu_);
  ConnectionPoolStats st;
  st.active_leases = active_leases_;
  st.idle_handles = idle_handles_;
  st.reuse_hits = reuse_hits_;
  st.new_creations = new_creations_;
  st.saturation_events = saturation_events_;
  st.wait_events = wait_events_;
  st.wait_total_us = wait_total_us_;
  st.partition_count = partitions_.size();
  st.waiting_requests = waiting_requests_.load(std::memory_order_relaxed);
  st.acquire_timeout_count = acquire_timeout_count_;
  st.acquire_cancel_count = acquire_cancel_count_;
  st.acquire_unavailable_count = acquire_unavailable_count_;
  st.client_count = client_count_.load(std::memory_order_relaxed);
  st.max_connections = max_per_partition_;
  st.shared_easy_reuse_hits = shared_easy_reuse_hits_;
  st.shared_easy_creations = shared_easy_creations_;
  st.wait_latency_buckets = wait_latency_buckets_;
  return st;
}

void SharedCurlPool::clear_for_test() {
  std::lock_guard<std::mutex> lk(mu_);
  partitions_.clear();
  active_leases_ = 0;
  idle_handles_ = 0;
  reuse_hits_ = 0;
  new_creations_ = 0;
  saturation_events_ = 0;
  wait_events_ = 0;
  wait_total_us_ = 0;
  acquire_timeout_count_ = 0;
  acquire_cancel_count_ = 0;
  wait_latency_buckets_.fill(0);
  waiting_requests_.store(0, std::memory_order_relaxed);
}

void SharedCurlPool::record_wait_locked(uint64_t waited_us) {
  wait_events_++;
  wait_total_us_ += waited_us;
  size_t bucket = ConnectionPoolStats::kWaitLatencyBuckets - 1;
  for (size_t i = 0; i < ConnectionPoolStats::kWaitLatencyBoundsUs.size();
       ++i) {
    if (waited_us <= ConnectionPoolStats::kWaitLatencyBoundsUs[i]) {
      bucket = i;
      break;
    }
  }
  wait_latency_buckets_[bucket]++;
}

}  // namespace clouddrive
}  // namespace OssFileSystem
