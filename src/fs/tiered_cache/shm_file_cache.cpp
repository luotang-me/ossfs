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

#include "shm_file_cache.h"

#include <errno.h>

#include <algorithm>

#include "p2p_protocol.h"

namespace OssFileSystem {
namespace tiered_cache {

std::string ShmFileCache::make_block_key_str(std::string_view path,
                                             uint64_t block_index) {
  std::string out;
  out.reserve(path.size() + 24);
  out.append(path);
  out.push_back('#');
  out.append(std::to_string(block_index));
  return out;
}

std::string ShmFileCache::make_file_prefix_str(std::string_view path) {
  std::string out;
  out.reserve(path.size() + 1);
  out.append(path);
  out.push_back('#');
  return out;
}

int ShmFileCache::PreAllocGuard::commit(const TierCacheKey &key,
                                        size_t valid_bytes,
                                        const TierReadContext *ctx) {
  shm_engine::PutOptions popts;
  popts.file_size = key.file_size;
  popts.block_index = key.block_index;
  if (ctx) {
    popts.ttl_sec = ctx->cache_ttl_sec;
    popts.idle_ttl_sec = ctx->cache_idle_ttl_sec;
  }
  return handle_.commit(key.scope,
                        ShmFileCache::make_block_key_str(key.path,
                                                         key.block_index),
                        key.version, valid_bytes, popts);
}

ShmFileCache::ShmFileCache(Options opts) : opts_(std::move(opts)) {
  block_size_ = std::clamp<uint64_t>(opts_.block_size, 4096ULL,
                                     4ULL * 1024 * 1024);
  block_size_ = (block_size_ + 4095ULL) & ~4095ULL;

  shm_engine::InstanceOptions eopts;
  eopts.backend = opts_.backend;
  eopts.work_dir = opts_.shm_dir;
  eopts.instance_name = opts_.instance_name;
  eopts.data_bytes = std::max<uint64_t>(opts_.max_bytes, block_size_ * 4);
  eopts.data_segment_bytes = std::max<uint64_t>(opts_.segment_bytes, block_size_);
  eopts.data_slab_bytes =
      std::min<uint64_t>(std::max<uint64_t>(opts_.slab_bytes, block_size_),
                         eopts.data_segment_bytes);
  eopts.subset_count = std::clamp<uint32_t>(opts_.num_shards, 1, 64);
  eopts.buckets_per_subset = opts_.buckets_per_shard;
  eopts.evict_policy = opts_.evict_policy;
  eopts.thick_provision = opts_.thick_provision;
  eopts.reattach_if_exists = opts_.reattach_if_exists;
  eopts.read_only_attach = opts_.read_only_attach;
  eopts.reattach_wait_timeout_ms = opts_.reattach_wait_timeout_ms;
  eopts.enable_crc32c = opts_.enable_crc32c;
  eopts.enable_hugepages = opts_.enable_hugepages;
  eopts.enable_mlock = opts_.enable_mlock;
  eopts.async_mlock = opts_.async_mlock;
  eopts.mlock_chunk_bytes = opts_.mlock_chunk_bytes;
  eopts.async_page_scanner = opts_.async_page_scanner;
  eopts.page_scanner_batch_pages = opts_.page_scanner_batch_pages;
  eopts.page_scanner_interval_ms = opts_.page_scanner_interval_ms;
  eopts.enable_rebalance = opts_.enable_rebalance;
  eopts.default_ttl_sec = opts_.default_ttl_sec;
  eopts.default_idle_ttl_sec = opts_.default_idle_ttl_sec;
  eopts.ttl_reap_interval_ms = opts_.ttl_reap_interval_ms;
  eopts.ttl_reap_max_keys = opts_.ttl_reap_max_slots;
  eopts.ttl_reap_max_exec_us = opts_.ttl_reap_max_exec_us;
  eopts.default_namespace_quota_bytes = opts_.default_scope_quota_bytes;
  eopts.min_free_shm_bytes = opts_.min_free_shm_bytes;
  eopts.enable_cgroup_auto_shrink = opts_.enable_cgroup_auto_shrink;
  eopts.cgroup_high_watermark_pct = opts_.cgroup_high_watermark_pct;
  eopts.cgroup_min_data_bytes = opts_.cgroup_min_data_bytes;
  eopts.cgroup_check_interval_ms = opts_.cgroup_check_interval_ms;
  eopts.prealloc_timeout_sec = opts_.prealloc_timeout_sec;
  eopts.hot_promote_window_sec = opts_.hot_promote_window_sec;
  eopts.hot_ratio = opts_.hot_ratio;
  eopts.unlink_on_destroy = opts_.unlink_on_destroy;
  engine_ = std::make_unique<shm_engine::CacheInstance>(std::move(eopts));
}

ShmFileCache::~ShmFileCache() {
  close(/*keep_shm_files=*/!opts_.unlink_on_destroy);
}

int ShmFileCache::init() {
  if (!engine_) return -EINVAL;
  int rc = engine_->init();
  if (rc == 0) {
    start_touch_forwarder_if_needed();
  }
  return rc;
}

void ShmFileCache::close(bool keep_shm_files) {
  stop_touch_forwarder();
  if (engine_) engine_->finalize(keep_shm_files);
}

void ShmFileCache::set_readonly_touch_callback(
    shm_engine::CacheInstance::ReadonlyTouchCallback cb, uint64_t throttle_ms) {
  if (engine_) engine_->set_readonly_touch_callback(std::move(cb), throttle_ms);
}

bool ShmFileCache::touch_key(std::string_view scope, std::string_view key) {
  return engine_ && engine_->touch_key(scope, key);
}

uint64_t ShmFileCache::readonly_touch_emitted() const {
  return engine_ ? engine_->readonly_touch_emitted() : 0;
}

void ShmFileCache::start_touch_forwarder_if_needed() {
  if (!engine_ || !opts_.read_only_attach || opts_.readonly_touch_addr.empty()) {
    return;
  }
  stop_touch_forwarder();
  {
    std::lock_guard<std::mutex> lk(touch_mu_);
    touch_stop_ = false;
    touch_queue_.clear();
  }
  std::string target_addr = opts_.readonly_touch_addr;
  if (target_addr.rfind("http://", 0) == 0) {
    target_addr = target_addr.substr(7);
  }
  size_t slash = target_addr.find('/');
  if (target_addr.rfind("unix:", 0) != 0 && slash != std::string::npos) {
    target_addr = target_addr.substr(0, slash);
  }
  const std::string auth_secret = opts_.readonly_touch_auth_secret;
  touch_worker_ = std::thread([this, target_addr, auth_secret]() {
    P2pHttpClient client(/*timeout_ms=*/500, /*max_idle_per_peer=*/2);
    while (true) {
      std::pair<std::string, std::string> item;
      {
        std::unique_lock<std::mutex> lk(touch_mu_);
        touch_cv_.wait(lk, [this]() {
          return touch_stop_ || !touch_queue_.empty();
        });
        if (touch_stop_ && touch_queue_.empty()) break;
        item = std::move(touch_queue_.front());
        touch_queue_.pop_front();
      }
      std::string uri = "/p2p/v1/admin/shm-touch?scope=" +
                        url_encode(item.first) + "&key=" +
                        url_encode(item.second);
      std::vector<std::pair<std::string, std::string>> hdrs;
      if (!auth_secret.empty()) {
        sign_p2p_request(auth_secret, "POST", uri, &hdrs);
      }
      P2pHttpResponse resp;
      if (client.send_request(target_addr, "POST", uri, hdrs, {}, &resp) == 0 &&
          resp.status == 200) {
        touch_forwarded_.fetch_add(1, std::memory_order_relaxed);
      }
    }
  });
  engine_->set_readonly_touch_callback(
      [this](std::string_view sc, std::string_view key) {
        std::lock_guard<std::mutex> lk(touch_mu_);
        if (touch_stop_ || touch_queue_.size() >= 64) return;
        touch_queue_.emplace_back(std::string(sc), std::string(key));
        touch_cv_.notify_one();
      },
      opts_.readonly_touch_throttle_ms);
}

void ShmFileCache::stop_touch_forwarder() {
  if (engine_) {
    engine_->set_readonly_touch_callback(nullptr, 0);
  }
  {
    std::lock_guard<std::mutex> lk(touch_mu_);
    touch_stop_ = true;
    touch_queue_.clear();
  }
  touch_cv_.notify_all();
  if (touch_worker_.joinable()) {
    touch_worker_.join();
  }
}

void ShmFileCache::set_evict_demote_callback(EvictDemoteCallback cb) {
  if (!engine_) return;
  if (!cb) {
    engine_->set_evict_callback(nullptr);
    return;
  }
  engine_->set_evict_callback(
      [cb = std::move(cb)](const shm_engine::EvictedItem &ev) {
        EvictedBlock blk;
        blk.scope = ev.scope;
        // Strip trailing "#<block_index>" back to normalized file path.
        size_t pos = ev.key.rfind('#');
        blk.path = (pos != std::string::npos) ? ev.key.substr(0, pos) : ev.key;
        blk.version = ev.version;
        blk.file_size = ev.file_size;
        blk.block_index = ev.block_index;
        blk.payload = ev.payload;
        cb(blk);
      });
}

void ShmFileCache::set_scope_policy(std::string_view scope,
                                    const ScopePolicy &policy) {
  if (engine_) engine_->set_namespace_policy(scope, policy);
}

uint64_t ShmFileCache::scope_used_bytes(std::string_view scope) const {
  return engine_ ? engine_->namespace_used_bytes(scope) : 0;
}

int ShmFileCache::preallocate_block(const TierCacheKey &key,
                                    PreAllocGuard *out) {
  if (!engine_ || !out) return -EINVAL;
  const uint64_t want = key.expected_block_len() > 0
                            ? std::min<uint64_t>(key.expected_block_len(),
                                                 block_size_)
                            : block_size_;
  return engine_->preallocate(
      key.scope, make_block_key_str(key.path, key.block_index),
      static_cast<size_t>(want), &out->handle_);
}

int ShmFileCache::pin_block(const TierCacheKey &key, ShmPinGuard *out) {
  if (!engine_ || !out) return -EINVAL;
  return engine_->pin(key.scope, make_block_key_str(key.path, key.block_index),
                      key.version, out);
}

bool ShmFileCache::find_data_segment_region(const void *ptr, void **base_out,
                                            size_t *size_out) const {
  return engine_ && engine_->find_data_segment_region(ptr, base_out, size_out);
}

int ShmFileCache::set_block_ttl(const TierCacheKey &key, uint32_t ttl_sec) {
  if (!engine_) return -EINVAL;
  return engine_->set_ttl(
      key.scope, make_block_key_str(key.path, key.block_index), key.version,
      ttl_sec);
}

int ShmFileCache::get_block_ttl(const TierCacheKey &key,
                                int64_t *remaining_sec_out) const {
  if (!engine_) return -EINVAL;
  return engine_->get_ttl(
      key.scope, make_block_key_str(key.path, key.block_index), key.version,
      remaining_sec_out);
}

size_t ShmFileCache::reap_expired(size_t max_slots, uint64_t max_exec_us,
                                  uint32_t now_sec) {
  return engine_ ? engine_->reap_expired(max_slots, max_exec_us, now_sec) : 0;
}

size_t ShmFileCache::run_page_scan_step(size_t max_pages, uint32_t now_sec) {
  return engine_ ? engine_->run_page_scan_step(max_pages, now_sec) : 0;
}

ShmFileCache::ScanProgress ShmFileCache::scan_progress() const {
  return engine_ ? engine_->scan_progress() : ScanProgress{};
}

int ShmFileCache::expand_capacity(uint64_t new_max_bytes) {
  return engine_ ? engine_->expand_capacity(new_max_bytes) : -EINVAL;
}

int ShmFileCache::shrink_capacity(uint64_t target_max_bytes,
                                  uint64_t *reclaimed_bytes_out) {
  return engine_ ? engine_->shrink_capacity(target_max_bytes,
                                            reclaimed_bytes_out)
                 : -EINVAL;
}

size_t ShmFileCache::run_class_rebalance() {
  return engine_ ? engine_->run_class_rebalance() : 0;
}

size_t ShmFileCache::check_memory_pressure(uint64_t override_min_free_bytes) {
  return engine_ ? engine_->check_memory_pressure(override_min_free_bytes) : 0;
}

size_t ShmFileCache::check_cgroup_memory_pressure(
    uint64_t override_used_bytes, uint64_t override_limit_bytes) {
  return engine_ ? engine_->check_cgroup_memory_pressure(override_used_bytes,
                                                         override_limit_bytes)
                 : 0;
}

size_t ShmFileCache::sweep_stale_preallocations(uint32_t now_sec) {
  return engine_ ? engine_->sweep_stale_preallocations(now_sec) : 0;
}

void ShmFileCache::set_clock_for_test(std::function<uint32_t()> fn) {
  if (engine_) engine_->set_clock_for_test(std::move(fn));
}

bool ShmFileCache::corrupt_payload_byte_for_test(const TierCacheKey &key,
                                                 size_t byte_off) {
  return engine_ && engine_->corrupt_value_byte_for_test(
                        key.scope,
                        make_block_key_str(key.path, key.block_index),
                        key.version, byte_off);
}

bool ShmFileCache::simulate_wal_crash_for_test(const TierCacheKey &key) {
  return engine_ && engine_->simulate_uncommitted_wal_crash_for_test(
                        key.scope,
                        make_block_key_str(key.path, key.block_index));
}

std::string ShmFileCache::status_json() const {
  return engine_ ? engine_->status_json() : "{}";
}

std::string ShmFileCache::allocator_json() const {
  return engine_ ? engine_->allocator_json() : "{}";
}

std::string ShmFileCache::subsets_json() const {
  return engine_ ? engine_->subsets_json() : "[]";
}

ssize_t ShmFileCache::read_block(const TierCacheKey &key,
                                 uint64_t offset_in_block, void *dst,
                                 size_t len, TierReadContext *ctx) {
  if (!engine_) return -ENOENT;
  ssize_t n = engine_->get(key.scope,
                           make_block_key_str(key.path, key.block_index),
                           key.version, offset_in_block, dst, len);
  if (n >= 0 && ctx != nullptr) {
    ctx->hit_tier = CacheTierKind::kLocalShmMem;
    ctx->resolved_version = key.version;
  }
  return n;
}

int ShmFileCache::put_block(const TierCacheKey &key, const void *data,
                            size_t len, const TierReadContext *ctx) {
  if (!engine_) return -EINVAL;
  shm_engine::PutOptions popts;
  popts.file_size = key.file_size;
  popts.block_index = key.block_index;
  if (ctx) {
    popts.ttl_sec = ctx->cache_ttl_sec;
    popts.idle_ttl_sec = ctx->cache_idle_ttl_sec;
  }
  return engine_->put(key.scope, make_block_key_str(key.path, key.block_index),
                      key.version, data, len, popts);
}

bool ShmFileCache::contains_block(const TierCacheKey &key) const {
  return engine_ && engine_->contains(
                        key.scope,
                        make_block_key_str(key.path, key.block_index),
                        key.version);
}

void ShmFileCache::invalidate_file(std::string_view scope,
                                   std::string_view path,
                                   std::string_view version) {
  if (engine_) {
    (void)engine_->remove_prefix(scope, make_file_prefix_str(path), version);
  }
}

void ShmFileCache::clear() {
  if (engine_) engine_->clear();
}

TierStatsSnapshot ShmFileCache::stats() const {
  TierStatsSnapshot snap;
  snap.kind = CacheTierKind::kLocalShmMem;
  snap.name = name();
  if (!engine_) {
    snap.healthy = false;
    return snap;
  }
  auto st = engine_->stats();
  snap.healthy = st.initialized;
  snap.capacity_bytes = st.data_capacity_bytes;
  snap.used_bytes = st.data_used_bytes;
  snap.entries = st.item_count;
  snap.hits = st.hits;
  snap.misses = st.misses;
  snap.puts = st.puts;
  snap.evictions = st.evictions;
  snap.ttl_evictions = st.ttl_evictions;
  snap.errors = st.errors;
  snap.bytes_read = st.bytes_read;
  snap.bytes_written = st.bytes_written;
  snap.crc_errors = st.crc_errors;
  return snap;
}

}  // namespace tiered_cache
}  // namespace OssFileSystem
