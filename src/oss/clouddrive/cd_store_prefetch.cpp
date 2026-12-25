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

#include "cd_store.h"
#include "cd_zerocopy_net.h"
#include "common/io_priority.h"
#include "common/numa_affinity.h"

#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <malloc.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <photon/common/iovector.h>
#include <photon/photon.h>
#include <photon/thread/thread11.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <queue>
#include <unordered_set>
#include <vector>

#include "cd_rdma_http.h"
#include "cd_readdir_cache.h"
#include "common/bandwidth_governor.h"
#include "common/ebpf_fuse_tracer.h"
#include "common/failpoint.h"
#include "common/idle_preupload.h"
#include "common/live_config.h"
#include "common/logger.h"
#include "common/macros.h"
#include "common/mount_manager.h"
#include "common/pool_monitor.h"
#include "common/virtiofs_transport.h"
#include "metric/metrics.h"
#include "metric/metrics_server.h"

#include "cd_store_internal.h"

namespace OssFileSystem {
namespace clouddrive {
using namespace store_detail;

bool CloudDriveStore::maybe_trigger_parallel_download(
    const DriveItem &item, const std::string &rc_key, uint64_t req_offset,
    uint64_t req_len) {
  if (!shared_ || !shared_->read_cache || !shared_->config.parallel_download ||
      shared_->config.parallel_download_concurrency <= 1 ||
      shared_->offline_mode.load(std::memory_order_acquire) ||
      !item.export_mime.empty() ||
      shutting_down_.load(std::memory_order_acquire)) {
    return false;
  }
  const uint64_t max_bytes =
      shared_->read_cache->max_bytes() > 0
          ? std::min(shared_->config.parallel_download_max_bytes,
                     shared_->read_cache->max_bytes())
          : shared_->config.parallel_download_max_bytes;
  if (item.size < shared_->config.parallel_download_threshold ||
      item.size > max_bytes) {
    return false;
  }
  auto mem_lvl = check_memory_pressure();
  if (mem_lvl == MemoryPressureMonitor::Level::kHigh) {
    return false;
  }

  const uint64_t bs = shared_->read_cache->block_size();
  const uint64_t req_end = req_offset + req_len;
  if (req_offset != 0 || req_end >= item.size) return false;

  const uint64_t start_blk = (req_end + bs - 1) / bs;
  const uint64_t start_off = start_blk * bs;
  if (start_off >= item.size) return false;

  auto missing = shared_->read_cache->find_missing_ranges(
      rc_key, item.size, start_off, item.size - start_off);
  if (missing.empty()) return false;

  size_t conc =
      std::clamp<size_t>(shared_->config.parallel_download_concurrency, 2, 16);
  if (shared_->adaptive_conc) {
    conc = std::clamp<size_t>(
        std::min(conc, shared_->adaptive_conc->current_limit()), 1, 16);
  }
  // P53 (P1-18): Respect per-mount BandwidthGovernor concurrency cap on
  // CloudDrive parallel prefetch streams.
  const uint64_t bg_mid =
      shared_->prefetch_mount_id.load(std::memory_order_acquire);
  if (bg_mid != 0) {
    auto lim = BandwidthGovernor::global().concurrency_limiter_for_mount(
        bg_mid, static_cast<uint32_t>(conc));
    conc = std::clamp<size_t>(std::min<size_t>(conc, lim->current()), 1, 16);
  }
  if (api_->provider() == Provider::kOneDrive) {
    uint64_t active =
        shared_->active_fg_downloads.load(std::memory_order_relaxed);
    uint64_t inf = 0;
    if (shared_->adaptive_conc) {
      inf = std::max(inf, shared_->adaptive_conc->in_flight());
    }
    if (shared_->concurrency_limiter) {
      inf = std::max(inf, shared_->concurrency_limiter->in_flight_global());
    }
    if (active >= 3 || inf >= 6) {
      return false;
    }
    if ((active >= 2 || inf >= 3) && conc > 2) {
      conc = 2;
    }
  }
  if (mem_lvl == MemoryPressureMonitor::Level::kElevated && conc > 2) {
    conc = std::max<size_t>(2, conc / 2);
  }
  const int max_active = std::max<int>(4, static_cast<int>(conc) * 2);
  if (active_readaheads_.load(std::memory_order_acquire) >= max_active) {
    return false;
  }

  {
    std::lock_guard<std::mutex> lk(shared_->ra_mu);
    if (!shared_->parallel_dl_inflight.insert(rc_key).second) {
      return true;  // Already downloading in parallel for this file version.
    }
  }

  // Split missing ranges into block-aligned work-stealing chunks so each worker
  // claims only its active chunk (never locking untouched distant blocks).
  uint64_t chunk_sz = shared_->config.parallel_download_chunk_size;
  if (chunk_sz < bs) chunk_sz = bs;
  chunk_sz = ((chunk_sz + bs - 1) / bs) * bs;
  if (chunk_sz > kMaxReadCacheFillBytes) {
    chunk_sz = (kMaxReadCacheFillBytes / bs) * bs;
    if (chunk_sz == 0) chunk_sz = bs;
  }
  // Ensure enough chunks to keep all workers busy on files near the threshold.
  uint64_t total_missing = 0;
  for (const auto &[goff, glen] : missing) total_missing += glen;
  uint64_t target_chunk =
      (((total_missing + conc - 1) / conc) + bs - 1) / bs * bs;
  if (target_chunk >= bs && target_chunk < chunk_sz) {
    chunk_sz = target_chunk;
  }

  struct ParallelState {
    std::vector<std::pair<uint64_t, uint64_t>> tasks;
    std::atomic<size_t> next_idx{0};
    std::atomic<int> workers_left{0};
    std::atomic<uint64_t> bytes_committed{0};
  };
  auto st = std::make_shared<ParallelState>();
  for (const auto &[goff, glen] : missing) {
    uint64_t cur = goff;
    uint64_t end = goff + glen;
    while (cur < end) {
      uint64_t step = std::min<uint64_t>(chunk_sz, end - cur);
      st->tasks.emplace_back(cur, step);
      cur += step;
    }
  }
  if (st->tasks.empty()) {
    std::lock_guard<std::mutex> lk(shared_->ra_mu);
    shared_->parallel_dl_inflight.erase(rc_key);
    return false;
  }

  const size_t nworkers = std::min(conc, st->tasks.size());
  st->workers_left.store(static_cast<int>(nworkers), std::memory_order_relaxed);
  LOG_DEBUG("starting parallel download for ` (size=`, tasks=`, workers=`)",
            item.name, item.size, st->tasks.size(), nworkers);

  auto make_worker = [this, item, rc_key, bs, st]() {
    DEFER({
      if (st->workers_left.fetch_sub(1, std::memory_order_acq_rel) == 1) {
        {
          std::lock_guard<std::mutex> lk(shared_->ra_mu);
          shared_->parallel_dl_inflight.erase(rc_key);
        }
        uint64_t committed = st->bytes_committed.load(std::memory_order_relaxed);
        if (committed > 0) {
          DECLARE_METRIC_VALUE(cd_read_cache_parallel_download,
                               Metric::kInternalMetrics, 0, committed, 1);
        }
      }
      active_readaheads_.fetch_sub(1, std::memory_order_release);
    });
    OssFileSystem::ScopedBackgroundIo bg_scope;
    ScopedCancelToken cancel_scope(shared_->shutdown_cancel);

    while (!shutting_down_.load(std::memory_order_acquire) &&
           !shared_->shutting_down.load(std::memory_order_acquire)) {
      size_t idx = st->next_idx.fetch_add(1, std::memory_order_relaxed);
      if (idx >= st->tasks.size()) break;
      const uint64_t toff = st->tasks[idx].first;
      const uint64_t tlen = st->tasks[idx].second;
      if (tlen == 0 || toff >= item.size) continue;
      const uint64_t sb = toff / bs;
      const uint64_t eb = (toff + tlen - 1) / bs;

      std::vector<uint64_t> claimed;
      for (uint64_t b = sb; b <= eb; ++b) {
        if (shared_->read_cache->try_begin_prefetch(rc_key, item.size, b)) {
          claimed.push_back(b);
        }
      }
      if (claimed.empty()) continue;
      DEFER({
        for (uint64_t b : claimed) {
          shared_->read_cache->end_prefetch(rc_key, b);
        }
      });

      size_t ci = 0;
      while (ci < claimed.size() &&
             !shutting_down_.load(std::memory_order_acquire)) {
        uint64_t run_start_blk = claimed[ci];
        uint64_t run_end_blk = run_start_blk;
        while (ci + 1 < claimed.size() &&
               claimed[ci + 1] == run_end_blk + 1) {
          run_end_blk = claimed[++ci];
        }
        ci++;

        uint64_t run_off = run_start_blk * bs;
        uint64_t run_end =
            std::min<uint64_t>(item.size, (run_end_blk + 1) * bs);
        uint64_t run_len = run_end - run_off;
        SparseReadCache::DirectWriteHandle dwh;
        if (shared_->read_cache->begin_direct_write(
                rc_key, item.effective_id(), item.size, run_off, run_len,
                &dwh) != 0) {
          return;
        }
        FdSink fsink(dwh.fd, static_cast<off_t>(run_off), run_len);
        ssize_t got = api_->download(item, run_off, run_len, &fsink);
        if (got == static_cast<ssize_t>(run_len) &&
            !shutting_down_.load(std::memory_order_acquire)) {
          if (shared_->read_cache->commit_direct_write(
                  &dwh, static_cast<uint64_t>(got)) == 0) {
            st->bytes_committed.fetch_add(run_len, std::memory_order_relaxed);
          }
          // P58 (N-P1-03) + P68 (G63-P1-07): Close the BandwidthGovernor per-mount
          // throughput feedback loop, throttle with per-mount limit, and pass
          // shutdown cancellation predicate to wait_throttle_cancellable_us().
          const uint64_t pmid =
              shared_->prefetch_mount_id.load(std::memory_order_acquire);
          const uint64_t mount_bps =
              (pmid != 0) ? BandwidthGovernor::global().mount_limit_bps(pmid) : 0;
          const uint64_t global_bps = BandwidthGovernor::global().limit_bps();
          const uint64_t target_bps =
              (mount_bps > 0 && global_bps > 0)
                  ? std::min(mount_bps, global_bps)
                  : std::max(mount_bps, global_bps);
          if (pmid != 0 && got > 0) {
            auto lim = BandwidthGovernor::global().concurrency_limiter_for_mount(
                pmid, static_cast<uint32_t>(
                          std::clamp<size_t>(
                              shared_->config.parallel_download_concurrency, 2,
                              16)));
            (void)lim->on_throughput_sample(static_cast<uint64_t>(got),
                                            target_bps);
            if (target_bps > 0 && lim->should_sleep_on_throttle()) {
              uint64_t delay_us =
                  BandwidthGovernor::global().throttle_background_for_mount_us(
                      pmid, static_cast<uint64_t>(got),
                      BandwidthGovernor::global().current_prefetch_hit_ratio());
              if (delay_us > 0) {
                (void)BandwidthGovernor::wait_throttle_cancellable_us(
                    delay_us, [this]() {
                      return shutting_down_.load(std::memory_order_acquire);
                    });
              }
            }
          }
        } else {
          shared_->read_cache->abort_direct_write(&dwh);
          if (got < 0) return;  // Stop this worker on network/rate error.
        }
      }
    }
  };

  if (photon::CURRENT != nullptr) {
    for (size_t w = 0; w < nworkers; ++w) {
      active_readaheads_.fetch_add(1, std::memory_order_acq_rel);
      photon::thread_create11(make_worker);
    }
  } else {
    std::vector<std::thread> ths;
    ths.reserve(nworkers);
    for (size_t w = 0; w < nworkers; ++w) {
      active_readaheads_.fetch_add(1, std::memory_order_acq_rel);
      ths.emplace_back(make_worker);
    }
    for (auto &t : ths) t.join();
  }
  return true;
}

bool CloudDriveStore::should_hint_small_file_prefetch(std::string_view path) {
  if (!shared_ || !shared_->read_cache ||
      !shared_->config.small_file_prefetch ||
      shared_->config.small_file_prefetch_count == 0 ||
      shared_->offline_mode.load(std::memory_order_acquire) ||
      shutting_down_.load(std::memory_order_acquire)) {
    return false;
  }
  const std::string norm = canonicalize_path(path);
  std::string_view parent_sv, name_sv;
  split_path(norm, &parent_sv, &name_sv);
  if (name_sv.empty()) return false;

  std::lock_guard<std::mutex> lk(shared_->ra_mu);
  if (shared_->sf_streak < 2 || shared_->sf_last_dir != parent_sv ||
      shared_->sf_next_trigger_name.empty()) {
    return false;
  }
  if (name_sv < shared_->sf_next_trigger_name) {
    return false;
  }
  // Claim this trigger window so only one reader dispatches the background
  // prefetch wave.
  shared_->sf_next_trigger_name.clear();
  return true;
}

void CloudDriveStore::hint_small_file_prefetch(std::string_view path) {
  if (!shared_ || !shared_->read_cache ||
      !shared_->config.small_file_prefetch ||
      shared_->offline_mode.load(std::memory_order_acquire) ||
      shutting_down_.load(std::memory_order_acquire)) {
    return;
  }
  const std::string norm = canonicalize_path(path);
  DriveItem item;
  if (shared_->id_cache->lookup(norm, &item) !=
      IdPathCache::LookupStatus::kHit) {
    return;
  }
  if (item.is_dir || item.size == 0) return;
  maybe_trigger_small_file_prefetch(norm, item, 0, /*from_hint=*/true);
}

bool CloudDriveStore::maybe_trigger_small_file_prefetch(
    const std::string &norm_path, const DriveItem &item, uint64_t req_offset,
    bool from_hint) {
  if (!shared_ || !shared_->read_cache ||
      !shared_->config.small_file_prefetch ||
      shared_->config.small_file_prefetch_count == 0 ||
      shared_->offline_mode.load(std::memory_order_acquire) ||
      !item.export_mime.empty() || item.is_dir || item.size == 0 ||
      req_offset != 0 ||
      item.size > shared_->config.small_file_prefetch_max_size ||
      shutting_down_.load(std::memory_order_acquire)) {
    return false;
  }

  std::string_view parent_sv, name_sv;
  split_path(norm_path, &parent_sv, &name_sv);
  if (name_sv.empty()) return false;
  auto mem_lvl = check_memory_pressure();
  if (mem_lvl == MemoryPressureMonitor::Level::kHigh) return false;
  const std::string parent(parent_sv);
  const std::string name(name_sv);

  size_t conc = std::clamp<size_t>(
      shared_->config.small_file_prefetch_concurrency, 1, 16);
  if (shared_->adaptive_conc) {
    conc = std::clamp<size_t>(
        std::min(conc, shared_->adaptive_conc->current_limit()), 1, 16);
  }
  // P53 (P1-18): Respect per-mount BandwidthGovernor concurrency cap on
  // CloudDrive parallel prefetch streams.
  const uint64_t bg_mid =
      shared_->prefetch_mount_id.load(std::memory_order_acquire);
  if (bg_mid != 0) {
    auto lim = BandwidthGovernor::global().concurrency_limiter_for_mount(
        bg_mid, static_cast<uint32_t>(conc));
    conc = std::clamp<size_t>(std::min<size_t>(conc, lim->current()), 1, 16);
  }
  if (mem_lvl == MemoryPressureMonitor::Level::kElevated && conc > 1) {
    conc = std::max<size_t>(1, conc / 2);
  }
  const int max_active = std::max<int>(4, static_cast<int>(conc) * 2);
  const bool run_async = (photon::CURRENT != nullptr);

  {
    std::lock_guard<std::mutex> lk(shared_->ra_mu);
    if (!from_hint) {
      if (parent == shared_->sf_last_dir) {
        if (name != shared_->sf_last_name) {
          if (name > shared_->sf_last_name) {
            if (shared_->sf_streak < 1000) shared_->sf_streak++;
          } else {
            shared_->sf_streak = 1;
            shared_->sf_next_trigger_name.clear();
          }
          shared_->sf_last_name = name;
        }
      } else {
        shared_->sf_last_dir = parent;
        shared_->sf_last_name = name;
        shared_->sf_streak = 1;
        shared_->sf_next_trigger_name.clear();
      }
      if (shared_->sf_streak < 2) return false;
      if (!shared_->sf_next_trigger_name.empty() &&
          name < shared_->sf_next_trigger_name) {
        return false;
      }
    } else {
      if (parent != shared_->sf_last_dir || shared_->sf_streak < 2) {
        return false;
      }
      if (name > shared_->sf_last_name) {
        shared_->sf_last_name = name;
      }
    }
    if (active_readaheads_.load(std::memory_order_acquire) >= max_active) {
      return false;
    }
    if (run_async) {
      if (!shared_->sf_discovering_dirs.insert(parent).second) {
        return false;
      }
    }
  }

  if (run_async) {
    // Offload sibling listing/sort/cache-probe and Baidu prefetch_download_urls
    // RPC to a background Photon coroutine so the foreground read path pays
    // only the O(1) streak check above.
    active_readaheads_.fetch_add(1, std::memory_order_acq_rel);
    photon::thread_create11([this, parent, name, conc]() {
      DEFER({
        {
          std::lock_guard<std::mutex> lk(shared_->ra_mu);
          shared_->sf_discovering_dirs.erase(parent);
        }
        active_readaheads_.fetch_sub(1, std::memory_order_release);
      });
      if (shutting_down_.load(std::memory_order_acquire) ||
          shared_->shutting_down.load(std::memory_order_acquire)) {
        return;
      }
      OssFileSystem::ScopedBackgroundIo bg_scope;
      run_small_file_prefetch_discovery(parent, name, conc);
    });
    return true;
  }

  return run_small_file_prefetch_discovery(parent, name, conc);
}

bool CloudDriveStore::run_small_file_prefetch_discovery(
    const std::string &parent, const std::string &name, size_t conc) {
  shared_->sf_discovery_runs.fetch_add(1, std::memory_order_relaxed);

  const uint64_t max_sz = shared_->config.small_file_prefetch_max_size;
  const uint64_t rc_max = shared_->read_cache->max_bytes();
  const size_t want_count =
      std::clamp<size_t>(shared_->config.small_file_prefetch_count, 1, 64);
  const size_t max_probe = want_count * 2;
  const size_t max_raw_steps = std::max<size_t>(max_probe * 8, 256);

  // Seek directly past `name` in O(log N) so directories with >4096 cached
  // children never truncate prefetch discovery or sort thousands of siblings.
  std::vector<DriveItem> siblings;
  siblings.reserve(std::min<size_t>(max_raw_steps, 256));
  shared_->id_cache->list_cached_dir_children_after(parent, name, &siblings,
                                                    max_raw_steps);
  if (siblings.empty()) {
    std::lock_guard<std::mutex> lk(shared_->ra_mu);
    if (shared_->sf_last_dir == parent) {
      shared_->sf_next_trigger_name = "\xff";
    }
    return false;
  }

  auto it = siblings.begin();

  struct SiblingTask {
    DriveItem item;
    std::string rc_key;
  };
  auto tasks = std::make_shared<std::vector<SiblingTask>>();
  tasks->reserve(want_count);
  std::vector<std::string> scanned_eligible_names;
  scanned_eligible_names.reserve(max_probe);
  std::string last_raw_name;
  size_t raw_steps = 0;

  const std::string prefix = (parent == "/") ? "/" : (parent + "/");
  for (; it != siblings.end() && tasks->size() < want_count &&
         scanned_eligible_names.size() < max_probe &&
         raw_steps < max_raw_steps;
       ++it, ++raw_steps) {
    const DriveItem &sib = *it;
    last_raw_name = sib.name;
    if (sib.is_dir || sib.size == 0 || sib.size > max_sz ||
        !sib.export_mime.empty()) {
      continue;
    }
    if (rc_max > 0 && sib.size > rc_max / 4) continue;
    scanned_eligible_names.push_back(sib.name);
    if (shared_->journal &&
        shared_->journal->has_active_for_path(prefix + sib.name)) {
      continue;
    }
    std::string s_key = SparseReadCache::make_key(
        api_->provider(), sib.effective_id(), sib.version);
    if (shared_->read_cache->find_missing_ranges(s_key, sib.size, 0, sib.size)
            .empty()) {
      continue;
    }
    bool inserted = false;
    {
      std::lock_guard<std::mutex> lk(shared_->ra_mu);
      inserted = shared_->sf_inflight.insert(s_key).second;
    }
    if (!inserted) continue;
    tasks->push_back(SiblingTask{sib, std::move(s_key)});
  }

  if (tasks->empty()) {
    // Advance sf_next_trigger_name even when all probed siblings are already
    // warm/ineligible so subsequent warm reads skip O(N log N) re-discovery.
    std::lock_guard<std::mutex> lk(shared_->ra_mu);
    if (shared_->sf_last_dir == parent) {
      if (it == siblings.end()) {
        shared_->sf_next_trigger_name = "\xff";
      } else if (!scanned_eligible_names.empty()) {
        shared_->sf_next_trigger_name =
            scanned_eligible_names[scanned_eligible_names.size() / 2];
      } else if (!last_raw_name.empty()) {
        shared_->sf_next_trigger_name = last_raw_name;
      }
    }
    return false;
  }

  {
    std::lock_guard<std::mutex> lk(shared_->ra_mu);
    if (shared_->sf_last_dir == parent) {
      shared_->sf_next_trigger_name =
          (*tasks)[tasks->size() / 2].item.name;
    }
  }

  // On Baidu official mode, batch-warm download URLs for the prefetch batch
  // upfront before workers fan out.
  if (api_->provider() == Provider::kBaidu &&
      (shared_->config.download_api.empty() ||
       shared_->config.download_api == "official")) {
    std::vector<DriveItem> batch;
    batch.reserve(tasks->size());
    for (const auto &t : *tasks) {
      if (t.item.fs_id > 0 && !api_->has_cached_download_url(t.item)) {
        batch.push_back(t.item);
      }
    }
    if (!batch.empty()) {
      api_->prefetch_download_urls(batch);
    }
  }

  const uint64_t bs = shared_->read_cache->block_size();
  const size_t nworkers = std::min(conc, tasks->size());
  auto next_idx = std::make_shared<std::atomic<size_t>>(0);
  auto workers_left =
      std::make_shared<std::atomic<int>>(static_cast<int>(nworkers));
  auto bytes_committed = std::make_shared<std::atomic<uint64_t>>(0);
  auto files_committed = std::make_shared<std::atomic<uint64_t>>(0);

  LOG_DEBUG("starting small-file sibling prefetch in ` (after `, files=`, workers=`)",
            parent, name, tasks->size(), nworkers);

  auto make_worker = [this, bs, tasks, next_idx, workers_left, bytes_committed,
                      files_committed]() {
    DEFER({
      if (workers_left->fetch_sub(1, std::memory_order_acq_rel) == 1) {
        // Erase any unconsumed tasks if stopped early during shutdown.
        size_t start_rem = next_idx->load(std::memory_order_relaxed);
        if (start_rem < tasks->size()) {
          std::lock_guard<std::mutex> lk(shared_->ra_mu);
          for (size_t i = start_rem; i < tasks->size(); ++i) {
            shared_->sf_inflight.erase((*tasks)[i].rc_key);
          }
        }
        uint64_t committed = bytes_committed->load(std::memory_order_relaxed);
        uint64_t nfiles = files_committed->load(std::memory_order_relaxed);
        if (committed > 0) {
          DECLARE_METRIC_VALUE(cd_read_cache_small_file_prefetch,
                               Metric::kInternalMetrics, 0, committed, nfiles);
        }
      }
      active_readaheads_.fetch_sub(1, std::memory_order_release);
    });
    OssFileSystem::ScopedBackgroundIo bg_scope;
    ScopedCancelToken cancel_scope(shared_->shutdown_cancel);

    while (!shutting_down_.load(std::memory_order_acquire) &&
           !shared_->shutting_down.load(std::memory_order_acquire)) {
      size_t idx = next_idx->fetch_add(1, std::memory_order_relaxed);
      if (idx >= tasks->size()) break;
      const auto &task = (*tasks)[idx];
      DEFER({
        std::lock_guard<std::mutex> lk(shared_->ra_mu);
        shared_->sf_inflight.erase(task.rc_key);
      });

      const uint64_t last_blk = (task.item.size - 1) / bs;
      std::vector<uint64_t> claimed;
      claimed.reserve(static_cast<size_t>(last_blk + 1));
      for (uint64_t b = 0; b <= last_blk; ++b) {
        if (shared_->read_cache->try_begin_prefetch(task.rc_key, task.item.size,
                                                    b)) {
          claimed.push_back(b);
        }
      }
      if (claimed.empty()) continue;
      DEFER({
        for (uint64_t b : claimed) {
          shared_->read_cache->end_prefetch(task.rc_key, b);
        }
      });

      if (claimed.size() != last_blk + 1) {
        // Partially claimed by another concurrent reader; skip to avoid
        // redundant range splitting for tiny files.
        continue;
      }

      SparseReadCache::DirectWriteHandle dwh;
      if (shared_->read_cache->begin_direct_write(
              task.rc_key, task.item.effective_id(), task.item.size, 0,
              task.item.size, &dwh) != 0) {
        return;
      }
      FdSink fsink(dwh.fd, 0, task.item.size);
      ssize_t got = api_->download(task.item, 0, task.item.size, &fsink);
      if (got == static_cast<ssize_t>(task.item.size) &&
          !shutting_down_.load(std::memory_order_acquire)) {
        if (shared_->read_cache->commit_direct_write(
                &dwh, static_cast<uint64_t>(got)) == 0) {
          bytes_committed->fetch_add(task.item.size, std::memory_order_relaxed);
          files_committed->fetch_add(1, std::memory_order_relaxed);
        }
      } else {
        shared_->read_cache->abort_direct_write(&dwh);
        if (got < 0) return;
      }
    }
  };

  if (photon::CURRENT != nullptr) {
    for (size_t w = 0; w < nworkers; ++w) {
      active_readaheads_.fetch_add(1, std::memory_order_acq_rel);
      photon::thread_create11(make_worker);
    }
  } else {
    std::vector<std::thread> ths;
    ths.reserve(nworkers);
    for (size_t w = 0; w < nworkers; ++w) {
      active_readaheads_.fetch_add(1, std::memory_order_acq_rel);
      ths.emplace_back(make_worker);
    }
    for (auto &t : ths) t.join();
  }
  return true;
}

void CloudDriveStore::maybe_trigger_read_ahead(const std::string &norm_path,
                                               const DriveItem &item,
                                               const std::string &rc_key,
                                               uint64_t req_offset,
                                               uint64_t req_len) {
  if (!shared_ || !shared_->read_cache ||
      shutting_down_.load(std::memory_order_acquire)) {
    return;
  }
  if (maybe_trigger_parallel_download(item, rc_key, req_offset, req_len)) {
    return;
  }
  maybe_trigger_small_file_prefetch(norm_path, item, req_offset,
                                    /*from_hint=*/false);
  if (shared_->config.read_cache_read_ahead == 0) {
    return;
  }
  auto mem_lvl = check_memory_pressure();
  if (mem_lvl == MemoryPressureMonitor::Level::kHigh) {
    return;
  }
  const uint64_t bs = shared_->read_cache->block_size();
  const uint64_t req_end = req_offset + req_len;
  bool sequential = (req_offset == 0);
  {
    std::lock_guard<std::mutex> lk(shared_->ra_mu);
    if (!sequential && shared_->ra_last_key == rc_key &&
        req_offset >= shared_->ra_last_end &&
        req_offset <= shared_->ra_last_end + bs) {
      sequential = true;
    }
    shared_->ra_last_key = rc_key;
    shared_->ra_last_end = req_end;
  }
  if (!sequential || req_end >= item.size) return;
  if (active_readaheads_.load(std::memory_order_acquire) >= 2) return;

  const uint64_t ra_bytes = shared_->config.read_cache_read_ahead;
  const uint64_t next_blk = (req_end + bs - 1) / bs;
  const uint64_t ra_blocks = std::max<uint64_t>(1, (ra_bytes + bs - 1) / bs);
  const uint64_t max_fill = std::min<uint64_t>(
      kMaxReadCacheFillBytes,
      shared_->read_cache->max_bytes() > 0 ? shared_->read_cache->max_bytes()
                                           : kMaxReadCacheFillBytes);

  std::vector<uint64_t> claimed_blks;
  uint64_t span_start = 0;
  uint64_t span_end = 0;
  for (uint64_t b = next_blk; b < next_blk + ra_blocks; b++) {
    uint64_t off = b * bs;
    if (off >= item.size) break;
    uint64_t end = std::min<uint64_t>(item.size, off + bs);
    uint64_t cand_len = claimed_blks.empty() ? (end - off) : (end - span_start);
    if (cand_len > max_fill) break;
    if (!shared_->read_cache->try_begin_prefetch(rc_key, item.size, b)) {
      if (!claimed_blks.empty()) break;
      continue;
    }
    if (claimed_blks.empty()) span_start = off;
    span_end = end;
    claimed_blks.push_back(b);
  }
  if (claimed_blks.empty()) return;

  auto run_prefetch = [this, item, rc_key, span_start, span_end,
                       claimed_blks = std::move(claimed_blks)]() {
    DEFER({
      for (uint64_t b : claimed_blks) {
        shared_->read_cache->end_prefetch(rc_key, b);
      }
      active_readaheads_.fetch_sub(1, std::memory_order_release);
    });
    if (shutting_down_.load(std::memory_order_acquire)) return;
    OssFileSystem::ScopedBackgroundIo bg_scope;
    ScopedCancelToken cancel_scope(shared_->shutdown_cancel);
    const uint64_t span_len = span_end - span_start;
    if (shared_->config.prefetch_otmpfile_spill &&
        shared_->read_cache->otmpfile_spill_active()) {
      std::string ra_buf(static_cast<size_t>(span_len), '\0');
      struct iovec iv {
        ra_buf.data(), ra_buf.size()
      };
      IovecSink isink(&iv, 1);
      ssize_t got = api_->download(item, span_start, span_len, &isink);
      if (got == static_cast<ssize_t>(span_len) &&
          !shutting_down_.load(std::memory_order_acquire)) {
        const uint64_t bs = shared_->read_cache->block_size();
        for (uint64_t b : claimed_blks) {
          uint64_t boff = b * bs;
          uint64_t blen = std::min<uint64_t>(bs, item.size - boff);
          shared_->read_cache->write_prefetch_spill_block(
              rc_key, item.size, b, ra_buf.data() + (boff - span_start), blen);
        }
        DECLARE_METRIC_VALUE(cd_read_cache_readahead, Metric::kInternalMetrics,
                             0, span_len, 1);
      }
      return;
    }
    SparseReadCache::DirectWriteHandle dwh;
    if (shared_->read_cache->begin_direct_write(
            rc_key, item.effective_id(), item.size, span_start, span_len,
            &dwh) == 0) {
      FdSink fsink(dwh.fd, static_cast<off_t>(span_start), span_len);
      ssize_t got = api_->download(item, span_start, span_len, &fsink);
      if (got == static_cast<ssize_t>(span_len) &&
          !shutting_down_.load(std::memory_order_acquire)) {
        shared_->read_cache->commit_direct_write(&dwh,
                                                 static_cast<uint64_t>(got));
        DECLARE_METRIC_VALUE(cd_read_cache_readahead, Metric::kInternalMetrics,
                             0, span_len, 1);
      } else {
        shared_->read_cache->abort_direct_write(&dwh);
      }
    }
  };

  active_readaheads_.fetch_add(1, std::memory_order_acq_rel);
  if (photon::CURRENT != nullptr) {
    photon::thread_create11(std::move(run_prefetch));
  } else {
    run_prefetch();
  }
}

void CloudDriveStore::maybe_trigger_footer_prefetch(const DriveItem &item,
                                                    const std::string &rc_key) {
  if (!shared_ || !shared_->read_cache ||
      shared_->config.footer_prefetch_size == 0 || !item.export_mime.empty() ||
      item.size <= shared_->config.footer_prefetch_size ||
      shutting_down_.load(std::memory_order_acquire)) {
    return;
  }
  const uint64_t footer_sz = shared_->config.footer_prefetch_size;
  const uint64_t footer_off = item.size - footer_sz;
  if (shared_->read_cache->has_range(rc_key, item.size, footer_off,
                                     footer_sz)) {
    shared_->read_cache->pin_footer(rc_key);
    return;
  }
  if (check_memory_pressure() == MemoryPressureMonitor::Level::kHigh) {
    return;
  }
  {
    std::lock_guard<std::mutex> lk(shared_->ra_mu);
    if (shared_->footer_prefetched.count(rc_key) != 0) return;
    if (shared_->footer_prefetched.size() >= 4096) {
      shared_->footer_prefetched.clear();
    }
    shared_->footer_prefetched.insert(rc_key);
  }

  const uint64_t bs = shared_->read_cache->block_size();
  const uint64_t start_blk = footer_off / bs;
  const uint64_t end_blk = (item.size - 1) / bs;
  std::vector<uint64_t> claimed;
  for (uint64_t b = start_blk; b <= end_blk; ++b) {
    if (shared_->read_cache->try_begin_prefetch(rc_key, item.size, b)) {
      claimed.push_back(b);
    }
  }
  if (claimed.empty()) {
    shared_->read_cache->pin_footer(rc_key);
    return;
  }

  const uint64_t span_off = claimed.front() * bs;
  const uint64_t span_end =
      std::min<uint64_t>(item.size, (claimed.back() + 1) * bs);
  const uint64_t span_len = span_end - span_off;

  auto run_footer = [this, item, rc_key, span_off, span_len,
                     claimed = std::move(claimed)]() {
    DEFER({
      for (uint64_t b : claimed) {
        shared_->read_cache->end_prefetch(rc_key, b);
      }
      active_readaheads_.fetch_sub(1, std::memory_order_release);
    });
    if (shutting_down_.load(std::memory_order_acquire)) return;
    OssFileSystem::ScopedBackgroundIo bg_scope;
    ScopedCancelToken cancel_scope(shared_->shutdown_cancel);
    SparseReadCache::DirectWriteHandle dwh;
    if (shared_->read_cache->begin_direct_write(
            rc_key, item.effective_id(), item.size, span_off, span_len,
            &dwh) == 0) {
      FdSink fsink(dwh.fd, static_cast<off_t>(span_off), span_len);
      ssize_t got = api_->download(item, span_off, span_len, &fsink);
      if (got == static_cast<ssize_t>(span_len) &&
          !shutting_down_.load(std::memory_order_acquire)) {
        if (shared_->read_cache->commit_direct_write(
                &dwh, static_cast<uint64_t>(got)) == 0) {
          shared_->read_cache->pin_footer(rc_key);
          shared_->footer_prefetches.fetch_add(1, std::memory_order_relaxed);
        }
      } else {
        shared_->read_cache->abort_direct_write(&dwh);
      }
    }
  };

  active_readaheads_.fetch_add(1, std::memory_order_acq_rel);
  if (photon::CURRENT != nullptr) {
    photon::thread_create11(std::move(run_footer));
  } else {
    run_footer();
  }
}

void CloudDriveStore::maybe_trigger_metadata_prefetch(
    const std::string &parent_norm, const std::vector<DriveItem> &children) {
  if (!shared_ || !shared_->config.metadata_prefetch ||
      shutting_down_.load(std::memory_order_acquire) || is_offline() ||
      check_memory_pressure() == MemoryPressureMonitor::Level::kHigh) {
    return;
  }
  constexpr size_t kMaxSubdirsPerList = 4;
  std::vector<std::pair<std::string, DriveItem>> targets;
  targets.reserve(kMaxSubdirsPerList);
  for (const auto &it : children) {
    if (!it.is_dir || it.is_empty_dir || !is_valid_posix_name(it.name)) {
      continue;
    }
    std::string child_path = join_path(parent_norm, it.name);
    if (shared_->is_ignored_path(child_path)) continue;
    std::vector<DriveItem> existing;
    if (shared_->id_cache->list_complete_dir(child_path, &existing)) {
      continue;
    }
    {
      std::lock_guard<std::mutex> lk(shared_->swr_mu);
      if (shared_->meta_prefetch_inflight.size() >= 32) break;
      if (!shared_->meta_prefetch_inflight.insert(child_path).second) continue;
    }
    targets.emplace_back(std::move(child_path), it);
    if (targets.size() >= kMaxSubdirsPerList) break;
  }
  if (targets.empty()) return;

  auto run_meta_prefetch = [this, targets = std::move(targets)]() {
    DEFER({
      {
        std::lock_guard<std::mutex> lk(shared_->swr_mu);
        for (const auto &kv : targets) {
          shared_->meta_prefetch_inflight.erase(kv.first);
        }
      }
      active_readaheads_.fetch_sub(1, std::memory_order_release);
    });
    OssFileSystem::ScopedBackgroundIo bg_scope;
    for (const auto &[sub_path, sub_dir] : targets) {
      if (shutting_down_.load(std::memory_order_acquire)) break;
      if (!sub_dir.remote_drive_id.empty() || !sub_dir.resource_key.empty()) {
        api_->register_item_context(sub_dir);
      }
      if (provider_allows_duplicate_names(api_->provider())) {
        std::vector<DriveItem> sub_items;
        if (list_all_children_disambiguated(sub_path, sub_dir.effective_id(),
                                            &sub_items) == 0) {
          shared_->meta_prefetch_runs.fetch_add(1, std::memory_order_relaxed);
        }
      } else {
        const uint64_t start_gen = shared_->id_cache->dir_generation(sub_path);
        std::string pt;
        std::vector<DriveItem> all_valid;
        bool incomplete = false;
        int rr = 0;
        do {
          std::vector<DriveItem> page;
          rr = api_->list_children(sub_dir.id, &page, &pt, 0);
          if (rr < 0) break;
          if (api_->last_list_incomplete()) incomplete = true;
          for (auto &c : page) {
            if (is_valid_posix_name(c.name)) {
              all_valid.push_back(std::move(c));
            }
          }
        } while (!pt.empty() && !shutting_down_.load(std::memory_order_acquire));
        if (rr == 0 && !incomplete) {
          shared_->id_cache->sync_dir_children(sub_path, all_valid, start_gen,
                                               /*check_gen=*/true);
          shared_->meta_prefetch_runs.fetch_add(1, std::memory_order_relaxed);
        }
      }
    }
  };

  active_readaheads_.fetch_add(1, std::memory_order_acq_rel);
  if (photon::CURRENT != nullptr) {
    photon::thread_create11(std::move(run_meta_prefetch));
  } else {
    run_meta_prefetch();
  }
}

ssize_t CloudDriveStore::download_range_coalesced(
    const DriveItem &item, const std::string &norm, uint64_t offset,
    size_t count, const struct iovec *iov, int iovcnt, bool *coalesced_out) {
  if (coalesced_out) *coalesced_out = false;
  constexpr size_t kMaxCoalesceReqBytes = 2ULL * 1024 * 1024;
  constexpr uint64_t kMaxCoalesceMergedBytes = 8ULL * 1024 * 1024;
  const uint64_t gap = shared_->config.range_coalesce_gap_bytes;
  if (gap == 0 || count == 0 || count > kMaxCoalesceReqBytes ||
      !item.export_mime.empty()) {
    return -EAGAIN;
  }

  const std::string key = item.effective_id() + "|" + item.version;
  const auto now = std::chrono::steady_clock::now();
  const auto window_dur =
      std::chrono::milliseconds(shared_->config.range_coalesce_window_ms);

  auto my_req = std::make_shared<CloudDriveShared::RangeCoalesceReq>();
  my_req->offset = offset;
  my_req->length = count;

  std::shared_ptr<CloudDriveShared::RangeCoalesceWindow> win;
  bool is_leader = false;
  {
    std::lock_guard<std::mutex> lk(shared_->coalesce_mu);
    auto it = shared_->coalesce_pending.find(key);
    if (it != shared_->coalesce_pending.end()) {
      win = it->second;
      win->reqs.push_back(my_req);
    } else {
      win = std::make_shared<CloudDriveShared::RangeCoalesceWindow>();
      win->key = key;
      win->deadline = now + window_dur;
      win->reqs.push_back(my_req);
      shared_->coalesce_pending[key] = win;
      is_leader = true;
    }
  }

  if (is_leader) {
    while (std::chrono::steady_clock::now() < win->deadline) {
      if (photon::CURRENT != nullptr) {
        photon::thread_usleep(1000);
      } else {
        std::this_thread::sleep_until(win->deadline);
      }
    }
    std::vector<std::shared_ptr<CloudDriveShared::RangeCoalesceReq>> batch_reqs;
    {
      std::lock_guard<std::mutex> lk(shared_->coalesce_mu);
      auto it = shared_->coalesce_pending.find(key);
      if (it != shared_->coalesce_pending.end() && it->second == win) {
        shared_->coalesce_pending.erase(it);
      }
      batch_reqs = std::move(win->reqs);
    }

    // Sort by offset and group consecutive ranges separated by <= gap
    // (arrival-order independent!).
    std::sort(batch_reqs.begin(), batch_reqs.end(),
              [](const auto &a, const auto &b) {
                return a->offset < b->offset;
              });

    size_t idx = 0;
    while (idx < batch_reqs.size()) {
      size_t start_idx = idx;
      uint64_t span_off = batch_reqs[idx]->offset;
      uint64_t span_end = batch_reqs[idx]->offset + batch_reqs[idx]->length;
      idx++;
      while (idx < batch_reqs.size()) {
        uint64_t next_off = batch_reqs[idx]->offset;
        uint64_t next_end = next_off + batch_reqs[idx]->length;
        uint64_t cand_end = std::max(span_end, next_end);
        if (next_off <= span_end + gap &&
            (cand_end - span_off) <= kMaxCoalesceMergedBytes) {
          span_end = cand_end;
          idx++;
        } else {
          break;
        }
      }
      const size_t group_sz = idx - start_idx;
      const uint64_t fetch_len = span_end - span_off;
      std::string buf(static_cast<size_t>(fetch_len), '\0');
      struct iovec biov {
        buf.data(), buf.size()
      };
      IovecSink bsink(&biov, 1);
      ssize_t got = api_->download(item, span_off, fetch_len, &bsink);
      note_network_result(got < 0 ? static_cast<int>(got) : 0);
      if (got >= 0 && group_sz > 1) {
        shared_->coalesced_reads_merged.fetch_add(group_sz,
                                                  std::memory_order_relaxed);
        shared_->coalesced_rpcs_saved.fetch_add(group_sz - 1,
                                                std::memory_order_relaxed);
      }
      for (size_t j = start_idx; j < idx; ++j) {
        auto &r = batch_reqs[j];
        std::lock_guard<std::mutex> rlk(r->mu);
        if (got < 0) {
          r->result = got;
        } else {
          uint64_t rel = r->offset - span_off;
          if (rel >= static_cast<uint64_t>(got)) {
            r->result = 0;
          } else {
            size_t avail = std::min<size_t>(
                r->length, static_cast<size_t>(got) - static_cast<size_t>(rel));
            r->data.assign(buf.data() + rel, avail);
            r->result = static_cast<ssize_t>(avail);
          }
        }
        r->done = true;
        r->cv.notify_all();
      }
    }
  } else {
    if (photon::CURRENT != nullptr) {
      while (true) {
        {
          std::lock_guard<std::mutex> rlk(my_req->mu);
          if (my_req->done) break;
        }
        photon::thread_usleep(500);
      }
    } else {
      std::unique_lock<std::mutex> rlk(my_req->mu);
      my_req->cv.wait(rlk, [&]() { return my_req->done; });
    }
  }

  if (coalesced_out) *coalesced_out = true;
  if (my_req->result < 0) return my_req->result;
  if (static_cast<size_t>(my_req->result) != count) {
    LOG_ERROR("unexpected coalesced range size for `, off `, expected `, got `",
              norm, offset, count, my_req->result);
    return -EINVAL;
  }
  size_t copied = 0;
  for (int i = 0; i < iovcnt && copied < my_req->data.size(); ++i) {
    size_t step = std::min<size_t>(iov[i].iov_len, my_req->data.size() - copied);
    std::memcpy(iov[i].iov_base, my_req->data.data() + copied, step);
    copied += step;
  }
  return static_cast<ssize_t>(copied);
}

void CloudDriveStore::wait_for_preceding_direct_read(const std::string &norm,
                                                     uint64_t offset) {
  if (offset == 0 || shared_->config.read_wait_ms == 0) return;
  auto has_preceding_locked = [&]() -> bool {
    auto it = shared_->inflight_reads.find(norm);
    if (it == shared_->inflight_reads.end()) return false;
    for (const auto &[s, e] : it->second) {
      if (e == offset || (s < offset && e > offset)) return true;
    }
    return false;
  };
  auto deadline = std::chrono::steady_clock::now() +
                  std::chrono::milliseconds(shared_->config.read_wait_ms);
  while (true) {
    {
      std::unique_lock<std::mutex> lk(shared_->inflight_read_mu);
      if (!has_preceding_locked()) return;
      auto now = std::chrono::steady_clock::now();
      if (now >= deadline) return;
      if (photon::CURRENT == nullptr) {
        shared_->inflight_reads_cv.wait_until(lk, deadline);
        continue;
      }
    }
    if (std::chrono::steady_clock::now() >= deadline) return;
    photon::thread_usleep(1000);
  }
}

void CloudDriveStore::maybe_trigger_baidu_sibling_dlink_prefetch(
    const std::string &norm, const DriveItem &item) {
  if (!shared_ || !api_ || api_->provider() != Provider::kBaidu) return;
  if (!shared_->config.download_api.empty() &&
      shared_->config.download_api != "official") {
    return;
  }
  if (item.is_dir || item.fs_id == 0 ||
      shutting_down_.load(std::memory_order_acquire)) {
    return;
  }
  if (api_->has_cached_download_url(item)) return;

  std::string_view parent_sv, name_sv;
  split_path(norm, &parent_sv, &name_sv);
  std::string parent(parent_sv);
  std::string name(name_sv);

  std::vector<DriveItem> siblings;
  shared_->id_cache->list_cached_dir_children(parent, &siblings, 100);
  std::vector<DriveItem> meta_batch;
  std::vector<DriveItem> siblings_only;
  meta_batch.reserve(siblings.size() + 1);
  siblings_only.reserve(siblings.size());
  // Put the requested item first so Phase 1 batch filemetas immediately skips
  // the RPC if items[0] already has a cached raw dlink.
  meta_batch.push_back(item);
  for (const auto &sib : siblings) {
    if (!sib.is_dir && sib.fs_id > 0 && sib.id != item.id &&
        !api_->has_cached_download_url(sib)) {
      meta_batch.push_back(sib);
      siblings_only.push_back(sib);
    }
  }

  // Phase 1 (foreground, 1 single cheap filemetas RPC, 0 sibling 302 redirects):
  // Fetch raw dlinks for [item + up to 99 siblings] at the exact same 1-RTT
  // cost as fetching item alone, preserving filemetas_calls == 1 for directory
  // traversals without stalling single-file cold reads on 12x HEAD->302 hops.
  if (meta_batch.size() > 1) {
    (void)api_->prefetch_download_urls(meta_batch,
                                       /*warmup_cdn_redirects=*/false);
  }

  // Phase 2 (background async, 2-file-streak gated):
  // Do NOT speculatively issue 12x sibling HEAD->302 CDN redirects on the
  // first isolated file opened in a directory. Once a second distinct file in
  // the same directory is read, warm sibling dlink->302 CDN URLs asynchronously
  // in a detached Photon coroutine with zero foreground blocking.
  if (photon::CURRENT == nullptr || siblings_only.empty()) return;

  bool should_warmup = false;
  {
    std::lock_guard<std::mutex> lk(shared_->ra_mu);
    if (shared_->baidu_dlink_last_dir != parent) {
      shared_->baidu_dlink_last_dir = parent;
      shared_->baidu_dlink_last_name = name;
    } else if (shared_->baidu_dlink_last_name != name) {
      shared_->baidu_dlink_last_name = name;
      if (shared_->baidu_dlink_prefetch_dirs.count(parent) == 0 &&
          active_readaheads_.load(std::memory_order_acquire) < 4) {
        shared_->baidu_dlink_prefetch_dirs.insert(parent);
        should_warmup = true;
      }
    }
  }
  if (!should_warmup) return;

  active_readaheads_.fetch_add(1, std::memory_order_acq_rel);
  photon::thread_create11(
      [this, parent = std::move(parent),
       siblings_only = std::move(siblings_only)]() {
        DEFER({
          {
            std::lock_guard<std::mutex> lk(shared_->ra_mu);
            shared_->baidu_dlink_prefetch_dirs.erase(parent);
          }
          active_readaheads_.fetch_sub(1, std::memory_order_release);
        });
        if (shutting_down_.load(std::memory_order_acquire)) return;
        OssFileSystem::ScopedBackgroundIo bg_scope;
        (void)api_->prefetch_download_urls(siblings_only,
                                           /*warmup_cdn_redirects=*/true);
      });
}

void CloudDriveStore::maybe_record_discovered_md5(const std::string &norm,
                                                  const DriveItem &item) {
  if (!item.local_content_md5.empty() || item.is_dir) return;
  std::string md5;
  if (api_->lookup_discovered_md5(item, &md5) && !md5.empty()) {
    DriveItem updated = item;
    updated.local_content_md5 = std::move(md5);
    shared_->id_cache->put(norm, updated);
  }
}

int CloudDriveStore::fill_read_cache_for_range(const DriveItem &item,
                                               const std::string &norm,
                                               const std::string &rc_key,
                                               uint64_t offset, uint64_t count,
                                               bool *need_retry_enoent,
                                               bool *fallback_direct) {
  *need_retry_enoent = false;
  *fallback_direct = false;
  const uint64_t bs = shared_->read_cache->block_size();
  const uint64_t first_blk = offset / bs;
  const uint64_t last_blk = (offset + count - 1) / bs;

  // Out-of-order sequential read wait: if the immediately preceding block is
  // currently in flight, briefly wait up to read_wait_ms for sequentiality.
  if (shared_->config.read_wait_ms > 0 && first_blk > 0 &&
      shared_->read_cache->is_block_inflight(rc_key, first_blk - 1)) {
    shared_->read_cache->wait_for_blocks(rc_key, first_blk - 1, first_blk - 1,
                                         shared_->config.read_wait_ms);
  }

  // Unified single-flight wait: if another reader or background read-ahead /
  // parallel-download worker is already fetching any block in [first_blk,
  // last_blk], wait for it first.
  shared_->read_cache->wait_for_blocks(rc_key, first_blk, last_blk, 30000);

  auto missing =
      shared_->read_cache->find_missing_ranges(rc_key, item.size, offset, count);
  if (missing.empty()) return 0;

  // P1-1: Merge disjoint missing spans separated by <= range_coalesce_gap_bytes
  // into a single Range GET to cut WAN round-trips on scattered sparse blocks.
  if (missing.size() > 1 && shared_->config.range_coalesce_gap_bytes > 0) {
    std::vector<std::pair<uint64_t, uint64_t>> merged;
    merged.push_back(missing[0]);
    for (size_t i = 1; i < missing.size(); ++i) {
      auto &prev = merged.back();
      uint64_t prev_end = prev.first + prev.second;
      if (missing[i].first <=
              prev_end + shared_->config.range_coalesce_gap_bytes &&
          (missing[i].first + missing[i].second - prev.first) <=
              kMaxReadCacheFillBytes) {
        prev.second = (missing[i].first + missing[i].second) - prev.first;
      } else {
        merged.push_back(missing[i]);
      }
    }
    missing = std::move(merged);
  }

  const uint64_t cap = std::min<uint64_t>(
      kMaxReadCacheFillBytes,
      shared_->read_cache->max_bytes() > 0 ? shared_->read_cache->max_bytes()
                                           : kMaxReadCacheFillBytes);
  uint64_t total_missing = 0;
  for (const auto &[goff, glen] : missing) total_missing += glen;
  if (total_missing == 0 || total_missing > cap) {
    *fallback_direct = true;
    return 0;
  }

  // P1-5: Try fetching individual claimed blocks from LAN PeerCacheCluster
  // before hitting the cloud origin. Returns remaining uncached blocks.
  auto try_fill_from_peer = [&](const std::vector<uint64_t> &blks)
      -> std::vector<uint64_t> {
    if (!shared_->peer_cache || !item.export_mime.empty()) return blks;
    std::vector<uint64_t> still_missing;
    still_missing.reserve(blks.size());
    for (uint64_t b : blks) {
      uint64_t boff = b * bs;
      uint64_t blen = std::min<uint64_t>(bs, item.size - boff);
      std::string peer_buf;
      if (shared_->peer_cache->try_fetch_block(rc_key, item.size, boff, blen,
                                               &peer_buf) &&
          peer_buf.size() == blen &&
          shared_->read_cache->write_aligned_blocks(
              rc_key, item.effective_id(), item.size, boff, peer_buf.data(),
              peer_buf.size()) == 0) {
        continue;
      }
      still_missing.push_back(b);
    }
    return still_missing;
  };

  auto fetch_span_direct = [&](uint64_t span_off, uint64_t span_len) -> int {
    const uint64_t sb = span_off / bs;
    const uint64_t eb = (span_off + span_len - 1) / bs;
    std::vector<uint64_t> claimed;
    for (uint64_t b = sb; b <= eb; b++) {
      if (shared_->read_cache->try_begin_prefetch(rc_key, item.size, b)) {
        claimed.push_back(b);
      }
    }
    DEFER({
      for (uint64_t b : claimed) {
        shared_->read_cache->end_prefetch(rc_key, b);
      }
    });
    if (claimed.empty()) {
      // Another worker claimed all blocks in this span right after our check.
      shared_->read_cache->wait_for_blocks(rc_key, sb, eb, 30000);
      return 0;
    }

    // Clip to contiguous runs of blocks we actually claimed so we never
    // re-download or overwrite blocks already claimed by a concurrent reader.
    const bool had_unclaimed = (claimed.size() < (eb - sb + 1));
    std::vector<uint64_t> to_fetch = try_fill_from_peer(claimed);
    size_t ci = 0;
    while (ci < to_fetch.size()) {
      uint64_t run_start_blk = to_fetch[ci];
      uint64_t run_end_blk = run_start_blk;
      while (ci + 1 < to_fetch.size() && to_fetch[ci + 1] == run_end_blk + 1) {
        run_end_blk = to_fetch[++ci];
      }
      ci++;

      uint64_t run_off = run_start_blk * bs;
      uint64_t run_end = std::min<uint64_t>(item.size, (run_end_blk + 1) * bs);
      uint64_t run_len = run_end - run_off;

      SparseReadCache::DirectWriteHandle dwh;
      int br = shared_->read_cache->begin_direct_write(
          rc_key, item.effective_id(), item.size, run_off, run_len, &dwh);
      if (br < 0) {
        *fallback_direct = true;
        return 0;
      }
      FdSink fsink(dwh.fd, static_cast<off_t>(run_off), run_len);
      ssize_t got = api_->download(item, run_off, run_len, &fsink);
      if (got == -ENOENT || got == -ESTALE) {
        shared_->read_cache->abort_direct_write(&dwh);
        if (got == -ESTALE) {
          shared_->read_cache->invalidate_key(rc_key);
        }
        *need_retry_enoent = true;
        return static_cast<int>(got);
      }
      if (got < 0) {
        shared_->read_cache->abort_direct_write(&dwh);
        return static_cast<int>(got);
      }
      if (got == static_cast<ssize_t>(run_len)) {
        int cr = shared_->read_cache->commit_direct_write(
            &dwh, static_cast<uint64_t>(got));
        if (cr < 0) {
          *fallback_direct = true;
          return 0;
        }
        continue;
      }
      shared_->read_cache->abort_direct_write(&dwh);
      if (!item.export_mime.empty() && got >= 0 &&
          got < static_cast<ssize_t>(run_len)) {
        // Exported Google Docs size shrank dynamically -> fall back to direct read.
        *fallback_direct = true;
        return 0;
      }
      if (got == 0) {
        *fallback_direct = true;
        return 0;
      }
      LOG_ERROR("unexpected cache-fill range size for `, off `, expected `, got `",
                norm, run_off, run_len, got);
      return -EINVAL;
    }
    if (had_unclaimed) {
      shared_->read_cache->wait_for_blocks(rc_key, sb, eb, 30000);
    }
    return 0;
  };

  // Parallel multi-stream chunked download into SparseReadCache when configured
  // (either explicitly via read_cache_download_streams or automatically via
  // gcsfuse-style parallel_download for large files) and multiple blocks miss.
  size_t dl_streams =
      std::clamp<size_t>(shared_->config.read_cache_download_streams, 1, 8);
  if (shared_->config.parallel_download &&
      shared_->config.parallel_download_concurrency > dl_streams &&
      item.size >= shared_->config.parallel_download_threshold &&
      item.size <= shared_->config.parallel_download_max_bytes) {
    dl_streams = std::clamp<size_t>(
        shared_->config.parallel_download_concurrency, 1, 16);
  }
  std::vector<std::pair<uint64_t, uint64_t>> tasks;
  if (dl_streams > 1 && photon::CURRENT != nullptr && item.export_mime.empty()) {
    for (const auto &[goff, glen] : missing) {
      uint64_t cur = goff;
      uint64_t end = goff + glen;
      while (cur < end) {
        uint64_t step = std::min<uint64_t>(bs, end - cur);
        tasks.emplace_back(cur, step);
        cur += step;
      }
    }
  } else {
    tasks = std::move(missing);
  }

  if (tasks.size() <= 1 || dl_streams <= 1 || photon::CURRENT == nullptr) {
    for (const auto &[toff, tlen] : tasks) {
      int fr = fetch_span_direct(toff, tlen);
      if (fr < 0 || *fallback_direct || *need_retry_enoent) return fr;
    }
    return 0;
  }

  const size_t workers = std::min<size_t>(dl_streams, tasks.size());
  size_t next_idx = 0;
  int first_err = 0;
  bool any_enoent = false;
  bool any_fallback = false;
  photon::mutex task_mu;
  photon::semaphore done(0);
  for (size_t w = 0; w < workers; w++) {
    photon::thread_create11([&]() {
      DEFER(done.signal(1));
      while (true) {
        size_t idx = 0;
        {
          SCOPED_LOCK(task_mu);
          if (first_err < 0 || any_enoent || any_fallback ||
              next_idx >= tasks.size()) {
            break;
          }
          idx = next_idx++;
        }
        bool local_enoent = false;
        bool local_fallback = false;
        // Use local copies of output flags inside worker.
        const uint64_t toff = tasks[idx].first;
        const uint64_t tlen = tasks[idx].second;
        const uint64_t sb = toff / bs;
        const uint64_t eb = (toff + tlen - 1) / bs;
        std::vector<uint64_t> claimed;
        for (uint64_t b = sb; b <= eb; b++) {
          if (shared_->read_cache->try_begin_prefetch(rc_key, item.size, b)) {
            claimed.push_back(b);
          }
        }
        DEFER({
          for (uint64_t b : claimed) {
            shared_->read_cache->end_prefetch(rc_key, b);
          }
        });
        int fr = 0;
        if (claimed.empty()) {
          shared_->read_cache->wait_for_blocks(rc_key, sb, eb, 30000);
        } else {
          bool served_by_peer = false;
          if (shared_->peer_cache && item.export_mime.empty() &&
              claimed.size() == 1 && toff == claimed[0] * bs) {
            std::string peer_buf;
            if (shared_->peer_cache->try_fetch_block(rc_key, item.size, toff,
                                                     tlen, &peer_buf) &&
                peer_buf.size() == tlen &&
                shared_->read_cache->write_aligned_blocks(
                    rc_key, item.effective_id(), item.size, toff,
                    peer_buf.data(), peer_buf.size()) == 0) {
              served_by_peer = true;
            }
          }
          if (!served_by_peer) {
            SparseReadCache::DirectWriteHandle dwh;
            int br = shared_->read_cache->begin_direct_write(
                rc_key, item.effective_id(), item.size, toff, tlen, &dwh);
            if (br < 0) {
              local_fallback = true;
            } else {
              FdSink fsink(dwh.fd, static_cast<off_t>(toff), tlen);
              ssize_t got = api_->download(item, toff, tlen, &fsink);
              if (got == -ENOENT || got == -ESTALE) {
                shared_->read_cache->abort_direct_write(&dwh);
                if (got == -ESTALE) {
                  shared_->read_cache->invalidate_key(rc_key);
                }
                local_enoent = true;
                fr = static_cast<int>(got);
              } else if (got < 0) {
                shared_->read_cache->abort_direct_write(&dwh);
                fr = static_cast<int>(got);
              } else if (got == static_cast<ssize_t>(tlen)) {
                if (shared_->read_cache->commit_direct_write(
                        &dwh, static_cast<uint64_t>(got)) < 0) {
                  local_fallback = true;
                }
              } else {
                shared_->read_cache->abort_direct_write(&dwh);
                local_fallback = true;
              }
            }
          }
        }
        SCOPED_LOCK(task_mu);
        if (local_enoent) any_enoent = true;
        if (local_fallback) any_fallback = true;
        if (fr < 0 && first_err == 0) first_err = fr;
      }
    });
  }
  done.wait(workers);
  *need_retry_enoent = any_enoent;
  *fallback_direct = any_fallback;
  return first_err;
}

}  // namespace clouddrive
}  // namespace OssFileSystem
