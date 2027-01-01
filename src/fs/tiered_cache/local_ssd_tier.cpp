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

#include "local_ssd_tier.h"

#include <errno.h>
#include <sys/stat.h>

#include <algorithm>
#include <string>

#include "common/logger.h"
#include "engine/chunk_block_cache_engine.h"
#include "engine/sparse_file_cache_engine.h"
#include "engine/striped_chunk_block_engine.h"

namespace OssFileSystem {
namespace tiered_cache {

namespace {

int ensure_dir_recursive(const std::string &path) {
  if (path.empty()) return -EINVAL;
  std::string cur;
  size_t pos = 0;
  if (path[0] == '/') {
    cur = "/";
    pos = 1;
  }
  while (pos <= path.size()) {
    size_t slash = path.find('/', pos);
    std::string part = (slash == std::string::npos)
                           ? path.substr(pos)
                           : path.substr(pos, slash - pos);
    if (!part.empty()) {
      if (!cur.empty() && cur.back() != '/') cur.push_back('/');
      cur.append(part);
      if (::mkdir(cur.c_str(), 0700) != 0 && errno != EEXIST) {
        return -errno;
      }
    }
    if (slash == std::string::npos) break;
    pos = slash + 1;
  }
  return 0;
}

std::string parent_dir_of(const std::string &p) {
  size_t pos = p.rfind('/');
  if (pos == std::string::npos || pos == 0) return {};
  return p.substr(0, pos);
}

std::vector<std::string> split_csv_paths(const std::string &csv) {
  std::vector<std::string> out;
  size_t pos = 0;
  while (pos <= csv.size()) {
    size_t comma = csv.find(',', pos);
    std::string tok = (comma == std::string::npos)
                          ? csv.substr(pos)
                          : csv.substr(pos, comma - pos);
    size_t b = tok.find_first_not_of(" \t\r\n");
    if (b != std::string::npos) {
      size_t e = tok.find_last_not_of(" \t\r\n");
      out.push_back(tok.substr(b, e - b + 1));
    }
    if (comma == std::string::npos) break;
    pos = comma + 1;
  }
  return out;
}

}  // namespace

LocalSsdTier::LocalSsdTier(
    std::shared_ptr<clouddrive::SparseReadCache> existing, bool verify_crc32c,
    size_t max_crc_entries, uint64_t bypass_slow_ms,
    engine::AdmissionPolicyKind admission)
    : owns_engine_(false), sparse_cache_(existing) {
  opts_.cache_engine = engine::DiskCacheEngineKind::kSparseFile;
  opts_.io_engine = storage::StorageIoEngineKind::kPosixBuffered;
  opts_.verify_crc32c = verify_crc32c;
  opts_.max_crc_entries = max_crc_entries;
  opts_.bypass_slow_ms = bypass_slow_ms;
  opts_.admission_policy = admission;
  if (existing) {
    opts_.block_size = existing->block_size();
    opts_.max_bytes = existing->max_bytes();
    opts_.dir = existing->dir();
    engine_ = std::make_shared<engine::SparseFileCacheEngine>(
        std::move(existing), verify_crc32c, max_crc_entries, bypass_slow_ms,
        admission);
  }
}

LocalSsdTier::LocalSsdTier(std::shared_ptr<engine::ICacheEngine> custom_engine)
    : owns_engine_(false), engine_(std::move(custom_engine)) {
  if (engine_) {
    opts_.cache_engine = engine_->engine_kind();
    opts_.block_size = engine_->block_size();
    if (auto sf = std::dynamic_pointer_cast<engine::SparseFileCacheEngine>(
            engine_)) {
      sparse_cache_ = sf->underlying();
    }
  }
}

LocalSsdTier::LocalSsdTier(Options opts)
    : opts_(std::move(opts)), owns_engine_(true) {}

LocalSsdTier::~LocalSsdTier() {
  if (owns_engine_ && engine_) {
    engine_->shutdown();
  }
}

int LocalSsdTier::init() {
  if (!owns_engine_) {
    if (!engine_) return -EINVAL;
    return engine_->is_healthy() ? 0 : engine_->init();
  }
  if (engine_ && engine_->is_healthy()) return 0;

  // Automatically promote to ChunkBlockCacheEngine if user explicitly selects
  // a non-default block I/O backend (posix_direct/libaio/io_uring/spdk/memory)
  // or a device_path while leaving cache_engine at default.
  engine::DiskCacheEngineKind eff_kind = opts_.cache_engine;
  if (eff_kind == engine::DiskCacheEngineKind::kSparseFile &&
      (!opts_.device_path.empty() ||
       opts_.io_engine != storage::StorageIoEngineKind::kPosixBuffered)) {
    eff_kind = engine::DiskCacheEngineKind::kChunkBlock;
  }

  if (eff_kind == engine::DiskCacheEngineKind::kSparseFile) {
    if (opts_.dir.empty()) return -EINVAL;
    engine::SparseFileCacheEngine::Options sopts;
    sopts.dir = opts_.dir;
    sopts.max_bytes = opts_.max_bytes;
    sopts.block_size = opts_.block_size;
    sopts.min_free_bytes = opts_.min_free_bytes;
    sopts.fsync_writes = opts_.fsync_writes;
    sopts.compress_mode = opts_.compress_mode;
    sopts.account_scope = opts_.account_scope;
    sopts.verify_crc32c = opts_.verify_crc32c;
    sopts.max_crc_entries = opts_.max_crc_entries;
    sopts.bypass_slow_ms = opts_.bypass_slow_ms;
    sopts.admission_policy = opts_.admission_policy;
    auto sf = std::make_shared<engine::SparseFileCacheEngine>(std::move(sopts));
    int rc = sf->init();
    if (rc != 0) return rc;
    sparse_cache_ = sf->underlying();
    engine_ = std::move(sf);
    return 0;
  }

  // ChunkBlockCacheEngine (single disk) or StripedChunkBlockEngine (multi-NVMe
  // CSV paths in device_path or dir):
  std::vector<std::string> target_devs;
  bool is_dir_list = false;
  if (!opts_.device_path.empty()) {
    target_devs = split_csv_paths(opts_.device_path);
  } else if (opts_.io_engine == storage::StorageIoEngineKind::kMemory) {
    target_devs.push_back("");
  } else {
    if (opts_.dir.empty()) return -EINVAL;
    target_devs = split_csv_paths(opts_.dir);
    is_dir_list = true;
  }
  if (target_devs.empty()) return -EINVAL;

  const size_t nshards = target_devs.size();
  const uint64_t per_shard_cap =
      (opts_.max_bytes > 0) ? (opts_.max_bytes / nshards) : 0ULL;

  auto build_one_chunk_shard =
      [&](const std::string &spec,
          std::shared_ptr<engine::ChunkBlockCacheEngine> *out_eng,
          std::string *label_out) -> int {
    std::string dev_path;
    std::string base_d = opts_.dir;
    if (is_dir_list) {
      int drc = ensure_dir_recursive(spec);
      if (drc != 0) return drc;
      dev_path = spec + "/chunk_cache.dat";
      base_d = spec;
    } else {
      dev_path = spec;
      if (!dev_path.empty() && dev_path.rfind("spdk:", 0) != 0 &&
          dev_path.rfind("/dev/", 0) != 0) {
        std::string pdir = parent_dir_of(dev_path);
        if (!pdir.empty()) (void)ensure_dir_recursive(pdir);
      }
    }
    if (label_out) *label_out = dev_path.empty() ? "memory" : dev_path;

    storage::StorageIoEngineOptions io_opts;
    io_opts.kind = opts_.io_engine;
    io_opts.device_path = dev_path;
    io_opts.base_dir = base_d;
    io_opts.capacity_bytes = per_shard_cap;
    io_opts.io_depth = opts_.io_depth > 0 ? opts_.io_depth : 64;
    io_opts.num_queues = opts_.io_queues > 0 ? opts_.io_queues : 8;
    io_opts.direct_io =
        (opts_.io_engine != storage::StorageIoEngineKind::kPosixBuffered);
    io_opts.create_if_missing = true;
    io_opts.preallocate = false;
    io_opts.io_uring_sqpoll = opts_.io_uring_sqpoll;
    io_opts.io_uring_iopoll = opts_.io_uring_iopoll;
    io_opts.qos_fg_read_mbps = opts_.qos_fg_read_mbps;
    io_opts.qos_bg_write_mbps = opts_.qos_bg_write_mbps;
    io_opts.bypass_slow_ms = opts_.bypass_slow_ms;
    io_opts.enable_metrics_decorator = true;
    io_opts.allow_direct_io_fallback = true;

    std::string io_err;
    auto io = storage::create_storage_io_engine(io_opts, &io_err);
    if (!io) {
      LOG_WARN("LocalSsdTier failed to create IStorageIoEngine (` @ `): `",
               storage::storage_io_engine_kind_name(opts_.io_engine), dev_path,
               io_err);
      return -EIO;
    }

    engine::ChunkBlockCacheEngine::Options copts;
    copts.block_size = opts_.block_size > 0 ? opts_.block_size : 1024ULL * 1024;
    copts.max_bytes = per_shard_cap;
    copts.verify_crc32c = opts_.verify_crc32c;
    copts.fsync_meta = opts_.fsync_writes;
    copts.enable_discard = opts_.enable_discard;
    copts.admission_policy = opts_.admission_policy;
    copts.watermark_l1_pct = opts_.watermark_l1_pct;
    copts.watermark_l2_pct = opts_.watermark_l2_pct;

    auto cb = std::make_shared<engine::ChunkBlockCacheEngine>(std::move(io),
                                                              copts);
    int rc = cb->init();
    if (rc != 0) {
      LOG_WARN("LocalSsdTier ChunkBlockCacheEngine init failed at ` (rc=`)",
               dev_path, rc);
      return rc;
    }
    *out_eng = std::move(cb);
    return 0;
  };

  if (nshards == 1) {
    std::shared_ptr<engine::ChunkBlockCacheEngine> cb;
    int rc = build_one_chunk_shard(target_devs[0], &cb, nullptr);
    if (rc != 0) return rc;
    sparse_cache_.reset();
    engine_ = std::move(cb);
    return 0;
  }

  std::vector<engine::StripedChunkBlockEngine::ShardConfig> shard_cfgs;
  shard_cfgs.reserve(nshards);
  int last_err = 0;
  for (const auto &spec : target_devs) {
    std::shared_ptr<engine::ChunkBlockCacheEngine> cb;
    std::string lbl;
    int rc = build_one_chunk_shard(spec, &cb, &lbl);
    if (rc == 0 && cb) {
      shard_cfgs.push_back({std::move(lbl), std::move(cb)});
    } else {
      last_err = rc;
    }
  }
  if (shard_cfgs.empty()) return last_err != 0 ? last_err : -EIO;

  auto striped =
      std::make_shared<engine::StripedChunkBlockEngine>(std::move(shard_cfgs));
  int src = striped->init();
  if (src != 0) return src;
  sparse_cache_.reset();
  engine_ = std::move(striped);
  return 0;
}

std::shared_ptr<clouddrive::SparseReadCache> LocalSsdTier::underlying() const {
  return sparse_cache_;
}

std::string LocalSsdTier::name() const {
  if (!engine_) return "local_ssd_file";
  if (engine_->engine_kind() == engine::DiskCacheEngineKind::kSparseFile) {
    return "local_ssd_file";
  }
  auto io = engine_->io_engine();
  return std::string("local_ssd_") + engine_->engine_name() + "(" +
         (io ? io->name() : std::string("none")) + ")";
}

ssize_t LocalSsdTier::open_cached_range_fd(const TierCacheKey &key,
                                           uint64_t offset, size_t count,
                                           int *fd_out, off_t *fd_off_out) {
  if (!engine_ || !engine_->supports_fd_handoff()) return -ENOENT;
  return engine_->open_cached_range_fd(key, offset, count, fd_out, fd_off_out);
}

int LocalSsdTier::open_fully_cached_fd(const TierCacheKey &key, int *fd_out) {
  if (!engine_ || !engine_->supports_fd_handoff()) return -ENOENT;
  return engine_->open_fully_cached_fd(key, fd_out);
}

bool LocalSsdTier::get_fully_cached_file_path(const TierCacheKey &key,
                                              std::string *path_out) {
  if (!engine_ || !engine_->supports_fd_handoff()) return false;
  return engine_->get_fully_cached_file_path(key, path_out);
}

bool LocalSsdTier::lookup_cached_block_crc(const TierCacheKey &key,
                                           uint32_t *crc_out,
                                           uint32_t *len_out) {
  if (!engine_) return false;
  return engine_->lookup_cached_block_crc(key, crc_out, len_out);
}

ssize_t LocalSsdTier::read_block(const TierCacheKey &key,
                                 uint64_t offset_in_block, void *dst,
                                 size_t len, TierReadContext *ctx) {
  if (!engine_ || !dst) return -ENOENT;
  return engine_->read_block(key, offset_in_block, dst, len, ctx);
}

int LocalSsdTier::put_block(const TierCacheKey &key, const void *data,
                            size_t len, const TierReadContext *ctx) {
  if (!engine_ || !data || len == 0) return -EINVAL;
  if (ctx && ctx->sse_c_no_disk_persist) return 0;
  return engine_->put_block(key, data, len, ctx);
}

size_t LocalSsdTier::read_blocks_batch(
    std::vector<engine::BlockReadItem> &items) {
  if (!engine_ || items.empty()) return 0;
  return engine_->read_blocks_batch(items);
}

int LocalSsdTier::put_blocks_batch(
    const std::vector<engine::BlockWriteItem> &items) {
  if (!engine_) return -EINVAL;
  if (items.empty()) return 0;
  return engine_->put_blocks_batch(items);
}

int LocalSsdTier::flush_meta() {
  return engine_ ? engine_->flush_meta() : 0;
}

bool LocalSsdTier::contains_block(const TierCacheKey &key) const {
  return engine_ && engine_->contains_block(key);
}

void LocalSsdTier::invalidate_file(std::string_view scope,
                                   std::string_view path,
                                   std::string_view version) {
  if (engine_) engine_->invalidate_file(scope, path, version);
}

void LocalSsdTier::clear() {
  if (engine_) engine_->clear();
}

std::string LocalSsdTier::engine_stats_json() const {
  return engine_ ? engine_->stats_json() : std::string("{}");
}

void LocalSsdTier::append_prometheus_metrics(std::string &out,
                                             const std::string &prefix) const {
  if (engine_) engine_->append_prometheus_metrics(out, prefix);
}

TierStatsSnapshot LocalSsdTier::stats() const {
  TierStatsSnapshot snap;
  snap.kind = CacheTierKind::kLocalSsdFile;
  snap.name = name();
  snap.healthy = is_healthy();
  if (!engine_) return snap;

  const auto est = engine_->engine_stats();
  snap.capacity_bytes = est.capacity_bytes;
  snap.used_bytes = est.used_bytes;
  snap.entries = est.item_count;
  snap.hits = est.hits;
  snap.misses = est.misses;
  snap.puts = est.puts;
  snap.evictions = est.evictions;
  snap.errors = est.errors;
  snap.bytes_read = est.bytes_read;
  snap.bytes_written = est.bytes_written;
  snap.crc_errors = est.crc_errors;
  if (auto sf = std::dynamic_pointer_cast<engine::SparseFileCacheEngine>(
          engine_)) {
    snap.bypassed = sf->bypassed();
    snap.bypass_skips = sf->bypass_skips();
  }
  return snap;
}

}  // namespace tiered_cache
}  // namespace OssFileSystem
