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
#include "common/op_amplification.h"
#include "fs/smart_prefetch.h"
#include "fs/tiered_cache/remote_origin_tier.h"

#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#if defined(__linux__)
#include <linux/falloc.h>
#endif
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

namespace {

bool relative_target_escapes_mount_root(std::string_view base_dir,
                                        std::string_view target) {
  int depth = 0;
  auto step = [&](std::string_view p) -> bool {
    size_t i = 0;
    while (i < p.size()) {
      while (i < p.size() && p[i] == '/') i++;
      if (i >= p.size()) break;
      size_t s = p.find('/', i);
      if (s == std::string_view::npos) s = p.size();
      std::string_view comp = p.substr(i, s - i);
      if (comp == ".") {
      } else if (comp == "..") {
        if (depth == 0) return true;
        depth--;
      } else if (!comp.empty()) {
        depth++;
      }
      i = s + 1;
    }
    return false;
  };
  (void)step(base_dir);
  return step(target);
}

std::string resolve_relative_mount_path(std::string_view base_dir,
                                        std::string_view target) {
  std::vector<std::string_view> parts;
  auto push_components = [&](std::string_view p) {
    size_t i = 0;
    while (i < p.size()) {
      while (i < p.size() && p[i] == '/') i++;
      if (i >= p.size()) break;
      size_t s = p.find('/', i);
      if (s == std::string_view::npos) s = p.size();
      std::string_view comp = p.substr(i, s - i);
      if (comp == ".") {
      } else if (comp == "..") {
        if (!parts.empty()) parts.pop_back();
      } else if (!comp.empty()) {
        parts.push_back(comp);
      }
      i = s + 1;
    }
  };
  if (target.empty() || target.front() != '/') {
    push_components(base_dir);
  }
  push_components(target);
  if (parts.empty()) return "/";
  std::string out;
  for (auto c : parts) {
    out.push_back('/');
    out.append(c);
  }
  return out;
}

void fill_stat_from_item(const DriveItem &item, const CloudDriveConfig &cfg,
                         struct stat *buf) {
  if (!buf) return;
  if (item.is_dir) {
    if (item.has_posix_mode) {
      mode_t perm = static_cast<mode_t>(item.posix_mode & 07777U);
      if (item.read_only) perm &= ~static_cast<mode_t>(0222);
      buf->st_mode = S_IFDIR | perm;
    } else {
      buf->st_mode = item.read_only ? kCloudReadOnlyDirMode : kCloudDirMode;
    }
  } else if (item.is_symlink ||
             (item.has_posix_mode && S_ISLNK(item.posix_mode))) {
    mode_t perm =
        item.has_posix_mode ? static_cast<mode_t>(item.posix_mode & 07777U)
                            : static_cast<mode_t>(0777);
    buf->st_mode = S_IFLNK | perm;
  } else {
    bool is_ro = item.read_only ||
                 (cfg.large_file_read_only > 0 &&
                  item.size > cfg.large_file_read_only);
    if (item.has_posix_mode) {
      mode_t ftype = static_cast<mode_t>(item.posix_mode & S_IFMT);
      if (ftype == 0) ftype = S_IFREG;
      mode_t perm = static_cast<mode_t>(item.posix_mode & 07777U);
      if (is_ro && ftype == S_IFREG) perm &= ~static_cast<mode_t>(0222);
      buf->st_mode = ftype | perm;
    } else {
      buf->st_mode = is_ro ? kCloudReadOnlyFileMode : kCloudFileMode;
    }
  }
  if (item.has_posix_uid) {
    buf->st_uid = static_cast<uid_t>(item.posix_uid);
  } else if (cfg.has_default_uid) {
    buf->st_uid = static_cast<uid_t>(cfg.default_uid);
  }
  if (item.has_posix_gid) {
    buf->st_gid = static_cast<gid_t>(item.posix_gid);
  } else if (cfg.has_default_gid) {
    buf->st_gid = static_cast<gid_t>(cfg.default_gid);
  }
  if (item.has_posix_rdev) buf->st_rdev = static_cast<dev_t>(item.posix_rdev);
  buf->st_size =
      item.is_dir
          ? 0
          : static_cast<off_t>(
                (item.is_symlink && !item.symlink_target.empty())
                    ? item.symlink_target.size()
                    : item.size);
  buf->st_mtim = item.mtime;
  buf->st_atim = item.has_posix_atime ? item.posix_atime : item.mtime;
  buf->st_ctim = item.has_posix_ctime ? item.posix_ctime : item.mtime;
}

bool is_network_error(int err) {
  return err == -ETIMEDOUT || err == -ECONNREFUSED || err == -ECONNRESET ||
         err == -EHOSTUNREACH || err == -ENETUNREACH || err == -ENETDOWN ||
         err == -EHOSTDOWN || err == -ECONNABORTED || err == -ENOTCONN ||
         err == -EPIPE;
}

void fill_stat_from_pending(const UploadJournalEntry &pending,
                            struct stat *buf) {
  if (!buf) return;
  buf->st_mode = kCloudFileMode;
  buf->st_size = static_cast<off_t>(pending.file_size);
  struct timespec mt {
    pending.updated_at, 0
  };
  buf->st_mtim = mt;
  buf->st_atim = mt;
  buf->st_ctim = mt;
}

ssize_t read_pending_to_iov(const std::string &dpath, uint64_t expected_size,
                            off_t offset, const struct iovec *iov, int iovcnt) {
  int fd = ::open(dpath.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) return errno == ENOENT ? -EAGAIN : -errno;
  DEFER(::close(fd));

  struct stat st {};
  if (::fstat(fd, &st) != 0 ||
      static_cast<uint64_t>(st.st_size) != expected_size) {
    return -EAGAIN;
  }
  if (static_cast<uint64_t>(offset) >= expected_size) return 0;

  uint64_t rem = expected_size - static_cast<uint64_t>(offset);
  uint64_t pos = static_cast<uint64_t>(offset);
  ssize_t total = 0;
  for (int i = 0; i < iovcnt && rem > 0; i++) {
    char *dst = static_cast<char *>(iov[i].iov_base);
    size_t want = std::min<uint64_t>(iov[i].iov_len, rem);
    size_t done = 0;
    while (done < want) {
      ssize_t n = ::pread(fd, dst + done, want - done,
                          static_cast<off_t>(pos + done));
      if (n < 0 && errno == EINTR) continue;
      if (n < 0) return -errno;
      if (n == 0) break;
      done += static_cast<size_t>(n);
    }
    pos += done;
    rem -= done;
    total += static_cast<ssize_t>(done);
    if (done < want) break;
  }
  return total;
}

ssize_t read_pending_to_fd(const std::string &dpath, uint64_t expected_size,
                           int dst_fd, off_t fd_offset, off_t obj_offset,
                           size_t count) {
  int fd = ::open(dpath.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) return errno == ENOENT ? -EAGAIN : -errno;
  DEFER(::close(fd));

  struct stat st {};
  if (::fstat(fd, &st) != 0 ||
      static_cast<uint64_t>(st.st_size) != expected_size) {
    return -EAGAIN;
  }
  if (static_cast<uint64_t>(obj_offset) >= expected_size) return 0;

  uint64_t want =
      std::min<uint64_t>(count, expected_size - static_cast<uint64_t>(obj_offset));
  uint64_t done = 0;
#ifdef __linux__
  {
    off_t in_off = obj_offset;
    off_t out_off = fd_offset;
    while (done < want) {
      ssize_t n = ::copy_file_range(fd, &in_off, dst_fd, &out_off,
                                    want - done, 0);
      if (n < 0) {
        if (errno == EINTR) continue;
        if (errno == EXDEV || errno == ENOSYS || errno == EINVAL ||
            errno == EOPNOTSUPP) {
          break;
        }
        return -errno;
      }
      if (n == 0) break;
      done += static_cast<uint64_t>(n);
    }
  }
#endif
  if (done < want) {
    std::vector<char> buf(std::min<size_t>(want - done, 256 * 1024));
    while (done < want) {
      size_t step = std::min<uint64_t>(buf.size(), want - done);
      ssize_t n = ::pread(fd, buf.data(), step,
                          static_cast<off_t>(obj_offset + done));
      if (n < 0 && errno == EINTR) continue;
      if (n < 0) return -errno;
      if (n == 0) break;
      size_t written = 0;
      while (written < static_cast<size_t>(n)) {
        ssize_t w = ::pwrite(dst_fd, buf.data() + written,
                             static_cast<size_t>(n) - written,
                             static_cast<off_t>(fd_offset + done + written));
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return w < 0 ? -errno : -EIO;
        written += static_cast<size_t>(w);
      }
      done += static_cast<uint64_t>(n);
    }
  }
  return static_cast<ssize_t>(done);
}

}  // namespace

CloudDriveStore::CloudDriveStore(std::shared_ptr<CloudDriveShared> shared,
                                 std::unique_ptr<ICloudDriveApi> api,
                                 const ObjStoreOptions &opts)
    : shared_(std::move(shared)), api_(std::move(api)), opts_(opts) {
  if (shared_ && shared_->pacer && api_) {
    api_->set_pacer(shared_->pacer);
  }
  if (shared_ && shared_->concurrency_limiter && api_) {
    api_->set_concurrency_limiter(shared_->concurrency_limiter);
  }
  if (shared_ && shared_->bw_limiter && api_) {
    api_->set_bandwidth_limiter(shared_->bw_limiter);
  }
  if (shared_ && shared_->hedged_reads && api_) {
    api_->set_hedged_read_coordinator(shared_->hedged_reads);
  }
  if (shared_ && shared_->adaptive_conc && api_) {
    api_->set_adaptive_concurrency(shared_->adaptive_conc);
  }
}

MemoryPressureMonitor::Level CloudDriveStore::check_memory_pressure() {
  auto lvl = MemoryPressureMonitor::instance().level();
  if (lvl == MemoryPressureMonitor::Level::kHigh && shared_) {
    uint64_t now = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
    uint64_t prev = shared_->last_mem_trim_us.load(std::memory_order_acquire);
    if (prev == 0 || (now >= prev && (now - prev) >= 1000000ULL)) {
      if (shared_->last_mem_trim_us.compare_exchange_strong(
              prev, now, std::memory_order_acq_rel)) {
        size_t freed_buf = trim_io_buffer_pool(0);
        size_t evicted_meta =
            shared_->id_cache ? shared_->id_cache->trim_for_memory_pressure(0.25)
                              : 0;
        DECLARE_METRIC_VALUE(cd_mem_pressure_trim, Metric::kInternalMetrics, 0,
                             freed_buf, evicted_meta);
        LOG_WARN(
            "memory pressure high: trimmed IoBufferPool (` B) and IdPathCache (` entries)",
            freed_buf, evicted_meta);
      }
    }
  }
  return lvl;
}

std::string CloudDriveStore::canonicalize_path(
    std::string_view path, bool *had_trailing_slash) const {
  std::string norm = normalize_path(path, had_trailing_slash);
  if (shared_ && shared_->config.normalize_unicode_nfc) {
    norm = normalize_utf8_nfc_basic(norm);
  }
  return norm;
}

void CloudDriveStore::note_network_result(int r) const {
  if (!shared_ || !shared_->config.offline_fallback) return;
  if (r >= 0) {
    if (shared_->offline_mode.exchange(false, std::memory_order_acq_rel)) {
      LOG_INFO("cloud drive recovered from offline fallback mode");
    }
  } else if (is_network_error(r)) {
    if (!shared_->offline_mode.exchange(true, std::memory_order_acq_rel)) {
      LOG_WARN("cloud drive entering offline fallback mode (err=`)", r);
    }
  }
}

int CloudDriveStore::resolve_lost_and_found_child(std::string_view name,
                                                  DriveItem *out) {
  std::vector<DriveItem> orphans;
  int r = api_->list_orphans(&orphans);
  note_network_result(r);
  if (r < 0) return r;
  if (provider_allows_duplicate_names(api_->provider())) {
    disambiguate_duplicate_names(orphans);
  }
  bool found = false;
  for (auto &it : orphans) {
    if (!is_valid_posix_name(it.name)) continue;
    shared_->id_cache->put(join_path("/lost+found", it.name), it);
    if (!found && (it.name == name ||
                   (shared_->config.case_insensitive &&
                    ascii_equals_ignore_case(it.name, name)))) {
      *out = it;
      found = true;
    }
  }
  return found ? 0 : -ENOENT;
}

CloudDriveStore::~CloudDriveStore() {
  shutting_down_.store(true, std::memory_order_release);
  while (active_readaheads_.load(std::memory_order_acquire) > 0) {
    sleep_us(1000);
  }
}


int CloudDriveStore::list_all_children_disambiguated(
    const std::string &dir_path, const std::string &dir_id,
    std::vector<DriveItem> *items) {
  items->clear();
  const uint64_t start_gen = shared_->id_cache->dir_generation(dir_path);
  std::string page_token;
  bool incomplete = false;
  do {
    int r = api_->list_children(dir_id, items, &page_token, 0);
    if (r < 0) return r;
    if (api_->last_list_incomplete()) incomplete = true;
  } while (!page_token.empty());

  if (provider_allows_duplicate_names(api_->provider())) {
    disambiguate_duplicate_names(*items);
  } else {
    items->erase(std::remove_if(items->begin(), items->end(),
                                [](const DriveItem &it) {
                                  return !is_valid_posix_name(it.name);
                                }),
                 items->end());
  }

  // Google Drive returns size=0 on shortcut resources; populate target sizes so
  // FUSE readdirplus / ls -l / immediate read() never see a 0-byte file.
  std::unordered_map<std::string, const DriveItem *> by_id;
  for (const auto &it : *items) {
    if (!it.id.empty() && it.shortcut_target_id.empty()) {
      by_id[it.id] = &it;
    }
  }
  for (auto &it : *items) {
    if (it.is_dir || it.size > 0 || it.shortcut_target_id.empty()) continue;
    auto sib = by_id.find(it.shortcut_target_id);
    if (sib != by_id.end() && sib->second->size > 0) {
      it.size = sib->second->size;
      it.mtime = sib->second->mtime;
      it.version = sib->second->version;
      it.content_hash = sib->second->content_hash;
      it.export_mime = sib->second->export_mime;
      continue;
    }
    std::string tpath;
    DriveItem target;
    if (shared_->id_cache->find_path_by_id(it.shortcut_target_id, &tpath) &&
        shared_->id_cache->get(tpath, &target) && target.size > 0) {
      it.size = target.size;
      it.mtime = target.mtime;
      it.version = target.version;
      it.content_hash = target.content_hash;
      it.export_mime = target.export_mime;
      continue;
    }
    api_->resolve_item_size(&it);
  }

  if (!incomplete) {
    shared_->id_cache->sync_dir_children(dir_path, *items, start_gen,
                                         /*check_gen=*/true);
  } else {
    for (const auto &it : *items) {
      if (is_valid_posix_name(it.name)) {
        shared_->id_cache->put_if_gen(join_path(dir_path, it.name), it,
                                      start_gen);
      }
    }
  }
  return 0;
}

int CloudDriveStore::resolve_child(const std::string &parent_path,
                                   const DriveItem &parent_item,
                                   std::string_view name, DriveItem *out,
                                   bool bypass_cache) {
  if (!parent_item.is_dir) return -ENOTDIR;
  if (!is_valid_posix_name(name)) return -ENOENT;

  std::string child_path = join_path(parent_path, name);
  if (shared_->is_ignored_path(child_path)) return -ENOENT;
  if (!bypass_cache) {
    auto st = shared_->id_cache->lookup(child_path, out);
    if (st == IdPathCache::LookupStatus::kHit) return 0;
    if (shared_->config.case_insensitive) {
      std::string matched;
      if (shared_->id_cache->lookup_case_insensitive(parent_path, name,
                                                     &matched, out)) {
        return 0;
      }
    }
    if (st == IdPathCache::LookupStatus::kNegative) return -ENOENT;
  }

  if (api_->provider() == Provider::kBaidu &&
      !shared_->config.baidu_search_lookup) {
    // Baidu xpan has no single-file stat API; resolving one child already
    // fetches a 1000-entry directory listing. Populate IdPathCache with every
    // returned sibling (and mark the directory complete when the listing fits
    // in full) so subsequent sibling lookups and creates take 0 RTTs.
    const uint64_t start_gen = shared_->id_cache->dir_generation(parent_path);
    std::string page_token;
    std::vector<DriveItem> all_valid;
    bool complete = true;
    bool ci_found = false;
    DriveItem ci_item;
    do {
      std::vector<DriveItem> page;
      int r = api_->list_children(parent_item.id, &page, &page_token, 0);
      note_network_result(r);
      if (r < 0) return r;
      bool found = false;
      for (auto &it : page) {
        if (!is_valid_posix_name(it.name)) continue;
        shared_->id_cache->put_if_gen(join_path(parent_path, it.name), it,
                                      start_gen);
        if (it.name == name) {
          *out = it;
          found = true;
        } else if (!ci_found && shared_->config.case_insensitive &&
                   ascii_equals_ignore_case(it.name, name)) {
          ci_item = it;
          ci_found = true;
        }
        all_valid.push_back(std::move(it));
      }
      if (found) {
        if (page_token.empty()) {
          shared_->id_cache->sync_dir_children(parent_path, all_valid,
                                               start_gen, /*check_gen=*/true);
        }
        return 0;
      }
      if (!page_token.empty()) complete = false;
    } while (!page_token.empty());
    if (complete || !all_valid.empty()) {
      shared_->id_cache->sync_dir_children(parent_path, all_valid, start_gen,
                                           /*check_gen=*/true);
    }
    if (ci_found) {
      *out = std::move(ci_item);
      return 0;
    }
    shared_->id_cache->put_negative(child_path, start_gen, /*check_gen=*/true);
    return -ENOENT;
  }

  if (!parent_item.remote_drive_id.empty() || !parent_item.resource_key.empty()) {
    api_->register_item_context(parent_item);
  }
  const uint64_t find_start_gen =
      shared_->id_cache->dir_generation(parent_path);
  std::vector<DriveItem> matches;
  int r = api_->find_children(parent_item.effective_id(), name, &matches);
  note_network_result(r);
  if (r < 0) return r;

  if (matches.size() == 1) {
    shared_->id_cache->put_if_gen(child_path, matches[0], find_start_gen);
    *out = std::move(matches[0]);
    return 0;
  }

  if (matches.size() > 1) {
    // Raw name is ambiguous on Google Drive; only the disambiguated "~id"
    // names exist locally.
    shared_->id_cache->put_negative(child_path, find_start_gen,
                                    /*check_gen=*/true);
    return -ENOENT;
  }

  if ((provider_allows_duplicate_names(api_->provider()) &&
       looks_disambiguated(name)) ||
      shared_->config.case_insensitive) {
    std::vector<DriveItem> all;
    r = list_all_children_disambiguated(parent_path, parent_item.effective_id(),
                                        &all);
    note_network_result(r);
    if (r < 0) return r;
    for (auto &it : all) {
      if (it.name == name) {
        *out = std::move(it);
        return 0;
      }
    }
    if (shared_->config.case_insensitive) {
      for (auto &it : all) {
        if (ascii_equals_ignore_case(it.name, name)) {
          *out = std::move(it);
          return 0;
        }
      }
    }
  }
  shared_->id_cache->put_negative(child_path, find_start_gen,
                                  /*check_gen=*/true);
  return -ENOENT;
}

bool CloudDriveStore::apply_revalidated_item(const std::string &norm_path,
                                             const DriveItem &stale,
                                             const RevalidateResult &res,
                                             DriveItem *out,
                                             bool *needs_rewalk) {
  if (needs_rewalk) *needs_rewalk = false;
  if (res.err == 0) {
    bool same_place = false;
    if (api_->provider() == Provider::kBaidu) {
      same_place = (res.item.id == stale.id && res.item.name == stale.name);
    } else {
      same_place = (res.item.name == stale.name &&
                    (stale.parent_id.empty() ||
                     res.item.parent_id == stale.parent_id));
    }
    if (same_place) {
      DriveItem fresh = res.item;
      if (fresh.version == stale.version && fresh.size == stale.size &&
          !stale.local_content_md5.empty() && fresh.local_content_md5.empty()) {
        fresh.local_content_md5 = stale.local_content_md5;
      }
      if (!stale.version.empty() && fresh.version != stale.version) {
        if (shared_->download_urls) {
          // Only drop cached download URLs if they still belong to the old
          // version; revalidate_batch() may have already pre-warmed fresh's
          // download URL (OneDrive @microsoft.graph.downloadUrl / Baidu dlink).
          shared_->download_urls->erase_if_version(stale.id, stale.version);
          if (api_->provider() == Provider::kBaidu) {
            shared_->download_urls->erase_if_version("raw:" + stale.id,
                                                     stale.version);
            shared_->download_urls->erase_if_version("crack:" + stale.id,
                                                     stale.version);
          }
        }
        if (shared_->read_cache) {
          shared_->read_cache->invalidate_item(stale.effective_id());
        }
        if (shared_->tiered_cache) {
          shared_->tiered_cache->invalidate_file(shared_->tiered_cache_scope,
                                                 norm_path, stale.version);
        }
      }
      shared_->id_cache->put(norm_path, fresh);
      if (out) *out = std::move(fresh);
      return true;
    }
    // Item moved or renamed remotely: erase stale cache entry so caller
    // falls through to re-resolve from parent.
    shared_->id_cache->erase(norm_path);
    if (needs_rewalk) *needs_rewalk = true;
    return false;
  }
  if (res.err == -ENOENT) {
    shared_->id_cache->erase(norm_path);
    if (shared_->download_urls) {
      shared_->download_urls->erase(stale.id);
      if (api_->provider() == Provider::kBaidu) {
        shared_->download_urls->erase("raw:" + stale.id);
        shared_->download_urls->erase("crack:" + stale.id);
      }
    }
    if (shared_->read_cache) {
      shared_->read_cache->invalidate_item(stale.effective_id());
    }
    if (shared_->tiered_cache) {
      shared_->tiered_cache->invalidate_file(shared_->tiered_cache_scope,
                                             norm_path, stale.version);
    }
    if (needs_rewalk) *needs_rewalk = true;
    return false;
  }
  return false;
}

int CloudDriveStore::revalidate_stale_entry(const std::string &norm_path,
                                            const DriveItem &stale,
                                            DriveItem *out,
                                            bool *needs_rewalk) {
  *needs_rewalk = false;
  const size_t provider_max = api_->max_revalidate_batch_size();
  const size_t max_batch =
      std::min<size_t>(provider_max, shared_->config.batch_meta_refresh_max_size);
  if (!shared_->config.batch_meta_refresh || max_batch <= 1) {
    RevalidateResult single;
    single.err = api_->revalidate_item(stale, &single.item);
    if (apply_revalidated_item(norm_path, stale, single, out, needs_rewalk)) {
      return 0;
    }
    return single.err;
  }

  auto slot = std::make_shared<CloudDriveShared::BatchRevalidateSlot>();
  slot->path = norm_path;
  slot->stale = stale;

  bool is_leader = false;
  {
    std::lock_guard<std::mutex> lk(shared_->batch_reval_mu);
    if (!shared_->batch_reval_in_flight) {
      shared_->batch_reval_in_flight = true;
      is_leader = true;
    }
    shared_->batch_reval_queue.push_back(slot);
  }

  if (!is_leader) {
    while (!slot->done.load(std::memory_order_acquire)) {
      // Check if another batch already refreshed our path via sibling piggyback.
      DriveItem hit;
      if (shared_->id_cache->lookup(norm_path, &hit) ==
          IdPathCache::LookupStatus::kHit) {
        slot->done.store(true, std::memory_order_release);
        *out = std::move(hit);
        return 0;
      }
      {
        std::lock_guard<std::mutex> lk(shared_->batch_reval_mu);
        if (!slot->done.load(std::memory_order_acquire) &&
            !shared_->batch_reval_in_flight) {
          shared_->batch_reval_in_flight = true;
          is_leader = true;
          break;
        }
      }
      sleep_us(2000);
    }
    if (!is_leader) {
      *needs_rewalk = slot->needs_rewalk;
      if (slot->result.err == 0 && !slot->needs_rewalk) {
        *out = slot->result.item;
        return 0;
      }
      if (slot->result.err == -EAGAIN) {
        RevalidateResult single;
        single.err = api_->revalidate_item(stale, &single.item);
        if (apply_revalidated_item(norm_path, stale, single, out,
                                   needs_rewalk)) {
          return 0;
        }
        return single.err;
      }
      return slot->result.err;
    }
  }

  // Leader path: never hold batch_reval_mu across sleep_us or network I/O.
  std::vector<std::shared_ptr<CloudDriveShared::BatchRevalidateSlot>> claimed;
  struct LeaderGuard {
    CloudDriveShared *sh;
    std::vector<std::shared_ptr<CloudDriveShared::BatchRevalidateSlot>> *slots;
    ~LeaderGuard() {
      for (auto &w : *slots) {
        w->done.store(true, std::memory_order_release);
      }
      std::lock_guard<std::mutex> lk(sh->batch_reval_mu);
      sh->batch_reval_in_flight = false;
    }
  } guard{shared_.get(), &claimed};

  if (shared_->config.batch_meta_refresh_coalesce_ms > 0) {
    sleep_us(shared_->config.batch_meta_refresh_coalesce_ms * 1000ULL);
  }

  {
    std::lock_guard<std::mutex> lk(shared_->batch_reval_mu);
    std::vector<std::shared_ptr<CloudDriveShared::BatchRevalidateSlot>> remain;
    std::unordered_set<std::string> seen_paths;
    // Always guarantee the leader's own path is included in this batch.
    seen_paths.insert(slot->path);
    size_t unique_budget = 1;
    for (auto &w : shared_->batch_reval_queue) {
      if (w->done.load(std::memory_order_relaxed)) continue;
      if (seen_paths.count(w->path) != 0 || unique_budget < max_batch) {
        if (seen_paths.insert(w->path).second) unique_budget++;
        claimed.push_back(std::move(w));
      } else {
        remain.push_back(std::move(w));
      }
    }
    shared_->batch_reval_queue.swap(remain);
  }

  // Deduplicate claimed waiters and satisfy any already-fresh entries from cache.
  std::vector<std::string> batch_paths;
  std::vector<DriveItem> batch_items;
  std::unordered_map<std::string, size_t> path_to_idx;
  std::vector<std::vector<std::shared_ptr<CloudDriveShared::BatchRevalidateSlot>>>
      waiters_by_idx;

  for (auto &w : claimed) {
    DriveItem hit;
    if (shared_->id_cache->lookup(w->path, &hit) ==
        IdPathCache::LookupStatus::kHit) {
      w->result.err = 0;
      w->result.item = std::move(hit);
      w->needs_rewalk = false;
      continue;
    }
    auto pit = path_to_idx.find(w->path);
    if (pit != path_to_idx.end()) {
      waiters_by_idx[pit->second].push_back(w);
      continue;
    }
    size_t idx = batch_items.size();
    path_to_idx[w->path] = idx;
    batch_paths.push_back(w->path);
    batch_items.push_back(w->stale);
    waiters_by_idx.push_back({w});
  }

  // Piggyback expired sibling entries in the same parent directory up to
  // max_batch so sequential stat loops (ls -l, git status, find) pay 1 RTT
  // instead of N RTTs. When batch_meta_refresh_async_siblings is enabled,
  // offload unrequested expired siblings to a background coroutine so a single
  // foreground stat/open never blocks on a slow multi-item /$batch round-trip.
  const bool async_siblings = shared_->config.batch_meta_refresh_async_siblings;
  if (!batch_items.empty() &&
      (async_siblings || batch_items.size() < max_batch)) {
    std::string_view parent_sv, name_sv;
    split_path(norm_path, &parent_sv, &name_sv);
    std::vector<std::pair<std::string, DriveItem>> stale_siblings;
    shared_->id_cache->list_stale_dir_children(
        std::string(parent_sv), &stale_siblings, max_batch);
    std::vector<std::string> async_sibling_paths;
    for (auto &sp : stale_siblings) {
      if (!async_siblings && batch_items.size() >= max_batch) break;
      if (async_siblings && async_sibling_paths.size() >= max_batch) break;
      if (path_to_idx.count(sp.first) != 0) continue;
      if (api_->provider() == Provider::kBaidu) {
        if (sp.second.fs_id == 0) continue;
      } else if (api_->provider() == Provider::kOneDrive) {
        if (sp.second.etag.empty()) continue;
      } else {
        // Google Drive list_children() omits per-file HTTP ETag headers, so
        // any expired item with an immutable ID is eligible for /batch/drive/v3
        // (which also captures its HTTP ETag for subsequent 304 checks).
        if (sp.second.id.empty()) continue;
      }
      if (async_siblings) {
        async_sibling_paths.push_back(std::move(sp.first));
      } else {
        size_t idx = batch_items.size();
        path_to_idx[sp.first] = idx;
        batch_paths.push_back(std::move(sp.first));
        batch_items.push_back(std::move(sp.second));
        waiters_by_idx.emplace_back();
      }
    }
    if (async_siblings && !async_sibling_paths.empty() &&
        photon::CURRENT != nullptr &&
        !shutting_down_.load(std::memory_order_acquire) &&
        !shared_->shutting_down.load(std::memory_order_acquire) &&
        active_readaheads_.load(std::memory_order_acquire) < 8) {
      std::string parent_dir(parent_sv);
      bool spawn_bg = false;
      {
        std::lock_guard<std::mutex> lk(shared_->batch_reval_mu);
        spawn_bg = shared_->async_sibling_reval_dirs.insert(parent_dir).second;
      }
      if (spawn_bg) {
        active_readaheads_.fetch_add(1, std::memory_order_acq_rel);
        photon::thread_create11(
            [this, parent_dir = std::move(parent_dir),
             paths = std::move(async_sibling_paths)]() {
              DEFER({
                {
                  std::lock_guard<std::mutex> lk(shared_->batch_reval_mu);
                  shared_->async_sibling_reval_dirs.erase(parent_dir);
                }
                active_readaheads_.fetch_sub(1, std::memory_order_release);
              });
              if (shutting_down_.load(std::memory_order_acquire) ||
                  shared_->shutting_down.load(std::memory_order_acquire)) {
                return;
              }
              OssFileSystem::ScopedBackgroundIo bg_scope;
              ScopedCancelToken cancel_scope(shared_->shutdown_cancel);
              revalidate_paths_batch(paths);
            });
      }
    }
  }

  if (async_siblings && batch_items.size() == 1) {
    RevalidateResult single;
    single.err = api_->revalidate_item(batch_items[0], &single.item);
    DriveItem applied;
    bool rw = false;
    bool ok = apply_revalidated_item(batch_paths[0], batch_items[0], single,
                                     &applied, &rw);
    for (auto &w : waiters_by_idx[0]) {
      w->needs_rewalk = rw;
      if (ok) {
        w->result.err = 0;
        w->result.not_modified = single.not_modified;
        w->result.item = applied;
      } else {
        w->result.err = single.err;
      }
    }
  } else if (!batch_items.empty()) {
    std::vector<RevalidateResult> results;
    int br = api_->revalidate_batch(batch_items, &results);
    if (br < 0 || results.size() != batch_items.size()) {
      RevalidateResult err_res;
      err_res.err = (br < 0) ? br : -EIO;
      for (size_t i = 0; i < waiters_by_idx.size(); i++) {
        for (auto &w : waiters_by_idx[i]) {
          w->result = err_res;
          w->needs_rewalk = false;
        }
      }
    } else {
      for (size_t i = 0; i < batch_items.size(); i++) {
        DriveItem applied;
        bool rw = false;
        bool ok = apply_revalidated_item(batch_paths[i], batch_items[i],
                                         results[i], &applied, &rw);
        for (auto &w : waiters_by_idx[i]) {
          w->needs_rewalk = rw;
          if (ok) {
            w->result.err = 0;
            w->result.not_modified = results[i].not_modified;
            w->result.item = applied;
          } else {
            w->result.err = results[i].err;
          }
        }
      }
    }
  }

  // Publish our own slot result before guard releases followers.
  *needs_rewalk = slot->needs_rewalk;
  if (slot->result.err == 0 && !slot->needs_rewalk) {
    *out = slot->result.item;
    return 0;
  }
  if (slot->result.err == -EAGAIN) {
    RevalidateResult single;
    single.err = api_->revalidate_item(stale, &single.item);
    if (apply_revalidated_item(norm_path, stale, single, out, needs_rewalk)) {
      return 0;
    }
    return single.err;
  }
  return slot->result.err;
}

int CloudDriveStore::revalidate_paths_batch(
    const std::vector<std::string> &paths) {
  DECLARE_METRIC_LATENCY(cd_batch_revalidate, Metric::kOssMetrics);
  std::vector<std::string> batch_paths;
  std::vector<DriveItem> batch_items;
  std::unordered_set<std::string> seen;
  batch_paths.reserve(paths.size());
  batch_items.reserve(paths.size());
  for (const auto &raw : paths) {
    std::string norm = normalize_path(raw);
    if (norm == "/" || !seen.insert(norm).second) continue;
    DriveItem stale;
    if (!shared_->id_cache->get_stale(norm, &stale)) continue;
    batch_paths.push_back(std::move(norm));
    batch_items.push_back(std::move(stale));
  }
  if (batch_items.empty()) return 0;

  std::vector<RevalidateResult> results;
  int r = api_->revalidate_batch(batch_items, &results);
  if (r < 0) return r;
  if (results.size() != batch_items.size()) return -EIO;

  int refreshed = 0;
  for (size_t i = 0; i < batch_items.size(); i++) {
    DriveItem applied;
    bool rw = false;
    if (apply_revalidated_item(batch_paths[i], batch_items[i], results[i],
                               &applied, &rw)) {
      refreshed++;
    }
  }
  return refreshed;
}

int CloudDriveStore::resolve_path(const std::string &norm_path, DriveItem *out,
                                  bool bypass_cache) {
  if (shared_->is_ignored_path(norm_path)) return -ENOENT;

  if (shared_->config.expose_lost_and_found) {
    if (norm_path == "/lost+found") {
      *out = DriveItem{};
      out->id = "__lost_and_found__";
      out->name = "lost+found";
      out->parent_id = "/";
      out->is_dir = true;
      out->read_only = true;
      out->mtime = timespec{time(nullptr), 0};
      return 0;
    }
    if (norm_path.compare(0, 12, "/lost+found/") == 0) {
      if (!bypass_cache) {
        auto st = shared_->id_cache->lookup(norm_path, out);
        if (st == IdPathCache::LookupStatus::kHit) return 0;
        if (st == IdPathCache::LookupStatus::kNegative) return -ENOENT;
      }
      size_t next_slash = norm_path.find('/', 12);
      std::string_view orphan_name =
          (next_slash == std::string::npos)
              ? std::string_view(norm_path).substr(12)
              : std::string_view(norm_path).substr(12, next_slash - 12);
      DriveItem orphan;
      int orr = resolve_lost_and_found_child(orphan_name, &orphan);
      if (orr < 0) {
        if (shared_->config.offline_fallback && is_network_error(orr) &&
            shared_->id_cache->get_stale_any(norm_path, out)) {
          return 0;
        }
        return orr;
      }
      if (next_slash == std::string::npos) {
        *out = std::move(orphan);
        return 0;
      }
      // Resolve nested components under an orphaned folder.
      DriveItem cur = std::move(orphan);
      std::string cur_path = "/lost+found/" + std::string(orphan_name);
      size_t p = next_slash + 1;
      while (p < norm_path.size()) {
        size_t s = norm_path.find('/', p);
        if (s == std::string::npos) s = norm_path.size();
        std::string_view seg = std::string_view(norm_path).substr(p, s - p);
        DriveItem next;
        int cr = resolve_child(cur_path, cur, seg, &next, bypass_cache);
        if (cr < 0) return cr;
        cur_path = join_path(cur_path, seg);
        cur = std::move(next);
        p = s + 1;
      }
      *out = std::move(cur);
      return 0;
    }
  }

  auto try_offline_stale = [&](int err) -> bool {
    note_network_result(err);
    if (shared_->config.offline_fallback && is_network_error(err) &&
        shared_->id_cache->get_stale_any(norm_path, out)) {
      return true;
    }
    return false;
  };

  if (!bypass_cache) {
    auto st = shared_->id_cache->lookup(norm_path, out);
    if (st == IdPathCache::LookupStatus::kHit) return 0;
    if (st == IdPathCache::LookupStatus::kNegative) return -ENOENT;

    // Fast path: revalidate expired cached entry (piggybacking stale directory
    // siblings and coalescing concurrent waiters into native provider batch
    // requests when batch_meta_refresh is enabled).
    DriveItem stale;
    if (norm_path != "/" && shared_->id_cache->get_stale(norm_path, &stale)) {
      DriveItem fresh;
      bool needs_rewalk = false;
      int rr = revalidate_stale_entry(norm_path, stale, &fresh, &needs_rewalk);
      note_network_result(rr);
      if (rr == 0 && !needs_rewalk) {
        maybe_restore_hardlink_meta(norm_path, fresh);
        *out = std::move(fresh);
        return 0;
      }
      if (try_offline_stale(rr)) return 0;
      if (rr < 0 && rr != -ENOENT && !needs_rewalk) {
        return rr;
      }
    }
  }

  if (norm_path == "/") {
    int r = api_->get_root(out);
    note_network_result(r);
    if (r == 0) {
      shared_->id_cache->put("/", *out);
      return 0;
    }
    if (try_offline_stale(r)) return 0;
    return r;
  }

  // Split norm_path into components ("/a/b/c" -> {"a", "b", "c"}) and find
  // the deepest cached ancestor.
  std::vector<std::string> prefixes;
  std::vector<std::string_view> names;
  size_t pos = 1;
  while (pos < norm_path.size()) {
    size_t slash = norm_path.find('/', pos);
    if (slash == std::string_view::npos) slash = norm_path.size();
    names.push_back(std::string_view(norm_path).substr(pos, slash - pos));
    prefixes.push_back(norm_path.substr(0, slash));
    pos = slash + 1;
  }

  size_t start_idx = 0;
  DriveItem cur;
  bool have_cur = false;
  if (!bypass_cache) {
    for (size_t i = prefixes.size(); i > 0; i--) {
      if (i < prefixes.size()) {
        auto st = shared_->id_cache->lookup(prefixes[i - 1], &cur);
        if (st == IdPathCache::LookupStatus::kHit) {
          start_idx = i;
          have_cur = true;
          break;
        }
        if (st == IdPathCache::LookupStatus::kNegative) {
          return -ENOENT;
        }
      }
    }
    if (!have_cur && shared_->id_cache->get("/", &cur)) {
      start_idx = 0;
      have_cur = true;
    }
  }

  if (!have_cur) {
    int r = api_->get_root(&cur);
    note_network_result(r);
    if (r < 0) {
      if (try_offline_stale(r)) return 0;
      return r;
    }
    shared_->id_cache->put("/", cur);
    start_idx = 0;
  }

  // Single-RTT multi-segment cold path lookup (e.g. OneDrive
  // GET /items/{base.id}:/{rel_path}:) when >= 2 unresolved segments remain.
  if (names.size() >= start_idx + 2 && cur.is_dir) {
    std::string rel;
    for (size_t k = start_idx; k < names.size(); k++) {
      rel += '/';
      rel.append(names[k]);
    }
    DriveItem direct_item;
    int dr = api_->resolve_path_direct(cur, rel, &direct_item);
    if (dr == 0) {
      maybe_restore_hardlink_meta(norm_path, direct_item);
      shared_->id_cache->put(norm_path, direct_item);
      *out = std::move(direct_item);
      return 0;
    }
    // On -ENOENT or -ENOTSUP, fall back to segment-by-segment resolution so
    // cross-drive remoteItem subtrees and single-segment mocks still resolve.
  }

  // Guard against cyclic Google Drive directory shortcuts and runaway shortcut
  // chains (returning -ELOOP when traversing through a cycle or > 8 hops).
  std::unordered_set<std::string> visited_dir_ids;
  size_t shortcut_hops = 0;
  {
    DriveItem anc;
    if (shared_->id_cache->get("/", &anc) && !anc.effective_id().empty()) {
      visited_dir_ids.insert(anc.effective_id());
    }
    for (size_t k = 0; k < start_idx; k++) {
      if (shared_->id_cache->get(prefixes[k], &anc)) {
        if (!anc.shortcut_target_id.empty()) {
          shortcut_hops++;
          if (shortcut_hops > kMaxShortcutHops) {
            LOG_WARN("cloud drive shortcut hop limit exceeded resolving `",
                     norm_path);
            return -ELOOP;
          }
          if (anc.is_dir && visited_dir_ids.count(anc.effective_id()) != 0) {
            LOG_WARN("cloud drive shortcut cycle detected at ` resolving `",
                     prefixes[k], norm_path);
            return -ELOOP;
          }
        }
        if (anc.is_dir && !anc.effective_id().empty()) {
          visited_dir_ids.insert(anc.effective_id());
        }
      }
    }
    if (cur.is_dir && !cur.effective_id().empty()) {
      visited_dir_ids.insert(cur.effective_id());
    }
  }

  for (size_t i = start_idx; i < names.size(); i++) {
    std::string parent_path = (i == 0) ? "/" : prefixes[i - 1];
    DriveItem next;
    int r = resolve_child(parent_path, cur, names[i], &next, bypass_cache);
    // Do NOT evict `parent_path`'s cached subtree or re-walk from root on
    // child `-ENOENT` (even for multi-level negative probes such as
    // `.git/rebase-merge/interactive` or `.git/sequencer/todo`): wiping a
    // healthy parent subtree (e.g. `.git`) destroys all cached siblings and
    // triggers cascading root-to-leaf cloud API storms. Stale parent folder
    // IDs are already healed by change polling, list_dir/upload_new/
    // create_folder -ENOENT recovery, and dir_cache_ttl.
    if (r < 0) {
      if (try_offline_stale(r)) return 0;
      return r;
    }
    if (!next.shortcut_target_id.empty()) {
      shortcut_hops++;
      if (shortcut_hops > kMaxShortcutHops) {
        LOG_WARN("cloud drive shortcut hop limit exceeded resolving `",
                 norm_path);
        return -ELOOP;
      }
      if (next.is_dir && i + 1 < names.size() &&
          visited_dir_ids.count(next.effective_id()) != 0) {
        LOG_WARN("cloud drive shortcut cycle detected at ` resolving `",
                 prefixes[i], norm_path);
        return -ELOOP;
      }
    }
    if (next.is_dir && !next.effective_id().empty()) {
      visited_dir_ids.insert(next.effective_id());
    }
    cur = std::move(next);
  }

  maybe_restore_hardlink_meta(norm_path, cur);
  *out = std::move(cur);
  return 0;
}

int CloudDriveStore::check_bucket(bool /*allow_auto_create*/) {
  DriveItem root;
  int r = api_->get_root(&root);
  note_network_result(r);
  if (r < 0 && shared_->config.offline_fallback && is_network_error(r) &&
      shared_->id_cache->get_stale_any("/", &root)) {
    LOG_WARN("cloud drive check_bucket proceeding in offline fallback mode from cached metadata");
    return 0;
  }
  if (r == 0) {
    shared_->id_cache->put("/", root);
    shared_->start_socketio_if_needed();
    if (shared_->config.fast_list) {
      std::vector<DriveItem> existing_root;
      if (!shared_->id_cache->list_complete_dir("/", &existing_root)) {
        auto run_fast_list = [this, root]() {
          DEFER({
            shared_->fast_list_running.store(false, std::memory_order_release);
            active_readaheads_.fetch_sub(1, std::memory_order_release);
          });
          if (shutting_down_.load(std::memory_order_acquire)) return;
          OssFileSystem::ScopedBackgroundIo bg_scope;
          std::string delta_tok;
          int fr =
              api_->fast_list_tree(root, shared_->id_cache.get(), &delta_tok);
          if (fr == 0 && !delta_tok.empty()) {
            std::lock_guard<std::mutex> lk(shared_->change_mu);
            if (shared_->change_token.empty()) {
              shared_->change_token = std::move(delta_tok);
            }
          }
        };
        if (shared_->config.async_fast_list && photon::CURRENT != nullptr) {
          bool expected = false;
          if (shared_->fast_list_running.compare_exchange_strong(
                  expected, true, std::memory_order_acq_rel)) {
            active_readaheads_.fetch_add(1, std::memory_order_acq_rel);
            photon::thread_create11(std::move(run_fast_list));
          }
        } else {
          std::string delta_tok;
          int fr =
              api_->fast_list_tree(root, shared_->id_cache.get(), &delta_tok);
          if (fr == 0 && !delta_tok.empty()) {
            std::lock_guard<std::mutex> lk(shared_->change_mu);
            if (shared_->change_token.empty()) {
              shared_->change_token = std::move(delta_tok);
            }
          }
        }
      }
    }
  }
  return r;
}

int CloudDriveStore::head_object(std::string_view path, ObjHeaderMeta &meta) {
  shared_->check_sighup_forget();
  std::string norm = canonicalize_path(path);
  if (shared_->is_ignored_path(norm)) return -ENOENT;
  if (shared_->journal) {
    UploadJournalEntry pending;
    if (shared_->journal->find_active_for_path(norm, &pending)) {
      meta.size = pending.file_size;
      meta.mtime = pending.updated_at;
      meta.etag = UploadJournal::synthetic_etag_for_sha(pending.content_sha256);
      meta.type = std::string(kOssObjectTypeNormal);
      meta.storage_class = "Standard";
      return 0;
    }
  }
  // P33-2 (TosFuse 483e6b955): ImmediateCreateBaseline is strictly reserved
  // for single-use immediate Create->Open transitions, NEVER head_object/stat.
  DriveItem item;
  int r = resolve_path(norm, &item);
  if (r < 0) return r;
  if (item.is_dir) return -EISDIR;
  if (api_->provider() == Provider::kS3 && !item.user_xattrs_loaded) {
    DriveItem fresh;
    if (api_->get_item(item.id, &fresh) == 0) {
      item = std::move(fresh);
      maybe_restore_hardlink_meta(norm, item);
      shared_->id_cache->put(norm, item);
    }
  }
  if (item.size == 0 &&
      (!item.export_mime.empty() || !item.shortcut_target_id.empty())) {
    if (api_->resolve_item_size(&item) == 0) {
      shared_->id_cache->put(norm, item);
    }
  }
  meta.size = item.size;
  meta.mtime = item.mtime.tv_sec;
  meta.etag = item.version;
  meta.type = std::string(kOssObjectTypeNormal);
  meta.storage_class = item.storage_class.empty() ? "Standard" : item.storage_class;
  return 0;
}

int CloudDriveStore::stat(std::string_view path, struct stat *buf,
                          std::string *etag) {
  DECLARE_METRIC_LATENCY(cd_stat, Metric::kOssMetrics);
  const auto op_t0 = std::chrono::steady_clock::now();
  int final_r = [&]() -> int {
  shared_->check_sighup_forget();
  bool trailing_slash = false;
  std::string norm = canonicalize_path(path, &trailing_slash);
  if (shared_->is_ignored_path(norm)) return -ENOENT;
  if (shared_->journal) {
    UploadJournalEntry pending;
    if (shared_->journal->find_active_for_path(norm, &pending)) {
      if (trailing_slash) return -ENOENT;
      fill_stat_from_pending(pending, buf);
      if (pending.desired_mtime_sec > 0 && buf) {
        buf->st_mtim = timespec{pending.desired_mtime_sec, 0};
      }
      if (etag) {
        *etag = UploadJournal::synthetic_etag_for_sha(pending.content_sha256);
      }
      return 0;
    }
  }
  // P33-2 (TosFuse 483e6b955): Never serve stat() from ImmediateCreateBaseline.
  DriveItem item;
  // Stat always verifies fresh metadata when the file entry expired;
  // IdPathCache already enforces short file_cache_ttl_sec.
  int r = resolve_path(norm, &item);
  if (r < 0) return r;
  if (trailing_slash && !item.is_dir) return -ENOENT;
  if (!item.is_dir && api_->provider() == Provider::kS3 &&
      !item.user_xattrs_loaded && shared_->config.s3_hardlink_anchor_alias &&
      item.size == 0) {
    // P17 (P0-9): Cold ListObjectsV2 returns 0 bytes for zero-copy hardlink
    // pointer aliases; hydrate via HEAD so stat() reports true logical size
    // and hardlink group membership immediately.
    DriveItem fresh;
    if (api_->get_item(item.id, &fresh) == 0) {
      item = std::move(fresh);
      maybe_restore_hardlink_meta(norm, item);
      shared_->id_cache->put(norm, item);
    }
  }
  if (!item.is_dir && item.size == 0 &&
      (!item.export_mime.empty() || !item.shortcut_target_id.empty())) {
    if (api_->resolve_item_size(&item) == 0) {
      shared_->id_cache->put(norm, item);
    }
  }
  if (!item.is_dir && api_->provider() == Provider::kS3 &&
      item.hardlink_role == "alias" && !item.hardlink_anchor.empty()) {
    std::string anchor_norm = anchor_key_to_norm_path(item.hardlink_anchor);
    if (!anchor_norm.empty() && anchor_norm != norm) {
      DriveItem anchor_it;
      // P41-8: Always resolve anchor on cold mounts (even when alias carries
      // x-amz-meta-ossfs-hardlink-etag) and copy full POSIX attrs & xattrs!
      bool got_anchor =
          (shared_->id_cache->get(anchor_norm, &anchor_it) && !anchor_it.is_dir);
      if (!got_anchor && shared_->config.s3_hardlink_anchor_alias &&
          resolve_path(anchor_norm, &anchor_it) == 0 && !anchor_it.is_dir) {
        got_anchor = true;
      }
      if (got_anchor) {
        item.size = anchor_it.size;
        item.mtime = anchor_it.mtime;
        if (!anchor_it.version.empty()) item.version = anchor_it.version;
        if (anchor_it.has_posix_mode) {
          item.has_posix_mode = true;
          item.posix_mode = anchor_it.posix_mode;
        }
        if (anchor_it.has_posix_uid) {
          item.has_posix_uid = true;
          item.posix_uid = anchor_it.posix_uid;
        }
        if (anchor_it.has_posix_gid) {
          item.has_posix_gid = true;
          item.posix_gid = anchor_it.posix_gid;
        }
        if (anchor_it.has_posix_atime) {
          item.has_posix_atime = true;
          item.posix_atime = anchor_it.posix_atime;
        }
        if (anchor_it.has_posix_ctime) {
          item.has_posix_ctime = true;
          item.posix_ctime = anchor_it.posix_ctime;
        }
        if (anchor_it.user_xattrs_loaded) {
          item.user_xattrs = anchor_it.user_xattrs;
          item.user_xattrs_loaded = true;
        }
      }
    }
  }
  // P49 (P0-A10) + P78 (G71-P2-18): Apply RYOW pending/in-flight
  // MetadataWritebackCache overlay onto `item` before stat output so expired
  // id_cache entries never expose stale remote mode/uid/gid/mtime/atime/ctime.
  if (shared_->meta_writeback) {
    FullMetaDelta wb;
    if (shared_->meta_writeback->peek_pending(norm, &wb)) {
      if (wb.has_times) {
        if (wb.mtime_ms >= 0) {
          item.mtime = timespec{static_cast<time_t>(wb.mtime_ms / 1000),
                                static_cast<long>((wb.mtime_ms % 1000) * 1000000)};
        }
        if (wb.atime_ms > 0) {
          item.has_posix_atime = true;
          item.posix_atime = timespec{
              static_cast<time_t>(wb.atime_ms / 1000),
              static_cast<long>((wb.atime_ms % 1000) * 1000000)};
        }
      }
      if (wb.has_ctime) {
        item.has_posix_ctime = true;
        item.posix_ctime = timespec{
            static_cast<time_t>(wb.ctime_ms / 1000),
            static_cast<long>((wb.ctime_ms % 1000) * 1000000)};
      }
      if (wb.has_mode) {
        item.has_posix_mode = true;
        item.posix_mode =
            (item.posix_mode & S_IFMT) | static_cast<uint32_t>(wb.mode & 07777U);
      }
      if (wb.has_owner) {
        item.has_posix_uid = true;
        item.posix_uid = wb.uid;
        item.has_posix_gid = true;
        item.posix_gid = wb.gid;
      }
    }
  }
  fill_stat_from_item(item, shared_->config, buf);
  if (buf) {
    if (item.is_dir) {
      buf->st_nlink = static_cast<nlink_t>(
          shared_->dir_nlink_tracker.effective_nlink(norm));
    } else {
      uint32_t nl = shared_->hardlinks.link_count(norm);
      if (nl > 1) buf->st_nlink = nl;
    }
  }
  if (etag) *etag = item.version;
  return 0;
  }();
  uint64_t total_us = static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now() - op_t0)
          .count());
  shared_->record_op_timing("stat", path, total_us, total_us, 0, 0, final_r);
  return final_r;
}

int CloudDriveStore::stat_for_open(std::string_view path, struct stat *buf,
                                   std::string *etag, bool *has_posix_mode,
                                   bool *has_posix_owner) {
  if (has_posix_mode) *has_posix_mode = false;
  if (has_posix_owner) *has_posix_owner = false;
  shared_->check_sighup_forget();
  bool trailing_slash = false;
  std::string norm = canonicalize_path(path, &trailing_slash);
  if (shared_->is_ignored_path(norm)) return -ENOENT;
  if (shared_->journal) {
    UploadJournalEntry pending;
    if (shared_->journal->find_active_for_path(norm, &pending)) {
      if (trailing_slash) return -ENOENT;
      fill_stat_from_pending(pending, buf);
      if (pending.desired_mtime_sec > 0 && buf) {
        buf->st_mtim = timespec{pending.desired_mtime_sec, 0};
      }
      if (etag) {
        *etag = UploadJournal::synthetic_etag_for_sha(pending.content_sha256);
      }
      return 0;
    }
  }
  if (!trailing_slash) {
    ImmediateCreateReceipt create_rec;
    // P33-2 (TosFuse 483e6b955): Single-use consumption for Create->Open only.
    if (shared_->create_baseline.take(norm, &create_rec)) {
      if (buf) {
        DriveItem synth;
        synth.is_dir = false;
        synth.size = create_rec.size;
        synth.mtime = create_rec.mtime;
        synth.version = create_rec.etag;
        synth.has_posix_mode = create_rec.has_posix_mode;
        synth.posix_mode = create_rec.posix_mode;
        synth.has_posix_uid = create_rec.has_posix_uid;
        synth.posix_uid = create_rec.posix_uid;
        synth.has_posix_gid = create_rec.has_posix_gid;
        synth.posix_gid = create_rec.posix_gid;
        fill_stat_from_item(synth, shared_->config, buf);
        uint32_t nl = shared_->hardlinks.link_count(norm);
        if (nl > 1) buf->st_nlink = nl;
      }
      if (has_posix_mode) *has_posix_mode = create_rec.has_posix_mode;
      if (has_posix_owner) {
        *has_posix_owner =
            create_rec.has_posix_uid || create_rec.has_posix_gid;
      }
      if (etag) *etag = create_rec.etag;
      return 0;
    }
  }
  DriveItem item;
  int r = resolve_path(norm, &item);
  if (r < 0) return r;
  if (trailing_slash && !item.is_dir) return -ENOENT;
  // P17 (P0-9): Cold-open POSIX metadata refresh. If this S3 entry was
  // populated only by ListObjectsV2 (!user_xattrs_loaded), perform a full HEAD
  // unconditionally (even when ETag matches) to hydrate custom mtime, POSIX
  // mode/uid/gid, hardlink headers, and user.* xattrs.
  if (api_->provider() == Provider::kS3 && !item.is_dir &&
      !item.user_xattrs_loaded) {
    DriveItem fresh;
    int hr = api_->get_item(item.id, &fresh);
    note_network_result(hr);
    if (hr == 0) {
      item = std::move(fresh);
      maybe_restore_hardlink_meta(norm, item);
      shared_->id_cache->put(norm, item);
    } else if (hr == -ENOENT) {
      shared_->id_cache->erase(norm);
      return -ENOENT;
    }
  }
  if (!item.is_dir && item.size == 0 &&
      (!item.export_mime.empty() || !item.shortcut_target_id.empty())) {
    if (api_->resolve_item_size(&item) == 0) {
      shared_->id_cache->put(norm, item);
    }
  }
  if (!item.is_dir && api_->provider() == Provider::kS3 &&
      item.hardlink_role == "alias" && !item.hardlink_anchor.empty()) {
    std::string anchor_norm = anchor_key_to_norm_path(item.hardlink_anchor);
    if (!anchor_norm.empty() && anchor_norm != norm) {
      DriveItem anchor_it;
      // P41-8: Always resolve anchor on cold mounts (even when alias carries
      // x-amz-meta-ossfs-hardlink-etag) and copy full POSIX attrs & xattrs!
      bool got_anchor =
          (shared_->id_cache->get(anchor_norm, &anchor_it) && !anchor_it.is_dir);
      if (!got_anchor && shared_->config.s3_hardlink_anchor_alias &&
          resolve_path(anchor_norm, &anchor_it) == 0 && !anchor_it.is_dir) {
        got_anchor = true;
      }
      if (got_anchor) {
        item.size = anchor_it.size;
        item.mtime = anchor_it.mtime;
        if (!anchor_it.version.empty()) item.version = anchor_it.version;
        if (anchor_it.has_posix_mode) {
          item.has_posix_mode = true;
          item.posix_mode = anchor_it.posix_mode;
        }
        if (anchor_it.has_posix_uid) {
          item.has_posix_uid = true;
          item.posix_uid = anchor_it.posix_uid;
        }
        if (anchor_it.has_posix_gid) {
          item.has_posix_gid = true;
          item.posix_gid = anchor_it.posix_gid;
        }
        if (anchor_it.has_posix_atime) {
          item.has_posix_atime = true;
          item.posix_atime = anchor_it.posix_atime;
        }
        if (anchor_it.has_posix_ctime) {
          item.has_posix_ctime = true;
          item.posix_ctime = anchor_it.posix_ctime;
        }
        if (anchor_it.user_xattrs_loaded) {
          item.user_xattrs = anchor_it.user_xattrs;
          item.user_xattrs_loaded = true;
        }
      }
    }
  }
  // P64 (G63-P0-20): Apply RYOW pending MetadataWritebackCache overlay onto
  // stat_for_open() just like stat() so cold/reopened handles never observe
  // stale pre-chmod/chown/utimens attributes!
  if (shared_->meta_writeback) {
    FullMetaDelta wb;
    if (shared_->meta_writeback->peek_pending(norm, &wb)) {
      if (wb.has_times) {
        if (wb.mtime_ms >= 0) {
          item.mtime = timespec{static_cast<time_t>(wb.mtime_ms / 1000),
                                static_cast<long>((wb.mtime_ms % 1000) * 1000000)};
        }
        if (wb.atime_ms > 0) {
          item.has_posix_atime = true;
          item.posix_atime = timespec{
              static_cast<time_t>(wb.atime_ms / 1000),
              static_cast<long>((wb.atime_ms % 1000) * 1000000)};
        }
      }
      if (wb.has_ctime) {
        item.has_posix_ctime = true;
        item.posix_ctime = timespec{
            static_cast<time_t>(wb.ctime_ms / 1000),
            static_cast<long>((wb.ctime_ms % 1000) * 1000000)};
      }
      if (wb.has_mode) {
        item.has_posix_mode = true;
        item.posix_mode =
            (item.posix_mode & S_IFMT) | static_cast<uint32_t>(wb.mode & 07777U);
      }
      if (wb.has_owner) {
        item.has_posix_uid = true;
        item.posix_uid = wb.uid;
        item.has_posix_gid = true;
        item.posix_gid = wb.gid;
      }
    }
  }
  fill_stat_from_item(item, shared_->config, buf);
  if (buf && !item.is_dir) {
    uint32_t nl = shared_->hardlinks.link_count(norm);
    if (nl > 1) buf->st_nlink = nl;
  }
  if (has_posix_mode) *has_posix_mode = item.has_posix_mode;
  if (has_posix_owner) {
    *has_posix_owner = item.has_posix_uid || item.has_posix_gid;
  }
  if (etag) *etag = item.version;
  return 0;
}

int CloudDriveStore::list_dir(std::string_view path, ObjectList &results,
                              std::string *context) {
  DECLARE_METRIC_LATENCY(cd_list_dir, Metric::kOssMetrics);
  shared_->check_sighup_forget();
  std::string norm = canonicalize_path(path);
  if (shared_->is_ignored_path(norm)) return -ENOENT;

  if (shared_->config.expose_lost_and_found && norm == "/lost+found") {
    std::vector<DriveItem> orphans;
    int orr = api_->list_orphans(&orphans);
    note_network_result(orr);
    if (orr < 0) {
      if (shared_->config.offline_fallback && is_network_error(orr) &&
          shared_->id_cache->list_cached_dir_any("/lost+found", &orphans)) {
        orr = 0;
      } else {
        return orr;
      }
    } else {
      if (provider_allows_duplicate_names(api_->provider())) {
        disambiguate_duplicate_names(orphans);
      }
      for (const auto &it : orphans) {
        if (is_valid_posix_name(it.name)) {
          shared_->id_cache->put(join_path("/lost+found", it.name), it);
        }
      }
    }
    for (const auto &it : orphans) {
      if (!is_valid_posix_name(it.name) ||
          shared_->is_ignored_path(join_path(norm, it.name))) {
        continue;
      }
      results.emplace_back(it.name, it.is_dir ? 0 : it.size, it.mtime,
                           it.is_dir ? DT_DIR : DT_REG,
                           CompactEtag(it.version));
    }
    if (context) context->clear();
    return 0;
  }

  DriveItem dir;
  int r = resolve_path(norm, &dir);
  if (r < 0) return r;
  if (!dir.is_dir) return -ENOTDIR;

  // P23 (P0-12): Snapshot directory mutation epoch before listing so concurrent
  // mkdir/rmdir deltas are never overwritten by a stale listing snapshot.
  const uint64_t nlink_epoch =
      shared_->dir_nlink_tracker.snapshot_mutation_epoch(norm);

  // P24 (P1-2): Preserve symlink and POSIX special-file d_type instead of
  // collapsing all non-directories to DT_REG.
  auto drive_item_to_dtype = [](const DriveItem &it) -> unsigned char {
    if (it.is_dir) return DT_DIR;
    if (it.is_symlink) return DT_LNK;
    if (it.has_posix_mode) {
      const mode_t ft = it.posix_mode & S_IFMT;
      if (ft == S_IFLNK) return DT_LNK;
      if (ft == S_IFDIR) return DT_DIR;
      if (ft == S_IFIFO) return DT_FIFO;
      if (ft == S_IFSOCK) return DT_SOCK;
      if (ft == S_IFCHR) return DT_CHR;
      if (ft == S_IFBLK) return DT_BLK;
    }
    return DT_REG;
  };

  auto apply_pending_meta_mtime = [&](const std::string &child_path,
                                      struct timespec mt) -> struct timespec {
    if (shared_->meta_writeback) {
      FullMetaDelta pending;
      if (shared_->meta_writeback->peek_pending(child_path, &pending) &&
          pending.has_times && pending.mtime_ms > 0) {
        return timespec{static_cast<time_t>(pending.mtime_ms / 1000),
                        static_cast<long>((pending.mtime_ms % 1000) *
                                          1000000L)};
      }
    }
    return mt;
  };

  auto maybe_append_lost_and_found = [&]() {
    if (!shared_->config.expose_lost_and_found || norm != "/") return;
    for (const auto &e : results) {
      if (e.name() == "lost+found") return;
    }
    results.emplace_back("lost+found", 0, timespec{time(nullptr), 0}, DT_DIR,
                         CompactEtag{});
  };

  auto overlay_pending = [&]() {
    if (!shared_->journal) return;
    auto active = shared_->journal->list_active_under_dir(norm);
    if (active.empty()) return;
    for (const auto &p : active) {
      std::string_view parent_sv, name_sv;
      split_path(p.path, &parent_sv, &name_sv);
      std::string fname = p.name.empty() ? std::string(name_sv) : p.name;
      struct timespec mt {
        p.desired_mtime_sec > 0 ? p.desired_mtime_sec : p.updated_at, 0
      };
      ObjDirent fresh(
          fname, p.file_size, mt, DT_REG,
          CompactEtag(UploadJournal::synthetic_etag_for_sha(p.content_sha256)));
      bool replaced = false;
      for (auto &existing : results) {
        if (existing.name() == fname) {
          existing = fresh;
          replaced = true;
          break;
        }
      }
      if (!replaced) results.push_back(std::move(fresh));
    }
  };

  auto emit_cached_dir = [&](std::vector<DriveItem> &cached) {
    results.reserve(results.size() + cached.size());
    uint64_t subdir_cnt = 0;
    for (auto &it : cached) {
      if (shared_->is_ignored_path(join_path(norm, it.name))) continue;
      if (it.is_dir) subdir_cnt++;
      if (!it.is_dir && it.size == 0 && !it.shortcut_target_id.empty()) {
        std::string tpath;
        DriveItem target;
        if (shared_->id_cache->find_path_by_id(it.shortcut_target_id, &tpath) &&
            shared_->id_cache->get(tpath, &target) && target.size > 0) {
          it.size = target.size;
          it.version = target.version;
          shared_->id_cache->put(join_path(norm, it.name), it);
        } else if (api_->resolve_item_size(&it) == 0 && it.size > 0) {
          shared_->id_cache->put(join_path(norm, it.name), it);
        }
      }
      const std::string child_p = join_path(norm, it.name);
      results.emplace_back(it.name, it.is_dir ? 0 : it.size,
                           apply_pending_meta_mtime(child_p, it.mtime),
                           drive_item_to_dtype(it), CompactEtag(it.version));
    }
    shared_->dir_nlink_tracker.reconcile_from_listing_if_epoch(
        norm, subdir_cnt, nlink_epoch);
    overlay_pending();
    maybe_append_lost_and_found();
    if (context) context->clear();
  };

  auto try_offline_list = [&](int err) -> bool {
    note_network_result(err);
    if (shared_->config.offline_fallback && is_network_error(err)) {
      std::vector<DriveItem> cached;
      if (shared_->id_cache->list_cached_dir_any(norm, &cached)) {
        emit_cached_dir(cached);
        return true;
      }
    }
    return false;
  };

  if ((!context || context->empty()) &&
      (shared_->config.change_poll_interval_sec > 0 ||
       shared_->config.persist_meta_cache || shared_->config.fast_list ||
       shared_->config.stale_while_revalidate ||
       shared_->config.s3_complete_dir_cache)) {
    std::vector<DriveItem> cached;
    if (shared_->config.stale_while_revalidate) {
      bool is_stale = false;
      if (shared_->id_cache->list_complete_dir_stale(norm, &cached,
                                                     &is_stale)) {
        bool should_refresh = false;
        if (is_stale && !shutting_down_.load(std::memory_order_acquire) &&
            photon::CURRENT != nullptr) {
          std::lock_guard<std::mutex> lk(shared_->swr_mu);
          should_refresh = shared_->swr_refreshing.insert(norm).second;
        }
        if (should_refresh) {
          active_readaheads_.fetch_add(1, std::memory_order_acq_rel);
          photon::thread_create11([this, norm, dir]() {
            DEFER({
              {
                std::lock_guard<std::mutex> lk(shared_->swr_mu);
                shared_->swr_refreshing.erase(norm);
              }
              active_readaheads_.fetch_sub(1, std::memory_order_release);
            });
            if (shutting_down_.load(std::memory_order_acquire)) return;
            OssFileSystem::ScopedBackgroundIo bg_scope;
            if (!dir.remote_drive_id.empty() || !dir.resource_key.empty()) {
              api_->register_item_context(dir);
            }
            if (provider_allows_duplicate_names(api_->provider())) {
              std::vector<DriveItem> fresh;
              list_all_children_disambiguated(norm, dir.effective_id(), &fresh);
            } else {
              const uint64_t swr_gen = shared_->id_cache->dir_generation(norm);
              std::string pt;
              std::vector<DriveItem> all_valid;
              bool incomplete = false;
              do {
                std::vector<DriveItem> page;
                int rr = api_->list_children(dir.id, &page, &pt, 0);
                if (rr < 0) return;
                if (api_->last_list_incomplete()) incomplete = true;
                for (auto &it : page) {
                  if (!is_valid_posix_name(it.name)) continue;
                  all_valid.push_back(std::move(it));
                }
              } while (!pt.empty());
              if (!incomplete) {
                shared_->id_cache->sync_dir_children(norm, all_valid, swr_gen,
                                                     /*check_gen=*/true);
              }
            }
          });
        }
        emit_cached_dir(cached);
        return 0;
      }
    } else if (shared_->id_cache->list_complete_dir(norm, &cached)) {
      emit_cached_dir(cached);
      return 0;
    }
  }

  if (!dir.remote_drive_id.empty() || !dir.resource_key.empty()) {
    api_->register_item_context(dir);
  }

  if (provider_allows_duplicate_names(api_->provider())) {
    std::vector<DriveItem> items;
    r = list_all_children_disambiguated(norm, dir.effective_id(), &items);
    if (r == -ENOENT) {
      shared_->id_cache->erase_subtree(norm);
      r = resolve_path(norm, &dir, true);
      if (r == 0 && dir.is_dir) {
        r = list_all_children_disambiguated(norm, dir.effective_id(), &items);
      }
    }
    if (r < 0) {
      if (try_offline_list(r)) return 0;
      return r;
    }
    note_network_result(0);
    results.reserve(results.size() + items.size());
    uint64_t subdir_cnt = 0;
    for (const auto &it : items) {
      const std::string child_p = join_path(norm, it.name);
      if (shared_->is_ignored_path(child_p)) continue;
      if (it.is_dir) subdir_cnt++;
      results.emplace_back(it.name, it.is_dir ? 0 : it.size,
                           apply_pending_meta_mtime(child_p, it.mtime),
                           drive_item_to_dtype(it), CompactEtag(it.version));
    }
    shared_->dir_nlink_tracker.reconcile_from_listing_if_epoch(
        norm, subdir_cnt, nlink_epoch);
    overlay_pending();
    maybe_append_lost_and_found();
    if (context) context->clear();
    maybe_trigger_metadata_prefetch(norm, items);
    return 0;
  }

  // OneDrive: names are unique, so incremental pagination via *context works.
  auto emit_page = [&](std::vector<DriveItem> &page,
                       std::vector<DriveItem> *sync_buf,
                       uint64_t expected_parent_gen) {
    results.reserve(results.size() + page.size());
    std::vector<std::pair<std::string, DriveItem>> batch;
    batch.reserve(page.size());
    // P67 (G63-P1-03): Page-scoped hardlink anchor HEAD reuse cache so multiple
    // aliases sharing one anchor only issue a single remote HEAD per page.
    std::unordered_map<std::string, DriveItem> page_anchor_cache;
    for (auto &it : page) {
      if (!is_valid_posix_name(it.name)) continue;
      std::string child_p = join_path(norm, it.name);
      if (api_->provider() == Provider::kS3 && !it.is_dir &&
          it.hardlink_role == "alias" && !it.hardlink_anchor.empty() &&
          it.size == 0) {
        auto ait = page_anchor_cache.find(it.hardlink_anchor);
        if (ait == page_anchor_cache.end()) {
          DriveItem anchor_it;
          std::string anchor_id = it.hardlink_anchor;
          if (!anchor_id.empty() && anchor_id.front() != '/') {
            anchor_id = "/" + anchor_id;
          }
          if (api_->get_item(anchor_id, &anchor_it) == 0 && !anchor_it.is_dir) {
            ait = page_anchor_cache.emplace(it.hardlink_anchor, std::move(anchor_it)).first;
          }
        }
        if (ait != page_anchor_cache.end()) {
          it.size = ait->second.size;
          if (!it.has_posix_mode && ait->second.has_posix_mode) {
            it.has_posix_mode = true;
            it.posix_mode = ait->second.posix_mode;
          }
        }
      }
      batch.emplace_back(child_p, it);
      if (!shared_->is_ignored_path(child_p)) {
        results.emplace_back(it.name, it.is_dir ? 0 : it.size,
                             apply_pending_meta_mtime(child_p, it.mtime),
                             drive_item_to_dtype(it), CompactEtag(it.version));
      }
      if (sync_buf) sync_buf->push_back(std::move(it));
    }
    shared_->id_cache->put_batch_if_gen(norm, batch, expected_parent_gen,
                                        /*is_readdir=*/true);
    OpAmplificationRecorder::global().record_list(1, batch.size());
  };

  if (context) {
    static constexpr std::string_view kSessionPrefix = "\x01" "cdls:";
    static constexpr uint64_t kPendingSyncTtlUs = 300ULL * 1000 * 1000;
    const bool was_empty = context->empty();
    uint64_t session_id = 0;
    std::string raw_token = *context;
    if (was_empty) {
      session_id =
          shared_->pending_sync_seq.fetch_add(1, std::memory_order_relaxed);
    } else if (raw_token.size() > kSessionPrefix.size() &&
               raw_token.compare(0, kSessionPrefix.size(), kSessionPrefix) ==
                   0) {
      size_t sep = raw_token.find(':', kSessionPrefix.size());
      if (sep != std::string::npos) {
        std::string sid_str =
            raw_token.substr(kSessionPrefix.size(), sep - kSessionPrefix.size());
        char *endp = nullptr;
        unsigned long long parsed = std::strtoull(sid_str.c_str(), &endp, 10);
        if (endp && *endp == '\0' && parsed > 0) {
          session_id = static_cast<uint64_t>(parsed);
          raw_token = raw_token.substr(sep + 1);
        }
      }
    }

    uint64_t page_start_gen = 0;
    if (was_empty || session_id == 0) {
      page_start_gen = shared_->id_cache->dir_generation(norm);
    } else {
      std::lock_guard<std::mutex> lk(shared_->pending_sync_mu);
      auto pit = shared_->pending_sync_pages.find(session_id);
      page_start_gen = (pit != shared_->pending_sync_pages.end() &&
                        pit->second.dir_path == norm)
                           ? pit->second.start_gen
                           : shared_->id_cache->dir_generation(norm);
    }
    std::vector<DriveItem> page;
    r = api_->list_children(dir.id, &page, &raw_token, 0);
    if (r == -ENOENT && was_empty) {
      shared_->id_cache->erase_subtree(norm);
      r = resolve_path(norm, &dir, true);
      if (r == 0 && dir.is_dir) {
        page_start_gen = shared_->id_cache->dir_generation(norm);
        raw_token.clear();
        r = api_->list_children(dir.id, &page, &raw_token, 0);
      }
    }
    if (r < 0) {
      if (session_id != 0) {
        std::lock_guard<std::mutex> lk(shared_->pending_sync_mu);
        shared_->pending_sync_pages.erase(session_id);
      }
      if (was_empty && try_offline_list(r)) return 0;
      return r;
    }
    note_network_result(0);
    const bool page_incomplete = api_->last_list_incomplete();

    std::vector<DriveItem> page_valid;
    emit_page(page, &page_valid, page_start_gen);
    std::vector<DriveItem> finished_items;
    uint64_t finished_start_gen = page_start_gen;
    bool finished_incomplete = page_incomplete;
    bool run_sync = false;
    const uint64_t now_us = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
    {
      std::lock_guard<std::mutex> lk(shared_->pending_sync_mu);
      // Reap expired enumeration sessions by TTL rather than wiping active
      // concurrent sessions (H15).
      for (auto eit = shared_->pending_sync_pages.begin();
           eit != shared_->pending_sync_pages.end();) {
        if (now_us >= eit->second.updated_us &&
            now_us - eit->second.updated_us > kPendingSyncTtlUs) {
          eit = shared_->pending_sync_pages.erase(eit);
        } else {
          ++eit;
        }
      }
      if (was_empty && session_id != 0) {
        while (shared_->pending_sync_pages.size() >= 64) {
          auto oldest = shared_->pending_sync_pages.begin();
          for (auto oit = shared_->pending_sync_pages.begin();
               oit != shared_->pending_sync_pages.end(); ++oit) {
            if (oit->second.updated_us < oldest->second.updated_us) {
              oldest = oit;
            }
          }
          shared_->pending_sync_pages.erase(oldest);
        }
        auto &entry = shared_->pending_sync_pages[session_id];
        entry.dir_path = norm;
        entry.start_gen = page_start_gen;
        entry.updated_us = now_us;
        entry.any_incomplete = page_incomplete;
        entry.items.clear();
      }
      auto it = (session_id != 0) ? shared_->pending_sync_pages.find(session_id)
                                  : shared_->pending_sync_pages.end();
      if (it != shared_->pending_sync_pages.end() &&
          it->second.dir_path == norm) {
        it->second.updated_us = now_us;
        if (page_incomplete) it->second.any_incomplete = true;
        for (auto &item : page_valid) {
          it->second.items.push_back(std::move(item));
        }
        if (raw_token.empty()) {
          finished_start_gen = it->second.start_gen;
          finished_incomplete = it->second.any_incomplete;
          finished_items = std::move(it->second.items);
          shared_->pending_sync_pages.erase(it);
          run_sync = true;
        }
      }
    }
    if (raw_token.empty()) {
      context->clear();
      if (run_sync && !finished_incomplete) {
        shared_->id_cache->sync_dir_children(norm, finished_items,
                                             finished_start_gen,
                                             /*check_gen=*/true);
        uint64_t subdir_cnt = 0;
        for (const auto &it : finished_items) {
          if (it.is_dir) subdir_cnt++;
        }
        shared_->dir_nlink_tracker.reconcile_from_listing_if_epoch(
            norm, subdir_cnt, nlink_epoch);
      }
      overlay_pending();
      maybe_append_lost_and_found();
      maybe_trigger_metadata_prefetch(norm, finished_items);
    } else if (session_id != 0) {
      *context = std::string(kSessionPrefix) + std::to_string(session_id) +
                 ":" + raw_token;
    } else {
      *context = raw_token;
    }
    return 0;
  }

  const uint64_t full_start_gen = shared_->id_cache->dir_generation(norm);
  std::string page_token;
  std::vector<DriveItem> all_valid;
  bool incomplete = false;
  do {
    std::vector<DriveItem> page;
    r = api_->list_children(dir.id, &page, &page_token, 0);
    if (r < 0) {
      if (all_valid.empty() && try_offline_list(r)) return 0;
      return r;
    }
    note_network_result(0);
    if (api_->last_list_incomplete()) incomplete = true;
    emit_page(page, &all_valid, full_start_gen);
  } while (!page_token.empty());
  if (!incomplete) {
    shared_->id_cache->sync_dir_children(norm, all_valid, full_start_gen,
                                         /*check_gen=*/true);
    uint64_t subdir_cnt = 0;
    for (const auto &it : all_valid) {
      if (it.is_dir) subdir_cnt++;
    }
    shared_->dir_nlink_tracker.reconcile_from_listing_if_epoch(
        norm, subdir_cnt, nlink_epoch);
  }
  overlay_pending();
  maybe_append_lost_and_found();
  maybe_trigger_metadata_prefetch(norm, all_valid);
  return 0;
}

int CloudDriveStore::is_dir_empty(std::string_view path, bool &is_empty) {
  std::string norm = canonicalize_path(path);
  DriveItem dir;
  int r = resolve_path(norm, &dir);
  if (r == -ENOENT) {
    is_empty = true;
    return 0;
  }
  if (r < 0) return r;
  if (!dir.is_dir) return -ENOTDIR;

  if (shared_->journal && !shared_->journal->list_active_under_dir(norm).empty()) {
    is_empty = false;
    return 0;
  }
  {
    std::vector<DriveItem> cached;
    if (shared_->id_cache->list_complete_dir(norm, &cached)) {
      is_empty = cached.empty();
      return 0;
    }
  }

  if (!dir.remote_drive_id.empty() || !dir.resource_key.empty()) {
    api_->register_item_context(dir);
  }
  std::vector<DriveItem> children;
  std::string tok;
  r = api_->list_children(dir.effective_id(), &children, &tok, 1);
  if (r == -ENOENT) {
    shared_->id_cache->erase_subtree(norm);
    r = resolve_path(norm, &dir, true);
    if (r == -ENOENT) {
      is_empty = true;
      return 0;
    }
    if (r < 0) return r;
    if (!dir.is_dir) return -ENOTDIR;
    children.clear();
    tok.clear();
    r = api_->list_children(dir.effective_id(), &children, &tok, 1);
  }
  if (r < 0) return r;
  is_empty = children.empty();
  return 0;
}

ssize_t CloudDriveStore::get_object_range(std::string_view path,
                                          const struct iovec *iov, int iovcnt,
                                          off_t offset,
                                          std::string *response_etag) {
  auto time_before_req = std::chrono::steady_clock::now();
  uint64_t meta_us = 0;
  uint64_t cache_us = 0;
  uint64_t net_us = 0;
  ssize_t final_ret = [&]() -> ssize_t {
  if (offset < 0) return -EINVAL;
  (void)check_memory_pressure();
  iovector_view view(const_cast<struct iovec *>(iov), iovcnt);
  size_t count = view.sum();
  if (count == 0) return 0;

  std::string norm = canonicalize_path(path);
  if (shared_->is_ignored_path(norm)) return -ENOENT;
  if (shared_->journal) {
    UploadJournalEntry pending;
    if (shared_->journal->find_active_for_path(norm, &pending)) {
      ssize_t got = read_pending_to_iov(
          shared_->journal->data_path(pending.entry_id), pending.file_size,
          offset, iov, iovcnt);
      if (got >= 0) {
        if (response_etag) {
          *response_etag =
              UploadJournal::synthetic_etag_for_sha(pending.content_sha256);
        }
        return got;
      }
      if (got != -EAGAIN) return got;
    }
  }
  for (int pass = 0; pass < 2; pass++) {
    DriveItem item;
    auto meta_t0 = std::chrono::steady_clock::now();
    int r = resolve_path(norm, &item, pass > 0);
    meta_us += static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now() - meta_t0)
            .count());
    if (r < 0) return r;
    if (item.is_dir) return -EISDIR;
    // P64 (G63-P0-15): Hydrate cold 0-byte S3 hardlink alias before range read
    // so reading via a cold alias resolves its backing anchor object instead
    // of failing with -EINVAL on size=0!
    if (api_->provider() == Provider::kS3 && !item.user_xattrs_loaded &&
        item.size == 0) {
      DriveItem fresh_hl;
      if (api_->get_item(item.id, &fresh_hl) == 0 && !fresh_hl.is_dir) {
        item = std::move(fresh_hl);
        maybe_restore_hardlink_meta(norm, item);
        shared_->id_cache->put(norm, item);
      }
    }
    if (api_->provider() == Provider::kS3 &&
        item.hardlink_role == "alias" && !item.hardlink_anchor.empty()) {
      std::string anchor_norm = anchor_key_to_norm_path(item.hardlink_anchor);
      if (!anchor_norm.empty() && anchor_norm != norm) {
        DriveItem anchor_it;
        if (resolve_path(anchor_norm, &anchor_it, pass > 0) == 0 &&
            !anchor_it.is_dir) {
          item = std::move(anchor_it);
        }
      }
    }

    // Unified 5-Tier File Cache fast path (L1 Local SHM Mem -> L2 Local SSD
    // -> L3 P2P FS Agent -> L4 Root FS -> L5 Remote Cloud API).
    if (shared_->tiered_cache && !item.version.empty() && item.size > 0 &&
        item.export_mime.empty() &&
        static_cast<uint64_t>(offset) < item.size &&
        count <= item.size - static_cast<uint64_t>(offset)) {
      auto tc_t0 = std::chrono::steady_clock::now();
      tiered_cache::CallbackRemoteOriginTier remote_origin(
          [this, &item](const tiered_cache::TierCacheKey & /*k*/,
                        uint64_t file_off, void *dst, size_t len,
                        std::string *resolved_ver) -> ssize_t {
            struct iovec single_iov {
              dst, len
            };
            IovecSink sink(&single_iov, 1);
            ssize_t got = api_->download(item, file_off, len, &sink);
            note_network_result(got < 0 ? static_cast<int>(got) : 0);
            if (got >= 0 && resolved_ver) *resolved_ver = item.version;
            return got;
          },
          nullptr, std::string("remote_") + provider_name(api_->provider()));
      tiered_cache::TierReadContext tctx;
      tctx.ttl = shared_->config.p2p_ttl;
      tctx.sse_c_no_disk_persist = is_ssec_encrypted();
      ssize_t thit = shared_->tiered_cache->read_range_to_iov(
          shared_->tiered_cache_scope, norm, item.version, item.size,
          static_cast<uint64_t>(offset), iov, iovcnt, &tctx,
          shared_->config.p2p_fallback_to_remote ? &remote_origin : nullptr);
      cache_us += static_cast<uint64_t>(
          std::chrono::duration_cast<std::chrono::microseconds>(
              std::chrono::steady_clock::now() - tc_t0)
              .count());
      if (thit == -ESTALE) {
        UploadJournalEntry dirty_check;
        bool is_dirty =
            shared_->journal &&
            shared_->journal->find_active_for_path(norm, &dirty_check);
        if (is_dirty) return -ESTALE;
        if (pass == 0) {
          SdkStageGuard rstage(SdkRequestStage::kRemoteOverwriteRefresh);
          shared_->create_baseline.invalidate(norm);
          shared_->id_cache->erase(norm);
          shared_->tiered_cache->invalidate_file(shared_->tiered_cache_scope,
                                                 norm, item.version);
          shared_->remote_overwrite_refreshes.fetch_add(
              1, std::memory_order_relaxed);
          continue;
        }
        return -ESTALE;
      }
      if (thit >= 0) {
        if (response_etag) {
          *response_etag = !tctx.resolved_version.empty()
                               ? tctx.resolved_version
                               : item.version;
        }
        return thit;
      }
      if (thit == -ENOENT && pass == 0) {
        shared_->id_cache->erase(norm);
        continue;
      }
      if (thit < 0) return thit;
    }

    const bool use_read_cache =
        shared_->read_cache && !item.version.empty() && item.size > 0 &&
        static_cast<uint64_t>(offset) < item.size &&
        count <= item.size - static_cast<uint64_t>(offset);
    std::string rc_key;
    if (use_read_cache) {
      auto cache_t0 = std::chrono::steady_clock::now();
      rc_key = SparseReadCache::make_key(api_->provider(), item.effective_id(),
                                         item.version);
      ssize_t hit = shared_->read_cache->read_to_iov(
          rc_key, item.size, static_cast<uint64_t>(offset), iov, iovcnt);
      cache_us += static_cast<uint64_t>(
          std::chrono::duration_cast<std::chrono::microseconds>(
              std::chrono::steady_clock::now() - cache_t0)
              .count());
      if (hit >= 0) {
        maybe_trigger_footer_prefetch(item, rc_key);
        maybe_trigger_read_ahead(norm, item, rc_key,
                                 static_cast<uint64_t>(offset), count);
        if (response_etag) *response_etag = item.version;
        return hit;
      }
    }

    maybe_trigger_baidu_sibling_dlink_prefetch(norm, item);

    const bool track_fg_dl = !is_current_background_io();
    if (track_fg_dl) {
      shared_->active_fg_downloads.fetch_add(1, std::memory_order_relaxed);
    }
    DEFER({
      if (track_fg_dl) {
        shared_->active_fg_downloads.fetch_sub(1, std::memory_order_relaxed);
      }
    });

    if (use_read_cache) {
      bool need_retry_enoent = false;
      bool fallback_direct = false;
      auto net_t0 = std::chrono::steady_clock::now();
      int fr = fill_read_cache_for_range(
          item, norm, rc_key, static_cast<uint64_t>(offset), count,
          &need_retry_enoent, &fallback_direct);
      net_us += static_cast<uint64_t>(
          std::chrono::duration_cast<std::chrono::microseconds>(
              std::chrono::steady_clock::now() - net_t0)
              .count());
      if (fr == -ESTALE) {
        UploadJournalEntry dirty_check;
        bool is_dirty =
            shared_->journal &&
            shared_->journal->find_active_for_path(norm, &dirty_check);
        if (is_dirty) return -ESTALE;
        if (pass == 0) {
          SdkStageGuard rstage(SdkRequestStage::kRemoteOverwriteRefresh);
          shared_->create_baseline.invalidate(norm);
          shared_->id_cache->erase(norm);
          if (shared_->read_cache && !rc_key.empty()) {
            shared_->read_cache->invalidate_key(rc_key);
          }
          shared_->remote_overwrite_refreshes.fetch_add(
              1, std::memory_order_relaxed);
          continue;
        }
        return -ESTALE;
      }
      if (need_retry_enoent && pass == 0) {
        shared_->id_cache->erase(norm);
        continue;
      }
      if (fr < 0) return fr;
      if (!fallback_direct) {
        maybe_record_discovered_md5(norm, item);
        if (shared_->read_cache->is_fully_cached(rc_key, item.size)) {
          int vr = verify_full_cache_if_needed(item, rc_key);
          if (vr < 0) return vr;
        }
        auto cache_t1 = std::chrono::steady_clock::now();
        ssize_t hit = shared_->read_cache->read_to_iov(
            rc_key, item.size, static_cast<uint64_t>(offset), iov, iovcnt,
            /*count_hit=*/false);
        cache_us += static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::microseconds>(
                std::chrono::steady_clock::now() - cache_t1)
                .count());
        if (hit >= 0) {
          maybe_trigger_footer_prefetch(item, rc_key);
          maybe_trigger_read_ahead(norm, item, rc_key,
                                   static_cast<uint64_t>(offset), count);
          if (response_etag) *response_etag = item.version;
          return hit;
        }
      }
    }

    const std::pair<uint64_t, uint64_t> direct_span{
        static_cast<uint64_t>(offset),
        static_cast<uint64_t>(offset) + count};
    if (!use_read_cache && shared_->config.read_wait_ms > 0) {
      {
        std::lock_guard<std::mutex> lk(shared_->inflight_read_mu);
        shared_->inflight_reads[norm].push_back(direct_span);
      }
      wait_for_preceding_direct_read(norm, static_cast<uint64_t>(offset));
    }
    DEFER({
      if (!use_read_cache && shared_->config.read_wait_ms > 0) {
        std::lock_guard<std::mutex> lk(shared_->inflight_read_mu);
        auto it = shared_->inflight_reads.find(norm);
        if (it != shared_->inflight_reads.end()) {
          auto &vec = it->second;
          for (auto vit = vec.begin(); vit != vec.end(); ++vit) {
            if (*vit == direct_span) {
              vec.erase(vit);
              break;
            }
          }
          if (vec.empty()) shared_->inflight_reads.erase(it);
        }
        shared_->inflight_reads_cv.notify_all();
      }
    });

    auto net_t0 = std::chrono::steady_clock::now();
    ssize_t got = 0;
    bool did_coalesce = false;
    if (!use_read_cache && shared_->config.range_coalesce_gap_bytes > 0) {
      got = download_range_coalesced(item, norm, static_cast<uint64_t>(offset),
                                     count, iov, iovcnt, &did_coalesce);
    }
    if (!did_coalesce) {
      IovecSink sink(iov, iovcnt);
      got = api_->download(item, static_cast<uint64_t>(offset), count, &sink);
      note_network_result(got < 0 ? static_cast<int>(got) : 0);
    }
    net_us += static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now() - net_t0)
            .count());
    if (got == -ESTALE) {
      UploadJournalEntry dirty_check;
      bool is_dirty =
          shared_->journal &&
          shared_->journal->find_active_for_path(norm, &dirty_check);
      if (is_dirty) return -ESTALE;
      if (pass == 0) {
        SdkStageGuard rstage(SdkRequestStage::kRemoteOverwriteRefresh);
        shared_->id_cache->erase(norm);
        shared_->create_baseline.invalidate(norm);
        if (shared_->read_cache && !rc_key.empty()) {
          shared_->read_cache->invalidate_key(rc_key);
        }
        shared_->remote_overwrite_refreshes.fetch_add(
            1, std::memory_order_relaxed);
        continue;
      }
      return -ESTALE;
    }
    if (got == -ENOENT && pass == 0) {
      shared_->id_cache->erase(norm);
      continue;
    }
    if (got < 0) return got;
    const uint64_t expected_got =
        (item.export_mime.empty() && static_cast<uint64_t>(offset) < item.size)
            ? std::min<uint64_t>(count, item.size - static_cast<uint64_t>(offset))
            : count;
    if (got >= 0 && got != static_cast<ssize_t>(expected_got)) {
      if (!item.export_mime.empty() && got < static_cast<ssize_t>(count)) {
        item.size = static_cast<uint64_t>(offset) + static_cast<uint64_t>(got);
        shared_->id_cache->put(norm, item);
        if (response_etag) *response_etag = item.version;
        return got;
      }
      LOG_ERROR("unexpected range size for `, off `, expected `, got `", norm,
                offset, expected_got, got);
      return -EINVAL;
    }
    maybe_record_discovered_md5(norm, item);
    if (response_etag) *response_etag = item.version;
    return got;
  }
  return -ENOENT;
  }();
  uint64_t total_us = static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now() - time_before_req)
          .count());
  shared_->record_op_timing("read", path, total_us, meta_us, cache_us, net_us,
                            final_ret);
  if (final_ret >= 0) {
    if (final_ret > 0) {
      shared_->app_read_bytes.fetch_add(static_cast<uint64_t>(final_ret),
                                        std::memory_order_relaxed);
    }
    shared_->app_read_requests.fetch_add(1, std::memory_order_relaxed);
    REPORT_ALL_METRIC_SUCCESSFUL(oss_read, Metric::kOssMetrics, time_before_req,
                                 static_cast<uint64_t>(final_ret));
  } else {
    REPORT_ALL_METRIC_FAILED(oss_read, Metric::kOssMetrics, time_before_req);
  }
  return final_ret;
}

ssize_t CloudDriveStore::get_object_range_to_fd(
    std::string_view path, int fd, off_t fd_offset, off_t obj_offset,
    size_t count, const std::string *expected_etag) {
  auto time_before_req = std::chrono::steady_clock::now();
  const bool pin_etag = (expected_etag != nullptr && !expected_etag->empty());
  ssize_t final_ret = [&]() -> ssize_t {
  if (fd_offset < 0 || obj_offset < 0) return -EINVAL;
  if (count == 0) return 0;

  std::string norm = canonicalize_path(path);
  if (shared_->is_ignored_path(norm)) return -ENOENT;
  if (shared_->journal) {
    UploadJournalEntry pending;
    if (shared_->journal->find_active_for_path(norm, &pending)) {
      ssize_t got = read_pending_to_fd(
          shared_->journal->data_path(pending.entry_id), pending.file_size, fd,
          fd_offset, obj_offset, count);
      if (got >= 0) return got;
      if (got != -EAGAIN) return got;
    }
  }
  for (int pass = 0; pass < 2; pass++) {
    DriveItem item;
    int r = resolve_path(norm, &item, pass > 0);
    if (r < 0) return r;
    if (item.is_dir) return -EISDIR;
    // P64 (G63-P0-15): Hydrate cold 0-byte S3 hardlink alias before read-to-fd.
    if (api_->provider() == Provider::kS3 && !item.user_xattrs_loaded &&
        item.size == 0) {
      DriveItem fresh_hl;
      if (api_->get_item(item.id, &fresh_hl) == 0 && !fresh_hl.is_dir) {
        item = std::move(fresh_hl);
        maybe_restore_hardlink_meta(norm, item);
        shared_->id_cache->put(norm, item);
      }
    }
    if (api_->provider() == Provider::kS3 &&
        item.hardlink_role == "alias" && !item.hardlink_anchor.empty()) {
      std::string anchor_norm = anchor_key_to_norm_path(item.hardlink_anchor);
      if (!anchor_norm.empty() && anchor_norm != norm) {
        DriveItem anchor_it;
        if (resolve_path(anchor_norm, &anchor_it, pass > 0) == 0 &&
            !anchor_it.is_dir) {
          item = std::move(anchor_it);
        }
      }
    }
    // P41-11: Pin If-Match ETag when requested by RMW staging fetches so
    // concurrent external overwrites never silently splice two versions.
    if (pin_etag) {
      if (!item.version.empty() && item.version != *expected_etag) {
        return -ESTALE;
      }
      item.version = *expected_etag;
    }

    if (shared_->tiered_cache && !item.version.empty() && item.size > 0 &&
        item.export_mime.empty() &&
        static_cast<uint64_t>(obj_offset) < item.size &&
        count <= item.size - static_cast<uint64_t>(obj_offset)) {
      tiered_cache::CallbackRemoteOriginTier remote_origin(
          [this, &item](const tiered_cache::TierCacheKey & /*k*/,
                        uint64_t file_off, void *dst, size_t len,
                        std::string *resolved_ver) -> ssize_t {
            struct iovec single_iov {
              dst, len
            };
            IovecSink sink(&single_iov, 1);
            ssize_t got = api_->download(item, file_off, len, &sink);
            note_network_result(got < 0 ? static_cast<int>(got) : 0);
            if (got >= 0 && resolved_ver) *resolved_ver = item.version;
            return got;
          },
          nullptr, std::string("remote_") + provider_name(api_->provider()));
      std::vector<char> tmp_buf(count);
      tiered_cache::TierReadContext tctx;
      tctx.ttl = shared_->config.p2p_ttl;
      tctx.sse_c_no_disk_persist = is_ssec_encrypted();
      ssize_t thit = shared_->tiered_cache->read_range(
          shared_->tiered_cache_scope, norm, item.version, item.size,
          static_cast<uint64_t>(obj_offset), tmp_buf.data(), tmp_buf.size(),
          &tctx,
          shared_->config.p2p_fallback_to_remote ? &remote_origin : nullptr);
      if (thit == -ESTALE) {
        UploadJournalEntry dirty_check;
        bool is_dirty =
            shared_->journal &&
            shared_->journal->find_active_for_path(norm, &dirty_check);
        if (is_dirty || pin_etag) return -ESTALE;
        if (pass == 0) {
          SdkStageGuard rstage(SdkRequestStage::kRemoteOverwriteRefresh);
          shared_->create_baseline.invalidate(norm);
          shared_->id_cache->erase(norm);
          shared_->tiered_cache->invalidate_file(shared_->tiered_cache_scope,
                                                 norm, item.version);
          shared_->remote_overwrite_refreshes.fetch_add(
              1, std::memory_order_relaxed);
          continue;
        }
        return -ESTALE;
      }
      if (thit >= 0) {
        size_t written = 0;
        while (written < static_cast<size_t>(thit)) {
          ssize_t w = ::pwrite(fd, tmp_buf.data() + written,
                               static_cast<size_t>(thit) - written,
                               fd_offset + static_cast<off_t>(written));
          if (w < 0) {
            if (errno == EINTR) continue;
            return -errno;
          }
          written += static_cast<size_t>(w);
        }
        return thit;
      }
      if (thit == -ENOENT && pass == 0) {
        shared_->id_cache->erase(norm);
        continue;
      }
      if (thit < 0) return thit;
    }

    const bool use_read_cache =
        shared_->read_cache && !item.version.empty() && item.size > 0 &&
        static_cast<uint64_t>(obj_offset) < item.size &&
        count <= item.size - static_cast<uint64_t>(obj_offset);
    std::string rc_key;
    if (use_read_cache) {
      rc_key = SparseReadCache::make_key(api_->provider(), item.effective_id(),
                                         item.version);
      ssize_t hit = shared_->read_cache->read_to_fd(
          rc_key, item.size, fd, fd_offset, static_cast<uint64_t>(obj_offset),
          count);
      if (hit >= 0) {
        maybe_trigger_read_ahead(norm, item, rc_key,
                                 static_cast<uint64_t>(obj_offset), count);
        return hit;
      }
    }

    maybe_trigger_baidu_sibling_dlink_prefetch(norm, item);

    const bool track_fg_dl = !is_current_background_io();
    if (track_fg_dl) {
      shared_->active_fg_downloads.fetch_add(1, std::memory_order_relaxed);
    }
    DEFER({
      if (track_fg_dl) {
        shared_->active_fg_downloads.fetch_sub(1, std::memory_order_relaxed);
      }
    });

    if (use_read_cache) {
      bool need_retry_enoent = false;
      bool fallback_direct = false;
      int fr = fill_read_cache_for_range(
          item, norm, rc_key, static_cast<uint64_t>(obj_offset), count,
          &need_retry_enoent, &fallback_direct);
      if (fr == -ESTALE) {
        UploadJournalEntry dirty_check;
        bool is_dirty =
            shared_->journal &&
            shared_->journal->find_active_for_path(norm, &dirty_check);
        if (is_dirty || pin_etag) return -ESTALE;
        if (pass == 0) {
          SdkStageGuard rstage(SdkRequestStage::kRemoteOverwriteRefresh);
          shared_->create_baseline.invalidate(norm);
          shared_->id_cache->erase(norm);
          if (shared_->read_cache && !rc_key.empty()) {
            shared_->read_cache->invalidate_key(rc_key);
          }
          shared_->remote_overwrite_refreshes.fetch_add(
              1, std::memory_order_relaxed);
          continue;
        }
        return -ESTALE;
      }
      if (need_retry_enoent && pass == 0) {
        shared_->id_cache->erase(norm);
        continue;
      }
      if (fr < 0) return fr;
      if (!fallback_direct) {
        maybe_record_discovered_md5(norm, item);
        if (shared_->read_cache->is_fully_cached(rc_key, item.size)) {
          int vr = verify_full_cache_if_needed(item, rc_key);
          if (vr < 0) return vr;
        }
        ssize_t hit = shared_->read_cache->read_to_fd(
            rc_key, item.size, fd, fd_offset, static_cast<uint64_t>(obj_offset),
            count, /*count_hit=*/false);
        if (hit >= 0) {
          maybe_trigger_read_ahead(norm, item, rc_key,
                                   static_cast<uint64_t>(obj_offset), count);
          return hit;
        }
      }
    }

    const std::pair<uint64_t, uint64_t> direct_span{
        static_cast<uint64_t>(obj_offset),
        static_cast<uint64_t>(obj_offset) + count};
    if (!use_read_cache && shared_->config.read_wait_ms > 0) {
      {
        std::lock_guard<std::mutex> lk(shared_->inflight_read_mu);
        shared_->inflight_reads[norm].push_back(direct_span);
      }
      wait_for_preceding_direct_read(norm, static_cast<uint64_t>(obj_offset));
    }
    DEFER({
      if (!use_read_cache && shared_->config.read_wait_ms > 0) {
        std::lock_guard<std::mutex> lk(shared_->inflight_read_mu);
        auto it = shared_->inflight_reads.find(norm);
        if (it != shared_->inflight_reads.end()) {
          auto &vec = it->second;
          for (auto vit = vec.begin(); vit != vec.end(); ++vit) {
            if (*vit == direct_span) {
              vec.erase(vit);
              break;
            }
          }
          if (vec.empty()) shared_->inflight_reads.erase(it);
        }
        shared_->inflight_reads_cv.notify_all();
      }
    });

    FdSink sink(fd, fd_offset, count);
    ssize_t got = api_->download(item, static_cast<uint64_t>(obj_offset), count,
                                 &sink);
    note_network_result(got < 0 ? static_cast<int>(got) : 0);
    if (got == -ESTALE) {
      UploadJournalEntry dirty_check;
      bool is_dirty =
          shared_->journal &&
          shared_->journal->find_active_for_path(norm, &dirty_check);
      // P72 (G71-P0-17): Never silently refresh/retry when caller pinned an
      // explicit ETag (consistent with the read-cache branch above).
      if (is_dirty || pin_etag) return -ESTALE;
      if (pass == 0) {
        SdkStageGuard rstage(SdkRequestStage::kRemoteOverwriteRefresh);
        shared_->id_cache->erase(norm);
        shared_->create_baseline.invalidate(norm);
        if (shared_->read_cache && !rc_key.empty()) {
          shared_->read_cache->invalidate_key(rc_key);
        }
        shared_->remote_overwrite_refreshes.fetch_add(
            1, std::memory_order_relaxed);
        continue;
      }
      return -ESTALE;
    }
    if (got == -ENOENT && pass == 0) {
      shared_->id_cache->erase(norm);
      continue;
    }
    if (got < 0) return got;
    const uint64_t expected_got =
        (item.export_mime.empty() &&
         static_cast<uint64_t>(obj_offset) < item.size)
            ? std::min<uint64_t>(count,
                                 item.size - static_cast<uint64_t>(obj_offset))
            : count;
    if (got >= 0 && got != static_cast<ssize_t>(expected_got)) {
      if (!item.export_mime.empty() && got < static_cast<ssize_t>(count)) {
        item.size =
            static_cast<uint64_t>(obj_offset) + static_cast<uint64_t>(got);
        shared_->id_cache->put(norm, item);
        return got;
      }
      // P72 (G71-P0-17): Discard partially written bytes in destination fd and
      // return -ESTALE so caller re-stats / retries cleanly instead of seeing
      // partial stale data or spurious -EINVAL.
#if defined(__linux__) && defined(FALLOC_FL_PUNCH_HOLE) && defined(FALLOC_FL_KEEP_SIZE)
      if (fd >= 0 && count > 0) {
        (void)::fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
                          fd_offset, static_cast<off_t>(count));
      }
#endif
      LOG_ERROR("unexpected range size to fd for `, off `, expected `, got `",
                norm, obj_offset, expected_got, got);
      return -ESTALE;
    }
    maybe_record_discovered_md5(norm, item);
    return got;
  }
  return -ENOENT;
  }();
  if (final_ret >= 0) {
    if (final_ret > 0) {
      shared_->app_read_bytes.fetch_add(static_cast<uint64_t>(final_ret),
                                        std::memory_order_relaxed);
    }
    shared_->app_read_requests.fetch_add(1, std::memory_order_relaxed);
    REPORT_ALL_METRIC_SUCCESSFUL(oss_read_to_disk, Metric::kOssMetrics,
                                 time_before_req,
                                 static_cast<uint64_t>(final_ret));
  } else {
    REPORT_ALL_METRIC_FAILED(oss_read_to_disk, Metric::kOssMetrics,
                             time_before_req);
  }
  return final_ret;
}

static bool is_permanent_upload_error(int r) {
  return r == -EINVAL || r == -EISDIR || r == -ENOTDIR || r == -EFBIG ||
         r == -EROFS || r == -ENAMETOOLONG || r == -EACCES || r == -ENOSPC ||
         r == -EDQUOT;
}

static bool upload_matches_remote_hash(Provider p, const DriveItem &remote,
                                       UploadSource *src) {
  if (!src || remote.is_dir || remote.skip_checksum ||
      remote.size != src->size()) {
    return false;
  }
  if (p == Provider::kOneDrive) {
    if (is_quick_xor_hash(remote.content_hash)) {
      std::string local_qxh;
      return compute_quick_xor_hash(src, &local_qxh) == 0 &&
             local_qxh == remote.content_hash;
    }
    if (is_hex_sha256(remote.sha256_hash)) {
      std::string local_sha256;
      return compute_sha256_hex(src, 0, src->size(), &local_sha256) == 0 &&
             ascii_equals_ignore_case(local_sha256, remote.sha256_hash);
    }
    if (is_hex_sha1(remote.sha1_hash)) {
      std::string local_sha1;
      return compute_sha1_hex(src, 0, src->size(), &local_sha1) == 0 &&
             ascii_equals_ignore_case(local_sha1, remote.sha1_hash);
    }
    if (is_hex_crc32(remote.crc32_hash)) {
      std::string local_crc32;
      return compute_crc32_hex(src, 0, src->size(), &local_crc32) == 0 &&
             ascii_equals_ignore_case(local_crc32, remote.crc32_hash);
    }
    return false;
  }
  if (p == Provider::kGoogleDrive) {
    if (is_hex_md5(remote.content_hash)) {
      std::string local_md5;
      return compute_md5_hex(src, 0, src->size(), &local_md5) == 0 &&
             ascii_equals_ignore_case(local_md5, remote.content_hash);
    }
    if (is_hex_sha256(remote.sha256_hash)) {
      std::string local_sha256;
      return compute_sha256_hex(src, 0, src->size(), &local_sha256) == 0 &&
             ascii_equals_ignore_case(local_sha256, remote.sha256_hash);
    }
    if (is_hex_sha1(remote.sha1_hash)) {
      std::string local_sha1;
      return compute_sha1_hex(src, 0, src->size(), &local_sha1) == 0 &&
             ascii_equals_ignore_case(local_sha1, remote.sha1_hash);
    }
    return false;
  }
  if (p == Provider::kBaidu) {
    // Baidu's xpan `md5` field is obfuscated / composite for multi-slice files
    // (> 4 MiB). Prefer locally verified MD5 (`local_content_md5`) first, then
    // only trust `remote.content_hash` for single-slice files (<= 4 MiB).
    constexpr uint64_t kBaiduSingleSliceMax = 4ULL * 1024 * 1024;
    std::string expected;
    if (is_hex_md5(remote.local_content_md5)) {
      expected = remote.local_content_md5;
    } else if (remote.size <= kBaiduSingleSliceMax &&
               is_hex_md5(remote.content_hash)) {
      expected = remote.content_hash;
    }
    if (!is_hex_md5(expected)) return false;
    std::string local_md5;
    return compute_md5_hex(src, 0, src->size(), &local_md5) == 0 &&
           ascii_equals_ignore_case(local_md5, expected);
  }
  if (p == Provider::kS3) {
    if (is_hex_md5(remote.content_hash)) {
      std::string local_md5;
      return compute_md5_hex(src, 0, src->size(), &local_md5) == 0 &&
             ascii_equals_ignore_case(local_md5, remote.content_hash);
    }
    return false;
  }
  return false;
}

ssize_t CloudDriveStore::upload_from_source(std::string_view path,
                                            UploadSource *src,
                                            std::string *etag,
                                            const std::string *expected_etag) {
  if (shared_->config.trashed_only || is_offline() || is_policy_readonly()) return -EROFS;
  std::string orig_norm = canonicalize_path(path);
  if (orig_norm == "/") return -EISDIR;
  if (shared_->is_ignored_path(orig_norm)) return -EACCES;

  // P29 (P0-2): In S3 anchor-alias hardlink mode, writes through ANY alias
  // MUST redirect directly to the backing anchor object so peer sync never
  // overwrites the anchor with a 0-byte pointer alias!
  std::string norm = orig_norm;
  if (shared_->config.s3_hardlink_anchor_alias && api_ &&
      api_->provider() == Provider::kS3) {
    std::string anchor_norm;
    if (shared_->hardlinks.is_alias(orig_norm, &anchor_norm) &&
        !anchor_norm.empty()) {
      norm = anchor_norm;
    } else {
      DriveItem probe_it;
      bool have_probe = shared_->id_cache->get(orig_norm, &probe_it);
      // P41-8: Hydrate cold S3 targets before checking hardlink_role == "alias"
      // so writing through a cold alias redirects to the anchor instead of
      // splitting the hardlink group!
      if (!have_probe || (!probe_it.is_dir && !probe_it.user_xattrs_loaded)) {
        DriveItem hydrated;
        if (resolve_path(orig_norm, &hydrated) == 0 && !hydrated.is_dir) {
          if (!hydrated.user_xattrs_loaded) {
            DriveItem full;
            if (api_->get_item(hydrated.id, &full) == 0) {
              hydrated = std::move(full);
              maybe_restore_hardlink_meta(orig_norm, hydrated);
              shared_->id_cache->put(orig_norm, hydrated);
            }
          }
          probe_it = std::move(hydrated);
          have_probe = true;
        }
      }
      if (have_probe && !probe_it.is_dir &&
          probe_it.hardlink_role == "alias" &&
          !probe_it.hardlink_anchor.empty()) {
        std::string resolved_anchor =
            anchor_key_to_norm_path(probe_it.hardlink_anchor);
        if (!resolved_anchor.empty()) norm = std::move(resolved_anchor);
      }
    }
  }
  FullMetaDelta frozen_wb;
  bool has_frozen_wb = false;
  bool put_succeeded = false;
  if (shared_->meta_writeback) {
    // P49 (P0-A10) + P57 (N-P0-04): Atomically drain any in-flight metadata
    // flush, fence background writeback via mark_data_dirty(norm), and hold
    // frozen metadata delta OFF the queue until PutObject finishes so the
    // worker NEVER races a concurrent CopyObject REPLACE mid-upload!
    shared_->meta_writeback->mark_data_dirty(norm);
    has_frozen_wb = shared_->meta_writeback->freeze_for_put(norm, &frozen_wb);
    if (orig_norm != norm) {
      (void)shared_->meta_writeback->advance_data_epoch(orig_norm);
    }
  }
  DEFER({
    if (shared_->meta_writeback) {
      // On success, re-apply non-data metadata (mode/owner/xattrs) that S3
      // PutObject did not carry; on failure, restore the full frozen delta
      // (including timestamps) so no user metadata edit is ever lost.
      if (has_frozen_wb) {
        shared_->meta_writeback->restore_frozen_delta(
            norm, frozen_wb, /*include_times=*/!put_succeeded);
      }
      shared_->meta_writeback->mark_data_clean(norm);
    }
  });

  std::string_view parent_sv, name;
  split_path(norm, &parent_sv, &name);
  if (!is_valid_posix_name(name)) return -EINVAL;
  int plr = check_onedrive_path_limit(
      shared_->config, norm,
      shared_->provider_shared
          ? shared_->provider_shared->od_root_prefix_utf16.load(
                std::memory_order_relaxed)
          : 0);
  if (plr < 0) return plr;
  std::string parent_path(parent_sv);

  // P17 (P0-3): Fence upload metadata publication against concurrent unlink or
  // rename via UploadMetadataMutex so stale post-release commits never win.
  const uint64_t upload_meta_gen =
      shared_->hardlinks.upload_meta_mutex().begin_upload(norm);
  DEFER({ shared_->hardlinks.upload_meta_mutex().end_upload(norm); });

  auto preserve_conflict = [&](const std::string &target_id,
                               const std::string &parent_id,
                               const std::string &exp_ver,
                               const std::string &rem_ver) {
    if (!shared_->journal) return;
    UploadJournalEntry jentry;
    if (shared_->journal->begin_upload(norm, target_id, parent_id,
                                       std::string(name), exp_ver, src,
                                       &jentry) == 0) {
      shared_->journal->mark_conflict(jentry.entry_id, rem_ver, -ESTALE);
    }
  };

  const bool forbid_overwrite = (expected_etag && *expected_etag == "*");
  const bool check_conflict = expected_etag && !expected_etag->empty() &&
                              !forbid_overwrite &&
                              expected_etag->compare(0, 6, "local:") != 0;

  // Opt-in async writeback fast path (comparable to rclone
  // --vfs-cache-mode=writes, backed by durable SHA-256 UploadJournal).
  if (!forbid_overwrite && shared_->config.async_writeback && shared_->journal) {
    uint64_t limit = shared_->config.async_writeback_max_pending_bytes;
    if (limit > 0) {
      uint64_t wait_limit = shared_->config.write_wait_ms > 0
                                ? shared_->config.write_wait_ms
                                : 5000;
      for (uint64_t waited_ms = 0;
           waited_ms < wait_limit && shared_->journal->pending_bytes() >= limit;
           waited_ms += 20) {
        shared_->start_async_workers_if_needed();
        shared_->notify_async_workers();
        sleep_us(20 * 1000);
      }
    }
    if (limit == 0 || shared_->journal->pending_bytes() < limit) {
      DriveItem cached_item;
      auto st = shared_->id_cache->lookup(norm, &cached_item);
      if (st == IdPathCache::LookupStatus::kHit && cached_item.is_dir) {
        return -EISDIR;
      }
      if (st == IdPathCache::LookupStatus::kHit &&
          ((!cached_item.export_mime.empty() &&
            !api_->can_import_update(cached_item)) ||
           (shared_->config.large_file_read_only > 0 &&
            cached_item.size > shared_->config.large_file_read_only))) {
        return -EROFS;
      }
      std::string target_id;
      std::string parent_id;
      bool had_active_journal = false;
      if (st == IdPathCache::LookupStatus::kHit) {
        if (check_conflict && !cached_item.version.empty() &&
            cached_item.version.compare(0, 6, "local:") != 0 &&
            cached_item.version != *expected_etag) {
          preserve_conflict(cached_item.id, cached_item.parent_id,
                            *expected_etag, cached_item.version);
          return -ESTALE;
        }
        target_id = cached_item.id;
        parent_id = cached_item.parent_id;
      } else {
        UploadJournalEntry prev_pending;
        if (shared_->journal->find_active_for_path(norm, &prev_pending)) {
          had_active_journal = true;
          target_id = prev_pending.target_id;
          parent_id = prev_pending.parent_id;
        }
      }
      if (parent_id.empty()) {
        DriveItem parent_item;
        if (shared_->id_cache->get(parent_path, &parent_item)) {
          if (!parent_item.is_dir) return -ENOTDIR;
          parent_id = parent_item.effective_id();
        }
      }

      const bool known_new = (st == IdPathCache::LookupStatus::kNegative) &&
                             target_id.empty() && !parent_id.empty() &&
                             !had_active_journal &&
                             !looks_disambiguated(name) &&
                             !shared_->config.case_insensitive;

      UploadJournalEntry jentry;
      int jr = shared_->journal->enqueue_async_upload(
          norm, target_id, parent_id, std::string(name),
          check_conflict ? *expected_etag : std::string(), src, &jentry,
          shared_->config.async_writeback_delay_sec, known_new);
      if (jr < 0) return jr;
      if (shared_->read_cache && !target_id.empty()) {
        shared_->read_cache->invalidate_item(target_id);
      }
      if (shared_->tiered_cache) {
        shared_->tiered_cache->invalidate_file(shared_->tiered_cache_scope,
                                               norm);
      }

      DriveItem synth;
      synth.id = target_id;
      synth.name = std::string(name);
      synth.parent_id = parent_id;
      synth.is_dir = false;
      synth.size = src->size();
      synth.mtime.tv_sec = jentry.updated_at;
      synth.version =
          UploadJournal::synthetic_etag_for_sha(jentry.content_sha256);
      shared_->id_cache->put(norm, synth);
      if (etag) *etag = synth.version;

      shared_->start_async_workers_if_needed();
      shared_->notify_async_workers();
      return static_cast<ssize_t>(src->size());
    }
  }

  // If falling back to synchronous upload while an async upload for the same
  // path is queued or in-flight (e.g. backpressure fallback), cancel and drain
  // the older async attempt first so it cannot finish out-of-order and
  // overwrite this newer synchronous upload (H19). When async_writeback is off,
  // preserve non-in-flight kRetryPending entries so begin_upload() can resume
  // their resumable session checkpoints across fsync()/release() retries, while
  // still cancelling/draining any currently in-flight background upload.
  if (shared_->journal && shared_->journal->has_active_for_path(norm)) {
    if (shared_->config.async_writeback) {
      bool in_flight = false;
      shared_->journal->discard_pending_for_path(norm, nullptr, &in_flight);
      if (in_flight || shared_->journal->has_in_flight_for_path(norm)) {
        shared_->journal->cancel_in_flight_for_path(norm);
        wait_or_drain_path(norm);
      }
    } else if (shared_->journal->has_in_flight_for_path(norm)) {
      shared_->journal->cancel_in_flight_for_path(norm);
      wait_or_drain_path(norm);
    }
  }

  DriveItem existing;
  int r = resolve_path(norm, &existing);
  if (r == -ENOENT && check_conflict) {
    // Double-check remotely so a short-lived negative cache entry can never
    // trigger a false conflict when updating an existing file.
    r = resolve_path(norm, &existing, true);
  }
  if (r == 0) {
    if (forbid_overwrite) return -EEXIST;
    if (existing.is_dir) return -EISDIR;
    if (!existing.export_mime.empty() && !api_->can_import_update(existing)) {
      return -EROFS;
    }
    if (shared_->config.large_file_read_only > 0 &&
        existing.size > shared_->config.large_file_read_only) {
      return -EROFS;
    }
    const bool atomic_if_match =
        check_conflict && api_->supports_atomic_if_match();
    if (check_conflict && !atomic_if_match) {
      DriveItem fresh;
      r = api_->get_item(existing.id, &fresh);
      if (r == -ENOENT) {
        shared_->id_cache->erase(norm);
        preserve_conflict(existing.id, existing.parent_id, *expected_etag,
                          "<deleted>");
        return -ESTALE;
      }
      if (r < 0) return r;
      if (!fresh.version.empty() && fresh.version != *expected_etag) {
        LOG_ERROR("remote version conflict on `: expected `, found `", norm,
                  *expected_etag, fresh.version);
        shared_->id_cache->put(norm, fresh);
        preserve_conflict(fresh.id, fresh.parent_id, *expected_etag,
                          fresh.version);
        return -ESTALE;
      }
      // Preserve locally computed true full-file MD5 (e.g. Baidu multi-slice
      // files whose remote md5 is obfuscated) when remote version/size match.
      if (fresh.local_content_md5.empty() &&
          !existing.local_content_md5.empty() &&
          fresh.version == existing.version && fresh.size == existing.size) {
        fresh.local_content_md5 = existing.local_content_md5;
      }
      existing = std::move(fresh);
    } else if (atomic_if_match && !existing.version.empty() &&
               existing.version != *expected_etag) {
      LOG_ERROR("remote version conflict on `: expected `, found `", norm,
                *expected_etag, existing.version);
      preserve_conflict(existing.id, existing.parent_id, *expected_etag,
                        existing.version);
      return -ESTALE;
    }

    if (api_->provider() == Provider::kBaidu &&
        existing.local_content_md5.empty()) {
      std::string discovered_md5;
      if (api_->lookup_discovered_md5(existing, &discovered_md5) &&
          is_hex_md5(discovered_md5)) {
        existing.local_content_md5 = std::move(discovered_md5);
      }
    }
    if (upload_matches_remote_hash(api_->provider(), existing, src)) {
      LOG_INFO("skipping redundant upload for ` (size=` hash unchanged)", norm,
               existing.size);
      if (etag) *etag = existing.version;
      return static_cast<ssize_t>(src->size());
    }

    UploadJournalEntry jentry;
    UploadSessionState state;
    bool journaled = false;
    if (shared_->journal) {
      int jr = shared_->journal->begin_upload(
          norm, existing.id, existing.parent_id, std::string(name),
          check_conflict ? *expected_etag : std::string(), src, &jentry);
      if (jr == 0) {
        journaled = true;
        state.session_url = jentry.session_url;
        state.committed_offset = jentry.committed_offset;
        state.uploaded_parts = jentry.uploaded_parts;
        state.upload_base = jentry.upload_base;
        state.crypt_header = jentry.crypt_header;
        state.cancel_token = std::make_shared<CancelToken>();
        shared_->journal->register_cancel_token(jentry.entry_id,
                                                state.cancel_token);
        state.on_checkpoint = [this, id = jentry.entry_id](
                                  const UploadCheckpoint &cp) {
          shared_->journal->update_checkpoint(id, cp);
        };
      }
    }

    DriveItem updated;
    r = api_->upload_replace(existing, src, &updated,
                             journaled ? &state : nullptr,
                             atomic_if_match ? expected_etag : nullptr);
    if (r == -ESTALE && check_conflict) {
      shared_->create_baseline.invalidate(norm);
      std::string rem_ver = "<modified>";
      DriveItem fresh;
      if (api_->get_item(existing.id, &fresh) == 0) {
        if (!fresh.version.empty()) rem_ver = fresh.version;
        shared_->id_cache->put(norm, fresh);
      } else {
        shared_->id_cache->erase(norm);
      }
      LOG_ERROR("remote version conflict on `: expected `, found `", norm,
                *expected_etag, rem_ver);
      if (journaled) {
        shared_->journal->mark_conflict(jentry.entry_id, rem_ver, -ESTALE);
      }
      return -ESTALE;
    } else if (r == -ENOENT) {
      shared_->create_baseline.invalidate(norm);
      shared_->id_cache->erase(norm);
      if (check_conflict) {
        if (journaled) {
          shared_->journal->mark_conflict(jentry.entry_id, "<deleted>",
                                          -ESTALE);
        }
        return -ESTALE;
      }
      if (journaled) shared_->journal->complete(jentry.entry_id);
      // File vanished remotely; fall through to upload_new under parent.
    } else if (r < 0) {
      if (journaled) {
        if (r == -ECANCELED) {
          shared_->journal->complete(jentry.entry_id);
        } else if (is_permanent_upload_error(r)) {
          shared_->journal->mark_failed(jentry.entry_id, r);
        } else {
          shared_->journal->mark_retry_pending(jentry.entry_id, r);
        }
      }
      return r;
    } else {
      if (journaled) shared_->journal->complete(jentry.entry_id);
      if (shared_->read_cache) {
        shared_->read_cache->invalidate_item(existing.effective_id());
      }
      if (shared_->tiered_cache) {
        shared_->tiered_cache->invalidate_file(shared_->tiered_cache_scope,
                                               norm);
      }
      if (shared_->hardlinks.upload_meta_mutex().can_commit(norm,
                                                            upload_meta_gen)) {
        // Preserve non-data POSIX metadata & hardlink attributes across
        // in-place overwrite uploads so id_cache and ImmediateCreateBaseline
        // never regress uid/gid/mode/rdev/atime/btime/xattrs back to defaults.
        if (!updated.has_posix_mode && existing.has_posix_mode) {
          updated.has_posix_mode = true;
          updated.posix_mode = existing.posix_mode;
        }
        if (!updated.has_posix_uid && existing.has_posix_uid) {
          updated.has_posix_uid = true;
          updated.posix_uid = existing.posix_uid;
        }
        if (!updated.has_posix_gid && existing.has_posix_gid) {
          updated.has_posix_gid = true;
          updated.posix_gid = existing.posix_gid;
        }
        if (!updated.has_posix_rdev && existing.has_posix_rdev) {
          updated.has_posix_rdev = true;
          updated.posix_rdev = existing.posix_rdev;
        }
        if (!updated.has_posix_atime && existing.has_posix_atime) {
          updated.has_posix_atime = true;
          updated.posix_atime = existing.posix_atime;
        }
        if (existing.btime.tv_sec > 0 &&
            (updated.btime.tv_sec == 0 ||
             updated.btime.tv_sec == updated.mtime.tv_sec)) {
          updated.btime = existing.btime;
        }
        if (!updated.user_xattrs_loaded && existing.user_xattrs_loaded) {
          updated.user_xattrs = existing.user_xattrs;
          updated.user_xattrs_loaded = true;
        }
        if (updated.hardlink_group.empty() && !existing.hardlink_group.empty()) {
          updated.hardlink_group = existing.hardlink_group;
          updated.hardlink_role = existing.hardlink_role;
          updated.hardlink_anchor = existing.hardlink_anchor;
          updated.hardlink_refs = existing.hardlink_refs;
        }
        seed_read_cache_from_source(updated, src);
        shared_->id_cache->put(norm, updated);
        const bool is_single = shared_->hardlinks.group_id_for(norm).empty();
        ImmediateCreateReceipt rec;
        rec.path = norm;
        rec.etag = updated.version;
        rec.size = updated.size;
        rec.mtime = updated.mtime;
        rec.known_single_link = is_single;
        rec.has_posix_mode = updated.has_posix_mode;
        rec.posix_mode = static_cast<mode_t>(updated.posix_mode);
        rec.has_posix_uid = updated.has_posix_uid;
        rec.posix_uid = static_cast<uid_t>(updated.posix_uid);
        rec.has_posix_gid = updated.has_posix_gid;
        rec.posix_gid = static_cast<gid_t>(updated.posix_gid);
        shared_->create_baseline.record(std::move(rec));
        // P21 (P1-12, TosFuse 290bca9d0): Retain single-link evidence across
        // O_TRUNC / in-place replacement uploads so subsequent unlink/metadata
        // checks skip redundant second HEAD RPCs.
        if (is_single) {
          shared_->single_link_evidence.mark_single_link(norm);
        }
        sync_hardlink_peers_after_write(norm, updated);
      }
      if (etag) *etag = updated.version;
      put_succeeded = true;
      return static_cast<ssize_t>(src->size());
    }
  } else if (r != -ENOENT) {
    return r;
  } else if (check_conflict) {
    preserve_conflict("", "", *expected_etag, "<deleted>");
    return -ESTALE;
  }

  DriveItem parent;
  r = resolve_path(parent_path, &parent);
  if (r < 0) return r;
  if (!parent.is_dir) return -ENOTDIR;
  if (!parent.remote_drive_id.empty() || !parent.resource_key.empty()) {
    api_->register_item_context(parent);
  }

  UploadJournalEntry jentry;
  UploadSessionState state;
  bool journaled = false;
  if (shared_->journal) {
    int jr = shared_->journal->begin_upload(
        norm, "", parent.effective_id(), std::string(name), "", src, &jentry);
    if (jr == 0) {
      journaled = true;
      state.session_url = jentry.session_url;
      state.committed_offset = jentry.committed_offset;
      state.uploaded_parts = jentry.uploaded_parts;
      state.upload_base = jentry.upload_base;
      state.crypt_header = jentry.crypt_header;
      state.cancel_token = std::make_shared<CancelToken>();
      shared_->journal->register_cancel_token(jentry.entry_id,
                                              state.cancel_token);
      state.on_checkpoint = [this, id = jentry.entry_id](
                                const UploadCheckpoint &cp) {
        shared_->journal->update_checkpoint(id, cp);
      };
    }
  }

  // If the local name was disambiguated from a duplicate group, upload under
  // that name only if it didn't match an existing item above.
  DriveItem created;
  if (forbid_overwrite && api_->provider() == Provider::kS3) {
    DriveItem excl_target;
    excl_target.id = norm;
    excl_target.parent_id = parent.effective_id();
    excl_target.name = std::string(name);
    excl_target.is_dir = false;
    r = api_->upload_replace(excl_target, src, &created,
                             journaled ? &state : nullptr, expected_etag);
    if (r == -ESTALE) r = -EEXIST;
  } else {
    r = api_->upload_new(parent.effective_id(), name, src, &created,
                         journaled ? &state : nullptr);
  }
  if (r == -ENOENT) {
    shared_->id_cache->erase_subtree(parent_path);
    r = resolve_path(parent_path, &parent, true);
    if (r < 0) {
      if (journaled) shared_->journal->mark_retry_pending(jentry.entry_id, r);
      return r;
    }
    if (!parent.is_dir) {
      if (journaled) shared_->journal->mark_failed(jentry.entry_id, -ENOTDIR);
      return -ENOTDIR;
    }
    r = api_->upload_new(parent.effective_id(), name, src, &created,
                         journaled ? &state : nullptr);
  }
  if (r < 0) {
    if (journaled) {
      if (r == -ECANCELED) {
        shared_->journal->complete(jentry.entry_id);
      } else if (is_permanent_upload_error(r)) {
        shared_->journal->mark_failed(jentry.entry_id, r);
      } else {
        shared_->journal->mark_retry_pending(jentry.entry_id, r);
      }
    }
    return r;
  }
  if (journaled) shared_->journal->complete(jentry.entry_id);
  if (shared_->hardlinks.upload_meta_mutex().can_commit(norm,
                                                        upload_meta_gen)) {
    seed_read_cache_from_source(created, src);
    shared_->id_cache->put(norm, created);
    shared_->create_baseline.record(ImmediateCreateReceipt{
        norm, created.version, created.size, created.mtime, 0, true});
    shared_->single_link_evidence.mark_single_link(norm);
    sync_hardlink_peers_after_write(norm, created);
  }
  if (shared_->persist_table && shared_->persist_table->is_open()) {
    PersistedNodeRecord rec;
    rec.nodeid = shared_->persist_table->allocate_nodeid();
    rec.size = created.size;
    rec.mtime_sec = static_cast<int64_t>(created.mtime.tv_sec);
    rec.mtime_nsec = static_cast<int64_t>(created.mtime.tv_nsec);
    rec.is_dir = created.is_dir;
    rec.path = norm;
    rec.etag = created.version;
    shared_->persist_table->upsert(rec);
    if (shared_->flat_table && shared_->flat_table->is_open()) {
      (void)shared_->flat_table->upsert(rec.nodeid, 1, rec.size, rec.mtime_sec,
                                        rec.is_dir, norm);
    }
  }
  if (etag) *etag = created.version;
  put_succeeded = true;
  return static_cast<ssize_t>(src->size());
}

void CloudDriveStore::seed_read_cache_from_source(const DriveItem &item,
                                                  UploadSource *src) {
  if (!shared_ || !shared_->read_cache || !src || item.is_dir ||
      !item.export_mime.empty() || item.size == 0 ||
      item.size != src->size() || item.effective_id().empty() ||
      item.version.empty()) {
    return;
  }
  const uint64_t rc_max = shared_->read_cache->max_bytes();
  const uint64_t rc_bs = shared_->read_cache->block_size();
  const uint64_t max_seed =
      std::min<uint64_t>(32ULL * 1024 * 1024, rc_max / 4);
  if (rc_max == 0 || rc_bs == 0 || item.size > max_seed) {
    return;
  }
  const std::string rc_key = SparseReadCache::make_key(
      api_->provider(), item.effective_id(), item.version);
  if (shared_->read_cache->is_fully_cached(rc_key, item.size)) {
    return;
  }
  std::vector<char> seed_buf(
      static_cast<size_t>(std::min<uint64_t>(rc_bs, item.size)));
  bool all_ok = true;
  for (uint64_t off = 0; off < item.size; off += rc_bs) {
    const size_t want = static_cast<size_t>(
        std::min<uint64_t>(rc_bs, item.size - off));
    ssize_t n = src->pread(seed_buf.data(), want, off);
    if (n != static_cast<ssize_t>(want) ||
        shared_->read_cache->write_aligned_blocks(
            rc_key, item.effective_id(), item.size, off, seed_buf.data(),
            want) != 0) {
      all_ok = false;
      break;
    }
  }
  if (all_ok) {
    shared_->read_cache->mark_entry_verified(rc_key);
  }
}

void CloudDriveStore::process_claimed_journal_entry(
    const UploadJournalEntry &entry, RecoveryReport *rep) {
  if (rep) rep->scanned++;
  DEFER(shared_->notify_async_done());

  std::string dpath = shared_->journal->data_path(entry.entry_id);
  int fd = ::open(dpath.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    int e = -errno;
    LOG_ERROR("recovery: cannot open journal data ` for `: errno `", dpath,
              entry.path, -e);
    shared_->journal->mark_failed(entry.entry_id, e);
    if (rep) rep->failed++;
    return;
  }
  DEFER(::close(fd));

  struct stat st;
  if (::fstat(fd, &st) != 0 ||
      static_cast<uint64_t>(st.st_size) != entry.file_size) {
    LOG_ERROR("recovery: size mismatch for journal ` (`)", entry.entry_id,
              entry.path);
    shared_->journal->mark_failed(entry.entry_id, -EIO);
    if (rep) rep->failed++;
    return;
  }
  if (!entry.content_sha256.empty() &&
      entry.content_sha256.rfind("fast:", 0) != 0) {
    std::string actual_sha;
    int hr = compute_fd_sha256(fd, entry.file_size, &actual_sha);
    if (hr < 0 || actual_sha != entry.content_sha256) {
      LOG_ERROR("recovery: checksum mismatch for journal ` (`)", entry.entry_id,
                entry.path);
      shared_->journal->mark_failed(entry.entry_id, -EIO);
      if (rep) rep->failed++;
      return;
    }
  }

  FdUploadSource src(fd, 0, entry.file_size);
  UploadSessionState state;
  state.session_url = entry.session_url;
  state.committed_offset = entry.committed_offset;
  state.uploaded_parts = entry.uploaded_parts;
  state.upload_base = entry.upload_base;
  state.crypt_header = entry.crypt_header;
  if (!shared_->config.no_modtime) {
    time_t init_mtime = entry.desired_mtime_sec;
    UploadJournalEntry latest_entry;
    if (shared_->journal->find_active_for_path(entry.path, &latest_entry) &&
        latest_entry.entry_id == entry.entry_id &&
        latest_entry.desired_mtime_sec > 0) {
      init_mtime = latest_entry.desired_mtime_sec;
    }
    state.desired_mtime_sec = init_mtime;
  }
  state.cancel_token = std::make_shared<CancelToken>();
  shared_->journal->register_cancel_token(entry.entry_id, state.cancel_token);
  state.on_checkpoint = [this, id = entry.entry_id](
                            const UploadCheckpoint &cp) {
    shared_->journal->update_checkpoint(id, cp);
  };

  int r = 0;
  DriveItem result;
  bool replace_done = false;
  if (!entry.target_id.empty()) {
    DriveItem fresh;
    r = api_->get_item(entry.target_id, &fresh);
    if (r == -ENOENT) {
      if (!entry.expected_version.empty()) {
        LOG_ERROR("recovery: remote file ` (id=`) was deleted; preserving local data as conflict",
                  entry.path, entry.target_id);
        shared_->id_cache->erase(entry.path);
        shared_->journal->mark_conflict(entry.entry_id, "<deleted>", -ESTALE);
        if (rep) rep->conflicts++;
        return;
      }
      // Target disappeared with no version precondition: recreate below.
    } else if (r < 0) {
      shared_->journal->mark_retry_pending(entry.entry_id, r);
      if (rep) rep->retry_pending++;
      return;
    } else {
      if (!entry.expected_version.empty() && !fresh.version.empty() &&
          fresh.version != entry.expected_version) {
        LOG_ERROR("recovery: remote version conflict on `: expected `, found `; preserving local data without overwriting",
                  entry.path, entry.expected_version, fresh.version);
        shared_->id_cache->put(entry.path, fresh);
        shared_->journal->mark_conflict(entry.entry_id, fresh.version, -ESTALE);
        if (rep) rep->conflicts++;
        return;
      }
      if (fresh.local_content_md5.empty()) {
        DriveItem cached;
        if (shared_->id_cache->get(entry.path, &cached) &&
            !cached.local_content_md5.empty() &&
            cached.version == fresh.version && cached.size == fresh.size) {
          fresh.local_content_md5 = cached.local_content_md5;
        }
      }
      if (upload_matches_remote_hash(api_->provider(), fresh, &src)) {
        LOG_INFO("recovery: skipping redundant upload for ` (hash unchanged)",
                 entry.path);
        result = fresh;
        r = 0;
        replace_done = true;
      } else {
        const std::string *exp_ver =
            (!entry.expected_version.empty() && api_->supports_atomic_if_match())
                ? &entry.expected_version
                : nullptr;
        r = api_->upload_replace(fresh, &src, &result, &state, exp_ver);
        if (r == -ESTALE && !entry.expected_version.empty()) {
          std::string rem_ver = "<modified>";
          DriveItem latest;
          if (api_->get_item(entry.target_id, &latest) == 0) {
            if (!latest.version.empty()) rem_ver = latest.version;
            shared_->id_cache->put(entry.path, latest);
          }
          shared_->journal->mark_conflict(entry.entry_id, rem_ver, -ESTALE);
          if (rep) rep->conflicts++;
          return;
        }
        replace_done = true;
      }
    }
  }

  if (!replace_done) {
    std::string_view parent_sv, name_sv;
    split_path(entry.path, &parent_sv, &name_sv);
    std::string parent_path(parent_sv);
    std::string fname = entry.name.empty() ? std::string(name_sv) : entry.name;

    DriveItem parent;
    bool have_parent = false;
    std::string parent_id = entry.parent_id;
    if (!parent_id.empty()) {
      if (shared_->id_cache->get(parent_path, &parent) && parent.is_dir &&
          parent.effective_id() == parent_id) {
        have_parent = true;
      }
    } else {
      r = resolve_path(parent_path, &parent, /*bypass_cache=*/false);
      if (r == -ENOENT) {
        r = resolve_path(parent_path, &parent, /*bypass_cache=*/true);
      }
      if (r < 0) {
        shared_->journal->mark_retry_pending(entry.entry_id, r);
        if (rep) rep->retry_pending++;
        return;
      }
      if (!parent.is_dir) {
        shared_->journal->mark_failed(entry.entry_id, -ENOTDIR);
        if (rep) rep->failed++;
        return;
      }
      parent_id = parent.effective_id();
      have_parent = true;
    }
    if (have_parent &&
        (!parent.remote_drive_id.empty() || !parent.resource_key.empty())) {
      api_->register_item_context(parent);
    }

    // If no resumable session is saved, check whether a file already exists
    // at the target path on duplicate-name drives or retries so we replace
    // in place instead of creating a duplicate.
    //
    // Avoid O(depth) root-to-leaf re-walks: when parent_id is already known,
    // probe the single direct child via find_children(parent_id, fname) (1 RTT
    // without polluting id_cache with a negative entry for the in-flight file).
    // On attempt 1 of a file provably created into a known-absent path
    // (entry.known_new, captured from IdPathCache::kNegative at enqueue time),
    // skip the pre-check altogether (0 RTTs), matching sync upload semantics.
    bool uploaded = false;
    const bool skip_dup_probe =
        entry.known_new && entry.attempts <= 1 && !parent_id.empty() &&
        !looks_disambiguated(fname) && !shared_->config.case_insensitive;
    if (state.session_url.empty() && !skip_dup_probe &&
        (provider_allows_duplicate_names(api_->provider()) ||
         entry.attempts > 1)) {
      DriveItem existing;
      int er = -ENOENT;
      if (!parent_id.empty() && !looks_disambiguated(fname) &&
          !shared_->config.case_insensitive &&
          !(api_->provider() == Provider::kBaidu &&
            !shared_->config.baidu_search_lookup)) {
        std::vector<DriveItem> matches;
        int fr = api_->find_children(parent_id, fname, &matches);
        note_network_result(fr);
        if (fr == 0) {
          if (matches.size() == 1) {
            existing = std::move(matches[0]);
            er = 0;
          } else {
            er = -ENOENT;
          }
        } else {
          er = fr;
        }
      } else {
        er = resolve_path(entry.path, &existing, true);
      }
      if (er == 0 && !existing.is_dir) {
        r = api_->upload_replace(existing, &src, &result, &state);
        uploaded = true;
      }
    }
    if (!uploaded) {
      r = api_->upload_new(parent_id, fname, &src, &result, &state);
      if (r == -ENOENT) {
        shared_->id_cache->erase_subtree(parent_path);
        DriveItem parent;
        r = resolve_path(parent_path, &parent, true);
        if (r == 0 && parent.is_dir) {
          r = api_->upload_new(parent.effective_id(), fname, &src, &result,
                               &state);
        } else if (r == 0) {
          r = -ENOTDIR;
        }
      }
    }
  }

  if (r == 0) {
    if (shared_->read_cache && !entry.target_id.empty()) {
      shared_->read_cache->invalidate_item(entry.target_id);
    }
    if (shared_->tiered_cache && !entry.path.empty()) {
      shared_->tiered_cache->invalidate_file(shared_->tiered_cache_scope,
                                             entry.path);
    }
    time_t applied_mtime = state.applied_mtime_sec;
    for (int mpass = 0; mpass < 4; ++mpass) {
      time_t want_mtime = (mpass == 0) ? entry.desired_mtime_sec : 0;
      UploadJournalEntry cur_entry;
      if (shared_->journal->find_active_for_path(entry.path, &cur_entry) &&
          cur_entry.entry_id == entry.entry_id &&
          cur_entry.desired_mtime_sec > 0) {
        want_mtime = cur_entry.desired_mtime_sec;
      }
      if (want_mtime > 0 && want_mtime != applied_mtime &&
          !shared_->config.no_modtime) {
        DriveItem mt_updated;
        int mr = api_->set_mtime(result, timespec{want_mtime, 0}, &mt_updated);
        if (mr == 0) {
          result = std::move(mt_updated);
        } else if (mr != -ENOSYS && mr != -ENOTSUP) {
          LOG_WARN("deferred journal set_mtime failed for `: err `", entry.path,
                   mr);
        }
        applied_mtime = want_mtime;
      }
      bool is_latest = shared_->journal->is_latest_for_path(entry.entry_id);
      if (is_latest) {
        // Seed SparseReadCache directly from the verified local journal fd BEFORE
        // publishing the new remote version to IdPathCache and removing the
        // journal file, so subsequent reads after async_writeback completes hit
        // local cache (and FUSE_PASSTHROUGH) with zero remote re-downloads.
        if (mpass == 0 && fd >= 0 && result.size == entry.file_size) {
          seed_read_cache_from_source(result, &src);
        }
        shared_->id_cache->put(entry.path, result);
        shared_->create_baseline.record(ImmediateCreateReceipt{
            entry.path, result.version, result.size, result.mtime, 0,
            shared_->hardlinks.group_id_for(entry.path).empty()});
        sync_hardlink_peers_after_write(entry.path, result);
      } else if (mpass == 0) {
        shared_->create_baseline.invalidate(entry.path);
        // A newer async write superseded this entry while it was uploading;
        // propagate the newly created remote ID so the newer write replaces
        // in place without creating a duplicate.
        shared_->journal->update_target_id_for_path(entry.path, result.id);
      }
      time_t newer_mtime = 0;
      if (shared_->config.no_modtime) {
        shared_->journal->complete(entry.entry_id);
        break;
      }
      if (shared_->journal->complete_or_take_newer_mtime(
              entry.entry_id, applied_mtime, &newer_mtime)) {
        break;
      }
      if (mpass == 3) {
        shared_->journal->complete(entry.entry_id);
      }
    }
    if (rep) rep->recovered++;
    LOG_INFO("recovery: committed pending upload for ` (id=`, size=`)",
             entry.path, result.id, result.size);
  } else if (r == -ECANCELED) {
    // Obsolete in-flight upload was explicitly cancelled (e.g. file deleted or
    // superseded before commit). Drop it without retrying or marking failed.
    shared_->journal->complete(entry.entry_id);
  } else if (is_permanent_upload_error(r)) {
    shared_->journal->mark_failed(entry.entry_id, r);
    if (rep) rep->failed++;
  } else {
    shared_->journal->mark_retry_pending(entry.entry_id, r);
    if (rep) rep->retry_pending++;
  }
}

int CloudDriveStore::recover_pending_uploads(RecoveryReport *report) {
  RecoveryReport rep;
  if (!shared_->journal || !shared_->journal->has_due_pending()) {
    if (report) *report = rep;
    return 0;
  }

  // When async_writeback is enabled and the concurrent async worker pool is
  // configured and active (not stopping or shutting down), periodic/startup
  // calls with report == nullptr should wake the worker pool instead of
  // claiming every due entry onto the single maintenance thread.
  if (report == nullptr && shared_->config.async_writeback &&
      !shared_->shutting_down.load(std::memory_order_acquire)) {
    bool use_async_pool = false;
    {
      std::lock_guard<std::mutex> lk(shared_->async_mu);
      use_async_pool =
          shared_->has_async_worker_opts && !shared_->async_stopping;
    }
    if (use_async_pool) {
      shared_->start_async_workers_if_needed();
      shared_->notify_async_workers();
      report_journal_backlog_metrics(shared_->journal.get());
      return 0;
    }
  }

  auto due = shared_->journal->claim_due_entries();
  for (const auto &entry : due) {
    process_claimed_journal_entry(entry, &rep);
  }

  if (rep.scanned > 0) {
    LOG_INFO("cloud drive recovery summary: scanned=`, recovered=`, conflicts=`, retry_pending=`, failed=`",
             rep.scanned, rep.recovered, rep.conflicts, rep.retry_pending,
             rep.failed);
  }
  report_journal_backlog_metrics(shared_->journal.get());
  if (report) *report = rep;
  return 0;
}

void CloudDriveStore::wait_or_drain_path(const std::string &norm_path) {
  if (!shared_->journal) return;
  for (int pass = 0; pass < 3; pass++) {
    for (int waited_ms = 0;
         waited_ms < 60000 &&
         shared_->journal->has_in_flight_for_path(norm_path);
         waited_ms += 20) {
      sleep_us(20 * 1000);
    }
    UploadJournalEntry pending;
    if (!shared_->journal->claim_entry_for_path(norm_path, &pending)) {
      if (!shared_->journal->has_in_flight_for_path(norm_path)) break;
      continue;
    }
    process_claimed_journal_entry(pending, nullptr);
  }
}

void CloudDriveStore::drain_prefix(const std::string &dir_prefix) {
  if (!shared_->journal) return;
  for (int pass = 0; pass < 4; pass++) {
    // Wait for any in-flight uploads under dir_prefix to settle.
    for (int waited_ms = 0;
         waited_ms < 60000 &&
         shared_->journal->has_in_flight_under_prefix(dir_prefix);
         waited_ms += 20) {
      sleep_us(20 * 1000);
    }
    // Claim ALL kRetryPending entries under dir_prefix, including debounced
    // (async_writeback_delay_sec) or backoff-delayed entries.
    auto pending = shared_->journal->claim_entries_under_prefix(dir_prefix);
    if (pending.empty()) {
      if (!shared_->journal->has_in_flight_under_prefix(dir_prefix)) break;
      continue;
    }
    for (const auto &entry : pending) {
      process_claimed_journal_entry(entry, nullptr);
    }
  }
}

void CloudDriveStore::set_prefetch_mount_id(uint64_t mount_id) {
  if (!shared_ || mount_id == 0) return;
  uint64_t prev =
      shared_->prefetch_mount_id.exchange(mount_id, std::memory_order_acq_rel);
  if (prev != 0 && prev != mount_id) {
    SharedPrefetchPool::global().clear_mount_spill_callbacks(prev);
  }
  if (!shared_->config.prefetch_otmpfile_spill || !shared_->read_cache) {
    return;
  }
  std::weak_ptr<SparseReadCache> weak_spill_rc = shared_->read_cache;
  SharedPrefetchPool::global().set_mount_spill_callbacks(
      mount_id,
      [weak_spill_rc](uint64_t mid, const std::string &p, uint64_t off,
                      uint64_t epoch, const std::string &data) -> bool {
        auto locked = weak_spill_rc.lock();
        if (!locked) return false;
        std::string sk = "m" + std::to_string(mid) + ":e" +
                         std::to_string(epoch) + ":" + p;
        return locked->spill_idle_prefetch_block(sk, off, data);
      },
      [weak_spill_rc](uint64_t mid, const std::string &p, uint64_t off,
                      uint64_t epoch, std::string *data_out) -> bool {
        auto locked = weak_spill_rc.lock();
        if (!locked) return false;
        std::string sk = "m" + std::to_string(mid) + ":e" +
                         std::to_string(epoch) + ":" + p;
        return locked->read_idle_prefetch_block(sk, off, data_out);
      },
      [weak_spill_rc](uint64_t mid, const std::string &p, uint64_t off,
                      uint64_t epoch) {
        auto locked = weak_spill_rc.lock();
        if (!locked) return;
        std::string sk = "m" + std::to_string(mid) + ":e" +
                         std::to_string(epoch) + ":" + p;
        locked->invalidate_idle_prefetch_block(sk, off);
      });
}

ssize_t CloudDriveStore::put_object(std::string_view path,
                                    const struct iovec *iov, int iovcnt,
                                    uint64_t * /*expected_crc64*/,
                                    mode_t /*mode*/, std::string *etag) {
  if (shared_->config.trashed_only || is_offline() || is_policy_readonly()) return -EROFS;
  bool trailing_slash = false;
  std::string norm = canonicalize_path(path, &trailing_slash);
  if (shared_->is_ignored_path(norm)) return -EACCES;
  if (trailing_slash) {
    if (norm == "/") return 0;
    if (shared_->config.expose_lost_and_found && norm == "/lost+found") {
      return -EEXIST;
    }
    std::string_view parent_sv, name;
    split_path(norm, &parent_sv, &name);
    if (!is_valid_posix_name(name)) return -EINVAL;
    int plr = check_onedrive_path_limit(
      shared_->config, norm,
      shared_->provider_shared
          ? shared_->provider_shared->od_root_prefix_utf16.load(
                std::memory_order_relaxed)
          : 0);
    if (plr < 0) return plr;
    std::string parent_path(parent_sv);

    DriveItem existing;
    int r = resolve_path(norm, &existing);
    if (r == 0) return -EEXIST;
    if (r != -ENOENT) return r;

    DriveItem parent;
    r = resolve_path(parent_path, &parent);
    if (r < 0) return r;
    if (!parent.is_dir) return -ENOTDIR;
    if (!parent.remote_drive_id.empty() || !parent.resource_key.empty()) {
      api_->register_item_context(parent);
    }

    DriveItem created;
    r = api_->create_folder(parent.effective_id(), name, &created);
    if (r == -ENOENT) {
      shared_->id_cache->erase_subtree(parent_path);
      r = resolve_path(parent_path, &parent, true);
      if (r < 0) return r;
      r = api_->create_folder(parent.effective_id(), name, &created);
    }
    if (r < 0) return r;
    shared_->id_cache->put(norm, created);
    shared_->id_cache->mark_dir_complete(norm);
    shared_->id_cache->mark_new_dir_complete(norm);
    shared_->dir_nlink_tracker.set_baseline(norm, 0);
    shared_->dir_nlink_tracker.adjust_subdir_delta(parent_path, +1);
    (void)shared_->parent_dir_coalescer.record_dirty_parent(parent_path);
    if (shared_->persist_table && shared_->persist_table->is_open()) {
      PersistedNodeRecord rec;
      rec.nodeid = shared_->persist_table->allocate_nodeid();
      rec.mtime_sec = static_cast<int64_t>(created.mtime.tv_sec);
      rec.is_dir = true;
      rec.path = norm;
      shared_->persist_table->upsert(rec);
    }
    return 0;
  }

  IovecUploadSource src(iov, iovcnt);
  auto time_before_req = std::chrono::steady_clock::now();
  ssize_t r = upload_from_source(path, &src, etag);
  if (r >= 0) {
    REPORT_ALL_METRIC_SUCCESSFUL(oss_write, Metric::kOssMetrics,
                                 time_before_req, static_cast<uint64_t>(r));
  } else {
    REPORT_ALL_METRIC_FAILED(oss_write, Metric::kOssMetrics, time_before_req);
  }
  return r;
}

ssize_t CloudDriveStore::put_object_excl(std::string_view path,
                                         const struct iovec *iov, int iovcnt,
                                         uint64_t * /*expected_crc64*/,
                                         mode_t /*mode*/, std::string *etag) {
  if (shared_->config.trashed_only || is_offline() || is_policy_readonly()) return -EROFS;
  static const std::string kIfNoneMatchStar = "*";
  IovecUploadSource src(iov, iovcnt);
  auto time_before_req = std::chrono::steady_clock::now();
  ssize_t r = upload_from_source(path, &src, etag, &kIfNoneMatchStar);
  if (r >= 0) {
    REPORT_ALL_METRIC_SUCCESSFUL(oss_write, Metric::kOssMetrics,
                                 time_before_req, static_cast<uint64_t>(r));
  } else {
    REPORT_ALL_METRIC_FAILED(oss_write, Metric::kOssMetrics, time_before_req);
  }
  return r;
}

ssize_t CloudDriveStore::put_object_from_fd(
    std::string_view path, int fd, off_t offset, size_t count,
    uint64_t * /*expected_crc64*/, std::string *etag,
    const std::string *expected_etag) {
  FdUploadSource src(fd, offset, count);
  auto time_before_req = std::chrono::steady_clock::now();
  ssize_t r = upload_from_source(path, &src, etag, expected_etag);
  uint64_t total_us = static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now() - time_before_req)
          .count());
  shared_->record_op_timing("put_fd", path, total_us, 0, 0, total_us, r);
  if (r >= 0) {
    REPORT_ALL_METRIC_SUCCESSFUL(oss_write_from_disk, Metric::kOssMetrics,
                                 time_before_req, static_cast<uint64_t>(r));
  } else {
    REPORT_ALL_METRIC_FAILED(oss_write_from_disk, Metric::kOssMetrics,
                             time_before_req);
  }
  return r;
}

namespace {

struct CloudStreamingUploadCtx {
  std::string norm_path;
  std::string old_effective_id;
  std::unique_ptr<StreamingUploadHandle> handle;
};

}  // namespace

bool CloudDriveStore::supports_cloud_streaming_upload(
    uint64_t known_total_size) const {
  if (!shared_->config.streaming_upload || shared_->config.trashed_only ||
      is_policy_readonly()) {
    return false;
  }
  if (known_total_size > 1 && shared_->config.streaming_upload_min_size > 0 &&
      known_total_size < shared_->config.streaming_upload_min_size) {
    return false;
  }
  return api_->supports_streaming_upload(known_total_size);
}

uint64_t CloudDriveStore::cloud_streaming_chunk_size() {
  return api_->streaming_chunk_size(
      shared_->config.streaming_upload_chunk_size);
}

int CloudDriveStore::begin_cloud_streaming_upload(std::string_view path,
                                                  uint64_t known_total_size,
                                                  void **stream_ctx) {
  if (!stream_ctx) return -EINVAL;
  *stream_ctx = nullptr;
  if (!shared_->config.streaming_upload) return -EOPNOTSUPP;
  if (shared_->config.trashed_only || is_offline() || is_policy_readonly()) return -EROFS;
  if (known_total_size > 0 && shared_->config.streaming_upload_min_size > 0 &&
      known_total_size < shared_->config.streaming_upload_min_size) {
    return -EOPNOTSUPP;
  }
  if (!api_->supports_streaming_upload(known_total_size)) return -EOPNOTSUPP;

  std::string norm = canonicalize_path(path);
  if (norm == "/") return -EISDIR;
  if (shared_->is_ignored_path(norm)) return -EACCES;
  std::string_view parent_sv, name;
  split_path(norm, &parent_sv, &name);
  if (!is_valid_posix_name(name)) return -EINVAL;
  int plr = check_onedrive_path_limit(
      shared_->config, norm,
      shared_->provider_shared
          ? shared_->provider_shared->od_root_prefix_utf16.load(
                std::memory_order_relaxed)
          : 0);
  if (plr < 0) return plr;
  std::string parent_path(parent_sv);

  if (shared_->journal) {
    bool in_flight = false;
    shared_->journal->discard_pending_for_path(norm, nullptr, &in_flight);
    if (in_flight) {
      shared_->journal->cancel_in_flight_for_path(norm);
      wait_or_drain_path(norm);
    }
  }

  DriveItem existing;
  bool has_existing = false;
  int r = resolve_path(norm, &existing);
  if (r == 0) {
    if (existing.is_dir) return -EISDIR;
    if (!existing.export_mime.empty()) {
      return api_->can_import_update(existing) ? -EOPNOTSUPP : -EROFS;
    }
    if (shared_->config.large_file_read_only > 0 &&
        existing.size > shared_->config.large_file_read_only) {
      return -EROFS;
    }
    if (existing.read_only) return -EACCES;
    if (!existing.remote_drive_id.empty() || !existing.resource_key.empty()) {
      api_->register_item_context(existing);
    }
    has_existing = true;
  } else if (r != -ENOENT) {
    return r;
  }

  DriveItem parent;
  r = resolve_path(parent_path, &parent);
  if (r < 0) return r;
  if (!parent.is_dir) return -ENOTDIR;
  if (!parent.remote_drive_id.empty() || !parent.resource_key.empty()) {
    api_->register_item_context(parent);
  }

  std::unique_ptr<StreamingUploadHandle> handle;
  r = api_->begin_streaming_upload(
      parent.effective_id(), name, has_existing ? &existing : nullptr,
      known_total_size, shared_->config.streaming_upload_chunk_size, &handle);
  if (r == -ENOENT && !has_existing) {
    shared_->id_cache->erase_subtree(parent_path);
    r = resolve_path(parent_path, &parent, true);
    if (r < 0) return r;
    if (!parent.is_dir) return -ENOTDIR;
    r = api_->begin_streaming_upload(
        parent.effective_id(), name, nullptr, known_total_size,
        shared_->config.streaming_upload_chunk_size, &handle);
  }
  if (r < 0) return r;

  auto ctx = std::make_unique<CloudStreamingUploadCtx>();
  ctx->norm_path = std::move(norm);
  if (has_existing) ctx->old_effective_id = existing.effective_id();
  ctx->handle = std::move(handle);
  *stream_ctx = ctx.release();
  return 0;
}

int CloudDriveStore::write_cloud_streaming_chunk(void *stream_ctx,
                                                 const void *data, size_t len,
                                                 bool is_final,
                                                 std::string *out_etag) {
  auto *ctx = static_cast<CloudStreamingUploadCtx *>(stream_ctx);
  if (!ctx || !ctx->handle) return -EINVAL;

  auto time_before_req = std::chrono::steady_clock::now();
  DriveItem result;
  int r = ctx->handle->write_chunk(data, len, is_final, &result);
  if (r == 0) {
    REPORT_ALL_METRIC_SUCCESSFUL(cd_stream_write, Metric::kOssMetrics,
                                 time_before_req, len);
  } else {
    REPORT_ALL_METRIC_FAILED(cd_stream_write, Metric::kOssMetrics,
                             time_before_req);
  }
  if (!is_final) return r;

  std::unique_ptr<CloudStreamingUploadCtx> guard(ctx);
  if (r < 0) {
    guard->handle->abort();
    return r;
  }

  if (!guard->old_effective_id.empty() && shared_->read_cache) {
    shared_->read_cache->invalidate_item(guard->old_effective_id);
  }
  if (!result.id.empty()) {
    shared_->download_urls->erase(result.id);
    if (shared_->read_cache) {
      shared_->read_cache->invalidate_item(result.effective_id());
    }
  }
  if (shared_->tiered_cache) {
    shared_->tiered_cache->invalidate_file(shared_->tiered_cache_scope,
                                           guard->norm_path);
  }
  shared_->create_baseline.invalidate(guard->norm_path);
  shared_->id_cache->put(guard->norm_path, result);
  sync_hardlink_peers_after_write(guard->norm_path, result);
  if (shared_->persist_table && shared_->persist_table->is_open()) {
    PersistedNodeRecord pr;
    pr.nodeid = shared_->persist_table->allocate_nodeid();
    pr.size = result.size;
    pr.mtime_sec = result.mtime.tv_sec;
    pr.is_dir = false;
    pr.path = guard->norm_path;
    pr.etag = result.version;
    shared_->persist_table->upsert(pr);
    if (shared_->flat_table && shared_->flat_table->is_open()) {
      (void)shared_->flat_table->upsert(pr.nodeid, 1, pr.size, pr.mtime_sec,
                                        false, guard->norm_path);
    }
  }
  if (out_etag) *out_etag = result.version;
  return 0;
}

int CloudDriveStore::abort_cloud_streaming_upload(void *stream_ctx) {
  auto *ctx = static_cast<CloudStreamingUploadCtx *>(stream_ctx);
  if (!ctx) return 0;
  std::unique_ptr<CloudStreamingUploadCtx> guard(ctx);
  if (guard->handle) guard->handle->abort();
  return 0;
}

namespace {
struct S3MultipartUploadCtx {
  std::string norm_path;
  std::string key;
  std::string upload_id;
  std::string upload_token;
  std::string copy_source_if_match_etag;
  bool has_frozen_wb = false;
  bool data_dirty_marked = false;
  FullMetaDelta frozen_wb;
  mutable std::mutex mu;
  std::map<int, std::string> part_etags;
  std::map<int, uint64_t> part_sizes;
  std::map<int, uint64_t> part_gens;
};
}  // namespace

int CloudDriveStore::init_multipart_upload(std::string_view path,
                                           void **context) {
  if (!context) return -EINVAL;
  *context = nullptr;
  if (!api_ || !api_->supports_multipart_copy()) return -ENOTSUP;
  if (shared_->config.trashed_only || is_offline() || is_policy_readonly()) return -EROFS;
  std::string orig_norm = canonicalize_path(path);
  if (orig_norm == "/") return -EISDIR;
  // P29 (P0-2): Redirect multipart uploads targeting a hardlink alias directly
  // to the group's anchor key so S3 anchor-alias data is never lost!
  std::string norm = orig_norm;
  if (shared_->config.s3_hardlink_anchor_alias && api_ &&
      api_->provider() == Provider::kS3) {
    std::string anchor_norm;
    if (shared_->hardlinks.is_alias(orig_norm, &anchor_norm) &&
        !anchor_norm.empty()) {
      norm = anchor_norm;
    } else {
      DriveItem probe_it;
      bool have_probe = shared_->id_cache->get(orig_norm, &probe_it);
      // P41-8: Hydrate cold S3 targets before checking hardlink_role == "alias"
      // so writing through a cold alias redirects to the anchor instead of
      // splitting the hardlink group!
      if (!have_probe || (!probe_it.is_dir && !probe_it.user_xattrs_loaded)) {
        DriveItem hydrated;
        if (resolve_path(orig_norm, &hydrated) == 0 && !hydrated.is_dir) {
          if (!hydrated.user_xattrs_loaded) {
            DriveItem full;
            if (api_->get_item(hydrated.id, &full) == 0) {
              hydrated = std::move(full);
              maybe_restore_hardlink_meta(orig_norm, hydrated);
              shared_->id_cache->put(orig_norm, hydrated);
            }
          }
          probe_it = std::move(hydrated);
          have_probe = true;
        }
      }
      if (have_probe && !probe_it.is_dir &&
          probe_it.hardlink_role == "alias" &&
          !probe_it.hardlink_anchor.empty()) {
        std::string resolved_anchor =
            anchor_key_to_norm_path(probe_it.hardlink_anchor);
        if (!resolved_anchor.empty()) norm = std::move(resolved_anchor);
      }
    }
  }
  FullMetaDelta frozen_wb;
  bool has_frozen_wb = false;
  bool data_dirty_marked = false;
  if (shared_->meta_writeback) {
    // P49 (P0-A10) + P57 (N-P0-04): Hold frozen metadata delta off the
    // writeback queue while MPU is active via mark_data_dirty(norm); restore
    // cleanly in complete_multipart_upload() / abort_multipart_upload().
    shared_->meta_writeback->mark_data_dirty(norm);
    data_dirty_marked = true;
    has_frozen_wb = shared_->meta_writeback->freeze_for_put(norm, &frozen_wb);
    if (orig_norm != norm) {
      (void)shared_->meta_writeback->advance_data_epoch(orig_norm);
    }
  }

  std::string upload_id, key, token;
  int r = api_->s3_init_multipart(norm, &upload_id, &key, &token);
  note_network_result(r);
  if (r < 0) {
    if (shared_->meta_writeback && data_dirty_marked) {
      if (has_frozen_wb) {
        shared_->meta_writeback->restore_frozen_delta(norm, frozen_wb,
                                                      /*include_times=*/true);
      }
      shared_->meta_writeback->mark_data_clean(norm);
    }
    return r;
  }

  auto ctx = std::make_unique<S3MultipartUploadCtx>();
  ctx->norm_path = std::move(norm);
  ctx->key = std::move(key);
  ctx->upload_id = std::move(upload_id);
  ctx->upload_token = std::move(token);
  ctx->has_frozen_wb = has_frozen_wb;
  ctx->data_dirty_marked = data_dirty_marked;
  ctx->frozen_wb = std::move(frozen_wb);
  *context = ctx.release();
  return 0;
}

ssize_t CloudDriveStore::upload_part(void *context, const struct iovec *iov,
                                     int iovcnt, int part_number,
                                     uint64_t *expected_crc64) {
  auto *ctx = static_cast<S3MultipartUploadCtx *>(context);
  if (!ctx || !iov || iovcnt <= 0 || part_number <= 0) return -EINVAL;
  (void)expected_crc64;
  IovecUploadSource src(iov, iovcnt);
  std::string etag;
  int r = api_->s3_upload_part_source(ctx->key, ctx->upload_id,
                                      static_cast<uint32_t>(part_number), &src,
                                      0, src.size(), &etag);
  note_network_result(r);
  if (r < 0) return r;
  {
    std::lock_guard<std::mutex> lk(ctx->mu);
    ctx->part_etags[part_number] = std::move(etag);
    ctx->part_sizes[part_number] = src.size();
  }
  return static_cast<ssize_t>(src.size());
}

ssize_t CloudDriveStore::upload_part_from_fd(void *context, int fd,
                                             off_t offset, size_t count,
                                             int part_number,
                                             uint64_t *expected_crc64) {
  auto *ctx = static_cast<S3MultipartUploadCtx *>(context);
  if (!ctx || fd < 0 || offset < 0 || count == 0 || part_number <= 0) {
    return -EINVAL;
  }
  (void)expected_crc64;
  uint64_t snap_gen = 0;
  {
    std::lock_guard<std::mutex> lk(ctx->mu);
    auto git = ctx->part_gens.find(part_number);
    if (git != ctx->part_gens.end()) snap_gen = git->second;
  }
  FdUploadSource src(fd, offset, count);
  std::string etag;
  int r = api_->s3_upload_part_source(ctx->key, ctx->upload_id,
                                      static_cast<uint32_t>(part_number), &src,
                                      0, count, &etag);
  note_network_result(r);
  if (r < 0) return r;
  {
    std::lock_guard<std::mutex> lk(ctx->mu);
    auto git = ctx->part_gens.find(part_number);
    uint64_t cur_gen = (git != ctx->part_gens.end()) ? git->second : 0;
    if (cur_gen != snap_gen) {
      return -ESTALE;
    }
    ctx->part_etags[part_number] = std::move(etag);
    ctx->part_sizes[part_number] = count;
  }
  return static_cast<ssize_t>(count);
}

void CloudDriveStore::set_mpu_copy_source_etag(void *context,
                                               std::string expected_etag) {
  auto *ctx = static_cast<S3MultipartUploadCtx *>(context);
  if (!ctx) return;
  std::lock_guard<std::mutex> lk(ctx->mu);
  ctx->copy_source_if_match_etag = std::move(expected_etag);
}

void CloudDriveStore::bump_multipart_part_generation(void *context,
                                                     int part_number) {
  auto *ctx = static_cast<S3MultipartUploadCtx *>(context);
  if (!ctx || part_number <= 0) return;
  std::lock_guard<std::mutex> lk(ctx->mu);
  ctx->part_gens[part_number]++;
  ctx->part_etags.erase(part_number);
  ctx->part_sizes.erase(part_number);
}

uint64_t CloudDriveStore::get_multipart_part_generation(
    void *context, int part_number) const {
  const auto *ctx = static_cast<const S3MultipartUploadCtx *>(context);
  if (!ctx || part_number <= 0) return 0;
  std::lock_guard<std::mutex> lk(ctx->mu);
  auto it = ctx->part_gens.find(part_number);
  return (it != ctx->part_gens.end()) ? it->second : 0;
}

int CloudDriveStore::drain_metadata_writeback(std::string_view path) {
  if (!shared_ || !shared_->meta_writeback) return 0;
  std::string norm = canonicalize_path(path);
  return shared_->meta_writeback->drain_path(norm);
}

int CloudDriveStore::upload_part_copy(void *context, off_t offset, size_t count,
                                      int part_number, uint64_t *crc64_out) {
  auto *ctx = static_cast<S3MultipartUploadCtx *>(context);
  if (!ctx || offset < 0 || count == 0 || part_number <= 0) return -EINVAL;
  (void)crc64_out;  // Leave sentinel untouched (S3 CopyPart omits x-oss-crc64).
  uint64_t range_start = static_cast<uint64_t>(offset);
  uint64_t range_end = range_start + static_cast<uint64_t>(count) - 1;
  std::string src_etag;
  {
    std::lock_guard<std::mutex> lk(ctx->mu);
    src_etag = ctx->copy_source_if_match_etag;
  }
  std::string etag;
  int r = api_->s3_upload_part_copy(ctx->key, ctx->key, ctx->upload_id,
                                    static_cast<uint32_t>(part_number),
                                    range_start, range_end, &etag, src_etag);
  note_network_result(r);
  if (r < 0) return r;
  {
    std::lock_guard<std::mutex> lk(ctx->mu);
    ctx->part_etags[part_number] = std::move(etag);
    ctx->part_sizes[part_number] = count;
  }
  return 0;
}

int CloudDriveStore::complete_multipart_upload(void *context,
                                               uint64_t *expected_crc64,
                                               std::string *etag) {
  auto *ctx = static_cast<S3MultipartUploadCtx *>(context);
  if (!ctx) return -EINVAL;
  (void)expected_crc64;
  std::unique_ptr<S3MultipartUploadCtx> guard(ctx);

  std::vector<std::string> ordered_etags;
  uint64_t total_size = 0;
  {
    std::lock_guard<std::mutex> lk(guard->mu);
    if (guard->part_etags.empty()) return -EINVAL;
    int max_part = guard->part_etags.rbegin()->first;
    ordered_etags.reserve(static_cast<size_t>(max_part));
    for (int p = 1; p <= max_part; ++p) {
      auto it = guard->part_etags.find(p);
      if (it == guard->part_etags.end()) return -EINVAL;
      ordered_etags.push_back(it->second);
      total_size += guard->part_sizes[p];
    }
  }

  bool mpu_committed = false;
  DEFER({
    if (shared_ && shared_->meta_writeback && guard && guard->data_dirty_marked) {
      if (guard->has_frozen_wb) {
        shared_->meta_writeback->restore_frozen_delta(
            guard->norm_path, guard->frozen_wb,
            /*include_times=*/!mpu_committed);
      }
      shared_->meta_writeback->mark_data_clean(guard->norm_path);
    }
  });

  const uint64_t mpu_meta_gen =
      shared_->hardlinks.upload_meta_mutex().begin_upload(guard->norm_path);
  DEFER({
    shared_->hardlinks.upload_meta_mutex().end_upload(guard->norm_path);
  });

  std::string final_etag;
  int r = api_->s3_complete_multipart(guard->key, guard->upload_id,
                                      guard->upload_token, total_size,
                                      ordered_etags, &final_etag);
  note_network_result(r);
  if (r < 0) return r;
  mpu_committed = true;

  DriveItem prev;
  const bool had_prev = shared_->id_cache->get(guard->norm_path, &prev);
  if (shared_->read_cache) {
    if (had_prev && !prev.id.empty()) {
      shared_->read_cache->invalidate_item(prev.effective_id());
    }
    shared_->read_cache->invalidate_item(guard->norm_path);
  }
  if (shared_->tiered_cache) {
    shared_->tiered_cache->invalidate_file(shared_->tiered_cache_scope,
                                           guard->norm_path);
  }
  DriveItem updated;
  std::string_view psv, nsv;
  split_path(guard->norm_path, &psv, &nsv);
  updated.id = guard->norm_path;
  updated.parent_id.assign(psv.data(), psv.size());
  updated.name.assign(nsv.data(), nsv.size());
  updated.is_dir = false;
  updated.size = total_size;
  updated.mtime = timespec{time(nullptr), 0};
  updated.version = final_etag;
  updated.etag = final_etag.empty() ? std::string() : ("\"" + final_etag + "\"");
  // P64 (G63-P0-20): Preserve POSIX mode/uid/gid/atime/ctime/xattrs from prev
  // across multipart completion, and fence id_cache publication via
  // upload_meta_mutex so concurrent unlink/rename cannot be clobbered!
  if (had_prev && !prev.is_dir) {
    updated.has_posix_mode = prev.has_posix_mode;
    updated.posix_mode = prev.posix_mode;
    updated.has_posix_uid = prev.has_posix_uid;
    updated.posix_uid = prev.posix_uid;
    updated.has_posix_gid = prev.has_posix_gid;
    updated.posix_gid = prev.posix_gid;
    updated.has_posix_atime = prev.has_posix_atime;
    updated.posix_atime = prev.posix_atime;
    updated.has_posix_ctime = prev.has_posix_ctime;
    updated.posix_ctime = prev.posix_ctime;
    if (prev.user_xattrs_loaded) {
      updated.user_xattrs = prev.user_xattrs;
      updated.user_xattrs_loaded = true;
    }
  }
  shared_->create_baseline.invalidate(guard->norm_path);
  if (shared_->hardlinks.upload_meta_mutex().can_commit(guard->norm_path,
                                                        mpu_meta_gen)) {
    shared_->id_cache->put(guard->norm_path, updated);
    sync_hardlink_peers_after_write(guard->norm_path, updated);
  }
  (void)shared_->parent_dir_coalescer.record_dirty_parent(
      std::string(psv));
  if (shared_->persist_table && shared_->persist_table->is_open()) {
    PersistedNodeRecord pr;
    pr.nodeid = shared_->persist_table->allocate_nodeid();
    pr.size = updated.size;
    pr.mtime_sec = updated.mtime.tv_sec;
    pr.is_dir = false;
    pr.path = guard->norm_path;
    pr.etag = updated.version;
    shared_->persist_table->upsert(pr);
    if (shared_->flat_table && shared_->flat_table->is_open()) {
      (void)shared_->flat_table->upsert(pr.nodeid, 1, pr.size, pr.mtime_sec,
                                        false, guard->norm_path);
    }
  }
  if (etag) *etag = final_etag;
  return 0;
}

int CloudDriveStore::abort_multipart_upload(void *context) {
  auto *ctx = static_cast<S3MultipartUploadCtx *>(context);
  if (!ctx) return 0;
  std::unique_ptr<S3MultipartUploadCtx> guard(ctx);
  if (api_) {
    (void)api_->s3_abort_multipart(guard->key, guard->upload_id);
  }
  if (shared_ && shared_->meta_writeback && guard->data_dirty_marked) {
    if (guard->has_frozen_wb) {
      shared_->meta_writeback->restore_frozen_delta(guard->norm_path,
                                                    guard->frozen_wb,
                                                    /*include_times=*/true);
    }
    shared_->meta_writeback->mark_data_clean(guard->norm_path);
  }
  return 0;
}

bool CloudDriveStore::get_multipart_part_etag(void *context, int part_number,
                                              std::string *etag_out) {
  auto *ctx = static_cast<S3MultipartUploadCtx *>(context);
  if (!ctx || part_number <= 0) return false;
  std::lock_guard<std::mutex> lk(ctx->mu);
  auto it = ctx->part_etags.find(part_number);
  if (it == ctx->part_etags.end() || it->second.empty()) return false;
  if (etag_out) *etag_out = it->second;
  return true;
}

bool CloudDriveStore::consume_last_rename_etag(std::string_view dst_path,
                                               std::string *etag_out) {
  if (!shared_) return false;
  std::string norm = canonicalize_path(dst_path);
  std::lock_guard<std::mutex> lk(shared_->rename_etag_mu);
  auto it = shared_->rename_etags.find(norm);
  if (it == shared_->rename_etags.end()) return false;
  if (etag_out) *etag_out = std::move(it->second);
  shared_->rename_etags.erase(it);
  return true;
}

int CloudDriveStore::rename_object(std::string_view src_path,
                                   std::string_view dst_path,
                                   bool /*set_mime*/, bool dst_exists) {
  DECLARE_METRIC_LATENCY(cd_rename, Metric::kOssMetrics);
  if (shared_->config.trashed_only || is_offline() || is_policy_readonly()) return -EROFS;
  std::string src_norm = canonicalize_path(src_path);
  std::string dst_norm = canonicalize_path(dst_path);
  if (src_norm == dst_norm) return 0;
  if (src_norm == "/" || dst_norm == "/") return -EBUSY;
  // P41-2: Reject renaming a directory into its own subtree.
  if (dst_norm.size() > src_norm.size() &&
      dst_norm.compare(0, src_norm.size(), src_norm) == 0 &&
      dst_norm[src_norm.size()] == '/') {
    return -EINVAL;
  }
  bool rename_wb_began = false;
  bool rename_wb_committed = false;
  if (shared_->meta_writeback) {
    // P49 (P0-A10) + P57 (N-P0-05): Bounded dual-path begin_rename drains src
    // and dst and holds RenameBlock until end_rename() commits or seals!
    int dr = shared_->meta_writeback->begin_rename(src_norm, dst_norm,
                                                   /*is_dir=*/false);
    if (dr < 0 && dr != -ENOENT) return dr;
    rename_wb_began = true;
  }
  DEFER({
    if (rename_wb_began && !rename_wb_committed && shared_->meta_writeback) {
      shared_->meta_writeback->end_rename(src_norm, dst_norm, /*is_dir=*/false,
                                          /*succeeded=*/false,
                                          /*uncertain=*/true);
    }
  });
  shared_->create_baseline.invalidate_prefix(src_norm);
  shared_->create_baseline.invalidate_prefix(dst_norm);
  shared_->single_link_evidence.invalidate(src_norm);
  shared_->single_link_evidence.invalidate(dst_norm);
  if (shared_->is_ignored_path(dst_norm)) return -EACCES;
  int plr = check_onedrive_path_limit(
      shared_->config, dst_norm,
      shared_->provider_shared
          ? shared_->provider_shared->od_root_prefix_utf16.load(
                std::memory_order_relaxed)
          : 0);
  if (plr < 0) return plr;

  if (shared_->journal) {
    // Zero-RTT local re-key fast path for editor atomic saves
    // (write `.tmp` -> rename `.tmp` -> `target`) before upload starts.
    // Skip shortcut if dst_norm belongs to a hardlink group so anchor promotion
    // and surviving-peer metadata refresh run unconditionally.
    UploadJournalEntry src_pending;
    if (shared_->hardlinks.group_id_for(dst_norm).empty() &&
        shared_->journal->find_active_for_path(src_norm, &src_pending) &&
        src_pending.state == JournalState::kRetryPending &&
        src_pending.target_id.empty() && src_pending.session_url.empty() &&
        !shared_->journal->has_in_flight_for_path(src_norm)) {
      std::string_view dp_sv, dn_sv;
      split_path(dst_norm, &dp_sv, &dn_sv);
      if (!is_valid_posix_name(dn_sv)) return -EINVAL;
      DriveItem dp_item;
      int dpr = resolve_path(std::string(dp_sv), &dp_item);
      if (dpr < 0) return dpr;
      if (!dp_item.is_dir) return -ENOTDIR;

      bool dst_in_flight = false;
      shared_->journal->discard_pending_for_path(dst_norm, nullptr,
                                                 &dst_in_flight);
      if (dst_in_flight) {
        shared_->journal->cancel_in_flight_for_path(dst_norm);
        wait_or_drain_path(dst_norm);
      }

      std::string dst_target_id;
      DriveItem dst_existing;
      int der = resolve_path(dst_norm, &dst_existing);
      if (der == 0) {
        if (dst_existing.is_dir) return -EISDIR;
        if (!dst_existing.export_mime.empty()) return -EROFS;
        dst_target_id = dst_existing.id;
      } else if (der != -ENOENT) {
        return der;
      }

      UploadJournalEntry rekeyed;
      if (shared_->journal->rekey_queued_new_entry(
              src_norm, dst_norm, dp_item.effective_id(), std::string(dn_sv),
              dst_target_id, "", &rekeyed)) {
        if (shared_->read_cache && !dst_target_id.empty()) {
          shared_->read_cache->invalidate_item(dst_target_id);
        }
        if (shared_->tiered_cache) {
          shared_->tiered_cache->invalidate_file(shared_->tiered_cache_scope,
                                                 src_norm);
          shared_->tiered_cache->invalidate_file(shared_->tiered_cache_scope,
                                                 dst_norm);
        }
        std::string_view src_p_sv, src_n_sv;
        split_path(src_norm, &src_p_sv, &src_n_sv);
        const bool preserve_src_parent =
            !(provider_allows_duplicate_names(api_->provider()) &&
              looks_disambiguated(src_n_sv));
        shared_->id_cache->erase(src_norm, preserve_src_parent);
        shared_->id_cache->put_negative(src_norm);
        DriveItem synth;
        synth.id = dst_target_id;
        synth.name = std::string(dn_sv);
        synth.parent_id = dp_item.effective_id();
        synth.is_dir = false;
        synth.size = rekeyed.file_size;
        synth.mtime.tv_sec = rekeyed.updated_at;
        synth.version =
            UploadJournal::synthetic_etag_for_sha(rekeyed.content_sha256);
        shared_->id_cache->put(dst_norm, synth);
        return 0;
      }
    }

    wait_or_drain_path(src_norm);
    bool dst_in_flight = false;
    shared_->journal->discard_pending_for_path(dst_norm, nullptr,
                                               &dst_in_flight);
    if (dst_in_flight) {
      shared_->journal->cancel_in_flight_for_path(dst_norm);
      wait_or_drain_path(dst_norm);
    }
  }

  DriveItem src;
  int r = resolve_path(src_norm, &src);
  if (r < 0) return r;
  if (src.is_dir) return -EISDIR;
  // P37-3: Hydrate cold S3 item so hardlink group/anchor metadata is restored
  // before deciding whether `src` is an anchor requiring safe peer relocation.
  if (api_->provider() == Provider::kS3 && !src.user_xattrs_loaded) {
    DriveItem fresh_src;
    if (api_->get_item(src.id, &fresh_src) == 0 && !fresh_src.is_dir) {
      src = std::move(fresh_src);
      shared_->id_cache->put(src_norm, src);
      maybe_restore_hardlink_meta(src_norm, src);
    }
  }

  std::string_view dst_parent_sv, dst_name;
  split_path(dst_norm, &dst_parent_sv, &dst_name);
  if (!is_valid_posix_name(dst_name)) return -EINVAL;
  std::string dst_parent_path(dst_parent_sv);

  DriveItem dst_parent;
  r = resolve_path(dst_parent_path, &dst_parent);
  if (r < 0) return r;
  if (!dst_parent.is_dir) return -ENOTDIR;
  if (!dst_parent.remote_drive_id.empty() || !dst_parent.resource_key.empty()) {
    api_->register_item_context(dst_parent);
  }

  DriveItem dst_existing;
  bool has_dst_existing = false;
  const bool is_s3_overwrite_in_place = (api_->provider() == Provider::kS3);
  const bool defer_dst_delete = provider_allows_duplicate_names(api_->provider());
  // P57 (N-P0-07): Hydrate cold dst BEFORE querying hardlink group & locking
  // so renaming onto a cold hardlink alias/anchor locks the true dst group!
  // Fast path: mount-scoped hidden leaf keys (`/.ossfs2-hidden/<mount_id>/<leaf>`)
  // with dst_exists==false are monotonic per-mount unique names that never
  // pre-exist remotely; skip the redundant 404 destination lookup RTT.
  auto is_mount_hidden_leaf = [](const std::string &p) -> bool {
    constexpr std::string_view kPrefix = "/.ossfs2-hidden/";
    if (p.size() <= kPrefix.size() ||
        p.compare(0, kPrefix.size(), kPrefix) != 0) {
      return false;
    }
    size_t slash = p.find('/', kPrefix.size());
    return slash != std::string::npos && slash + 1 < p.size();
  };
  if (!dst_exists && is_mount_hidden_leaf(dst_norm)) {
    r = -ENOENT;
  } else {
    r = resolve_path(dst_norm, &dst_existing);
  }
  if (r == 0) {
    if (dst_existing.is_dir) return -EISDIR;
    if (api_->provider() == Provider::kS3 && !dst_existing.user_xattrs_loaded) {
      DriveItem fresh_dst;
      if (api_->get_item(dst_existing.id, &fresh_dst) == 0 && !fresh_dst.is_dir) {
        dst_existing = std::move(fresh_dst);
        shared_->id_cache->put(dst_norm, dst_existing);
        maybe_restore_hardlink_meta(dst_norm, dst_existing);
      }
    }
  } else if (r != -ENOENT) {
    return r;
  }
  const bool dst_found = (r == 0);
  const std::string src_hl_gid = shared_->hardlinks.group_id_for(src_norm);
  const std::string dst_hl_gid = shared_->hardlinks.group_id_for(dst_norm);
  // POSIX: rename(a, b) where a and b are hardlinks to the same inode is a no-op.
  if (!src_hl_gid.empty() && src_hl_gid == dst_hl_gid) {
    if (rename_wb_began && shared_->meta_writeback) {
      shared_->meta_writeback->end_rename(src_norm, dst_norm, /*is_dir=*/false,
                                          /*succeeded=*/false,
                                          /*uncertain=*/false);
      rename_wb_committed = true;
    }
    return 0;
  }
  std::vector<std::string> hl_lock_gids;
  if (!src_hl_gid.empty()) hl_lock_gids.push_back(src_hl_gid);
  if (!dst_hl_gid.empty()) hl_lock_gids.push_back(dst_hl_gid);
  auto hl_guard = hl_lock_gids.empty()
                      ? GroupLockManager::ScopedGroupLocks{}
                      : shared_->hardlinks.group_locks().acquire(hl_lock_gids);
  bool dst_hl_detached = false;
  auto detach_overwritten_dst_hardlink = [&]() {
    if (dst_hl_detached || dst_hl_gid.empty()) return;
    dst_hl_detached = true;
    auto dst_outcome = shared_->hardlinks.unregister_path_with_promotion(dst_norm);
    if (dst_outcome.remaining_refs.size() >= 2) {
      (void)refresh_hardlink_group_metadata(dst_outcome.group_id,
                                            dst_outcome.remaining_refs);
    } else if (dst_outcome.remaining_refs.size() == 1) {
      (void)refresh_hardlink_group_metadata("", dst_outcome.remaining_refs);
    }
  };
  if (dst_found) {
    const std::string eff_dst_hl_gid = dst_hl_gid;
    if (dst_existing.id != src.id) {
      has_dst_existing = true;
      // mv_keep_target: preserve dst_existing's File ID, permissions, and
      // revision history by streaming src content into upload_replace(dst),
      // then deleting src (never overwrite a shared hardlink group in-place).
      if (eff_dst_hl_gid.empty() && shared_->config.mv_keep_target &&
          src.export_mime.empty() && dst_existing.export_mime.empty()) {
        std::string tmp_dir =
            shared_->journal ? shared_->journal->dir() : std::string("/tmp");
        std::string tmpl = tmp_dir + "/cd_mvkeep_XXXXXX";
        std::vector<char> tmpl_buf(tmpl.begin(), tmpl.end());
        tmpl_buf.push_back('\0');
        int tmp_fd = ::mkstemp(tmpl_buf.data());
        if (tmp_fd < 0) return -errno;
        ::unlink(tmpl_buf.data());
        DEFER(::close(tmp_fd));
        if (src.size > 0) {
          FdSink fsink(tmp_fd, 0, src.size);
          ssize_t dl = api_->download(src, 0, src.size, &fsink);
          if (dl < 0) return static_cast<int>(dl);
          if (static_cast<uint64_t>(dl) != src.size) return -EIO;
        }
        FdUploadSource usrc(tmp_fd, 0, src.size);
        DriveItem replaced;
        r = api_->upload_replace(dst_existing, &usrc, &replaced);
        if (r < 0) return r;
        int dr = api_->remove(src);
        if (dr < 0 && dr != -ENOENT) {
          LOG_WARN("mv_keep_target: failed to remove source ` after replace: `",
                   src_norm, dr);
        }
        if (shared_->read_cache) {
          shared_->read_cache->invalidate_item(src.effective_id());
          shared_->read_cache->invalidate_item(dst_existing.effective_id());
        }
        if (shared_->tiered_cache) {
          shared_->tiered_cache->invalidate_file(shared_->tiered_cache_scope,
                                                 src_norm);
          shared_->tiered_cache->invalidate_file(shared_->tiered_cache_scope,
                                                 dst_norm);
        }
        if (shared_->journal) {
          shared_->journal->discard_pending_for_path(src_norm);
          shared_->journal->discard_pending_for_path(dst_norm);
        }
        {
          std::string_view src_p_sv, src_n_sv;
          split_path(src_norm, &src_p_sv, &src_n_sv);
          const bool preserve_src_parent =
              !(provider_allows_duplicate_names(api_->provider()) &&
                looks_disambiguated(src_n_sv));
          shared_->id_cache->erase(src_norm, preserve_src_parent);
        }
        shared_->id_cache->put(dst_norm, replaced);
        if (rename_wb_began && shared_->meta_writeback) {
          shared_->meta_writeback->end_rename(src_norm, dst_norm,
                                              /*is_dir=*/false,
                                              /*succeeded=*/true);
          rename_wb_committed = true;
        }
        return 0;
      }
      // P28 live-matrix fix: If overwriting an S3 hardlink anchor via rename,
      // promote a surviving peer to anchor BEFORE removing/replacing dst_norm
      // so surviving aliases never lose data or read the replacing src object!
      if (shared_->config.s3_hardlink_anchor_alias && !eff_dst_hl_gid.empty() &&
          shared_->hardlinks.anchor_for_group(eff_dst_hl_gid) == dst_norm) {
        auto peers = shared_->hardlinks.peer_paths(dst_norm);
        std::string candidate;
        for (const auto &p : peers) {
          if (p != dst_norm) {
            candidate = p;
            break;
          }
        }
        if (!candidate.empty()) {
          std::string_view cp_sv, cn_sv;
          split_path(candidate, &cp_sv, &cn_sv);
          DriveItem cp_item;
          int cpr = resolve_path(std::string(cp_sv), &cp_item);
          if (cpr < 0) return cpr;
          if (!cp_item.is_dir) return -ENOTDIR;
          DriveItem promoted;
          int pr = api_->copy(dst_existing, cp_item.effective_id(), cn_sv,
                              &promoted);
          if (pr < 0) return pr;
          promoted.hardlink_role = "anchor";
          promoted.hardlink_anchor.clear();
          promoted.size = dst_existing.size;
          if (shared_->read_cache) {
            shared_->read_cache->invalidate_item(candidate);
            shared_->read_cache->invalidate_item(promoted.effective_id());
          }
          shared_->id_cache->put(candidate, promoted);
        }
      }
      // P57 (N-P0-07): On S3, CopyObject/move atomically overwrites dst_norm;
      // NEVER pre-delete dst_existing before move (a failed move would lose
      // dst_existing permanently!).
      if (!defer_dst_delete && !is_s3_overwrite_in_place) {
        int dr = api_->remove(dst_existing);
        if (dr < 0 && dr != -ENOENT) return dr;
        if (shared_->read_cache) {
          shared_->read_cache->invalidate_item(dst_existing.effective_id());
        }
        if (shared_->tiered_cache) {
          shared_->tiered_cache->invalidate_file(shared_->tiered_cache_scope,
                                                 src_norm);
          shared_->tiered_cache->invalidate_file(shared_->tiered_cache_scope,
                                                 dst_norm);
        }
        shared_->id_cache->erase(dst_norm);
        detach_overwritten_dst_hardlink();
      }
    }
  }

  uint64_t wal_tx = 0;
  if (shared_->op_log) {
    wal_tx = shared_->op_log->begin_op(CrashSafeOpLog::OpKind::kRename,
                                       src_norm, dst_norm);
  }
  DriveItem moved;
  // P37-3: When renaming an S3 hardlink ANCHOR with surviving aliases, copy to
  // `dst_norm` and update all aliases' anchor pointers BEFORE removing `src`!
  // Otherwise `api_->move()` deletes the old anchor first, creating an -ENOENT
  // / crash-induced broken-link window for every surviving alias.
  bool anchor_safe_moved = false;
  if (shared_->config.s3_hardlink_anchor_alias && !src_hl_gid.empty() &&
      shared_->hardlinks.anchor_for_group(src_hl_gid) == src_norm &&
      shared_->hardlinks.link_count(src_norm) >= 2) {
    RequestStageTraceGuard rn_st(RequestStage38::kDirRenameMoveChild);
    r = api_->copy(src, dst_parent.effective_id(), dst_name, &moved);
    if (r < 0) return r;
    anchor_safe_moved = true;
  } else {
    RequestStageTraceGuard rn_st(RequestStage38::kDirRenameMoveChild);
    r = api_->move(src, dst_parent.effective_id(), dst_name, &moved);
    if (r < 0) return r;
  }
  if (defer_dst_delete && has_dst_existing) {
    // On duplicate-name drives (Google Drive), delete replaced destination
    // AFTER move succeeds so a failed move never loses dst_existing.
    int dr = api_->remove(dst_existing);
    if (dr < 0 && dr != -ENOENT) {
      LOG_WARN("failed to remove replaced destination ` after move: `",
               dst_norm, dr);
    }
    if (shared_->read_cache) {
      shared_->read_cache->invalidate_item(dst_existing.effective_id());
    }
    detach_overwritten_dst_hardlink();
  }
  if (is_s3_overwrite_in_place && has_dst_existing) {
    if (shared_->read_cache) {
      shared_->read_cache->invalidate_item(dst_existing.effective_id());
    }
    detach_overwritten_dst_hardlink();
  }
  if (shared_->journal) {
    shared_->journal->discard_pending_for_path(src_norm);
    shared_->journal->discard_pending_for_path(dst_norm);
  }
  shared_->hardlinks.upload_meta_mutex().observe_release(src_norm);
  if (shared_->meta_writeback) {
    shared_->meta_writeback->end_rename(src_norm, dst_norm, /*is_dir=*/false,
                                        /*succeeded=*/true);
    rename_wb_committed = true;
  }
  shared_->id_cache->put(dst_norm, moved);
  if (!moved.version.empty()) {
    std::lock_guard<std::mutex> rlk(shared_->rename_etag_mu);
    if (shared_->rename_etags.size() >= 1024) shared_->rename_etags.clear();
    shared_->rename_etags[dst_norm] = moved.version;
  }
  // P9-5 / P37-3 / P57 (N-P0-07): Update hardlink group refs and refresh remote
  // metadata BEFORE removing old anchor; refuse to delete old anchor if peer
  // metadata update failed so surviving aliases never get permanent -ESTALE!
  bool peers_refreshed_ok = true;
  {
    std::string hl_gid;
    std::vector<std::string> hl_refs;
    if (shared_->hardlinks.rename_path(src_norm, dst_norm, &hl_gid, &hl_refs)) {
      peers_refreshed_ok = refresh_hardlink_group_metadata(hl_gid, hl_refs);
    }
  }
  if (anchor_safe_moved) {
    if (!peers_refreshed_ok) {
      // P64 (G63-P0-15): Roll back HardlinkRegistry rename on failed peer
      // metadata refresh so in-memory anchor state matches retained remote src!
      (void)shared_->hardlinks.rename_path(dst_norm, src_norm);
      LOG_ERROR("anchor rename: peer metadata refresh failed for ` -> `; "
                "retaining old anchor to prevent alias -ESTALE",
                src_norm, dst_norm);
      return -EIO;
    }
    int sr_rm = api_->remove(src);
    if (sr_rm < 0 && sr_rm != -ENOENT) {
      LOG_WARN("anchor rename: failed to remove old anchor ` after peer update: `",
               src_norm, sr_rm);
    }
  }
  {
    std::string_view src_p_sv, src_n_sv;
    split_path(src_norm, &src_p_sv, &src_n_sv);
    const bool preserve_src_parent =
        !(provider_allows_duplicate_names(api_->provider()) &&
          looks_disambiguated(src_n_sv));
    shared_->id_cache->erase(src_norm, preserve_src_parent);
  }
  if (wal_tx > 0 && shared_->op_log) {
    if (shared_->op_log->commit_op(wal_tx)) {
      shared_->oplog_committed_total.fetch_add(1, std::memory_order_relaxed);
    }
  }
  return 0;
}

int CloudDriveStore::rename_dir(std::string_view src_path,
                                std::string_view dst_path,
                                bool /*dst_exists*/) {
  DECLARE_METRIC_LATENCY(cd_rename, Metric::kOssMetrics);
  if (shared_->config.trashed_only || is_offline() || is_policy_readonly()) return -EROFS;
  std::string src_norm = canonicalize_path(src_path);
  std::string dst_norm = canonicalize_path(dst_path);
  if (src_norm == dst_norm) return 0;
  if (src_norm == "/" || dst_norm == "/") return -EBUSY;
  // P41-2: Reject renaming a directory into its own subtree.
  if (dst_norm.size() > src_norm.size() &&
      dst_norm.compare(0, src_norm.size(), src_norm) == 0 &&
      dst_norm[src_norm.size()] == '/') {
    return -EINVAL;
  }
  bool dir_wb_began = false;
  bool dir_wb_committed = false;
  if (shared_->meta_writeback) {
    // P49 (P0-A10) + P57 (N-P0-05): Strictly bounded dual-path begin_rename
    // with automatic uncertain seal on any error exit path!
    int dr = shared_->meta_writeback->begin_rename(src_norm, dst_norm,
                                                   /*is_dir=*/true);
    if (dr < 0 && dr != -ENOENT) return dr;
    dir_wb_began = true;
  }
  DEFER({
    if (dir_wb_began && !dir_wb_committed && shared_->meta_writeback) {
      shared_->meta_writeback->end_rename(src_norm, dst_norm, /*is_dir=*/true,
                                          /*succeeded=*/false,
                                          /*uncertain=*/true);
    }
  });
  shared_->create_baseline.invalidate_prefix(src_norm);
  shared_->create_baseline.invalidate_prefix(dst_norm);
  shared_->single_link_evidence.invalidate(src_norm);
  shared_->single_link_evidence.invalidate(dst_norm);
  if (shared_->config.expose_lost_and_found &&
      (src_norm == "/lost+found" || dst_norm == "/lost+found")) {
    return -EROFS;
  }
  if (shared_->is_ignored_path(dst_norm)) return -EACCES;
  int plr = check_onedrive_path_limit(
      shared_->config, dst_norm,
      shared_->provider_shared
          ? shared_->provider_shared->od_root_prefix_utf16.load(
                std::memory_order_relaxed)
          : 0);
  if (plr < 0) return plr;

  if (shared_->journal) {
    // Drain ALL queued, delayed (debounce/backoff), and in-flight uploads
    // under src_norm before moving the directory so descendants stay consistent.
    if (shared_->journal->has_active_under_prefix(src_norm)) {
      drain_prefix(src_norm);
    }
  }

  DriveItem src;
  int r = resolve_path(src_norm, &src);
  if (r < 0) return r;
  if (!src.is_dir) return -ENOTDIR;

  std::string_view dst_parent_sv, dst_name;
  split_path(dst_norm, &dst_parent_sv, &dst_name);
  if (!is_valid_posix_name(dst_name)) return -EINVAL;
  std::string dst_parent_path(dst_parent_sv);

  DriveItem dst_parent;
  r = resolve_path(dst_parent_path, &dst_parent);
  if (r < 0) return r;
  if (!dst_parent.is_dir) return -ENOTDIR;
  if (!dst_parent.remote_drive_id.empty() || !dst_parent.resource_key.empty()) {
    api_->register_item_context(dst_parent);
  }

  bool replaced_dst_dir = false;
  DriveItem dst_existing;
  r = resolve_path(dst_norm, &dst_existing);
  if (r == 0) {
    if (!dst_existing.is_dir) return -ENOTDIR;
    if (dst_existing.id != src.id) {
      bool empty = false;
      r = is_dir_empty(dst_norm, empty);
      if (r < 0) return r;
      if (!empty) return -ENOTEMPTY;
      // P64 (G63-P0-16): On S3, do NOT pre-delete empty dst_existing before
      // api_->move() (a failed move would permanently lose dst_existing!).
      if (api_->provider() != Provider::kS3) {
        int dr = api_->remove(dst_existing);
        if (dr < 0 && dr != -ENOENT) return dr;
        shared_->id_cache->erase_subtree(dst_norm);
        replaced_dst_dir = true;
      }
    }
  } else if (r != -ENOENT) {
    return r;
  }

  DriveItem moved;
  {
    RequestStageTraceGuard rn_st(RequestStage38::kDirRenameMoveChild);
    r = api_->move(src, dst_parent.effective_id(), dst_name, &moved);
  }
  if (r < 0) return r;
  if (api_->provider() == Provider::kBaidu ||
      api_->provider() == Provider::kS3) {
    // Path/key-addressed providers change descendant IDs on folder rename.
    shared_->id_cache->erase_subtree(src_norm);
    shared_->id_cache->erase_subtree(dst_norm);
  } else {
    shared_->id_cache->move_subtree(src_norm, dst_norm);
  }
  shared_->id_cache->put(dst_norm, moved);
  if (shared_->meta_writeback) {
    shared_->meta_writeback->end_rename(src_norm, dst_norm, /*is_dir=*/true,
                                        /*succeeded=*/true);
    dir_wb_committed = true;
  }
  // P37-3: Update hardlink registry mappings and remote peer metadata for any
  // hardlink descendants relocated under `src_norm -> dst_norm`.
  {
    auto moved_hl = shared_->hardlinks.rename_prefix(src_norm, dst_norm);
    for (const auto &kv : moved_hl) {
      refresh_hardlink_group_metadata(kv.first, kv.second);
    }
  }
  shared_->dir_nlink_tracker.rename_prefix(src_norm, dst_norm);
  {
    std::string_view sp_sv, sn_sv;
    split_path(src_norm, &sp_sv, &sn_sv);
    std::string src_parent_path(sp_sv);
    if (src_parent_path != dst_parent_path) {
      shared_->dir_nlink_tracker.adjust_subdir_delta(src_parent_path, -1);
      if (!replaced_dst_dir) {
        shared_->dir_nlink_tracker.adjust_subdir_delta(dst_parent_path, +1);
      }
    } else if (replaced_dst_dir) {
      shared_->dir_nlink_tracker.adjust_subdir_delta(dst_parent_path, -1);
    }
    (void)shared_->parent_dir_coalescer.record_dirty_parent(src_parent_path);
    if (dst_parent_path != src_parent_path) {
      (void)shared_->parent_dir_coalescer.record_dirty_parent(dst_parent_path);
    }
  }
  return 0;
}

int CloudDriveStore::delete_object(std::string_view path) {
  DECLARE_METRIC_LATENCY(cd_delete, Metric::kOssMetrics);
  if (shared_->config.trashed_only || is_offline() || is_policy_readonly()) return -EROFS;
  bool trailing_slash = false;
  std::string norm = canonicalize_path(path, &trailing_slash);
  if (norm == "/") return -EBUSY;
  if (shared_->config.expose_lost_and_found && norm == "/lost+found") {
    return -EROFS;
  }

  if (shared_->journal) {
    bool removed_unsynced_new = false;
    bool was_in_flight = false;
    shared_->journal->discard_pending_for_path(norm, &removed_unsynced_new,
                                               &was_in_flight);
    if (was_in_flight) {
      shared_->journal->cancel_in_flight_for_path(norm);
      for (int waited_ms = 0;
           waited_ms < 60000 && shared_->journal->has_in_flight_for_path(norm);
           waited_ms += 20) {
        sleep_us(20 * 1000);
      }
      shared_->journal->discard_pending_for_path(norm);
    } else if (removed_unsynced_new) {
      DriveItem cached;
      if (!shared_->id_cache->get(norm, &cached) || cached.id.empty()) {
        std::string_view p_sv, n_sv;
        split_path(norm, &p_sv, &n_sv);
        const bool preserve_parent =
            !(provider_allows_duplicate_names(api_->provider()) &&
              looks_disambiguated(n_sv));
        shared_->id_cache->erase_subtree(norm, preserve_parent);
        shared_->id_cache->put_negative(norm);
        return 0;
      }
    }
  }

  DriveItem item;
  if (shared_->meta_writeback) {
    shared_->meta_writeback->retire_path(norm);
  }
  shared_->create_baseline.invalidate(norm);
  int r = 0;
  // P16-B1 (Zero-HEAD SingleLinkEvidence): on S3/RustFS, if this file has
  // authoritative single-link evidence, no hardlink group, and no sticky
  // cross-mount relation conflict, delete directly without pre-delete HEAD.
  if (shared_->config.provider == Provider::kS3 && !trailing_slash &&
      !shared_->hardlinks.remote_validation_required() &&
      shared_->hardlinks.link_count(norm) <= 1 &&
      shared_->single_link_evidence.is_known_single_link(norm)) {
    item.id = norm;
    item.is_dir = false;
  } else {
    r = resolve_path(norm, &item);
    if (r == -ENOENT) return 0;
    if (r < 0) return r;
    if (trailing_slash && !item.is_dir) return -ENOTDIR;
    // P37-3: Hydrate cold S3 non-directory objects so hardlink group/anchor
    // headers are restored before unlinking a cold anchor!
    if (api_->provider() == Provider::kS3 && !item.is_dir &&
        !item.user_xattrs_loaded &&
        shared_->config.s3_hardlink_anchor_alias) {
      DriveItem fresh;
      if (api_->get_item(item.id, &fresh) == 0 && !fresh.is_dir) {
        item = std::move(fresh);
        shared_->id_cache->put(norm, item);
        maybe_restore_hardlink_meta(norm, item);
      }
    }
  }
  shared_->single_link_evidence.invalidate(norm);

  // P16-C1 / P37-3: Anchor/Alias promotion BEFORE deleting an unlinked anchor.
  // MUST fail closed if promotion copy fails — NEVER delete the sole backing
  // data object when a surviving alias failed to receive its copy!
  std::string pre_hl_gid = shared_->hardlinks.group_id_for(norm);
  auto hl_guard = pre_hl_gid.empty()
                      ? GroupLockManager::ScopedGroupLocks{}
                      : shared_->hardlinks.group_locks().acquire({pre_hl_gid});
  bool anchor_promoted_and_refreshed = false;
  if (shared_->config.s3_hardlink_anchor_alias && !pre_hl_gid.empty() &&
      shared_->hardlinks.anchor_for_group(pre_hl_gid) == norm) {
    auto peers = shared_->hardlinks.peer_paths(norm);
    std::string candidate;
    std::vector<std::string> surviving_peers;
    for (const auto &p : peers) {
      if (p != norm) {
        if (candidate.empty()) candidate = p;
        surviving_peers.push_back(p);
      }
    }
    if (!candidate.empty()) {
      std::string_view cp_sv, cn_sv;
      split_path(candidate, &cp_sv, &cn_sv);
      DriveItem cp_item;
      int cpr = resolve_path(std::string(cp_sv), &cp_item);
      if (cpr < 0) return cpr;
      if (!cp_item.is_dir) return -ENOTDIR;
      DriveItem promoted;
      int pr = api_->copy(item, cp_item.effective_id(), cn_sv, &promoted);
      if (pr < 0) {
        LOG_ERROR("hardlink anchor promotion copy failed (` -> `): ` (failing closed)",
                  norm, candidate, pr);
        return pr;
      }
      promoted.hardlink_role = "anchor";
      promoted.hardlink_anchor.clear();
      promoted.size = item.size;
      if (shared_->read_cache) {
        shared_->read_cache->invalidate_item(candidate);
        shared_->read_cache->invalidate_item(promoted.effective_id());
      }
      shared_->id_cache->put(candidate, promoted);
      // P57 (N-P0-07): Promote registry & refresh surviving peers BEFORE
      // deleting the old anchor! If peer metadata update fails, fail closed
      // without deleting the old anchor so surviving aliases never -ESTALE.
      auto pre_outcome = shared_->hardlinks.unregister_path_with_promotion(norm);
      bool ok_refresh = true;
      if (pre_outcome.remaining_refs.size() >= 2) {
        ok_refresh = refresh_hardlink_group_metadata(
            pre_outcome.group_id, pre_outcome.remaining_refs);
      } else if (pre_outcome.remaining_refs.size() == 1) {
        ok_refresh =
            refresh_hardlink_group_metadata("", pre_outcome.remaining_refs);
      }
      if (!ok_refresh) {
        // P64 (G63-P0-15): Roll back in-memory HardlinkRegistry promotion so
        // retained old anchor remains registered accurately on failure!
        if (!pre_outcome.remaining_refs.empty()) {
          std::string rb_gid;
          std::vector<std::string> rb_refs;
          (void)shared_->hardlinks.register_link(
              pre_outcome.remaining_refs.front(), norm, &rb_gid, &rb_refs);
        }
        LOG_ERROR("hardlink anchor unlink: surviving peer metadata refresh "
                  "failed for `; retaining old anchor to prevent -ESTALE",
                  norm);
        return -EIO;
      }
      anchor_promoted_and_refreshed = true;
    }
  }

  uint64_t wal_tx = 0;
  if (shared_->op_log) {
    wal_tx = shared_->op_log->begin_op(CrashSafeOpLog::OpKind::kUnlink, norm);
  }
  shared_->hardlinks.upload_meta_mutex().observe_release(norm);
  // P75 (G71-P1-04): Prefer atomic HNS directory delete when removing a
  // directory on an HNS bucket, falling back to api_->remove() only on
  // -EOPNOTSUPP/-ENOTSUP.
  if (item.is_dir && api_->is_hns_bucket()) {
    r = api_->delete_directory_native(item.effective_id(), /*recursive=*/false);
    if (r == -EOPNOTSUPP || r == -ENOTSUP) {
      r = api_->remove(item);
    }
  } else {
    r = api_->remove(item);
  }
  if (r == -ENOENT) r = 0;
  if (r == 0) {
    {
      std::string_view p_sv, n_sv;
      split_path(norm, &p_sv, &n_sv);
      if (item.is_dir) {
        shared_->dir_nlink_tracker.adjust_subdir_delta(std::string(p_sv), -1);
      }
      (void)shared_->parent_dir_coalescer.record_dirty_parent(std::string(p_sv));
    }
    if (shared_->journal) shared_->journal->discard_pending_for_path(norm);
    if (shared_->read_cache) {
      shared_->read_cache->invalidate_item(item.effective_id());
    }
    if (shared_->tiered_cache) {
      shared_->tiered_cache->invalidate_file(shared_->tiered_cache_scope, norm);
    }
    {
      std::string_view p_sv, n_sv;
      split_path(norm, &p_sv, &n_sv);
      const bool preserve_parent =
          !(provider_allows_duplicate_names(api_->provider()) &&
            looks_disambiguated(n_sv));
      shared_->id_cache->erase_subtree(norm, preserve_parent);
    }
    shared_->id_cache->put_negative(norm);
    if (shared_->persist_table && shared_->persist_table->is_open()) {
      shared_->persist_table->remove_by_path(norm);
    }
    // P9-5 / P16-C1 / P57 (N-P0-07): Unlink hardlink alias cleanly refreshes
    // surviving peers' refs (anchor unlink already promoted & refreshed above).
    if (!anchor_promoted_and_refreshed) {
      auto outcome = shared_->hardlinks.unregister_path_with_promotion(norm);
      if (outcome.remaining_refs.size() >= 2) {
        (void)refresh_hardlink_group_metadata(outcome.group_id,
                                              outcome.remaining_refs);
      } else if (outcome.remaining_refs.size() == 1) {
        (void)refresh_hardlink_group_metadata("", outcome.remaining_refs);
      }
    }
    if (wal_tx > 0 && shared_->op_log) {
      if (shared_->op_log->commit_op(wal_tx)) {
        shared_->oplog_committed_total.fetch_add(1, std::memory_order_relaxed);
      }
    }
  }
  return r;
}

int CloudDriveStore::delete_objects_under_dir(
    std::string_view path, const std::vector<std::string_view> &objects) {
  DECLARE_METRIC_LATENCY(cd_delete, Metric::kOssMetrics);
  if (shared_->config.trashed_only || is_offline() || is_policy_readonly()) return -EROFS;
  if (objects.empty()) return 0;
  std::string dir_norm = canonicalize_path(path);
  std::vector<std::string> target_paths;
  std::vector<DriveItem> items;
  target_paths.reserve(objects.size());
  items.reserve(objects.size());

  for (std::string_view obj : objects) {
    if (obj.empty()) continue;
    std::string child_norm = normalize_path(join_path(dir_norm, obj));
    if (child_norm == "/") return -EBUSY;

    // P64 (G63-P0-15): Route hardlink members and writeback-dirty paths
    // individually through delete_object() so anchor promotion, peer refresh,
    // and metadata writeback cancellation are NEVER bypassed by remove_batch()!
    const bool is_hl = !shared_->hardlinks.group_id_for(child_norm).empty();
    FullMetaDelta wb_probe;
    const bool has_wb = shared_->meta_writeback &&
                        shared_->meta_writeback->peek_pending(child_norm,
                                                              &wb_probe);
    if (is_hl || has_wb) {
      int sr = delete_object(child_norm);
      if (sr < 0 && sr != -ENOENT) return sr;
      continue;
    }

    if (shared_->journal) {
      bool removed_unsynced_new = false;
      bool was_in_flight = false;
      shared_->journal->discard_pending_for_path(
          child_norm, &removed_unsynced_new, &was_in_flight);
      if (was_in_flight) {
        for (int waited_ms = 0;
             waited_ms < 60000 &&
             shared_->journal->has_in_flight_for_path(child_norm);
             waited_ms += 20) {
          sleep_us(20 * 1000);
        }
        shared_->journal->discard_pending_for_path(child_norm);
      } else if (removed_unsynced_new) {
        DriveItem cached;
        if (!shared_->id_cache->get(child_norm, &cached) || cached.id.empty()) {
          shared_->create_baseline.invalidate(child_norm);
          shared_->id_cache->erase_subtree(child_norm);
          shared_->id_cache->put_negative(child_norm);
          continue;
        }
      }
    }

    DriveItem item;
    int r = resolve_path(child_norm, &item);
    if (r == -ENOENT) continue;
    if (r < 0) return r;
    target_paths.push_back(std::move(child_norm));
    items.push_back(std::move(item));
  }

  if (items.empty()) return 0;
  int r = api_->remove_batch(items);
  if (r == 0) {
    if (shared_->read_cache) {
      for (const auto &it : items) {
        shared_->read_cache->invalidate_item(it.effective_id());
      }
    }
    for (const auto &p : target_paths) {
      if (shared_->journal) shared_->journal->discard_pending_for_path(p);
      if (shared_->tiered_cache) {
        shared_->tiered_cache->invalidate_file(shared_->tiered_cache_scope, p);
      }
      shared_->create_baseline.invalidate_prefix(p);
      shared_->id_cache->erase_subtree(p);
      shared_->id_cache->put_negative(p);
    }
  }
  return r;
}

static std::string compute_relative_posix_path(const std::string &from_dir,
                                               const std::string &to_path) {
  auto split_parts = [](const std::string &p) {
    std::vector<std::string_view> out;
    size_t i = 1;
    while (i < p.size()) {
      size_t s = p.find('/', i);
      if (s == std::string::npos) s = p.size();
      if (s > i) out.push_back(std::string_view(p).substr(i, s - i));
      i = s + 1;
    }
    return out;
  };
  auto a = split_parts(from_dir);
  auto b = split_parts(to_path);
  size_t common = 0;
  while (common < a.size() && common < b.size() && a[common] == b[common]) {
    common++;
  }
  std::string rel;
  for (size_t i = common; i < a.size(); i++) {
    if (!rel.empty()) rel += '/';
    rel += "..";
  }
  for (size_t i = common; i < b.size(); i++) {
    if (!rel.empty()) rel += '/';
    rel.append(b[i]);
  }
  return rel.empty() ? "." : rel;
}

int CloudDriveStore::get_symlink(std::string_view path, std::string &target) {
  std::string norm = canonicalize_path(path);
  // P17 (P0-3): Seqlock-fence symlink reads against concurrent symlink
  // replacement so readers never observe split target/cache state.
  auto &fence = shared_->hardlinks.symlink_split_epochs();
  for (int attempt = 0; attempt < 3; ++attempt) {
    uint64_t ep = fence.read_begin(norm);
    DriveItem item;
    int r = resolve_path(norm, &item, /*bypass_cache=*/attempt > 0);
    if (r < 0) return r;
    if (api_->provider() == Provider::kS3 || item.is_symlink) {
      if (api_->provider() == Provider::kS3 && !item.is_symlink &&
          !item.user_xattrs_loaded && !item.is_dir) {
        DriveItem fresh;
        if (api_->get_item(item.id, &fresh) == 0) {
          item = std::move(fresh);
          shared_->id_cache->put(norm, item);
        }
      }
      if (!item.is_symlink) return -EINVAL;
      std::string cand = item.symlink_target;
      if (cand.empty() && api_->provider() == Provider::kS3) {
        std::string nat_tgt;
        if (api_->get_symlink_target_native(item.id, &nat_tgt) == 0 &&
            !nat_tgt.empty()) {
          cand = std::move(nat_tgt);
        }
      }
      if (cand.empty() && item.size > 0 && item.size <= 4096) {
        std::string body_buf;
        if (!try_allocate_char_buffer(static_cast<size_t>(item.size),
                                      &body_buf)) {
          return -ENOMEM;
        }
        DirectBufferSink sink(body_buf.data(), body_buf.size());
        ssize_t dr = api_->download(item, 0, item.size, &sink);
        if (dr > 0) {
          body_buf.resize(static_cast<size_t>(dr));
          cand = std::move(body_buf);
          if (fence.read_validate(norm, ep)) {
            item.symlink_target = cand;
            shared_->id_cache->put(norm, item, /*bump_dir_gen=*/false);
          }
        }
      }
      if (cand.empty()) return -EINVAL;
      if (fence.read_validate(norm, ep) || attempt == 2) {
        target = std::move(cand);
        return 0;
      }
      continue;
    }
    if (item.shortcut_target_id.empty()) return -EINVAL;

    std::string resolved_path;
    std::string cand;
    if (shared_->id_cache->find_path_by_id(item.shortcut_target_id,
                                           &resolved_path)) {
      std::string_view parent_sv, name_sv;
      split_path(norm, &parent_sv, &name_sv);
      cand = compute_relative_posix_path(std::string(parent_sv), resolved_path);
    } else {
      cand = "gdrive-id://" + item.shortcut_target_id;
    }
    if (fence.read_validate(norm, ep) || attempt == 2) {
      target = std::move(cand);
      return 0;
    }
  }
  return -EAGAIN;
}

ssize_t CloudDriveStore::put_symlink(std::string_view path,
                                     std::string_view target) {
  if (shared_->config.trashed_only || is_offline() || is_policy_readonly()) return -EROFS;
  std::string norm = canonicalize_path(path);
  if (norm == "/") return -EISDIR;
  if (shared_->is_ignored_path(norm)) return -EACCES;
  if (target.empty()) return -EINVAL;

  auto &fence = shared_->hardlinks.symlink_split_epochs();
  (void)fence.begin_write(norm);
  DEFER({ fence.end_write(norm); });

  std::string_view parent_sv, name;
  split_path(norm, &parent_sv, &name);
  if (!is_valid_posix_name(name)) return -EINVAL;
  std::string parent_path(parent_sv);

  DriveItem parent;
  int pr = resolve_path(parent_path, &parent);
  if (pr < 0) return pr;
  if (!parent.is_dir) return -ENOTDIR;

  if (api_->provider() == Provider::kS3) {
    DriveItem created;
    int cr = api_->create_symlink(parent.effective_id(), name, target, &created);
    if (cr < 0) return cr;
    shared_->create_baseline.invalidate(norm);
    shared_->id_cache->put(norm, created);
    (void)shared_->parent_dir_coalescer.record_dirty_parent(parent_path);
    return static_cast<ssize_t>(target.size());
  }

  auto create_posix_symlink = [&]() -> ssize_t {
    if (!parent.remote_drive_id.empty() || !parent.resource_key.empty()) {
      api_->register_item_context(parent);
    }
    DriveItem created;
    int cr = api_->create_symlink(parent.effective_id(), name, target, &created);
    if (cr == -ENOENT) {
      shared_->id_cache->erase_subtree(parent_path);
      int rr = resolve_path(parent_path, &parent, true);
      if (rr < 0) return rr;
      if (!parent.is_dir) return -ENOTDIR;
      if (!parent.remote_drive_id.empty() || !parent.resource_key.empty()) {
        api_->register_item_context(parent);
      }
      cr = api_->create_symlink(parent.effective_id(), name, target, &created);
    }
    if (cr < 0) return cr;
    shared_->create_baseline.invalidate(norm);
    shared_->id_cache->put(norm, created);
    (void)shared_->parent_dir_coalescer.record_dirty_parent(parent_path);
    return static_cast<ssize_t>(target.size());
  };

  std::string target_id;
  DriveItem resolved_target;
  bool have_resolved_target = false;
  static constexpr std::string_view kGdriveIdScheme = "gdrive-id://";
  const bool explicit_gdrive_id =
      target.size() > kGdriveIdScheme.size() &&
      target.compare(0, kGdriveIdScheme.size(), kGdriveIdScheme) == 0;
  if (explicit_gdrive_id) {
    target_id = std::string(target.substr(kGdriveIdScheme.size()));
  } else if (api_->provider() == Provider::kGoogleDrive) {
    const std::string &mode = shared_->config.gdrive_symlink_mode;
    if (mode == "posix") {
      return create_posix_symlink();
    }
    if (mode != "shortcut") {
      // "auto" mode: preserve native Drive shortcuts when expose_shortcuts is
      // enabled and a relative in-mount target currently exists; otherwise
      // store a full POSIX symlink object (dangling, absolute/external,
      // mount-escaping, or expose_shortcuts=false).
      if (!shared_->config.expose_shortcuts || target.front() == '/' ||
          relative_target_escapes_mount_root(parent_path, target)) {
        return create_posix_symlink();
      }
      std::string target_norm = resolve_relative_mount_path(parent_path, target);
      int tr = resolve_path(target_norm, &resolved_target);
      if (tr == -ENOENT) {
        return create_posix_symlink();
      }
      if (tr < 0) return tr;
      target_id = resolved_target.effective_id();
      have_resolved_target = true;
    } else {
      std::string target_norm = resolve_relative_mount_path(parent_path, target);
      int tr = resolve_path(target_norm, &resolved_target);
      if (tr < 0) return tr;
      target_id = resolved_target.effective_id();
      have_resolved_target = true;
    }
  } else {
    std::string target_norm = resolve_relative_mount_path(parent_path, target);
    int tr = resolve_path(target_norm, &resolved_target);
    if (tr < 0) return tr;
    target_id = resolved_target.effective_id();
    have_resolved_target = true;
  }
  if (target_id.empty()) return -EINVAL;

  DriveItem created;
  int cr =
      api_->create_shortcut(parent.effective_id(), name, target_id, &created);
  if (cr < 0) return cr;
  if (!created.is_dir && created.size == 0) {
    if (have_resolved_target && resolved_target.size > 0) {
      created.size = resolved_target.size;
      created.mtime = resolved_target.mtime;
      created.version = resolved_target.version;
      created.content_hash = resolved_target.content_hash;
      created.export_mime = resolved_target.export_mime;
    } else {
      api_->resolve_item_size(&created);
    }
  }
  shared_->create_baseline.invalidate(norm);
  shared_->id_cache->put(norm, created);
  return static_cast<ssize_t>(target.size());
}

int CloudDriveStore::mknod_object(std::string_view path, mode_t mode,
                                  dev_t rdev, uid_t uid, gid_t gid) {
  if (shared_->config.trashed_only || is_offline() || is_policy_readonly()) return -EROFS;
  if (api_->provider() != Provider::kS3) return -ENOSYS;
  std::string norm = canonicalize_path(path);
  if (norm == "/") return -EISDIR;
  if (shared_->is_ignored_path(norm)) return -EACCES;

  std::string_view parent_sv, name;
  split_path(norm, &parent_sv, &name);
  if (!is_valid_posix_name(name)) return -EINVAL;
  std::string parent_path(parent_sv);

  DriveItem parent;
  int pr = resolve_path(parent_path, &parent);
  if (pr < 0) return pr;
  if (!parent.is_dir) return -ENOTDIR;

  DriveItem created;
  int cr = api_->create_special_file(parent.effective_id(), name, mode, rdev,
                                     uid, gid, &created);
  if (cr < 0) return cr;
  shared_->create_baseline.invalidate(norm);
  shared_->id_cache->put(norm, created);
  (void)shared_->parent_dir_coalescer.record_dirty_parent(parent_path);
  return 0;
}

// P67 (G63-P0-19): Native TOS/S3 AppendObject wired through CloudDriveStore.
ssize_t CloudDriveStore::append_object(std::string_view path,
                                       const struct iovec *iov, int iovcnt,
                                       off_t position, uint64_t *expected_crc64,
                                       std::string *etag) {
  if (shared_->config.trashed_only || is_offline() || is_policy_readonly()) return -EROFS;
  if (position < 0 || iovcnt < 0 || (iovcnt > 0 && !iov)) return -EINVAL;
  if (api_->provider() != Provider::kS3) return -ENOTSUP;
  std::string norm = canonicalize_path(path);
  if (norm == "/") return -EISDIR;
  if (shared_->is_ignored_path(norm)) return -EACCES;

  IovecUploadSource src(iov, iovcnt);
  uint64_t next_pos = static_cast<uint64_t>(position) + src.size();
  uint64_t srv_crc64 = 0;
  std::string new_etag;
  ssize_t r = -EOPNOTSUPP;
  bool did_part_update = false;
  // P72 (G71-P0-13): When TOS FNS part-update is enabled, attempt tail
  // ModifyObject (`POST ?modify=`) with If-Match first on non-empty EOF appends
  // (`position > 0`), falling back cleanly to AppendObject on kUnsupported /
  // kSsecBlocked / kPreconditionFail.
  if (shared_->config.s3_part_update_enabled && !api_->is_hns_bucket() &&
      position > 0 && src.size() > 0) {
    std::string if_match_etag;
    if (etag && !etag->empty()) {
      if_match_etag = *etag;
    } else {
      DriveItem cached_item;
      if (shared_->id_cache && shared_->id_cache->get(norm, &cached_item) &&
          !cached_item.version.empty() &&
          cached_item.version.compare(0, 6, "local:") != 0) {
        if_match_etag = cached_item.version;
      }
    }
    if (!if_match_etag.empty()) {
      std::string pfx = shared_->config.s3_prefix;
      while (!pfx.empty() && pfx.front() == '/') pfx.erase(pfx.begin());
      while (!pfx.empty() && pfx.back() == '/') pfx.pop_back();
      std::string rel =
          (!norm.empty() && norm.front() == '/') ? norm.substr(1) : norm;
      PartUpdateSpec spec;
      spec.key = pfx.empty() ? rel : (pfx + "/" + rel);
      spec.offset = static_cast<uint64_t>(position);
      spec.length = src.size();
      spec.if_match_etag = if_match_etag;
      spec.part_size = shared_->config.upload_chunk_size;
      if (expected_crc64 && *expected_crc64 != 0) {
        spec.crc64_ecma = *expected_crc64;
      }
      const void *buf_ptr = nullptr;
      std::string flat_buf;
      if (iovcnt == 1 && iov[0].iov_len == src.size()) {
        buf_ptr = iov[0].iov_base;
      } else {
        flat_buf.resize(src.size());
        size_t off = 0;
        for (int i = 0; i < iovcnt; ++i) {
          if (iov[i].iov_len > 0 && iov[i].iov_base) {
            std::memcpy(&flat_buf[off], iov[i].iov_base, iov[i].iov_len);
            off += iov[i].iov_len;
          }
        }
        buf_ptr = flat_buf.data();
      }
      PartUpdateResponse pu_resp;
      PartUpdateFailureClass pu_fail = PartUpdateFailureClass::kOk;
      int pu_r =
          api_->modify_object_tail(spec, buf_ptr, src.size(), &pu_resp, &pu_fail);
      if (pu_r == 0) {
        did_part_update = true;
        r = static_cast<ssize_t>(src.size());
        next_pos = pu_resp.has_object_size
                       ? pu_resp.object_size
                       : (static_cast<uint64_t>(position) + src.size());
        srv_crc64 = pu_resp.crc64_ecma;
        new_etag = pu_resp.etag;
      } else if (pu_fail != PartUpdateFailureClass::kUnsupported &&
                 pu_fail != PartUpdateFailureClass::kSsecBlocked &&
                 pu_fail != PartUpdateFailureClass::kPreconditionFail &&
                 pu_r != -EOPNOTSUPP && pu_r != -ENOTSUP) {
        return pu_r;
      }
    }
  }
  if (!did_part_update) {
    r = api_->append_object(norm, static_cast<uint64_t>(position), &src,
                            &next_pos, &srv_crc64, &new_etag);
  }
  if (r < 0) return r;
  if (expected_crc64 && srv_crc64 != 0) *expected_crc64 = srv_crc64;
  if (etag && !new_etag.empty()) *etag = new_etag;

  DriveItem updated;
  if (!shared_->id_cache->get(norm, &updated)) {
    std::string_view p_sv, n_sv;
    split_path(norm, &p_sv, &n_sv);
    updated.id = norm;
    updated.parent_id = std::string(p_sv);
    updated.name = std::string(n_sv);
    updated.is_dir = false;
  }
  updated.size = next_pos;
  if (!new_etag.empty()) {
    updated.version = new_etag;
    updated.etag = "\"" + new_etag + "\"";
  }
  clock_gettime(CLOCK_REALTIME, &updated.mtime);
  shared_->id_cache->put(norm, updated);
  if (shared_->read_cache) {
    shared_->read_cache->invalidate_item(updated.effective_id());
    shared_->read_cache->invalidate_item(norm);
  }
  if (shared_->tiered_cache) {
    shared_->tiered_cache->invalidate_file(shared_->tiered_cache_scope, norm);
  }
  return r;
}

}  // namespace clouddrive
}  // namespace OssFileSystem
