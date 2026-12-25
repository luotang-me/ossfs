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

#include "common/fuse_bdi.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <sstream>
#include <thread>
#include <vector>

#include "common/logger.h"

namespace OssFileSystem {

namespace {

std::string normalize_mountpoint_for_match(std::string mp) {
  while (mp.size() > 1 && mp.back() == '/') {
    mp.pop_back();
  }
  return mp;
}

std::string unescape_mountinfo_field(const std::string &in) {
  std::string out;
  out.reserve(in.size());
  for (size_t i = 0; i < in.size(); ++i) {
    if (in[i] == '\\' && i + 3 < in.size() && in[i + 1] >= '0' &&
        in[i + 1] <= '7' && in[i + 2] >= '0' && in[i + 2] <= '7' &&
        in[i + 3] >= '0' && in[i + 3] <= '7') {
      int val = ((in[i + 1] - '0') << 6) | ((in[i + 2] - '0') << 3) |
                (in[i + 3] - '0');
      // P55 (P3-07): Reject embedded NUL (`\000`) escapes in mountinfo paths.
      if (val == 0) return {};
      out.push_back(static_cast<char>(val));
      i += 3;
    } else {
      out.push_back(in[i]);
    }
  }
  return out;
}

bool write_sysfs_int_file(const std::string &path, int64_t val,
                          std::string *err_out) {
  int fd = ::open(path.c_str(), O_WRONLY | O_CLOEXEC);
  if (fd < 0) {
    if (err_out && err_out->empty()) {
      *err_out = "open(" + path + "): " + strerror(errno);
    }
    return false;
  }
  std::string payload = std::to_string(val) + "\n";
  ssize_t wn = ::write(fd, payload.data(), payload.size());
  int saved_errno = errno;
  ::close(fd);
  if (wn != static_cast<ssize_t>(payload.size())) {
    if (err_out && err_out->empty()) {
      *err_out = "write(" + path + "): " + strerror(saved_errno);
    }
    return false;
  }
  return true;
}

bool read_sysfs_int_file(const std::string &path, int64_t *val_out) {
  std::ifstream ifs(path);
  if (!ifs.is_open()) return false;
  int64_t v = 0;
  if (!(ifs >> v)) return false;
  if (val_out) *val_out = v;
  return true;
}

bool is_dir_path(const std::string &path) {
  struct stat st {};
  return ::stat(path.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
}

bool is_supported_bdi_fstype(const std::string &fstype) {
  return fstype == "fuse" || fstype.rfind("fuse.", 0) == 0 ||
         fstype == "virtiofs";
}

bool resolve_mount_dev_major_minor_impl(const std::string &mountpoint,
                                        unsigned int *major_out,
                                        unsigned int *minor_out,
                                        const std::string &mountinfo_path,
                                        bool allow_stat_fallback,
                                        std::string *fstype_out) {
  if (fstype_out) fstype_out->clear();
  if (mountpoint.empty() || !major_out || !minor_out) return false;
  const std::string target = normalize_mountpoint_for_match(mountpoint);

  // Match the LAST matching FUSE/virtiofs mountinfo entry (in case of
  // overmounts) so we inspect the active superblock without triggering any VFS
  // upcall. Require both a supported fstype ("fuse", "fuse.*", or "virtiofs")
  // and anonymous device major == 0 so a root daemon can never accidentally
  // tune a host block disk under /sys/class/bdi/<maj>:<min>/ (M1 + P46-11b).
  bool found = false;
  unsigned int best_maj = 0;
  unsigned int best_min = 0;
  std::string best_fstype;
  std::ifstream ifs(mountinfo_path);
  if (ifs.is_open()) {
    std::string line;
    while (std::getline(ifs, line)) {
      std::istringstream iss(line);
      std::string id, parent_id, dev_str, root, mnt;
      if (!(iss >> id >> parent_id >> dev_str >> root >> mnt)) continue;
      if (normalize_mountpoint_for_match(unescape_mountinfo_field(mnt)) !=
          target) {
        continue;
      }
      size_t sep = line.find(" - ");
      if (sep == std::string::npos) continue;
      std::istringstream tail(line.substr(sep + 3));
      std::string fstype;
      if (!(tail >> fstype)) continue;
      if (!is_supported_bdi_fstype(fstype)) continue;
      unsigned int maj = 0, min = 0;
      if (std::sscanf(dev_str.c_str(), "%u:%u", &maj, &min) == 2 && maj == 0) {
        best_maj = maj;
        best_min = min;
        best_fstype = std::move(fstype);
        found = true;
      }
    }
  }
  if (found) {
    *major_out = best_maj;
    *minor_out = best_min;
    if (fstype_out) *fstype_out = std::move(best_fstype);
    return true;
  }

  if (allow_stat_fallback) {
    struct stat st {};
    if (::stat(target.c_str(), &st) == 0 && major(st.st_dev) == 0) {
      *major_out = major(st.st_dev);
      *minor_out = minor(st.st_dev);
      return true;
    }
  }
  return false;
}

std::string resolve_bdi_sysfs_dir(const std::string &sysfs_bdi_root,
                                  unsigned int dev_major,
                                  unsigned int dev_minor,
                                  const std::string &fstype) {
  const std::string primary = sysfs_bdi_root + "/" + std::to_string(dev_major) +
                              ":" + std::to_string(dev_minor);
  if (is_dir_path(primary)) {
    return primary;
  }
  // Some Linux kernels register virtiofs BDIs under a virtiofs-prefixed name
  // instead of /sys/class/bdi/0:<minor>.
  if (fstype == "virtiofs" || fstype.empty()) {
    const std::string candidates[] = {
        sysfs_bdi_root + "/virtiofs-" + std::to_string(dev_minor),
        sysfs_bdi_root + "/virtiofs:" + std::to_string(dev_minor),
        sysfs_bdi_root + "/virtiofs-" + std::to_string(dev_major) + ":" +
            std::to_string(dev_minor),
    };
    for (const auto &cand : candidates) {
      if (is_dir_path(cand)) {
        return cand;
      }
    }
  }
  return primary;
}

struct BdiTimerEntry {
  std::mutex mu;
  std::condition_variable cv;
  bool cancel = false;
  std::thread th;
};
std::mutex g_bdi_map_mu;
std::map<std::string, std::shared_ptr<BdiTimerEntry>> g_bdi_timers;

}  // namespace

void resolve_fuse_bdi_defaults(FuseBdiTuningConfig *cfg,
                               uint32_t negotiated_max_readahead,
                               bool writeback_cache) {
  if (!cfg) return;
  if (cfg->read_ahead_kb < 0) {
    if (negotiated_max_readahead >= 1024U) {
      int64_t auto_kb = static_cast<int64_t>(negotiated_max_readahead / 1024U);
      // Cap default auto read_ahead_kb at 4096 KiB (4 MiB) so random reads do
      // not over-read excessively while sequential streams saturate modern NVMe
      // & high-bandwidth cloud links.
      cfg->read_ahead_kb = std::clamp<int64_t>(auto_kb, 128, 4096);
    } else {
      cfg->read_ahead_kb = 0;
    }
  }
  if (cfg->max_ratio < 0 && writeback_cache) {
    cfg->max_ratio = 25;
  }
}

bool resolve_mount_dev_major_minor(const std::string &mountpoint,
                                   unsigned int *major_out,
                                   unsigned int *minor_out,
                                   const std::string &mountinfo_path,
                                   bool allow_stat_fallback) {
  return resolve_mount_dev_major_minor_impl(
      mountpoint, major_out, minor_out, mountinfo_path, allow_stat_fallback,
      /*fstype_out=*/nullptr);
}

FuseBdiTuningResult apply_fuse_bdi_tuning(const std::string &mountpoint,
                                          const FuseBdiTuningConfig &cfg,
                                          const std::string &sysfs_bdi_root,
                                          bool has_override_dev,
                                          unsigned int override_major,
                                          unsigned int override_minor,
                                          const std::string &mountinfo_path) {
  FuseBdiTuningResult res;
  if (cfg.read_ahead_kb <= 0 && cfg.max_ratio < 0 && cfg.min_ratio < 0 &&
      cfg.strict_limit < 0) {
    return res;
  }

  std::string resolved_fstype;
  if (has_override_dev) {
    res.resolved_dev = true;
    res.dev_major = override_major;
    res.dev_minor = override_minor;
  } else {
    // P63 (G63-P0-08): NEVER allow ::stat() fallback on a live/hung FUSE
    // mountpoint (risks AA self-deadlock or tuning host tmpfs/overlayfs BDI!).
    res.resolved_dev = resolve_mount_dev_major_minor_impl(
        mountpoint, &res.dev_major, &res.dev_minor, mountinfo_path,
        /*allow_stat_fallback=*/false, &resolved_fstype);
  }
  if (!res.resolved_dev) {
    res.error = "failed to resolve device major:minor for mountpoint " +
                mountpoint;
    return res;
  }
  if (!has_override_dev && res.dev_major != 0) {
    res.resolved_dev = false;
    res.error = "refusing to tune non-FUSE bdi device major=" +
                std::to_string(res.dev_major);
    return res;
  }

  res.bdi_dir = resolve_bdi_sysfs_dir(sysfs_bdi_root, res.dev_major,
                                      res.dev_minor, resolved_fstype);

  if (cfg.read_ahead_kb > 0) {
    const std::string ra_path = res.bdi_dir + "/read_ahead_kb";
    if (write_sysfs_int_file(ra_path, cfg.read_ahead_kb, &res.error)) {
      res.read_ahead_written = true;
      int64_t actual = cfg.read_ahead_kb;
      (void)read_sysfs_int_file(ra_path, &actual);
      res.read_ahead_kb_applied = actual;
    }
  }

  if (cfg.strict_limit == 0 || cfg.strict_limit == 1) {
    const std::string sl_path = res.bdi_dir + "/strict_limit";
    if (write_sysfs_int_file(sl_path, cfg.strict_limit, &res.error)) {
      res.strict_limit_written = true;
      int64_t actual = cfg.strict_limit;
      (void)read_sysfs_int_file(sl_path, &actual);
      res.strict_limit_applied = static_cast<int32_t>(actual);
    }
  }

  // Write max_ratio before min_ratio so raising both from kernel defaults
  // (min_ratio=0, max_ratio=1) satisfies the kernel invariant
  // min_ratio <= max_ratio; if lowering both causes max_ratio to fail first,
  // retry max_ratio once after min_ratio succeeds.
  std::string max_ratio_err;
  if (cfg.max_ratio >= 0 && cfg.max_ratio <= 100) {
    const std::string mr_path = res.bdi_dir + "/max_ratio";
    if (write_sysfs_int_file(mr_path, cfg.max_ratio, &max_ratio_err)) {
      res.max_ratio_written = true;
      int64_t actual = cfg.max_ratio;
      (void)read_sysfs_int_file(mr_path, &actual);
      res.max_ratio_applied = static_cast<int32_t>(actual);
    }
  }

  if (cfg.min_ratio >= 0 && cfg.min_ratio <= 100) {
    const std::string minr_path = res.bdi_dir + "/min_ratio";
    if (write_sysfs_int_file(minr_path, cfg.min_ratio, &res.error)) {
      res.min_ratio_written = true;
      int64_t actual = cfg.min_ratio;
      (void)read_sysfs_int_file(minr_path, &actual);
      res.min_ratio_applied = static_cast<int32_t>(actual);
    }
    if (!res.max_ratio_written && res.min_ratio_written &&
        cfg.max_ratio >= 0 && cfg.max_ratio <= 100) {
      max_ratio_err.clear();
      const std::string mr_path = res.bdi_dir + "/max_ratio";
      if (write_sysfs_int_file(mr_path, cfg.max_ratio, &max_ratio_err)) {
        res.max_ratio_written = true;
        int64_t actual = cfg.max_ratio;
        (void)read_sysfs_int_file(mr_path, &actual);
        res.max_ratio_applied = static_cast<int32_t>(actual);
      }
    }
  }
  if (!max_ratio_err.empty() && res.error.empty()) {
    res.error = std::move(max_ratio_err);
  }

  return res;
}

void cancel_post_init_fuse_bdi_tuning() {
  std::vector<std::shared_ptr<BdiTimerEntry>> entries;
  {
    std::lock_guard<std::mutex> lk(g_bdi_map_mu);
    for (auto &kv : g_bdi_timers) {
      entries.push_back(std::move(kv.second));
    }
    g_bdi_timers.clear();
  }
  for (auto &e : entries) {
    if (!e) continue;
    {
      std::lock_guard<std::mutex> elk(e->mu);
      e->cancel = true;
    }
    e->cv.notify_all();
    if (e->th.joinable() && e->th.get_id() != std::this_thread::get_id()) {
      e->th.join();
    }
  }
}

void schedule_post_init_fuse_bdi_tuning(std::string mountpoint,
                                        FuseBdiTuningConfig cfg,
                                        uint32_t negotiated_max_readahead,
                                        bool writeback_cache,
                                        uint32_t initial_delay_ms) {
  resolve_fuse_bdi_defaults(&cfg, negotiated_max_readahead, writeback_cache);
  if (mountpoint.empty() ||
      (cfg.read_ahead_kb <= 0 && cfg.max_ratio < 0 && cfg.min_ratio < 0 &&
       cfg.strict_limit < 0)) {
    return;
  }

  // P54 (P1-27): Per-mountpoint BDI timer entry so mounting B within 250ms of
  // mounting A NEVER cancels A's pending sysfs BDI tuning!
  std::shared_ptr<BdiTimerEntry> prev;
  auto entry = std::make_shared<BdiTimerEntry>();
  {
    std::lock_guard<std::mutex> lk(g_bdi_map_mu);
    auto it = g_bdi_timers.find(mountpoint);
    if (it != g_bdi_timers.end()) {
      prev = std::move(it->second);
    }
    g_bdi_timers[mountpoint] = entry;
  }
  if (prev) {
    {
      std::lock_guard<std::mutex> plk(prev->mu);
      prev->cancel = true;
    }
    prev->cv.notify_all();
    if (prev->th.joinable() && prev->th.get_id() != std::this_thread::get_id()) {
      prev->th.join();
    }
  }

  entry->th = std::thread([entry, mountpoint = std::move(mountpoint), cfg,
                           initial_delay_ms]() {
    auto wait_cancelable = [&](uint32_t ms) -> bool {
      std::unique_lock<std::mutex> ul(entry->mu);
      return entry->cv.wait_for(ul, std::chrono::milliseconds(ms),
                                [&] { return entry->cancel; });
    };

    if (wait_cancelable(initial_delay_ms)) return;

    FuseBdiTuningResult r = apply_fuse_bdi_tuning(mountpoint, cfg);
    // If mountinfo had not registered yet or kernel fuse_init_reply raced and
    // clamped ra_pages right after our first write, re-verify once after 200ms.
    if (!wait_cancelable(200)) {
      bool need_retry = !r.resolved_dev ||
                        (!r.read_ahead_written && !r.max_ratio_written &&
                         !r.min_ratio_written && !r.strict_limit_written);
      if (!need_retry && cfg.read_ahead_kb > 0 && r.read_ahead_written) {
        int64_t cur_ra = -1;
        if (read_sysfs_int_file(r.bdi_dir + "/read_ahead_kb", &cur_ra) &&
            cur_ra != cfg.read_ahead_kb) {
          need_retry = true;
        }
      }
      if (need_retry) {
        r = apply_fuse_bdi_tuning(mountpoint, cfg);
      }
    }

    if (r.resolved_dev &&
        (r.read_ahead_written || r.max_ratio_written || r.min_ratio_written ||
         r.strict_limit_written)) {
      LOG_INFO(
          "FUSE BDI auto-tuned: mount=` bdi=`:` read_ahead_kb=` max_ratio=` "
          "min_ratio=` strict_limit=`",
          mountpoint, r.dev_major, r.dev_minor, r.read_ahead_kb_applied,
          r.max_ratio_applied, r.min_ratio_applied, r.strict_limit_applied);
    } else if (!r.error.empty()) {
      LOG_WARN(
          "FUSE BDI auto-tuning skipped (best-effort, non-root or read-only "
          "sysfs): mount=` err=`",
          mountpoint, r.error);
    }
  });
}

}  // namespace OssFileSystem
