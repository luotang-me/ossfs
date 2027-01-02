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

#include "shm_metrics_aggregator.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <sstream>
#include <unordered_map>

namespace OssFileSystem {

namespace {

uint64_t wall_now_sec() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::seconds>(
          std::chrono::system_clock::now().time_since_epoch())
          .count());
}

bool is_pid_alive(pid_t pid) {
  if (pid <= 0) return false;
  if (::kill(pid, 0) == 0) return true;
  return errno != ESRCH;
}

}  // namespace

ShmMetricsAggregator::~ShmMetricsAggregator() { close(); }

int ShmMetricsAggregator::open(const std::string &shm_file_path,
                               bool unlink_on_destroy) {
  if (shm_file_path.empty()) return -EINVAL;
  if (region_) close();

  path_ = shm_file_path;
  leader_lock_path_ = shm_file_path + ".leader.lock";
  unlink_on_destroy_ = unlink_on_destroy;

  int fd = ::open(path_.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0644);
  if (fd < 0) return -errno;

  // Serialize first-time region initialization across concurrent processes.
  if (::flock(fd, LOCK_EX) != 0) {
    int err = -errno;
    ::close(fd);
    return err;
  }

  struct stat st {};
  if (::fstat(fd, &st) != 0) {
    int err = -errno;
    ::flock(fd, LOCK_UN);
    ::close(fd);
    return err;
  }
  const bool need_format =
      (static_cast<size_t>(st.st_size) != sizeof(SharedRegion));
  if (need_format) {
    if (::ftruncate(fd, static_cast<off_t>(sizeof(SharedRegion))) != 0) {
      int err = -errno;
      ::flock(fd, LOCK_UN);
      ::close(fd);
      return err;
    }
  }

  void *addr = ::mmap(nullptr, sizeof(SharedRegion), PROT_READ | PROT_WRITE,
                      MAP_SHARED, fd, 0);
  if (addr == MAP_FAILED) {
    int err = -errno;
    ::flock(fd, LOCK_UN);
    ::close(fd);
    return err;
  }

  auto *reg = static_cast<SharedRegion *>(addr);
  if (need_format || reg->magic != kMagic || reg->version != kVersion ||
      reg->init_done != 1) {
    std::memset(static_cast<void *>(reg), 0, sizeof(SharedRegion));
    pthread_mutexattr_t mattr;
    ::pthread_mutexattr_init(&mattr);
    ::pthread_mutexattr_setpshared(&mattr, PTHREAD_PROCESS_SHARED);
    ::pthread_mutexattr_setrobust(&mattr, PTHREAD_MUTEX_ROBUST);
    int mrc = ::pthread_mutex_init(&reg->mu, &mattr);
    ::pthread_mutexattr_destroy(&mattr);
    if (mrc != 0) {
      ::munmap(addr, sizeof(SharedRegion));
      ::flock(fd, LOCK_UN);
      ::close(fd);
      return -mrc;
    }
    reg->magic = kMagic;
    reg->version = kVersion;
    __atomic_store_n(&reg->init_done, 1u, __ATOMIC_RELEASE);
  }

  ::flock(fd, LOCK_UN);
  shm_fd_ = fd;
  region_ = reg;
  return 0;
}

void ShmMetricsAggregator::close() {
  if (registered_pid_ > 0 && region_) {
    unregister_process(registered_pid_);
    registered_pid_ = 0;
  }
  release_leader();
  if (region_) {
    ::munmap(region_, sizeof(SharedRegion));
    region_ = nullptr;
  }
  if (shm_fd_ >= 0) {
    ::close(shm_fd_);
    shm_fd_ = -1;
  }
  if (unlink_on_destroy_ && !path_.empty()) {
    ::unlink(path_.c_str());
    ::unlink(leader_lock_path_.c_str());
  }
  path_.clear();
  leader_lock_path_.clear();
  unlink_on_destroy_ = false;
}

bool ShmMetricsAggregator::try_acquire_leader() {
  if (!region_ || leader_lock_path_.empty()) return false;
  if (is_leader_) return true;
  int lfd = ::open(leader_lock_path_.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0644);
  if (lfd < 0) return false;
  if (::flock(lfd, LOCK_EX | LOCK_NB) != 0) {
    ::close(lfd);
    return false;
  }
  leader_fd_ = lfd;
  is_leader_ = true;
  return true;
}

void ShmMetricsAggregator::release_leader() {
  if (leader_fd_ >= 0) {
    ::flock(leader_fd_, LOCK_UN);
    ::close(leader_fd_);
    leader_fd_ = -1;
  }
  is_leader_ = false;
}

int ShmMetricsAggregator::lock_robust() {
  if (!region_) return -EINVAL;
  int rc = ::pthread_mutex_lock(&region_->mu);
  if (rc == EOWNERDEAD) {
    // Previous lock holder crashed (e.g. SIGKILL): recover mutex cleanly!
    (void)::pthread_mutex_consistent(&region_->mu);
    region_->owner_dead_recoveries += 1;
    return 0;
  }
  return rc == 0 ? 0 : -rc;
}

void ShmMetricsAggregator::unlock_robust() {
  if (region_) (void)::pthread_mutex_unlock(&region_->mu);
}

int ShmMetricsAggregator::register_process(std::string_view role, pid_t pid) {
  if (!region_) return -EINVAL;
  const pid_t target_pid = (pid > 0) ? pid : ::getpid();
  int lrc = lock_robust();
  if (lrc != 0) return lrc;

  int slot = -1;
  int free_slot = -1;
  for (size_t i = 0; i < kMaxProcesses; ++i) {
    auto &ps = region_->procs[i];
    if (ps.active && ps.pid == target_pid) {
      slot = static_cast<int>(i);
      break;
    }
    if (!ps.active && free_slot < 0) {
      free_slot = static_cast<int>(i);
    } else if (ps.active && !is_pid_alive(ps.pid)) {
      std::memset(&ps, 0, sizeof(ps));
      if (free_slot < 0) free_slot = static_cast<int>(i);
    }
  }
  if (slot < 0) slot = free_slot;
  if (slot < 0) {
    unlock_robust();
    return -ENOSPC;
  }

  auto &ps = region_->procs[slot];
  if (!ps.active || ps.pid != target_pid) {
    std::memset(&ps, 0, sizeof(ps));
    ps.pid = target_pid;
    ps.active = 1;
  }
  ps.last_update_sec = wall_now_sec();
  std::memset(ps.role, 0, sizeof(ps.role));
  std::memcpy(ps.role, role.data(),
              std::min<size_t>(role.size(), kMaxRoleLen - 1));
  unlock_robust();
  if (pid == 0) registered_pid_ = target_pid;
  return slot;
}

void ShmMetricsAggregator::unregister_process(pid_t pid) {
  if (!region_) return;
  const pid_t target_pid = (pid > 0) ? pid : ::getpid();
  if (lock_robust() != 0) return;
  for (size_t i = 0; i < kMaxProcesses; ++i) {
    auto &ps = region_->procs[i];
    if (ps.active && ps.pid == target_pid) {
      std::memset(&ps, 0, sizeof(ps));
      break;
    }
  }
  unlock_robust();
}

int ShmMetricsAggregator::report_metric_internal(std::string_view name,
                                                 uint64_t value, bool is_gauge,
                                                 pid_t pid) {
  if (!region_ || name.empty()) return -EINVAL;
  const pid_t target_pid = (pid > 0) ? pid : ::getpid();
  int lrc = lock_robust();
  if (lrc != 0) return lrc;

  ProcessSlot *ps = nullptr;
  for (size_t i = 0; i < kMaxProcesses; ++i) {
    if (region_->procs[i].active && region_->procs[i].pid == target_pid) {
      ps = &region_->procs[i];
      break;
    }
  }
  if (!ps) {
    for (size_t i = 0; i < kMaxProcesses; ++i) {
      if (!region_->procs[i].active) {
        ps = &region_->procs[i];
        std::memset(ps, 0, sizeof(*ps));
        ps->pid = target_pid;
        ps->active = 1;
        std::memcpy(ps->role, "worker", 6);
        break;
      }
    }
  }
  if (!ps) {
    unlock_robust();
    return -ENOSPC;
  }

  ps->last_update_sec = wall_now_sec();
  const size_t nlen = std::min<size_t>(name.size(), kMaxMetricNameLen - 1);
  int empty_idx = -1;
  for (size_t m = 0; m < kMaxMetricsPerProc; ++m) {
    auto &ms = ps->metrics[m];
    if (ms.occupied && std::strncmp(ms.name, name.data(), nlen) == 0 &&
        ms.name[nlen] == '\0') {
      ms.value = value;
      ms.is_gauge = is_gauge ? 1u : 0u;
      unlock_robust();
      return 0;
    }
    if (!ms.occupied && empty_idx < 0) empty_idx = static_cast<int>(m);
  }
  if (empty_idx < 0) {
    unlock_robust();
    return -ENOSPC;
  }
  auto &ms = ps->metrics[empty_idx];
  std::memset(&ms, 0, sizeof(ms));
  std::memcpy(ms.name, name.data(), nlen);
  ms.value = value;
  ms.occupied = 1;
  ms.is_gauge = is_gauge ? 1u : 0u;
  unlock_robust();
  return 0;
}

int ShmMetricsAggregator::report_counter(std::string_view name, uint64_t value,
                                         pid_t pid) {
  return report_metric_internal(name, value, /*is_gauge=*/false, pid);
}

int ShmMetricsAggregator::report_gauge(std::string_view name, uint64_t value,
                                       pid_t pid) {
  return report_metric_internal(name, value, /*is_gauge=*/true, pid);
}

size_t ShmMetricsAggregator::reap_dead_processes() {
  if (!region_) return 0;
  if (lock_robust() != 0) return 0;
  size_t reaped = 0;
  for (size_t i = 0; i < kMaxProcesses; ++i) {
    auto &ps = region_->procs[i];
    if (ps.active && !is_pid_alive(ps.pid)) {
      std::memset(&ps, 0, sizeof(ps));
      ++reaped;
    }
  }
  unlock_robust();
  return reaped;
}

std::vector<ShmMetricsAggregator::AggregatedMetric>
ShmMetricsAggregator::aggregate(uint32_t *active_procs_out) {
  if (active_procs_out) *active_procs_out = 0;
  if (!region_) return {};
  if (lock_robust() != 0) return {};

  uint32_t active_cnt = 0;
  std::unordered_map<std::string, AggregatedMetric> map;
  for (size_t i = 0; i < kMaxProcesses; ++i) {
    auto &ps = region_->procs[i];
    if (!ps.active) continue;
    if (!is_pid_alive(ps.pid)) {
      std::memset(&ps, 0, sizeof(ps));
      continue;
    }
    ++active_cnt;
    for (size_t m = 0; m < kMaxMetricsPerProc; ++m) {
      const auto &ms = ps.metrics[m];
      if (!ms.occupied) continue;
      std::string k(ms.name);
      auto &agg = map[k];
      if (agg.name.empty()) {
        agg.name = k;
        agg.is_gauge = (ms.is_gauge != 0);
      }
      agg.total_value += ms.value;
      agg.contributors += 1;
    }
  }
  unlock_robust();

  if (active_procs_out) *active_procs_out = active_cnt;
  std::vector<AggregatedMetric> out;
  out.reserve(map.size());
  for (auto &[k, v] : map) out.push_back(std::move(v));
  std::sort(out.begin(), out.end(),
            [](const AggregatedMetric &a, const AggregatedMetric &b) {
              return a.name < b.name;
            });
  return out;
}

int ShmMetricsAggregator::record_history_snapshot(uint64_t override_ts_sec) {
  if (!region_) return -EINVAL;
  uint32_t active_procs = 0;
  auto aggs = aggregate(&active_procs);

  HistoryPoint pt;
  pt.timestamp_sec = override_ts_sec > 0 ? override_ts_sec : wall_now_sec();
  pt.active_processes = active_procs;
  for (const auto &m : aggs) {
    if (m.name == "reads_total") pt.total_reads = m.total_value;
    if (m.name == "bytes_read_total") pt.total_bytes_read = m.total_value;
    if (m.name == "cache_hits_total") pt.total_cache_hits = m.total_value;
    if (m.name == "errors_total") pt.total_errors = m.total_value;
  }

  int lrc = lock_robust();
  if (lrc != 0) return lrc;
  const uint32_t idx = region_->history_head % kHistoryRingSize;
  region_->history[idx] = pt;
  region_->history_head = (idx + 1) % kHistoryRingSize;
  if (region_->history_count < kHistoryRingSize) {
    region_->history_count += 1;
  }
  unlock_robust();
  return 0;
}

std::vector<ShmMetricsAggregator::HistoryPoint>
ShmMetricsAggregator::history_snapshots() {
  if (!region_) return {};
  if (lock_robust() != 0) return {};
  std::vector<HistoryPoint> out;
  const uint32_t cnt =
      std::min<uint32_t>(region_->history_count, kHistoryRingSize);
  out.reserve(cnt);
  const uint32_t start =
      (region_->history_head + kHistoryRingSize - cnt) % kHistoryRingSize;
  for (uint32_t i = 0; i < cnt; ++i) {
    out.push_back(region_->history[(start + i) % kHistoryRingSize]);
  }
  unlock_robust();
  return out;
}

std::string ShmMetricsAggregator::render_prometheus(std::string_view prefix) {
  uint32_t active_procs = 0;
  auto aggs = aggregate(&active_procs);
  std::ostringstream os;
  os << "# HELP " << prefix
     << "_active_processes Number of live processes publishing to SHM metrics\n"
     << "# TYPE " << prefix << "_active_processes gauge\n"
     << prefix << "_active_processes " << active_procs << "\n";
  for (const auto &m : aggs) {
    os << "# TYPE " << prefix << "_" << m.name << " "
       << (m.is_gauge ? "gauge" : "counter") << "\n"
       << prefix << "_" << m.name << " " << m.total_value << "\n";
  }
  return os.str();
}

uint64_t ShmMetricsAggregator::owner_dead_recoveries() const {
  if (!region_) return 0;
  return __atomic_load_n(&region_->owner_dead_recoveries, __ATOMIC_ACQUIRE);
}

}  // namespace OssFileSystem
