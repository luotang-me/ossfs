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

#include "cd_http.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <photon/common/timeout.h>
#include <photon/net/http/client.h>
#include <photon/net/security-context/tls-stream.h>
#include <photon/net/utils.h>
#include <photon/thread/thread.h>
#include <strings.h>
#include <unistd.h>
#include <zlib.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <memory>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <unordered_set>

#include "common/logger.h"

namespace OssFileSystem {
namespace clouddrive {

using photon::net::http::Verb;

const char *http_method_name(HttpMethod m) {
  switch (m) {
    case HttpMethod::kGet:
      return "GET";
    case HttpMethod::kHead:
      return "HEAD";
    case HttpMethod::kPost:
      return "POST";
    case HttpMethod::kPut:
      return "PUT";
    case HttpMethod::kPatch:
      return "PATCH";
    case HttpMethod::kDelete:
      return "DELETE";
  }
  return "GET";
}

void sleep_us(uint64_t us) {
  if (us == 0) return;
  if (photon::CURRENT) {
    photon::thread_usleep(us);
  } else {
    std::this_thread::sleep_for(std::chrono::microseconds(us));
  }
}

bool sleep_us_cancelable(uint64_t us, const CancelTokenPtr &cancel) {
  if (!cancel) {
    sleep_us(us);
    return true;
  }
  if (cancel->is_cancelled()) return false;
  constexpr uint64_t kSliceUs = 50ULL * 1000;
  uint64_t rem = us;
  while (rem > 0) {
    if (cancel->is_cancelled()) return false;
    uint64_t step = std::min<uint64_t>(rem, kSliceUs);
    sleep_us(step);
    rem -= step;
  }
  return !cancel->is_cancelled();
}

void fsync_dir(const std::string &dir) {
  if (dir.empty()) return;
  int fd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (fd >= 0) {
    (void)::fsync(fd);
    ::close(fd);
  }
}

void fsync_parent_dir(const std::string &path) {
  size_t slash = path.rfind('/');
  if (slash == std::string::npos) {
    fsync_dir(".");
  } else if (slash == 0) {
    fsync_dir("/");
  } else {
    fsync_dir(path.substr(0, slash));
  }
}

static Verb to_verb(HttpMethod m) {
  switch (m) {
    case HttpMethod::kGet:
      return Verb::GET;
    case HttpMethod::kHead:
      return Verb::HEAD;
    case HttpMethod::kPost:
      return Verb::POST;
    case HttpMethod::kPut:
      return Verb::PUT;
    case HttpMethod::kPatch:
      return Verb::PATCH;
    case HttpMethod::kDelete:
      return Verb::DELETE;
  }
  return Verb::GET;
}

IovecUploadSource::IovecUploadSource(const struct iovec *iov, int iovcnt) {
  for (int i = 0; i < iovcnt; i++) {
    if (iov[i].iov_len == 0) continue;
    iov_.push_back(iov[i]);
    size_ += iov[i].iov_len;
  }
}

ssize_t IovecUploadSource::pread(void *buf, size_t n, uint64_t offset) {
  if (offset + n > size_) return -EINVAL;
  char *dst = static_cast<char *>(buf);
  size_t copied = 0;
  uint64_t pos = 0;
  for (const auto &v : iov_) {
    if (copied == n) break;
    uint64_t seg_end = pos + v.iov_len;
    if (offset + copied < seg_end) {
      uint64_t in_seg = offset + copied - pos;
      size_t len = std::min<uint64_t>(v.iov_len - in_seg, n - copied);
      memcpy(dst + copied, static_cast<const char *>(v.iov_base) + in_seg, len);
      copied += len;
    }
    pos = seg_end;
  }
  return copied == n ? static_cast<ssize_t>(n) : -EIO;
}

ssize_t FdUploadSource::pread(void *buf, size_t n, uint64_t offset) {
  if (offset + n > size_) return -EINVAL;
  size_t done = 0;
  while (done < n) {
    ssize_t r = ::pread(fd_, static_cast<char *>(buf) + done, n - done,
                        offset_ + offset + done);
    if (r < 0) {
      if (errno == EINTR) continue;
      return -errno;
    }
    if (r == 0) return -EIO;  // the staging file is shorter than expected
    done += r;
  }
  return static_cast<ssize_t>(n);
}

ssize_t IovecSink::write(const void *buf, size_t n) {
  const char *src = static_cast<const char *>(buf);
  size_t copied = 0;
  uint64_t pos = 0;
  for (int i = 0; i < iovcnt_ && copied < n; i++) {
    uint64_t seg_end = pos + iov_[i].iov_len;
    if (written_ + copied < seg_end) {
      uint64_t in_seg = written_ + copied - pos;
      size_t len = std::min<uint64_t>(iov_[i].iov_len - in_seg, n - copied);
      memcpy(static_cast<char *>(iov_[i].iov_base) + in_seg, src + copied,
             len);
      copied += len;
    }
    pos = seg_end;
  }
  // The server sent more than the requested range.
  if (copied != n) return -EIO;
  written_ += n;
  return static_cast<ssize_t>(n);
}

ssize_t FdSink::write(const void *buf, size_t n) {
  if (written_ + n > capacity_) return -EIO;
  size_t done = 0;
  while (done < n) {
    ssize_t r = ::pwrite(fd_, static_cast<const char *>(buf) + done, n - done,
                         offset_ + written_ + done);
    if (r < 0) {
      if (errno == EINTR) continue;
      return -errno;
    }
    done += r;
  }
  written_ += n;
  return static_cast<ssize_t>(n);
}

std::string_view HttpResponse::header(std::string_view name) const {
  if (name.empty()) return "";
  for (const auto &h : headers) {
    if (h.name.size() == name.size() &&
        strncasecmp(h.name.data(), name.data(), name.size()) == 0) {
      return h.value;
    }
  }
  return "";
}

namespace {

constexpr size_t kIoBufSize = 128 * 1024;
constexpr uint64_t kDnsResolveTimeoutUs = 15ULL * 1000 * 1000;

uint64_t steady_now_us() {
  return std::chrono::duration_cast<std::chrono::microseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

std::string ip_to_key(const photon::net::IPAddr &ip) {
  char buf[INET6_ADDRSTRLEN] = {};
  if (ip.is_ipv4()) {
    struct in_addr v4 {};
    memcpy(&v4, &ip.a, 4);
    if (inet_ntop(AF_INET, &v4, buf, sizeof(buf))) return std::string(buf);
  } else {
    if (inet_ntop(AF_INET6, &ip.addr, buf, sizeof(buf))) {
      return std::string(buf);
    }
  }
  return std::string(reinterpret_cast<const char *>(&ip.addr), sizeof(ip.addr));
}

std::string extract_url_host(std::string_view url) {
  size_t scheme = url.find("://");
  size_t start = (scheme == std::string_view::npos) ? 0 : scheme + 3;
  size_t end = url.find_first_of("/?#", start);
  std::string_view auth =
      (end == std::string_view::npos) ? url.substr(start)
                                      : url.substr(start, end - start);
  size_t at = auth.rfind('@');
  if (at != std::string_view::npos) auth.remove_prefix(at + 1);
  if (!auth.empty() && auth.front() == '[') {
    size_t close = auth.find(']');
    if (close != std::string_view::npos) {
      return std::string(auth.substr(1, close - 1));
    }
  }
  size_t colon = auth.rfind(':');
  if (colon != std::string_view::npos) auth = auth.substr(0, colon);
  return std::string(auth);
}

bool contains_token_ci(std::string_view haystack, std::string_view needle) {
  if (needle.empty() || haystack.size() < needle.size()) return false;
  for (size_t i = 0; i + needle.size() <= haystack.size(); i++) {
    bool match = true;
    for (size_t j = 0; j < needle.size(); j++) {
      if (std::tolower(static_cast<unsigned char>(haystack[i + j])) !=
          std::tolower(static_cast<unsigned char>(needle[j]))) {
        match = false;
        break;
      }
    }
    if (match) return true;
  }
  return false;
}

}  // namespace

int gzip_decompress(std::string_view compressed, size_t max_output_bytes,
                    std::string *out) {
  if (!out) return -EINVAL;
  out->clear();
  if (compressed.empty()) return 0;

  z_stream zs {};
  if (inflateInit2(&zs, 16 + MAX_WBITS) != Z_OK) {
    return -ENOMEM;
  }

  constexpr size_t kChunk = 64 * 1024;
  std::unique_ptr<char[]> buf(new char[kChunk]);
  zs.next_in =
      reinterpret_cast<Bytef *>(const_cast<char *>(compressed.data()));
  zs.avail_in = static_cast<uInt>(compressed.size());

  int zret = Z_OK;
  while (zret != Z_STREAM_END) {
    zs.next_out = reinterpret_cast<Bytef *>(buf.get());
    zs.avail_out = static_cast<uInt>(kChunk);
    zret = inflate(&zs, Z_NO_FLUSH);
    if (zret != Z_OK && zret != Z_STREAM_END) {
      inflateEnd(&zs);
      out->clear();
      return -EPROTO;
    }
    size_t produced = kChunk - zs.avail_out;
    if (produced > 0) {
      if (out->size() + produced > max_output_bytes) {
        inflateEnd(&zs);
        out->clear();
        return -EFBIG;
      }
      out->append(buf.get(), produced);
    }
    if (zret == Z_OK && zs.avail_in == 0 && produced == 0) {
      inflateEnd(&zs);
      out->clear();
      return -EPROTO;
    }
  }
  inflateEnd(&zs);
  return 0;
}

size_t EndpointSelector::select(const std::vector<std::string> &keys,
                                uint64_t now_us,
                                const std::function<bool(size_t)> &allow) {
  if (keys.empty()) return 0;
  std::vector<size_t> allowed;
  allowed.reserve(keys.size());
  for (size_t i = 0; i < keys.size(); i++) {
    if (!allow || allow(i)) allowed.push_back(i);
  }
  if (allowed.empty()) return keys.size();
  if (allowed.size() == 1) return allowed[0];

  pick_count_++;
  std::vector<size_t> healthy;
  healthy.reserve(allowed.size());
  for (size_t idx : allowed) {
    auto it = stats_.find(keys[idx]);
    if (it == stats_.end() || it->second.fail_until_us <= now_us) {
      healthy.push_back(idx);
    }
  }
  const auto &pool = healthy.empty() ? allowed : healthy;

  // Explore any unmeasured healthy endpoint once so all candidates get an RTT
  // baseline quickly (e.g. fast 10ms vs slow 146ms IP on Baidu PCS).
  for (size_t idx : pool) {
    auto it = stats_.find(keys[idx]);
    if (it == stats_.end() || it->second.samples == 0) {
      return idx;
    }
  }

  // Periodically (1 in 16 picks) probe another healthy endpoint so recovered
  // peers can re-enter rotation.
  if (pool.size() > 1 && (pick_count_ % 16) == 0) {
    return pool[(pick_count_ / 16) % pool.size()];
  }

  size_t best = pool[0];
  double best_rtt = stats_[keys[best]].ewma_rtt_us;
  for (size_t i = 1; i < pool.size(); i++) {
    size_t idx = pool[i];
    double rtt = stats_[keys[idx]].ewma_rtt_us;
    if (rtt < best_rtt) {
      best_rtt = rtt;
      best = idx;
    }
  }
  return best;
}

void EndpointSelector::prune_if_needed() {
  if (stats_.size() < kMaxEntries) return;
  std::vector<std::pair<uint64_t, std::string>> order;
  order.reserve(stats_.size());
  for (const auto &[k, st] : stats_) {
    order.emplace_back(st.last_used_us, k);
  }
  size_t to_evict = stats_.size() / 2;
  std::nth_element(
      order.begin(), order.begin() + static_cast<ptrdiff_t>(to_evict),
      order.end(),
      [](const auto &a, const auto &b) { return a.first < b.first; });
  for (size_t i = 0; i < to_evict; i++) {
    stats_.erase(order[i].second);
  }
}

void EndpointSelector::report_success(const std::string &key, uint64_t rtt_us) {
  if (key.empty()) return;
  if (stats_.find(key) == stats_.end()) prune_if_needed();
  auto &st = stats_[key];
  double sample = static_cast<double>(std::max<uint64_t>(rtt_us, 1));
  if (st.samples == 0) {
    st.ewma_rtt_us = sample;
  } else {
    st.ewma_rtt_us = 0.7 * st.ewma_rtt_us + 0.3 * sample;
  }
  st.samples++;
  st.fail_until_us = 0;
  st.last_used_us = steady_now_us();
}

void EndpointSelector::report_failure(const std::string &key, uint64_t now_us) {
  if (key.empty()) return;
  if (stats_.find(key) == stats_.end()) prune_if_needed();
  auto &st = stats_[key];
  st.fail_until_us = now_us + fail_cooldown_us_;
  st.last_used_us = now_us;
}

void EndpointSelector::clear() {
  stats_.clear();
  pick_count_ = 0;
}

struct SharedEndpointResolver::Impl {
  static constexpr size_t kMaxCacheHosts = 2048;
  static constexpr size_t kMaxDnsWorkers = 4;

  struct CacheEntry {
    std::vector<photon::net::IPAddr> ipv4;
    std::vector<photon::net::IPAddr> ipv6;
    size_t next_v4 = 0;
    size_t next_v6 = 0;
    bool prefer_v6 = false;
    uint64_t expire_at_us = 0;
  };

  struct InflightResolve {
    std::string host;
    std::mutex mu;
    bool done = false;
    bool ok = false;
    CacheEntry entry;
  };

  Impl(uint64_t ttl_us, uint64_t cooldown_us,
       std::atomic<uint64_t> *fetches_counter)
      : dns_ttl_us(ttl_us),
        fetches(fetches_counter),
        selector(cooldown_us) {}

  ~Impl() {
    {
      std::lock_guard<std::mutex> lk(pool_mu);
      stopping = true;
    }
    pool_cv.notify_all();
    for (auto &t : workers) {
      if (t.joinable()) t.join();
    }
  }

  void enqueue_resolve(std::shared_ptr<InflightResolve> req) {
    std::lock_guard<std::mutex> lk(pool_mu);
    if (stopping) {
      std::lock_guard<std::mutex> rlk(req->mu);
      req->done = true;
      req->ok = false;
      return;
    }
    queue.push_back(std::move(req));
    if (workers.size() < kMaxDnsWorkers && workers.size() < queue.size()) {
      workers.emplace_back([this]() { worker_loop(); });
    }
    pool_cv.notify_one();
  }

  void worker_loop() {
    while (true) {
      std::shared_ptr<InflightResolve> req;
      {
        std::unique_lock<std::mutex> lk(pool_mu);
        pool_cv.wait(lk, [&]() { return stopping || !queue.empty(); });
        if (stopping && queue.empty()) return;
        req = std::move(queue.front());
        queue.pop_front();
      }
      if (fetches) fetches->fetch_add(1, std::memory_order_relaxed);
      std::vector<photon::net::IPAddr> all;
      photon::net::gethostbyname(req->host, all);

      CacheEntry fresh;
      auto append_unique = [](std::vector<photon::net::IPAddr> &dst,
                              photon::net::IPAddr addr) {
        if (std::find(dst.begin(), dst.end(), addr) == dst.end()) {
          dst.push_back(addr);
        }
      };
      for (const auto &addr : all) {
        if (addr.is_ipv4()) {
          append_unique(fresh.ipv4, addr);
        } else if (addr.is_ipv6()) {
          append_unique(fresh.ipv6, addr);
        }
      }
      fresh.next_v4 = 0;
      fresh.next_v6 = 0;
      fresh.prefer_v6 = fresh.ipv4.empty() && !fresh.ipv6.empty();
      fresh.expire_at_us = steady_now_us() + dns_ttl_us;
      bool ok = !fresh.ipv4.empty() || !fresh.ipv6.empty();

      {
        std::lock_guard<std::mutex> lk(mu);
        auto iit = inflight.find(req->host);
        if (iit != inflight.end() && iit->second.get() == req.get()) {
          inflight.erase(iit);
        }
        if (ok) {
          if (cache.size() >= kMaxCacheHosts &&
              cache.find(req->host) == cache.end()) {
            cache.clear();
          }
          cache[req->host] = fresh;
        }
      }
      {
        std::lock_guard<std::mutex> rlk(req->mu);
        req->entry = std::move(fresh);
        req->ok = ok;
        req->done = true;
      }
    }
  }

  const uint64_t dns_ttl_us;
  std::atomic<uint64_t> *fetches = nullptr;
  std::mutex mu;
  std::unordered_map<std::string, CacheEntry> cache;
  std::unordered_map<std::string, std::shared_ptr<InflightResolve>> inflight;
  EndpointSelector selector;

  std::mutex pool_mu;
  std::condition_variable pool_cv;
  std::deque<std::shared_ptr<InflightResolve>> queue;
  std::vector<std::thread> workers;
  bool stopping = false;
};

SharedEndpointResolver::SharedEndpointResolver(uint64_t dns_ttl_us,
                                               uint64_t fail_cooldown_us)
    : impl_(std::make_unique<Impl>(dns_ttl_us, fail_cooldown_us,
                                   &dns_fetches_)) {}

SharedEndpointResolver::~SharedEndpointResolver() = default;

size_t SharedEndpointResolver::cache_size() {
  std::lock_guard<std::mutex> lk(impl_->mu);
  return impl_->cache.size();
}

void SharedEndpointResolver::clear() {
  std::lock_guard<std::mutex> lk(impl_->mu);
  impl_->cache.clear();
  impl_->inflight.clear();
  impl_->selector.clear();
}

// Per-client DNS resolver delegating cached addresses & EWMA RTT stats to a
// process-wide SharedEndpointResolver while tracking per-vCPU last_resolved_ip
// for accurate RTT attribution.
class CloudDriveResolver : public photon::net::Resolver {
 public:
  CloudDriveResolver(bool allow_ipv4, bool allow_ipv6,
                     std::shared_ptr<SharedEndpointResolver> shared)
      : allow_ipv4_(allow_ipv4),
        allow_ipv6_(allow_ipv6),
        shared_(shared ? std::move(shared)
                       : std::make_shared<SharedEndpointResolver>()) {}

  photon::net::IPAddr resolve(std::string_view host) override {
    return resolve_impl(host, {});
  }

  photon::net::IPAddr resolve_filter(
      std::string_view host,
      Delegate<bool, photon::net::IPAddr> filter) override {
    return resolve_impl(host, filter);
  }

  void discard_cache(std::string_view host, photon::net::IPAddr ip) override {
    std::string key(host);
    uint64_t now = steady_now_us();
    auto &imp = *shared_->impl_;
    std::lock_guard<std::mutex> lk(imp.mu);
    if (!ip.undefined()) {
      imp.selector.report_failure(ip_to_key(ip), now);
    }
    auto it = imp.cache.find(key);
    if (it == imp.cache.end()) return;
    if (ip.undefined()) {
      imp.cache.erase(it);
      return;
    }
    auto &entry = it->second;
    auto erase_ip = [&](std::vector<photon::net::IPAddr> &vec, size_t &idx) {
      for (size_t i = 0; i < vec.size(); i++) {
        if (vec[i] == ip) {
          vec.erase(vec.begin() + static_cast<ptrdiff_t>(i));
          if (idx > i) idx--;
          if (idx >= vec.size()) idx = 0;
          return true;
        }
      }
      return false;
    };
    if (ip.is_ipv4()) {
      erase_ip(entry.ipv4, entry.next_v4);
      if (!entry.ipv6.empty()) entry.prefer_v6 = true;
    } else if (ip.is_ipv6()) {
      erase_ip(entry.ipv6, entry.next_v6);
      if (!entry.ipv4.empty()) entry.prefer_v6 = false;
    }
    if (entry.ipv4.empty() && entry.ipv6.empty()) {
      imp.cache.erase(it);
    }
  }

  uint64_t resolve_seq(const std::string &host) {
    SCOPED_LOCK(local_mu_);
    auto it = last_resolved_.find(host);
    return it == last_resolved_.end() ? 0 : it->second.seq;
  }

  photon::net::IPAddr last_resolved_ip(const std::string &host) {
    SCOPED_LOCK(local_mu_);
    auto it = last_resolved_.find(host);
    return it == last_resolved_.end() ? photon::net::IPAddr() : it->second.ip;
  }

  void report_result(const photon::net::IPAddr &ip, uint64_t rtt_us, bool ok) {
    if (ip.undefined()) return;
    std::string k = ip_to_key(ip);
    uint64_t now = steady_now_us();
    auto &imp = *shared_->impl_;
    std::lock_guard<std::mutex> lk(imp.mu);
    if (ok) {
      imp.selector.report_success(k, rtt_us);
    } else {
      imp.selector.report_failure(k, now);
    }
  }

 private:
  using CacheEntry = SharedEndpointResolver::Impl::CacheEntry;

  using InflightResolve = SharedEndpointResolver::Impl::InflightResolve;

  struct LastPicked {
    photon::net::IPAddr ip;
    uint64_t seq = 0;
  };

  photon::net::IPAddr pick_from_locked(
      const std::vector<photon::net::IPAddr> &vec, size_t &idx,
      Delegate<bool, photon::net::IPAddr> filter, uint64_t now) {
    if (vec.empty()) return photon::net::IPAddr();
    std::vector<std::string> keys;
    keys.reserve(vec.size());
    for (const auto &a : vec) keys.push_back(ip_to_key(a));
    size_t chosen = shared_->impl_->selector.select(
        keys, now, [&](size_t i) { return !filter || filter.fire(vec[i]); });
    if (chosen >= vec.size()) return photon::net::IPAddr();
    idx = (chosen + 1) % vec.size();
    return vec[chosen];
  }

  photon::net::IPAddr pick_entry_locked(
      CacheEntry &entry, Delegate<bool, photon::net::IPAddr> filter,
      uint64_t now) {
    if (entry.prefer_v6) {
      if (allow_ipv6_) {
        auto a = pick_from_locked(entry.ipv6, entry.next_v6, filter, now);
        if (!a.undefined()) return a;
      }
      if (allow_ipv4_) {
        return pick_from_locked(entry.ipv4, entry.next_v4, filter, now);
      }
      return photon::net::IPAddr();
    }
    if (allow_ipv4_) {
      auto a = pick_from_locked(entry.ipv4, entry.next_v4, filter, now);
      if (!a.undefined()) return a;
    }
    if (allow_ipv6_) {
      return pick_from_locked(entry.ipv6, entry.next_v6, filter, now);
    }
    return photon::net::IPAddr();
  }

  bool entry_has_allowed_family(const CacheEntry &entry) const {
    return (allow_ipv4_ && !entry.ipv4.empty()) ||
           (allow_ipv6_ && !entry.ipv6.empty());
  }

  void record_last_picked(const std::string &key, const photon::net::IPAddr &ip) {
    if (ip.undefined()) return;
    SCOPED_LOCK(local_mu_);
    auto &lp = last_resolved_[key];
    lp.ip = ip;
    lp.seq++;
  }

  photon::net::IPAddr resolve_impl(
      std::string_view host, Delegate<bool, photon::net::IPAddr> filter) {
    std::string key(host);
    auto &imp = *shared_->impl_;
    std::shared_ptr<InflightResolve> inflight;
    bool enqueue = false;

    {
      uint64_t now = steady_now_us();
      std::lock_guard<std::mutex> lk(imp.mu);
      auto it = imp.cache.find(key);
      if (it != imp.cache.end() && it->second.expire_at_us > now &&
          entry_has_allowed_family(it->second)) {
        auto ip = pick_entry_locked(it->second, filter, now);
        record_last_picked(key, ip);
        return ip;
      }
      auto iit = imp.inflight.find(key);
      if (iit != imp.inflight.end()) {
        inflight = iit->second;
      } else {
        inflight = std::make_shared<InflightResolve>();
        inflight->host = key;
        imp.inflight[key] = inflight;
        enqueue = true;
      }
    }

    if (enqueue) {
      imp.enqueue_resolve(inflight);
    }

    // Wait cooperatively (without blocking the Photon vCPU or spawning extra
    // threads) until the single-flight DNS lookup finishes or times out.
    uint64_t deadline = steady_now_us() + kDnsResolveTimeoutUs;
    bool ok = false;
    while (true) {
      {
        std::lock_guard<std::mutex> rlk(inflight->mu);
        if (inflight->done) {
          ok = inflight->ok;
          break;
        }
      }
      if (steady_now_us() >= deadline) break;
      sleep_us(5000);
    }

    if (!ok) {
      LOG_ERROR("cloud drive DNS resolution for '`' failed", host);
      return photon::net::IPAddr();
    }

    photon::net::IPAddr ip;
    {
      uint64_t now = steady_now_us();
      std::lock_guard<std::mutex> lk(imp.mu);
      auto it = imp.cache.find(key);
      if (it != imp.cache.end() && entry_has_allowed_family(it->second)) {
        ip = pick_entry_locked(it->second, filter, now);
      } else {
        std::lock_guard<std::mutex> rlk(inflight->mu);
        if (entry_has_allowed_family(inflight->entry)) {
          ip = pick_entry_locked(inflight->entry, filter, now);
        }
      }
    }
    record_last_picked(key, ip);
    return ip;
  }

  bool allow_ipv4_;
  bool allow_ipv6_;
  std::shared_ptr<SharedEndpointResolver> shared_;
  photon::mutex local_mu_;
  std::unordered_map<std::string, LastPicked> last_resolved_;
};

namespace {

struct BodyWriterCtx {
  UploadSource *src;
  uint64_t offset;
  uint64_t size;
  const CancelToken *cancel = nullptr;
  bool cancelled = false;
};

// Streams the request body. photon re-invokes this on a connection-level
// retry, so it always restarts from the slice beginning.
ssize_t body_writer_cb(void *ctx_ptr, photon::net::http::Request *req) {
  auto *ctx = static_cast<BodyWriterCtx *>(ctx_ptr);
  std::unique_ptr<char[]> buf(new char[kIoBufSize]);
  uint64_t done = 0;
  while (done < ctx->size) {
    if (ctx->cancel && ctx->cancel->is_cancelled()) {
      ctx->cancelled = true;
      errno = ECANCELED;
      return -1;
    }
    size_t n = std::min<uint64_t>(kIoBufSize, ctx->size - done);
    ssize_t r = ctx->src->pread(buf.get(), n, ctx->offset + done);
    if (r != static_cast<ssize_t>(n)) return -1;
    if (req->write(buf.get(), n) != static_cast<ssize_t>(n)) return -1;
    done += n;
  }
  return static_cast<ssize_t>(done);
}

}  // namespace

std::string detect_ca_bundle(const std::string &configured_ca) {
  if (!configured_ca.empty()) return configured_ca;
  const char *env = std::getenv("SSL_CERT_FILE");
  if (env && env[0] != '\0') return std::string(env);
  static constexpr const char *kDefaultCaPaths[] = {
      "/etc/ssl/certs/ca-certificates.crt",
      "/etc/pki/tls/certs/ca-bundle.crt",
      "/etc/ssl/ca-bundle.pem",
      "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
      "/etc/ssl/cert.pem",
  };
  for (const char *path : kDefaultCaPaths) {
    if (::access(path, R_OK) == 0) {
      return std::string(path);
    }
  }
  return {};
}

PhotonHttpTransport::PhotonHttpTransport(const PhotonTransportOptions &opts)
    : opts_(opts) {
  if (opts_.verify_peer) {
    tls_ = photon::net::new_tls_context();
    if (tls_) {
      tls_->set_verify_mode(photon::net::VerifyMode::PEER);
      std::string ca = detect_ca_bundle(opts_.ca_file);
      if (ca.empty()) {
        LOG_ERROR("no CA bundle found for TLS verification, set SSL_CERT_FILE or ca_file in the cloud drive config");
      } else if (tls_->set_ca_file(ca.c_str()) != 0) {
        LOG_ERROR("failed to load CA bundle `", ca);
      }
    } else {
      LOG_ERROR("failed to create TLS context");
    }
  } else {
    LOG_WARN("cloud drive TLS certificate verification is disabled");
  }

  client_ = photon::net::http::new_http_client(nullptr, tls_);
  resolver_ = new CloudDriveResolver(opts_.enable_ipv4, opts_.enable_ipv6,
                                     opts_.shared_resolver);
  client_->set_resolver(resolver_, true);
  client_->timeout(opts_.timeout_us);
  if (opts_.connection_idle_expiration_us > 0) {
    client_->set_connection_idle_expiration(
        opts_.connection_idle_expiration_us);
  }
  if (!opts_.user_agent.empty()) client_->set_user_agent(opts_.user_agent);
  if (!opts_.proxy.empty()) client_->set_proxy(opts_.proxy);
}

PhotonHttpTransport::~PhotonHttpTransport() {
  delete client_;
  delete tls_;
}

int PhotonHttpTransport::send(HttpRequest &req, HttpResponse &resp) {
  resp.clear();
  if (req.cancel_token && req.cancel_token->is_cancelled()) {
    return -ECANCELED;
  }

  auto *op = client_->new_operation(to_verb(req.method), req.url);
  if (!op) return -ENOMEM;
  std::unique_ptr<photon::net::http::Client::Operation, void (*)(
                                                            photon::net::http::Client::Operation *)>
      op_guard(op, [](photon::net::http::Client::Operation *o) {
        o->destroy();
      });

  op->follow = req.follow_redirects ? 8 : 0;
  // Status-level retries are done by the caller. Allow one connection-level
  // retry for stale pooled connections.
  op->retry = 1;
  const bool is_bulk =
      (req.sink != nullptr || req.body_size >= 1024ULL * 1024);
  uint64_t eff_timeout_us =
      req.timeout_us > 0 ? req.timeout_us : opts_.timeout_us;
  if (req.timeout_us == 0 && is_bulk && opts_.low_speed_time_sec > 0) {
    eff_timeout_us =
        std::max<uint64_t>(eff_timeout_us, 600ULL * 1000 * 1000);
  }
  op->timeout = photon::Timeout(eff_timeout_us);

  bool has_accept_encoding = false;
  for (const auto &h : req.headers) {
    if (h.name.size() == 15 &&
        strncasecmp(h.name.data(), "Accept-Encoding", 15) == 0) {
      has_accept_encoding = true;
    }
    if (op->req.headers.insert(h.name, h.value) < 0) {
      LOG_ERROR("request header buffer overflow for `", req.url);
      return -ENOBUFS;
    }
  }
  if (req.accept_gzip && req.sink == nullptr && !has_accept_encoding) {
    op->req.headers.insert("Accept-Encoding", "gzip");
  }

  BodyWriterCtx body_ctx{req.body_source, req.body_offset, req.body_size,
                         req.cancel_token.get(), false};
  bool may_have_body = req.method == HttpMethod::kPost ||
                       req.method == HttpMethod::kPut ||
                       req.method == HttpMethod::kPatch;
  if (!req.body.empty()) {
    op->set_body(req.body);
  } else if (req.body_source && req.body_size > 0) {
    op->req.headers.content_length(req.body_size);
    op->body_writer = {&body_ctx, &body_writer_cb};
  } else if (req.send_empty_body || may_have_body) {
    // Some servers reply 411 to body-less POST/PUT without Content-Length.
    op->req.headers.content_length(0);
  }

  std::string host = extract_url_host(req.url);
  uint64_t start_us = steady_now_us();
  int r = op->call();
  uint64_t rtt_us = steady_now_us() - start_us;
  if (body_ctx.cancelled ||
      (req.cancel_token && req.cancel_token->is_cancelled())) {
    return -ECANCELED;
  }
  if (resolver_ && !host.empty()) {
    auto ip = resolver_->last_resolved_ip(host);
    if (!ip.undefined()) {
      resolver_->report_result(ip, rtt_us, r == 0);
    }
  }
  if (r < 0) {
    int e = errno ? errno : EIO;
    LOG_DEBUG("http ` ` failed: errno `", http_method_name(req.method),
              req.url, e);
    return -e;
  }

  resp.status = op->resp.status_code();
  for (auto it = op->resp.headers.begin(); it != op->resp.headers.end();
       ++it) {
    resp.headers.push_back(
        {std::string(it.first()), std::string(it.second())});
  }

  bool to_sink = req.sink != nullptr && resp.ok();
  if (to_sink) req.sink->reset();
  if (req.method != HttpMethod::kHead) {
    std::unique_ptr<char[]> buf(new char[kIoBufSize]);
    while (true) {
      if (req.cancel_token && req.cancel_token->is_cancelled()) {
        return -ECANCELED;
      }
      ssize_t n = op->resp.read(buf.get(), kIoBufSize);
      if (n < 0) {
        int e = errno ? errno : EIO;
        return -e;
      }
      if (n == 0) break;
      if (to_sink) {
        ssize_t w = req.sink->write(buf.get(), n);
        if (w != n) return w < 0 ? static_cast<int>(w) : -EIO;
        resp.sink_bytes += n;
      } else if (resp.body.size() < opts_.max_buffered_body) {
        size_t room = opts_.max_buffered_body - resp.body.size();
        resp.body.append(buf.get(), std::min<size_t>(n, room));
      }
    }
  }
  if (!to_sink && !resp.body.empty()) {
    std::string_view ce = resp.header("Content-Encoding");
    if (contains_token_ci(ce, "gzip")) {
      std::string decoded;
      int zr = gzip_decompress(resp.body, opts_.max_buffered_body, &decoded);
      if (zr < 0) {
        LOG_ERROR("failed to gunzip HTTP response from `: err `", req.url, zr);
        return zr;
      }
      resp.body = std::move(decoded);
    }
  }
  return 0;
}

}  // namespace clouddrive
}  // namespace OssFileSystem
