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

#include "common/rdma_rc_transport.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/sha.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <vector>

namespace OssFileSystem {
namespace rdma {

namespace {

std::string trim_str(std::string s) {
  while (!s.empty() &&
         (s.back() == '\n' || s.back() == '\r' || s.back() == ' ' ||
          s.back() == '\t')) {
    s.pop_back();
  }
  size_t i = 0;
  while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) ++i;
  return s.substr(i);
}

std::string read_text_file(const std::string &path) {
  std::ifstream ifs(path);
  if (!ifs.is_open()) return "";
  std::string line;
  std::getline(ifs, line);
  return trim_str(line);
}

bool send_all(int fd, const void *buf, size_t len) {
  const uint8_t *p = static_cast<const uint8_t *>(buf);
  size_t off = 0;
  while (off < len) {
    ssize_t n = ::send(fd, p + off, len - off, MSG_NOSIGNAL);
    if (n < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (n == 0) return false;
    off += static_cast<size_t>(n);
  }
  return true;
}

bool recv_all(int fd, void *buf, size_t len) {
  uint8_t *p = static_cast<uint8_t *>(buf);
  size_t off = 0;
  while (off < len) {
    ssize_t n = ::recv(fd, p + off, len - off, 0);
    if (n < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (n == 0) return false;
    off += static_cast<size_t>(n);
  }
  return true;
}

void fill_deterministic_pattern(uint8_t *buf, size_t len) {
  uint64_t state = 0x517CC1B727220A95ULL;
  size_t n64 = len / 8;
  auto *p64 = reinterpret_cast<uint64_t *>(buf);
  for (size_t i = 0; i < n64; ++i) {
    state ^= state >> 12;
    state ^= state << 25;
    state ^= state >> 27;
    p64[i] = state * 2685821657736338717ULL;
  }
  for (size_t i = n64 * 8; i < len; ++i) {
    buf[i] = static_cast<uint8_t>((i * 131 + 17) & 0xFF);
  }
}

double percentile_sorted(const std::vector<double> &sorted, double p) {
  if (sorted.empty()) return 0.0;
  size_t idx =
      static_cast<size_t>(p * static_cast<double>(sorted.size() - 1));
  if (idx >= sorted.size()) idx = sorted.size() - 1;
  return sorted[idx];
}

}  // namespace

std::string compute_sha256_hex(const void *data, size_t len) {
  unsigned char digest[SHA256_DIGEST_LENGTH];
  SHA256(static_cast<const unsigned char *>(data), len, digest);
  static const char kHex[] = "0123456789abcdef";
  std::string out(SHA256_DIGEST_LENGTH * 2, '0');
  for (size_t i = 0; i < SHA256_DIGEST_LENGTH; ++i) {
    out[i * 2] = kHex[(digest[i] >> 4) & 0xF];
    out[i * 2 + 1] = kHex[digest[i] & 0xF];
  }
  return out;
}

static bool parse_ip_to_gid16(const std::string &ip, uint8_t out[16],
                              bool *is_ipv4_mapped = nullptr) {
  std::memset(out, 0, 16);
  if (ip.empty()) return false;
  struct in_addr v4 {};
  if (::inet_pton(AF_INET, ip.c_str(), &v4) == 1) {
    out[10] = 0xFF;
    out[11] = 0xFF;
    std::memcpy(out + 12, &v4, 4);
    if (is_ipv4_mapped) *is_ipv4_mapped = true;
    return true;
  }
  struct in6_addr v6 {};
  if (::inet_pton(AF_INET6, ip.c_str(), &v6) == 1) {
    std::memcpy(out, &v6, 16);
    if (is_ipv4_mapped) {
      bool mapped = true;
      for (int i = 0; i < 10; ++i) {
        if (out[i] != 0) mapped = false;
      }
      *is_ipv4_mapped = mapped && out[10] == 0xFF && out[11] == 0xFF;
    }
    return true;
  }
  return false;
}

static bool gid16_is_zero(const uint8_t g[16]) {
  for (int i = 0; i < 16; ++i) {
    if (g[i] != 0) return false;
  }
  return true;
}

static bool gid16_is_ipv4_mapped(const uint8_t g[16]) {
  for (int i = 0; i < 10; ++i) {
    if (g[i] != 0) return false;
  }
  return g[10] == 0xFF && g[11] == 0xFF;
}

static bool gid16_is_ipv6_link_local(const uint8_t g[16]) {
  return g[0] == 0xFE && (g[1] & 0xC0) == 0x80;
}

int select_rocev2_gid_index_from_table(const std::vector<GidTableEntry> &entries,
                                       const std::string &local_ip,
                                       bool prefer_ipv6) {
  uint8_t want[16] = {};
  bool want_v4_mapped = false;
  const bool has_want = parse_ip_to_gid16(local_ip, want, &want_v4_mapped);
  const bool target_ipv6 = has_want ? !want_v4_mapped : prefer_ipv6;

  int family_routable = -1;
  int family_link_local = -1;
  int any_routable_v2 = -1;
  int any_v2 = -1;

  for (const auto &e : entries) {
    if (e.index < 0 || e.type != "RoCE v2") continue;
    uint8_t g[16] = {};
    if (!parse_ip_to_gid16(e.gid_text, g) || gid16_is_zero(g)) continue;

    if (has_want && std::memcmp(g, want, 16) == 0) {
      return e.index;  // Priority 1: Exact match with TCP socket's local IP!
    }
    const bool is_v4 = gid16_is_ipv4_mapped(g);
    const bool is_ll = (!is_v4) && gid16_is_ipv6_link_local(g);

    if (target_ipv6) {
      if (!is_v4 && !is_ll && family_routable < 0) {
        family_routable = e.index;
      } else if (!is_v4 && is_ll && family_link_local < 0) {
        family_link_local = e.index;
      }
    } else {
      if (is_v4 && family_routable < 0) {
        family_routable = e.index;
      }
    }
    if (!is_ll && any_routable_v2 < 0) any_routable_v2 = e.index;
    if (any_v2 < 0) any_v2 = e.index;
  }

  if (family_routable >= 0) return family_routable;
  if (family_link_local >= 0) return family_link_local;
  if (any_routable_v2 >= 0) return any_routable_v2;
  return any_v2 >= 0 ? any_v2 : 0;
}

int find_rocev2_gid_index(const std::string &dev_name,
                          const std::string &local_ip, bool prefer_ipv6,
                          uint8_t port) {
  std::string base = "/sys/class/infiniband/" + dev_name + "/ports/" +
                     std::to_string(port);
  std::vector<GidTableEntry> entries;
  entries.reserve(64);
  for (int idx = 0; idx < 64; ++idx) {
    std::string type_s =
        read_text_file(base + "/gid_attrs/types/" + std::to_string(idx));
    if (type_s.empty()) continue;
    std::string gid_s = read_text_file(base + "/gids/" + std::to_string(idx));
    if (gid_s.empty()) continue;
    entries.push_back(GidTableEntry{idx, std::move(type_s), std::move(gid_s)});
  }
  return select_rocev2_gid_index_from_table(entries, local_ip, prefer_ipv6);
}

int find_rocev2_gid_index_for_socket(const std::string &dev_name, int sock_fd,
                                     uint8_t port, const uint8_t *peer_gid16) {
  std::string local_ip;
  bool prefer_ipv6 = false;
  if (sock_fd >= 0) {
    struct sockaddr_storage ss {};
    socklen_t slen = sizeof(ss);
    if (::getsockname(sock_fd, reinterpret_cast<struct sockaddr *>(&ss),
                      &slen) == 0) {
      char buf[INET6_ADDRSTRLEN] = {};
      if (ss.ss_family == AF_INET) {
        auto *s4 = reinterpret_cast<const struct sockaddr_in *>(&ss);
        if (::inet_ntop(AF_INET, &s4->sin_addr, buf, sizeof(buf))) {
          local_ip = buf;
          prefer_ipv6 = false;
        }
      } else if (ss.ss_family == AF_INET6) {
        auto *s6 = reinterpret_cast<const struct sockaddr_in6 *>(&ss);
        if (::inet_ntop(AF_INET6, &s6->sin6_addr, buf, sizeof(buf))) {
          local_ip = buf;
          uint8_t tmp[16] = {};
          bool v4m = false;
          if (parse_ip_to_gid16(local_ip, tmp, &v4m)) {
            prefer_ipv6 = !v4m;
          } else {
            prefer_ipv6 = true;
          }
        }
      }
    }
  }
  if (peer_gid16 != nullptr && !gid16_is_zero(peer_gid16)) {
    const bool peer_is_ipv6 = !gid16_is_ipv4_mapped(peer_gid16);
    if (peer_is_ipv6 != prefer_ipv6) {
      // Align address family with peer's GID on dual-stack hosts so QP RTR
      // path always uses matching L3 family!
      prefer_ipv6 = peer_is_ipv6;
      local_ip.clear();
    }
  }
  return find_rocev2_gid_index(dev_name, local_ip, prefer_ipv6, port);
}

int find_rocev2_ipv4_gid_index(const std::string &dev_name, uint8_t port) {
  return find_rocev2_gid_index(dev_name, "", /*prefer_ipv6=*/false, port);
}

int detect_ibv_mtu_enum(const std::string &dev_name) {
  std::string net_dir = "/sys/class/infiniband/" + dev_name + "/device/net";
  DIR *d = ::opendir(net_dir.c_str());
  if (!d) return kIbvMtu1024;
  int best_mtu = 1500;
  struct dirent *ent = nullptr;
  while ((ent = ::readdir(d)) != nullptr) {
    if (ent->d_name[0] == '.') continue;
    std::string mtu_s =
        read_text_file(net_dir + "/" + std::string(ent->d_name) + "/mtu");
    if (!mtu_s.empty()) {
      int m = std::atoi(mtu_s.c_str());
      if (m > 0) {
        best_mtu = m;
        break;
      }
    }
  }
  ::closedir(d);
  if (best_mtu >= 4200) return kIbvMtu4096;
  if (best_mtu >= 2150) return kIbvMtu2048;
  if (best_mtu >= 1150) return kIbvMtu1024;
  return kIbvMtu512;
}

uint32_t ibv_mtu_enum_to_bytes(int mtu_enum) {
  switch (mtu_enum) {
    case kIbvMtu256:
      return 256;
    case kIbvMtu512:
      return 512;
    case kIbvMtu1024:
      return 1024;
    case kIbvMtu2048:
      return 2048;
    case kIbvMtu4096:
      return 4096;
    default:
      return 1024;
  }
}

RdmaRcEndpoint::~RdmaRcEndpoint() { close(); }

void RdmaRcEndpoint::deregister_all_external_mrs() {
  auto &ibv = IbvLoader::global();
  if (ibv.dereg_mr) {
    for (auto &[addr, entry] : ext_mrs_) {
      (void)addr;
      if (entry.mr) ibv.dereg_mr(entry.mr);
    }
  }
  ext_mrs_.clear();
}

int RdmaRcEndpoint::register_external_mr(void *addr, size_t len,
                                         uint32_t *rkey_out) {
  if (!pd_ || !addr || len == 0 || !rkey_out) return -EINVAL;
  auto it = ext_mrs_.find(addr);
  if (it != ext_mrs_.end()) {
    if (it->second.len >= len && it->second.mr) {
      *rkey_out = it->second.mr->rkey;
      return 0;
    }
    auto &ibv = IbvLoader::global();
    if (it->second.mr && ibv.dereg_mr) ibv.dereg_mr(it->second.mr);
    ext_mrs_.erase(it);
  }
  if (ext_mrs_.size() >= 64) {
    // Prevent unbounded MR table growth across many dynamic SHM expansions.
    return -ENOSPC;
  }
  auto &ibv = IbvLoader::global();
  if (!ibv.reg_mr) return -ENOSYS;
  IbvMr *mr =
      ibv.reg_mr(pd_, addr, len, kIbvAccessLocalWrite | kIbvAccessRemoteRead);
  if (!mr) return -EIO;
  ext_mrs_[addr] = ExtMrEntry{mr, len};
  *rkey_out = mr->rkey;
  return 0;
}

void RdmaRcEndpoint::close() {
  auto &ibv = IbvLoader::global();
  if (qp_ && ibv.destroy_qp) {
    ibv.destroy_qp(qp_);
    qp_ = nullptr;
  }
  deregister_all_external_mrs();
  if (mr_ && ibv.dereg_mr) {
    ibv.dereg_mr(mr_);
    mr_ = nullptr;
  }
  if (cq_ && ibv.destroy_cq) {
    ibv.destroy_cq(cq_);
    cq_ = nullptr;
  }
  if (pd_ && ibv.dealloc_pd) {
    ibv.dealloc_pd(pd_);
    pd_ = nullptr;
  }
  if (ctx_ && ibv.close_device) {
    ibv.close_device(ctx_);
    ctx_ = nullptr;
  }
  if (buf_) {
    std::free(buf_);
    buf_ = nullptr;
  }
  mr_bytes_ = 0;
  connected_ = false;
}

void RdmaRcEndpoint::fence_qp_to_error() {
  ++qp_generation_;
  ++fence_count_;
  connected_ = false;
  auto &ibv = IbvLoader::global();
  if (qp_ && ibv.modify_qp) {
    IbvQpAttr attr{};
    attr.qp_state = kIbvQpsErr;
    (void)ibv.modify_qp(qp_, &attr, kIbvQpState);
  }
}

int RdmaRcEndpoint::init(const std::string &dev_name, size_t mr_bytes,
                         uint8_t port, int gid_index, std::string *err_out) {
  close();
  auto &ibv = IbvLoader::global();
  if (!ibv.available()) {
    if (err_out) *err_out = "libibverbs unavailable: " + ibv.error();
    return -ENOSYS;
  }
  if (mr_bytes == 0) {
    if (err_out) *err_out = "mr_bytes must be > 0";
    return -EINVAL;
  }

  int num_devs = 0;
  IbvDevice **dev_list = ibv.get_device_list(&num_devs);
  if (!dev_list || num_devs <= 0) {
    if (dev_list) ibv.free_device_list(dev_list);
    if (err_out) *err_out = "no RDMA HCA devices found";
    return -ENODEV;
  }

  IbvDevice *target = nullptr;
  for (int i = 0; i < num_devs; ++i) {
    const char *name = ibv.get_device_name(dev_list[i]);
    if (!name) continue;
    if (dev_name.empty() || dev_name == name) {
      target = dev_list[i];
      dev_name_ = name;
      break;
    }
  }
  if (!target) {
    ibv.free_device_list(dev_list);
    if (err_out) *err_out = "RDMA device not found: " + dev_name;
    return -ENODEV;
  }

  ctx_ = ibv.open_device(target);
  ibv.free_device_list(dev_list);
  if (!ctx_) {
    if (err_out) *err_out = "ibv_open_device failed for " + dev_name_;
    return -EIO;
  }

  port_ = port;
  gid_index_ = (gid_index >= 0) ? gid_index
                                : find_rocev2_ipv4_gid_index(dev_name_, port_);
  local_mtu_enum_ = detect_ibv_mtu_enum(dev_name_);
  negotiated_mtu_enum_ = local_mtu_enum_;

  if (ibv.query_gid(ctx_, port_, gid_index_, &local_gid_) != 0) {
    if (err_out) {
      *err_out = "ibv_query_gid failed for " + dev_name_ + " gid[" +
                 std::to_string(gid_index_) + "]";
    }
    close();
    return -EIO;
  }

  pd_ = ibv.alloc_pd(ctx_);
  if (!pd_) {
    if (err_out) *err_out = "ibv_alloc_pd failed";
    close();
    return -ENOMEM;
  }

  cq_ = ibv.create_cq(ctx_, 512, nullptr, nullptr, 0);
  if (!cq_) {
    if (err_out) *err_out = "ibv_create_cq failed";
    close();
    return -ENOMEM;
  }

  // Page-align MR to 64 KiB (covers both 4K x86 and 64K ARM64 kernels).
  size_t aligned_len = (mr_bytes + 65535u) & ~size_t(65535u);
  void *raw_buf = nullptr;
  if (::posix_memalign(&raw_buf, 65536, aligned_len) != 0 || !raw_buf) {
    if (err_out) *err_out = "posix_memalign MR buffer failed";
    close();
    return -ENOMEM;
  }
  std::memset(raw_buf, 0, aligned_len);
  buf_ = static_cast<uint8_t *>(raw_buf);
  mr_bytes_ = mr_bytes;

  int access =
      kIbvAccessLocalWrite | kIbvAccessRemoteWrite | kIbvAccessRemoteRead;
  mr_ = ibv.reg_mr(pd_, buf_, mr_bytes_, access);
  if (!mr_) {
    if (err_out) {
      *err_out = std::string("ibv_reg_mr failed: ") + strerror(errno);
    }
    close();
    return -EIO;
  }

  IbvQpInitAttr init_attr{};
  init_attr.send_cq = cq_;
  init_attr.recv_cq = cq_;
  init_attr.cap.max_send_wr = 256;
  init_attr.cap.max_recv_wr = 16;
  init_attr.cap.max_send_sge = 1;
  init_attr.cap.max_recv_sge = 1;
  init_attr.qp_type = kIbvQptRc;
  qp_ = ibv.create_qp(pd_, &init_attr);
  if (!qp_) {
    if (err_out) {
      *err_out = std::string("ibv_create_qp(RC) failed: ") + strerror(errno);
    }
    close();
    return -EIO;
  }

  // Transition RC QP: RESET -> INIT.
  IbvQpAttr attr{};
  attr.qp_state = kIbvQpsInit;
  attr.pkey_index = 0;
  attr.port_num = port_;
  attr.qp_access_flags = access;
  int mask = kIbvQpState | kIbvQpPkeyIndex | kIbvQpPort | kIbvQpAccessFlags;
  int rc = ibv.modify_qp(qp_, &attr, mask);
  if (rc != 0) {
    if (err_out) {
      *err_out = "ibv_modify_qp(INIT) failed rc=" + std::to_string(rc);
    }
    close();
    return -EIO;
  }

  local_psn_ = static_cast<uint32_t>((::getpid() * 2654435761u) ^
                                     (qp_->qp_num * 97u)) &
               0xFFFFFFu;
  return 0;
}

RdmaQpWireInfo RdmaRcEndpoint::local_wire_info(
    const std::string &sha256_hex) const {
  RdmaQpWireInfo info{};
  info.magic = 0x52444D41u;
  info.qpn = qp_ ? qp_->qp_num : 0;
  info.psn = local_psn_;
  info.rkey = mr_ ? mr_->rkey : 0;
  info.remote_addr = reinterpret_cast<uint64_t>(buf_);
  info.mr_len = mr_bytes_;
  std::memcpy(info.gid, local_gid_.raw, 16);
  info.mtu_enum = static_cast<uint32_t>(local_mtu_enum_);
  if (!sha256_hex.empty()) {
    size_t n = std::min<size_t>(sha256_hex.size(), 64);
    std::memcpy(info.sha256_hex, sha256_hex.data(), n);
    info.sha256_hex[n] = '\0';
  }
  return info;
}

int RdmaRcEndpoint::connect(const RdmaQpWireInfo &peer, std::string *err_out) {
  auto &ibv = IbvLoader::global();
  if (!qp_ || peer.magic != 0x52444D41u) {
    if (err_out) *err_out = "invalid QP state or peer wire magic";
    return -EINVAL;
  }
  peer_ = peer;
  negotiated_mtu_enum_ =
      std::min<int>(local_mtu_enum_, static_cast<int>(peer.mtu_enum));
  if (negotiated_mtu_enum_ < kIbvMtu256 || negotiated_mtu_enum_ > kIbvMtu4096) {
    negotiated_mtu_enum_ = kIbvMtu1024;
  }

  // Transition RC QP: INIT -> RTR (Ready To Receive) over RoCEv2 GRH.
  IbvQpAttr rtr{};
  rtr.qp_state = kIbvQpsRtr;
  rtr.path_mtu = negotiated_mtu_enum_;
  rtr.dest_qp_num = peer.qpn;
  rtr.rq_psn = peer.psn;
  rtr.max_dest_rd_atomic = 16;
  rtr.min_rnr_timer = 12;
  uint8_t tc = traffic_class_;
  uint8_t sl = sl_;
  if (!tc_explicit_) {
    if (const char *env_tos = std::getenv("OSSFS_RDMA_TOS")) {
      long v = std::strtol(env_tos, nullptr, 0);
      if (v >= 0 && v <= 255) {
        tc = static_cast<uint8_t>(v);
        sl = static_cast<uint8_t>((tc >> 5) & 0x7u);
      }
    }
  }
  rtr.ah_attr.is_global = 1;
  rtr.ah_attr.dlid = 0;
  rtr.ah_attr.sl = sl;
  rtr.ah_attr.src_path_bits = 0;
  rtr.ah_attr.port_num = port_;
  std::memcpy(rtr.ah_attr.grh.dgid.raw, peer.gid, 16);
  rtr.ah_attr.grh.sgid_index = static_cast<uint8_t>(gid_index_);
  rtr.ah_attr.grh.hop_limit = 64;
  rtr.ah_attr.grh.traffic_class = tc;
  rtr.ah_attr.grh.flow_label = 0;

  int rtr_mask = kIbvQpState | kIbvQpAv | kIbvQpPathMtu | kIbvQpDestQpn |
                 kIbvQpRqPsn | kIbvQpMaxDestRdAtomic | kIbvQpMinRnrTimer;
  int rc = ibv.modify_qp(qp_, &rtr, rtr_mask);
  if (rc != 0) {
    if (err_out) {
      *err_out = "ibv_modify_qp(RTR) failed rc=" + std::to_string(rc);
    }
    return -EIO;
  }

  // Transition RC QP: RTR -> RTS (Ready To Send).
  IbvQpAttr rts{};
  rts.qp_state = kIbvQpsRts;
  rts.timeout = 14;
  rts.retry_cnt = 7;
  rts.rnr_retry = 7;
  rts.sq_psn = local_psn_;
  rts.max_rd_atomic = 16;

  int rts_mask = kIbvQpState | kIbvQpTimeout | kIbvQpRetryCnt |
                 kIbvQpRnrRetry | kIbvQpSqPsn | kIbvQpMaxQpRdAtomic;
  rc = ibv.modify_qp(qp_, &rts, rts_mask);
  if (rc != 0) {
    if (err_out) {
      *err_out = "ibv_modify_qp(RTS) failed rc=" + std::to_string(rc);
    }
    return -EIO;
  }

  connected_ = true;
  ++qp_generation_;
  return 0;
}

int RdmaRcEndpoint::post_one_sided_sync(uint32_t opcode, size_t local_off,
                                        size_t remote_off, size_t len,
                                        int timeout_ms, std::string *err_out) {
  if (!connected_ || !qp_ || !mr_) {
    if (err_out) *err_out = "RDMA endpoint not connected";
    return -ENOTCONN;
  }
  if (local_off + len > mr_bytes_ || remote_off + len > peer_.mr_len) {
    if (err_out) *err_out = "RDMA offset/length exceeds registered MR bounds";
    return -EINVAL;
  }
  return post_one_sided_sync_addr(opcode, local_off,
                                  peer_.remote_addr + remote_off, peer_.rkey,
                                  len, timeout_ms, err_out);
}

int RdmaRcEndpoint::post_one_sided_sync_addr(uint32_t opcode, size_t local_off,
                                             uint64_t remote_addr,
                                             uint32_t remote_rkey, size_t len,
                                             int timeout_ms,
                                             std::string *err_out) {
  if (!connected_ || !qp_ || !mr_) {
    if (err_out) *err_out = "RDMA endpoint not connected";
    return -ENOTCONN;
  }
  if (local_off + len > mr_bytes_ || remote_addr == 0 || remote_rkey == 0) {
    if (err_out) *err_out = "RDMA offset/length or remote MR descriptor invalid";
    return -EINVAL;
  }

  // Pipeline 1 MiB sub-chunks up to QD=4 on large (>= 2 MiB) transfers so
  // ConnectX hardware max_rd_atomic stays saturated without serial stalls.
  constexpr size_t kPipeChunkBytes = 1024u * 1024u;
  constexpr uint32_t kMaxInFlight = 4;
  const size_t chunk_sz =
      (len >= 2u * kPipeChunkBytes) ? kPipeChunkBytes : len;
  size_t next_off = 0;
  uint32_t in_flight = 0;
  auto deadline = std::chrono::steady_clock::now() +
                  std::chrono::milliseconds(timeout_ms);

  auto post_one = [&](size_t off, size_t step) -> int {
    IbvSge sge{};
    sge.addr = reinterpret_cast<uint64_t>(buf_ + local_off + off);
    sge.length = static_cast<uint32_t>(step);
    sge.lkey = mr_->lkey;

    IbvSendWr wr{};
    wr.wr_id = next_wr_id_++;
    wr.sg_list = &sge;
    wr.num_sge = 1;
    wr.opcode = opcode;
    wr.send_flags = kIbvSendSignaled;
    wr.wr.rdma.remote_addr = remote_addr + off;
    wr.wr.rdma.rkey = remote_rkey;

    IbvSendWr *bad = nullptr;
    int prc = ibv_post_send(qp_, &wr, &bad);
    if (prc != 0) {
      if (err_out) *err_out = "ibv_post_send failed rc=" + std::to_string(prc);
      return -EIO;
    }
    return 0;
  };

  while (next_off < len || in_flight > 0) {
    while (next_off < len && in_flight < kMaxInFlight) {
      size_t step = std::min(len - next_off, chunk_sz);
      int prc = post_one(next_off, step);
      if (prc < 0) return prc;
      next_off += step;
      ++in_flight;
    }

    IbvWc wcs[8]{};
    int n = ibv_poll_cq(cq_, 8, wcs);
    if (n < 0) {
      if (err_out) *err_out = "ibv_poll_cq error";
      return -EIO;
    }
    if (n > 0) {
      for (int i = 0; i < n; ++i) {
        if (in_flight > 0) --in_flight;
        if (wcs[i].status != kIbvWcSuccess) {
          fence_qp_to_error();
          if (err_out) {
            *err_out = "RDMA completion failed status=" +
                       std::to_string(wcs[i].status) +
                       " vendor_err=" + std::to_string(wcs[i].vendor_err);
          }
          return -EIO;
        }
      }
      continue;
    }
    if (std::chrono::steady_clock::now() >= deadline) {
      // Fence QP to IBV_QPS_ERR before returning so an in-flight NIC DMA write
      // cannot silently corrupt receive MR memory reused by subsequent ops.
      fence_qp_to_error();
      if (err_out) *err_out = "RDMA CQ poll timed out";
      return -ETIMEDOUT;
    }
  }
  return 0;
}

int RdmaRcEndpoint::rdma_read(size_t local_off, size_t remote_off, size_t len,
                              int timeout_ms, std::string *err_out) {
  return post_one_sided_sync(kIbvWrRdmaRead, local_off, remote_off, len,
                             timeout_ms, err_out);
}

int RdmaRcEndpoint::rdma_read_remote(size_t local_off, uint64_t remote_addr,
                                     uint32_t remote_rkey, size_t len,
                                     int timeout_ms, std::string *err_out) {
  return post_one_sided_sync_addr(kIbvWrRdmaRead, local_off, remote_addr,
                                  remote_rkey, len, timeout_ms, err_out);
}

int RdmaRcEndpoint::rdma_write(size_t local_off, size_t remote_off, size_t len,
                               int timeout_ms, std::string *err_out) {
  return post_one_sided_sync(kIbvWrRdmaWrite, local_off, remote_off, len,
                             timeout_ms, err_out);
}

int RdmaRcEndpoint::benchmark_rtt_4k(uint32_t iters, double *min_us,
                                     double *p50_us, double *p99_us,
                                     double *avg_us, std::string *err_out) {
  if (!connected_ || mr_bytes_ < 4096 || peer_.mr_len < 4096) {
    if (err_out) *err_out = "not connected or MR < 4 KiB";
    return -EINVAL;
  }
  iters = std::max<uint32_t>(10, iters);
  std::vector<double> samples;
  samples.reserve(iters);

  // 16 warmup reads.
  for (uint32_t i = 0; i < 16; ++i) {
    int r = rdma_read(0, 0, 4096, 5000, err_out);
    if (r < 0) return r;
  }

  double sum = 0.0;
  for (uint32_t i = 0; i < iters; ++i) {
    size_t off = (static_cast<size_t>(i) * 4096u) % (std::min(mr_bytes_, peer_.mr_len) - 4096u + 1u);
    auto t0 = std::chrono::steady_clock::now();
    int r = rdma_read(off, off, 4096, 5000, err_out);
    if (r < 0) return r;
    double us = std::chrono::duration<double, std::micro>(
                    std::chrono::steady_clock::now() - t0)
                    .count();
    samples.push_back(us);
    sum += us;
  }
  std::sort(samples.begin(), samples.end());
  if (min_us) *min_us = samples.front();
  if (p50_us) *p50_us = percentile_sorted(samples, 0.50);
  if (p99_us) *p99_us = percentile_sorted(samples, 0.99);
  if (avg_us) *avg_us = sum / static_cast<double>(samples.size());
  return 0;
}

int RdmaRcEndpoint::benchmark_pipelined(bool is_write, size_t chunk_bytes,
                                        uint32_t iters, uint32_t queue_depth,
                                        double *bw_mibs, double *bw_gbps,
                                        double *p50_us, double *p99_us,
                                        std::string *err_out) {
  if (!connected_) {
    if (err_out) *err_out = "not connected";
    return -ENOTCONN;
  }
  size_t usable = std::min(mr_bytes_, peer_.mr_len);
  if (chunk_bytes == 0 || chunk_bytes > usable) {
    chunk_bytes = std::min<size_t>(usable, 4u * 1024u * 1024u);
  }
  queue_depth = std::clamp<uint32_t>(queue_depth, 1, 64);
  iters = std::max<uint32_t>(queue_depth, iters);
  size_t slots = std::max<size_t>(1, usable / chunk_bytes);

  struct SlotState {
    std::chrono::steady_clock::time_point posted_at;
  };
  std::vector<SlotState> inflight(queue_depth);
  std::vector<double> lat_us;
  lat_us.reserve(iters);

  uint32_t posted = 0;
  uint32_t completed = 0;
  uint32_t opcode = is_write ? kIbvWrRdmaWrite : kIbvWrRdmaRead;

  auto post_slot = [&](uint32_t slot_idx) -> int {
    size_t off = (static_cast<size_t>(posted) % slots) * chunk_bytes;
    IbvSge sge{};
    sge.addr = reinterpret_cast<uint64_t>(buf_ + off);
    sge.length = static_cast<uint32_t>(chunk_bytes);
    sge.lkey = mr_->lkey;

    IbvSendWr wr{};
    wr.wr_id = slot_idx;
    wr.sg_list = &sge;
    wr.num_sge = 1;
    wr.opcode = opcode;
    wr.send_flags = kIbvSendSignaled;
    wr.wr.rdma.remote_addr = peer_.remote_addr + off;
    wr.wr.rdma.rkey = peer_.rkey;

    inflight[slot_idx].posted_at = std::chrono::steady_clock::now();
    IbvSendWr *bad = nullptr;
    int prc = ibv_post_send(qp_, &wr, &bad);
    if (prc != 0) {
      if (err_out) *err_out = "ibv_post_send failed rc=" + std::to_string(prc);
      return -EIO;
    }
    posted++;
    return 0;
  };

  auto t_start = std::chrono::steady_clock::now();
  while (posted < queue_depth && posted < iters) {
    int r = post_slot(posted);
    if (r < 0) return r;
  }

  IbvWc wcs[32];
  auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
  while (completed < iters) {
    int n = ibv_poll_cq(cq_, 32, wcs);
    if (n < 0) {
      if (err_out) *err_out = "ibv_poll_cq error in benchmark";
      return -EIO;
    }
    if (n == 0) {
      if (std::chrono::steady_clock::now() >= deadline) {
        if (err_out) *err_out = "benchmark CQ poll timed out";
        return -ETIMEDOUT;
      }
      continue;
    }
    auto now = std::chrono::steady_clock::now();
    for (int i = 0; i < n; ++i) {
      if (wcs[i].status != kIbvWcSuccess) {
        if (err_out) {
          *err_out = "benchmark WC failed status=" +
                     std::to_string(wcs[i].status) +
                     " vendor_err=" + std::to_string(wcs[i].vendor_err);
        }
        return -EIO;
      }
      uint32_t sidx = static_cast<uint32_t>(wcs[i].wr_id);
      if (sidx < queue_depth) {
        double us = std::chrono::duration<double, std::micro>(
                        now - inflight[sidx].posted_at)
                        .count();
        lat_us.push_back(us);
      }
      completed++;
      if (posted < iters) {
        int r = post_slot(sidx);
        if (r < 0) return r;
      }
    }
  }
  double elapsed_s = std::chrono::duration<double>(
                         std::chrono::steady_clock::now() - t_start)
                         .count();
  double total_bytes =
      static_cast<double>(iters) * static_cast<double>(chunk_bytes);
  std::sort(lat_us.begin(), lat_us.end());
  if (bw_mibs) *bw_mibs = (total_bytes / (1024.0 * 1024.0)) / elapsed_s;
  if (bw_gbps) *bw_gbps = (total_bytes * 8.0 / 1e9) / elapsed_s;
  if (p50_us) *p50_us = percentile_sorted(lat_us, 0.50);
  if (p99_us) *p99_us = percentile_sorted(lat_us, 0.99);
  return 0;
}

int run_rdma_peer_server(const std::string &dev_name, uint16_t listen_port,
                         size_t mr_bytes, const std::string &backing_file,
                         bool serve_once, std::string *err_out) {
  int lfd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (lfd < 0) {
    if (err_out) *err_out = std::string("socket: ") + strerror(errno);
    return -errno;
  }
  int opt = 1;
  (void)::setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

  struct sockaddr_in sin {};
  sin.sin_family = AF_INET;
  sin.sin_addr.s_addr = htonl(INADDR_ANY);
  sin.sin_port = htons(listen_port);
  if (::bind(lfd, reinterpret_cast<struct sockaddr *>(&sin), sizeof(sin)) < 0) {
    int e = errno;
    ::close(lfd);
    if (err_out) *err_out = std::string("bind: ") + strerror(e);
    return -e;
  }
  if (::listen(lfd, 8) < 0) {
    int e = errno;
    ::close(lfd);
    if (err_out) *err_out = std::string("listen: ") + strerror(e);
    return -e;
  }

  do {
    RdmaRcEndpoint ep;
    std::string eerr;
    int rc = ep.init(dev_name, mr_bytes, 1, -1, &eerr);
    if (rc < 0) {
      ::close(lfd);
      if (err_out) *err_out = eerr;
      return rc;
    }

    if (!backing_file.empty()) {
      int ffd = ::open(backing_file.c_str(), O_RDONLY);
      if (ffd >= 0) {
        size_t off = 0;
        while (off < mr_bytes) {
          ssize_t rn = ::read(ffd, ep.buffer() + off, mr_bytes - off);
          if (rn <= 0) break;
          off += static_cast<size_t>(rn);
        }
        ::close(ffd);
      } else {
        fill_deterministic_pattern(ep.buffer(), mr_bytes);
      }
    } else {
      fill_deterministic_pattern(ep.buffer(), mr_bytes);
    }

    std::string sha = compute_sha256_hex(ep.buffer(), mr_bytes);
    auto local_info = ep.local_wire_info(sha);
    std::printf(
        "READY dev=%s port=%u qpn=%u gid_idx=%d mtu=%u mr_bytes=%zu sha256=%s\n",
        ep.device_name().c_str(), static_cast<unsigned>(listen_port),
        local_info.qpn, ep.gid_index(),
        ibv_mtu_enum_to_bytes(ep.negotiated_mtu_enum()), mr_bytes, sha.c_str());
    std::fflush(stdout);

    int cfd = ::accept(lfd, nullptr, nullptr);
    if (cfd < 0) {
      if (errno == EINTR) continue;
      ::close(lfd);
      if (err_out) *err_out = std::string("accept: ") + strerror(errno);
      return -errno;
    }
    int one = 1;
    (void)::setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    RdmaQpWireInfo peer_info{};
    if (!recv_all(cfd, &peer_info, sizeof(peer_info)) ||
        !send_all(cfd, &local_info, sizeof(local_info))) {
      ::close(cfd);
      if (serve_once) {
        ::close(lfd);
        if (err_out) *err_out = "handshake failed";
        return -EIO;
      }
      continue;
    }

    if (ep.connect(peer_info, &eerr) < 0) {
      ::close(cfd);
      if (serve_once) {
        ::close(lfd);
        if (err_out) *err_out = eerr;
        return -EIO;
      }
      continue;
    }

    // Signal RTR+RTS ready so client starts zero-CPU one-sided RDMA ops.
    const char go_byte = 'G';
    (void)send_all(cfd, &go_byte, 1);

    // Wait for client completion byte ('D') or EOF. Server CPU sleeps completely
    // while ConnectX NIC services 100GbE one-sided RDMA_READ/RDMA_WRITE!
    char done_byte = 0;
    (void)recv_all(cfd, &done_byte, 1);
    ::close(cfd);
  } while (!serve_once);

  ::close(lfd);
  return 0;
}

RdmaBenchResult run_rdma_peer_client_bench(
    const std::string &dev_name, const std::string &server_host,
    uint16_t server_port, size_t mr_bytes, size_t chunk_bytes, uint32_t iters,
    uint32_t queue_depth) {
  RdmaBenchResult res;
  res.mr_bytes = mr_bytes;

  RdmaRcEndpoint ep;
  std::string err;
  if (ep.init(dev_name, mr_bytes, 1, -1, &err) < 0) {
    res.error = err;
    return res;
  }
  res.device_name = ep.device_name();
  res.gid_index = ep.gid_index();

  struct addrinfo hints {};
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  struct addrinfo *ai = nullptr;
  std::string port_s = std::to_string(server_port);
  if (::getaddrinfo(server_host.c_str(), port_s.c_str(), &hints, &ai) != 0 ||
      !ai) {
    res.error = "getaddrinfo failed for " + server_host;
    return res;
  }

  int fd = ::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
  if (fd < 0) {
    ::freeaddrinfo(ai);
    res.error = std::string("socket failed: ") + strerror(errno);
    return res;
  }
  int one = 1;
  (void)::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
  if (::connect(fd, ai->ai_addr, ai->ai_addrlen) < 0) {
    int e = errno;
    ::close(fd);
    ::freeaddrinfo(ai);
    res.error = std::string("TCP connect failed: ") + strerror(e);
    return res;
  }
  ::freeaddrinfo(ai);

  auto local_info = ep.local_wire_info();
  RdmaQpWireInfo peer_info{};
  if (!send_all(fd, &local_info, sizeof(local_info)) ||
      !recv_all(fd, &peer_info, sizeof(peer_info))) {
    ::close(fd);
    res.error = "QP wire handshake failed";
    return res;
  }

  if (ep.connect(peer_info, &err) < 0) {
    ::close(fd);
    res.error = err;
    return res;
  }
  res.local_qpn = local_info.qpn;
  res.peer_qpn = peer_info.qpn;
  res.mtu_bytes = ibv_mtu_enum_to_bytes(ep.negotiated_mtu_enum());
  res.remote_sha256 = std::string(peer_info.sha256_hex);

  // Wait for server RTS ready byte.
  char go_byte = 0;
  if (!recv_all(fd, &go_byte, 1) || go_byte != 'G') {
    ::close(fd);
    res.error = "server did not confirm RTS ready";
    return res;
  }

  // 1. Full zero-CPU one-sided RDMA_READ pull of remote peer cache MR + SHA-256 verify!
  size_t verify_len = std::min<size_t>(mr_bytes, peer_info.mr_len);
  std::memset(ep.buffer(), 0, verify_len);
  if (ep.rdma_read(0, 0, verify_len, 10000, &err) < 0) {
    ::close(fd);
    res.error = "full RDMA_READ failed: " + err;
    return res;
  }
  res.local_sha256 = compute_sha256_hex(ep.buffer(), verify_len);
  res.sha256_verified =
      (!res.remote_sha256.empty() && res.local_sha256 == res.remote_sha256);

  // 2. 4 KiB one-sided RDMA_READ RTT latency benchmark.
  if (ep.benchmark_rtt_4k(500, &res.rtt_4k_min_us, &res.rtt_4k_p50_us,
                          &res.rtt_4k_p99_us, &res.rtt_4k_avg_us, &err) < 0) {
    ::close(fd);
    res.error = "4K RTT bench failed: " + err;
    return res;
  }

  // 3. Pipelined 100GbE one-sided RDMA_READ throughput benchmark.
  if (ep.benchmark_pipelined(/*is_write=*/false, chunk_bytes, iters,
                             queue_depth, &res.read_bw_mibs, &res.read_bw_gbps,
                             &res.read_p50_us, &res.read_p99_us, &err) < 0) {
    ::close(fd);
    res.error = "RDMA_READ bench failed: " + err;
    return res;
  }

  // 4. Pipelined 100GbE one-sided RDMA_WRITE throughput benchmark.
  if (ep.benchmark_pipelined(/*is_write=*/true, chunk_bytes, iters,
                             queue_depth, &res.write_bw_mibs,
                             &res.write_bw_gbps, &res.write_p50_us,
                             &res.write_p99_us, &err) < 0) {
    ::close(fd);
    res.error = "RDMA_WRITE bench failed: " + err;
    return res;
  }

  const char done_byte = 'D';
  (void)send_all(fd, &done_byte, 1);
  ::close(fd);

  res.ok = true;
  return res;
}

std::string format_rdma_bench_json(const RdmaBenchResult &r) {
  std::ostringstream oss;
  oss << "{"
      << "\"ok\":" << (r.ok ? "true" : "false") << ","
      << "\"error\":\"" << r.error << "\","
      << "\"device\":\"" << r.device_name << "\","
      << "\"gid_index\":" << r.gid_index << ","
      << "\"mtu_bytes\":" << r.mtu_bytes << ","
      << "\"local_qpn\":" << r.local_qpn << ","
      << "\"peer_qpn\":" << r.peer_qpn << ","
      << "\"mr_bytes\":" << r.mr_bytes << ","
      << "\"sha256_verified\":" << (r.sha256_verified ? "true" : "false") << ","
      << "\"local_sha256\":\"" << r.local_sha256 << "\","
      << "\"remote_sha256\":\"" << r.remote_sha256 << "\","
      << "\"rtt_4k_min_us\":" << r.rtt_4k_min_us << ","
      << "\"rtt_4k_p50_us\":" << r.rtt_4k_p50_us << ","
      << "\"rtt_4k_p99_us\":" << r.rtt_4k_p99_us << ","
      << "\"rtt_4k_avg_us\":" << r.rtt_4k_avg_us << ","
      << "\"read_bw_mibs\":" << r.read_bw_mibs << ","
      << "\"read_bw_gbps\":" << r.read_bw_gbps << ","
      << "\"read_p50_us\":" << r.read_p50_us << ","
      << "\"read_p99_us\":" << r.read_p99_us << ","
      << "\"write_bw_mibs\":" << r.write_bw_mibs << ","
      << "\"write_bw_gbps\":" << r.write_bw_gbps << ","
      << "\"write_p50_us\":" << r.write_p50_us << ","
      << "\"write_p99_us\":" << r.write_p99_us
      << "}\n";
  return oss.str();
}

}  // namespace rdma
}  // namespace OssFileSystem
