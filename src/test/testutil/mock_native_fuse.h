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
#include <sys/socket.h>
#include <unistd.h>

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "common/virtiofs_transport.h"

namespace OssFileSystem {
namespace testutil {

// P55 (P2-38): Rootless `/dev/fuse` wire-protocol mock fixture using a
// `SOCK_SEQPACKET` Unix socketpair (inspired by ByteFuse mock_native_fuse.h).
// Allows unit tests to inject raw FUSE wire frames (FUSE_INIT, FUSE_LOOKUP,
// FUSE_FORGET, FUSE_DESTROY) and inspect binary `fuse_out_header` replies
// without requiring `/dev/fuse`, CAP_SYS_ADMIN, or a real kernel mount.
class MockNativeFuse {
 public:
  MockNativeFuse() = default;
  ~MockNativeFuse() { close(); }

  MockNativeFuse(const MockNativeFuse &) = delete;
  MockNativeFuse &operator=(const MockNativeFuse &) = delete;

  bool open() {
    close();
    return ::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, fds_) == 0;
  }

  void close() {
    for (int &fd : fds_) {
      if (fd >= 0) {
        ::close(fd);
        fd = -1;
      }
    }
  }

  int kernel_fd() const { return fds_[0]; }
  int daemon_fd() const { return fds_[1]; }

  bool send_fuse_request(uint32_t opcode, uint64_t unique, uint64_t nodeid,
                         const void *payload = nullptr,
                         size_t payload_len = 0) {
    if (fds_[0] < 0) return false;
    virtiofs::FuseInHeader hdr{};
    hdr.len = static_cast<uint32_t>(sizeof(hdr) + payload_len);
    hdr.opcode = opcode;
    hdr.unique = unique;
    hdr.nodeid = nodeid;
    std::vector<uint8_t> frame(hdr.len, 0);
    std::memcpy(frame.data(), &hdr, sizeof(hdr));
    if (payload && payload_len > 0) {
      std::memcpy(frame.data() + sizeof(hdr), payload, payload_len);
    }
    ssize_t wn = ::send(fds_[0], frame.data(), frame.size(), 0);
    return wn == static_cast<ssize_t>(frame.size());
  }

  bool dispatch_one_on(virtiofs::VirtioFsDispatcher &disp) {
    if (fds_[1] < 0) return false;
    std::vector<uint8_t> in_buf(65536);
    ssize_t rn = ::recv(fds_[1], in_buf.data(), in_buf.size(), 0);
    if (rn <= 0) return false;
    std::vector<uint8_t> out_buf(65536, 0);
    struct iovec in_iov { in_buf.data(), static_cast<size_t>(rn) };
    struct iovec out_iov { out_buf.data(), out_buf.size() };
    size_t written = disp.process_virtqueue_request(&in_iov, 1, &out_iov, 1);
    if (written == 0) return true;  // e.g. FORGET (no reply)
    ssize_t wn = ::send(fds_[1], out_buf.data(), written, 0);
    return wn == static_cast<ssize_t>(written);
  }

  bool recv_fuse_reply(virtiofs::FuseOutHeader *hdr_out,
                       std::vector<uint8_t> *body_out = nullptr) {
    if (fds_[0] < 0 || !hdr_out) return false;
    std::vector<uint8_t> buf(65536);
    ssize_t rn = ::recv(fds_[0], buf.data(), buf.size(), 0);
    if (rn < static_cast<ssize_t>(sizeof(*hdr_out))) return false;
    std::memcpy(hdr_out, buf.data(), sizeof(*hdr_out));
    if (body_out) {
      body_out->assign(buf.begin() + sizeof(*hdr_out), buf.begin() + rn);
    }
    return true;
  }

 private:
  int fds_[2] = {-1, -1};
};

}  // namespace testutil
}  // namespace OssFileSystem
