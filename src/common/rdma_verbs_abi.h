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

#include <dlfcn.h>

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>

namespace OssFileSystem {
namespace rdma {

// P11-2: Zero-compile-dependency runtime ABI definitions for `libibverbs.so.1`
// (rdma-core IBVERBS_1.1, LP64 x86_64 & aarch64). Every struct size and key
// field offset is static_assert-verified against `<infiniband/verbs.h>`.

struct IbvDevice;
struct IbvContext;
struct IbvPd;
struct IbvCq;
struct IbvQp;
struct IbvSrq;
struct IbvCompChannel;

// Memory access flags (enum ibv_access_flags).
constexpr int kIbvAccessLocalWrite = 1 << 0;
constexpr int kIbvAccessRemoteWrite = 1 << 1;
constexpr int kIbvAccessRemoteRead = 1 << 2;

// QP types (enum ibv_qp_type).
constexpr int kIbvQptRc = 2;

// QP states (enum ibv_qp_state).
constexpr int kIbvQpsReset = 0;
constexpr int kIbvQpsInit = 1;
constexpr int kIbvQpsRtr = 2;
constexpr int kIbvQpsRts = 3;
constexpr int kIbvQpsSqd = 4;
constexpr int kIbvQpsSqe = 5;
constexpr int kIbvQpsErr = 6;

// MTU enums (enum ibv_mtu).
constexpr int kIbvMtu256 = 1;
constexpr int kIbvMtu512 = 2;
constexpr int kIbvMtu1024 = 3;
constexpr int kIbvMtu2048 = 4;
constexpr int kIbvMtu4096 = 5;

// QP modify attr masks (enum ibv_qp_attr_mask).
constexpr int kIbvQpState = 1 << 0;
constexpr int kIbvQpAccessFlags = 1 << 3;
constexpr int kIbvQpPkeyIndex = 1 << 4;
constexpr int kIbvQpPort = 1 << 5;
constexpr int kIbvQpAv = 1 << 7;
constexpr int kIbvQpPathMtu = 1 << 8;
constexpr int kIbvQpTimeout = 1 << 9;
constexpr int kIbvQpRetryCnt = 1 << 10;
constexpr int kIbvQpRnrRetry = 1 << 11;
constexpr int kIbvQpRqPsn = 1 << 12;
constexpr int kIbvQpMaxQpRdAtomic = 1 << 13;
constexpr int kIbvQpMinRnrTimer = 1 << 15;
constexpr int kIbvQpSqPsn = 1 << 16;
constexpr int kIbvQpMaxDestRdAtomic = 1 << 17;
constexpr int kIbvQpDestQpn = 1 << 20;

// Work request opcodes (enum ibv_wr_opcode).
constexpr uint32_t kIbvWrRdmaWrite = 0;
constexpr uint32_t kIbvWrSend = 2;
constexpr uint32_t kIbvWrRdmaRead = 4;

// Send flags (enum ibv_send_flags).
constexpr uint32_t kIbvSendSignaled = 1u << 1;

// Completion status (enum ibv_wc_status).
constexpr uint32_t kIbvWcSuccess = 0;

struct IbvGid {
  uint8_t raw[16];
};
static_assert(sizeof(IbvGid) == 16, "IbvGid size mismatch");

struct IbvSge {
  uint64_t addr;
  uint32_t length;
  uint32_t lkey;
};
static_assert(sizeof(IbvSge) == 16, "IbvSge size mismatch");

struct IbvSendWr {
  uint64_t wr_id;
  IbvSendWr *next;
  IbvSge *sg_list;
  int32_t num_sge;
  uint32_t opcode;
  uint32_t send_flags;
  uint32_t imm_data;
  union {
    struct {
      uint64_t remote_addr;
      uint32_t rkey;
    } rdma;
    uint8_t pad[88];
  } wr;
};
static_assert(sizeof(IbvSendWr) == 128, "IbvSendWr size mismatch");
static_assert(offsetof(IbvSendWr, wr) == 40, "IbvSendWr.wr offset mismatch");

struct IbvRecvWr {
  uint64_t wr_id;
  IbvRecvWr *next;
  IbvSge *sg_list;
  int32_t num_sge;
  uint32_t pad;
};
static_assert(sizeof(IbvRecvWr) == 32, "IbvRecvWr size mismatch");

struct IbvWc {
  uint64_t wr_id;
  uint32_t status;
  uint32_t opcode;
  uint32_t vendor_err;
  uint32_t byte_len;
  uint32_t imm_data;
  uint32_t qp_num;
  uint32_t src_qp;
  uint32_t wc_flags;
  uint16_t pkey_index;
  uint16_t slid;
  uint8_t sl;
  uint8_t dlid_path_bits;
  uint8_t pad[2];
};
static_assert(sizeof(IbvWc) == 48, "IbvWc size mismatch");
static_assert(offsetof(IbvWc, status) == 8, "IbvWc.status offset mismatch");
static_assert(offsetof(IbvWc, byte_len) == 20, "IbvWc.byte_len offset mismatch");

struct IbvMr {
  IbvContext *context;
  IbvPd *pd;
  void *addr;
  size_t length;
  uint32_t handle;
  uint32_t lkey;
  uint32_t rkey;
  uint32_t pad;
};
static_assert(sizeof(IbvMr) == 48, "IbvMr size mismatch");
static_assert(offsetof(IbvMr, lkey) == 36, "IbvMr.lkey offset mismatch");
static_assert(offsetof(IbvMr, rkey) == 40, "IbvMr.rkey offset mismatch");

struct IbvQpCap {
  uint32_t max_send_wr;
  uint32_t max_recv_wr;
  uint32_t max_send_sge;
  uint32_t max_recv_sge;
  uint32_t max_inline_data;
};
static_assert(sizeof(IbvQpCap) == 20, "IbvQpCap size mismatch");

struct IbvQpInitAttr {
  void *qp_context;
  IbvCq *send_cq;
  IbvCq *recv_cq;
  IbvSrq *srq;
  IbvQpCap cap;
  int32_t qp_type;
  int32_t sq_sig_all;
  uint32_t pad;
};
static_assert(sizeof(IbvQpInitAttr) == 64, "IbvQpInitAttr size mismatch");
static_assert(offsetof(IbvQpInitAttr, qp_type) == 52,
              "IbvQpInitAttr.qp_type offset mismatch");

struct IbvGlobalRoute {
  IbvGid dgid;
  uint32_t flow_label;
  uint8_t sgid_index;
  uint8_t hop_limit;
  uint8_t traffic_class;
  uint8_t pad;
};
static_assert(sizeof(IbvGlobalRoute) == 24, "IbvGlobalRoute size mismatch");

struct IbvAhAttr {
  IbvGlobalRoute grh;
  uint16_t dlid;
  uint8_t sl;
  uint8_t src_path_bits;
  uint8_t static_rate;
  uint8_t is_global;
  uint8_t port_num;
  uint8_t pad;
};
static_assert(sizeof(IbvAhAttr) == 32, "IbvAhAttr size mismatch");
static_assert(offsetof(IbvAhAttr, is_global) == 29,
              "IbvAhAttr.is_global offset mismatch");
static_assert(offsetof(IbvAhAttr, port_num) == 30,
              "IbvAhAttr.port_num offset mismatch");

struct IbvQpAttr {
  int32_t qp_state;
  int32_t cur_qp_state;
  int32_t path_mtu;
  int32_t path_mig_state;
  uint32_t qkey;
  uint32_t rq_psn;
  uint32_t sq_psn;
  uint32_t dest_qp_num;
  int32_t qp_access_flags;
  IbvQpCap cap;
  IbvAhAttr ah_attr;
  IbvAhAttr alt_ah_attr;
  uint16_t pkey_index;
  uint16_t alt_pkey_index;
  uint8_t en_sqd_async_notify;
  uint8_t sq_draining;
  uint8_t max_rd_atomic;
  uint8_t max_dest_rd_atomic;
  uint8_t min_rnr_timer;
  uint8_t port_num;
  uint8_t timeout;
  uint8_t retry_cnt;
  uint8_t rnr_retry;
  uint8_t alt_port_num;
  uint8_t alt_timeout;
  uint8_t pad[1];
  uint32_t rate_limit;
  uint32_t pad2;
};
static_assert(sizeof(IbvQpAttr) == 144, "IbvQpAttr size mismatch");
static_assert(offsetof(IbvQpAttr, ah_attr) == 56,
              "IbvQpAttr.ah_attr offset mismatch");
static_assert(offsetof(IbvQpAttr, pkey_index) == 120,
              "IbvQpAttr.pkey_index offset mismatch");
static_assert(offsetof(IbvQpAttr, port_num) == 129,
              "IbvQpAttr.port_num offset mismatch");
static_assert(offsetof(IbvQpAttr, timeout) == 130,
              "IbvQpAttr.timeout offset mismatch");
static_assert(offsetof(IbvQpAttr, retry_cnt) == 131,
              "IbvQpAttr.retry_cnt offset mismatch");
static_assert(offsetof(IbvQpAttr, rnr_retry) == 132,
              "IbvQpAttr.rnr_retry offset mismatch");

// Partial layout of `struct ibv_context_ops` matching exact LP64 offsets for
// `poll_cq` (88), `post_send` (200), and `post_recv` (208).
struct IbvContextOps {
  void *pad0[11];  // bytes 0..87
  int (*poll_cq)(IbvCq *cq, int num_entries, IbvWc *wc);  // byte 88
  void *pad1[13];  // bytes 96..199
  int (*post_send)(IbvQp *qp, IbvSendWr *wr, IbvSendWr **bad_wr);  // byte 200
  int (*post_recv)(IbvQp *qp, IbvRecvWr *wr, IbvRecvWr **bad_wr);  // byte 208
  void *pad2[5];  // bytes 216..255
};
static_assert(sizeof(IbvContextOps) == 256, "IbvContextOps size mismatch");
static_assert(offsetof(IbvContextOps, poll_cq) == 88,
              "IbvContextOps.poll_cq offset mismatch");
static_assert(offsetof(IbvContextOps, post_send) == 200,
              "IbvContextOps.post_send offset mismatch");
static_assert(offsetof(IbvContextOps, post_recv) == 208,
              "IbvContextOps.post_recv offset mismatch");

struct IbvContext {
  IbvDevice *device;
  IbvContextOps ops;
  uint8_t tail[64];
};
static_assert(sizeof(IbvContext) == 328, "IbvContext size mismatch");
static_assert(offsetof(IbvContext, ops) == 8,
              "IbvContext.ops offset mismatch");

struct IbvCq {
  IbvContext *context;
  uint8_t tail[120];
};
static_assert(sizeof(IbvCq) == 128, "IbvCq size mismatch");

struct IbvQp {
  IbvContext *context;
  uint8_t mid[44];
  uint32_t qp_num;
  uint8_t tail[104];
};
static_assert(sizeof(IbvQp) == 160, "IbvQp size mismatch");
static_assert(offsetof(IbvQp, qp_num) == 52, "IbvQp.qp_num offset mismatch");

// Inline hardware fast-path wrappers (zero kernel syscall — writes directly to
// ConnectX UAR / BlueFlame Doorbell MMIO rings via libmlx5).
inline int ibv_poll_cq(IbvCq *cq, int num_entries, IbvWc *wc) {
  return cq->context->ops.poll_cq(cq, num_entries, wc);
}

inline int ibv_post_send(IbvQp *qp, IbvSendWr *wr, IbvSendWr **bad_wr) {
  return qp->context->ops.post_send(qp, wr, bad_wr);
}

inline int ibv_post_recv(IbvQp *qp, IbvRecvWr *wr, IbvRecvWr **bad_wr) {
  return qp->context->ops.post_recv(qp, wr, bad_wr);
}

// Runtime dynamic loader binding `libibverbs.so.1` via `dlvsym(..., "IBVERBS_1.1")`.
class IbvLoader {
 public:
  using FnGetDeviceList = IbvDevice **(*)(int *num_devices);
  using FnFreeDeviceList = void (*)(IbvDevice **list);
  using FnGetDeviceName = const char *(*)(IbvDevice *dev);
  using FnOpenDevice = IbvContext *(*)(IbvDevice *dev);
  using FnCloseDevice = int (*)(IbvContext *ctx);
  using FnAllocPd = IbvPd *(*)(IbvContext *ctx);
  using FnDeallocPd = int (*)(IbvPd *pd);
  using FnRegMr = IbvMr *(*)(IbvPd *pd, void *addr, size_t length, int access);
  using FnDeregMr = int (*)(IbvMr *mr);
  using FnCreateCq = IbvCq *(*)(IbvContext *ctx, int cqe, void *cq_ctx,
                                IbvCompChannel *ch, int comp_vector);
  using FnDestroyCq = int (*)(IbvCq *cq);
  using FnCreateQp = IbvQp *(*)(IbvPd *pd, IbvQpInitAttr *init_attr);
  using FnDestroyQp = int (*)(IbvQp *qp);
  using FnModifyQp = int (*)(IbvQp *qp, IbvQpAttr *attr, int attr_mask);
  using FnQueryGid = int (*)(IbvContext *ctx, uint8_t port_num, int index,
                             IbvGid *gid);

  static IbvLoader &global() {
    static IbvLoader inst;
    return inst;
  }

  bool available() const { return ok_; }
  const std::string &error() const { return err_; }

  FnGetDeviceList get_device_list = nullptr;
  FnFreeDeviceList free_device_list = nullptr;
  FnGetDeviceName get_device_name = nullptr;
  FnOpenDevice open_device = nullptr;
  FnCloseDevice close_device = nullptr;
  FnAllocPd alloc_pd = nullptr;
  FnDeallocPd dealloc_pd = nullptr;
  FnRegMr reg_mr = nullptr;
  FnDeregMr dereg_mr = nullptr;
  FnCreateCq create_cq = nullptr;
  FnDestroyCq destroy_cq = nullptr;
  FnCreateQp create_qp = nullptr;
  FnDestroyQp destroy_qp = nullptr;
  FnModifyQp modify_qp = nullptr;
  FnQueryGid query_gid = nullptr;

 private:
  IbvLoader() {
    handle_ = ::dlopen("libibverbs.so.1", RTLD_LAZY | RTLD_LOCAL);
    if (!handle_) {
      handle_ = ::dlopen("libibverbs.so", RTLD_LAZY | RTLD_LOCAL);
    }
    if (!handle_) {
      const char *de = ::dlerror();
      err_ = de ? de : "dlopen(libibverbs.so.1) failed";
      return;
    }

    auto bind = [&](const char *sym, auto *out) -> bool {
      void *p = ::dlvsym(handle_, sym, "IBVERBS_1.1");
      if (!p) p = ::dlsym(handle_, sym);
      if (!p) {
        err_ = std::string("missing libibverbs symbol: ") + sym;
        return false;
      }
      *out = reinterpret_cast<std::remove_reference_t<decltype(*out)>>(p);
      return true;
    };

    ok_ = bind("ibv_get_device_list", &get_device_list) &&
          bind("ibv_free_device_list", &free_device_list) &&
          bind("ibv_get_device_name", &get_device_name) &&
          bind("ibv_open_device", &open_device) &&
          bind("ibv_close_device", &close_device) &&
          bind("ibv_alloc_pd", &alloc_pd) &&
          bind("ibv_dealloc_pd", &dealloc_pd) &&
          bind("ibv_reg_mr", &reg_mr) &&
          bind("ibv_dereg_mr", &dereg_mr) &&
          bind("ibv_create_cq", &create_cq) &&
          bind("ibv_destroy_cq", &destroy_cq) &&
          bind("ibv_create_qp", &create_qp) &&
          bind("ibv_destroy_qp", &destroy_qp) &&
          bind("ibv_modify_qp", &modify_qp) &&
          bind("ibv_query_gid", &query_gid);
  }

  void *handle_ = nullptr;
  bool ok_ = false;
  std::string err_;
};

}  // namespace rdma
}  // namespace OssFileSystem
