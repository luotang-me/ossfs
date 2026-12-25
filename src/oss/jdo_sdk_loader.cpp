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

#include "jdo_sdk_loader.h"

#include <dlfcn.h>
#include <sys/stat.h>
#ifdef __linux__
#include <link.h>
#endif

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <mutex>

#include "common/logger.h"

namespace JindoSDK {

static void *g_sdk_handle = nullptr;
static std::mutex g_load_mu;
static std::atomic<bool> g_loaded{false};
static std::atomic<bool> g_draining{false};
static std::atomic<uint64_t> g_inflight{0};
static std::mutex g_drain_mu;
static std::condition_variable g_drain_cv;

// --- Function pointer definitions (all initialized to nullptr) ---

// Store lifecycle
JdoStore_t (*createStore)(JdoOptions_t, const char *) = nullptr;
void (*destroyStore)(JdoStore_t) = nullptr;
void (*freeStore)(JdoStore_t) = nullptr;

// Handle context
void (*init)(JdoHandleCtx_t, const char *) = nullptr;
JdoHandleCtx_t (*createHandleCtx1)(JdoStore_t) = nullptr;
JdoHandleCtx_t (*createHandleCtx2)(JdoStore_t, JdoIOContext_t) = nullptr;
void (*freeHandleCtx)(JdoHandleCtx_t) = nullptr;
int32_t (*getHandleCtxErrorCode)(JdoHandleCtx_t) = nullptr;
const char *(*getHandleCtxErrorMsg)(JdoHandleCtx_t) = nullptr;

// Options
JdoOptions_t (*createOptions)() = nullptr;
void (*freeOptions)(JdoOptions_t) = nullptr;
void (*setOption)(JdoOptions_t, const char *, const char *) = nullptr;

// File status
JdoFileStatus_t (*getFileStatus)(JdoHandleCtx_t, const char *,
                                 JdoOptions_t) = nullptr;
JdoFileStatus_t (*getFileLinkStatus)(JdoHandleCtx_t, const char *,
                                     JdoOptions_t) = nullptr;
void (*freeFileStatus)(JdoFileStatus_t) = nullptr;
const char *(*getFileStatusPath)(JdoFileStatus_t) = nullptr;
const char *(*getFileStatusUser)(JdoFileStatus_t) = nullptr;
const char *(*getFileStatusGroup)(JdoFileStatus_t) = nullptr;
int8_t (*getFileStatusType)(JdoFileStatus_t) = nullptr;
int16_t (*getFileStatusPerm)(JdoFileStatus_t) = nullptr;
int64_t (*getFileStatusSize)(JdoFileStatus_t) = nullptr;
int64_t (*getFileStatusMtime)(JdoFileStatus_t) = nullptr;
int64_t (*getFileStatusAtime)(JdoFileStatus_t) = nullptr;

// List dir
JdoListDirResult_t (*listDir)(JdoHandleCtx_t, const char *, bool,
                              JdoOptions_t) = nullptr;
void (*freeListDirResult)(JdoListDirResult_t) = nullptr;
int64_t (*getListDirResultSize)(JdoListDirResult_t) = nullptr;
bool (*isListDirResultTruncated)(JdoListDirResult_t) = nullptr;
const char *(*getListDirResultNextMarker)(JdoListDirResult_t) = nullptr;
JdoFileStatus_t (*getListDirFileStatus)(JdoListDirResult_t, size_t) = nullptr;

// File operations
bool (*mkdir)(JdoHandleCtx_t, const char *, bool, int16_t,
              JdoOptions_t) = nullptr;
bool (*rename)(JdoHandleCtx_t, const char *, const char *,
               JdoOptions_t) = nullptr;
bool (*remove)(JdoHandleCtx_t, const char *, bool, JdoOptions_t) = nullptr;
bool (*truncate)(JdoHandleCtx_t, const char *, int64_t, JdoOptions_t) = nullptr;
bool (*fallocate)(JdoHandleCtx_t, const char *, int64_t, int64_t, int32_t,
                  JdoOptions_t) = nullptr;

// Permission / ownership / times
bool (*setPermission)(JdoHandleCtx_t, const char *, int16_t,
                      JdoOptions_t) = nullptr;
bool (*setOwner)(JdoHandleCtx_t, const char *, const char *, const char *,
                 JdoOptions_t) = nullptr;
bool (*setTimes)(JdoHandleCtx_t, const char *, int64_t, int64_t,
                 JdoOptions_t) = nullptr;

// IO context
JdoIOContext_t (*open)(JdoHandleCtx_t, const char *, int32_t, int16_t,
                       JdoOptions_t) = nullptr;
bool (*close)(JdoHandleCtx_t, JdoOptions_t) = nullptr;
void (*freeIOContext)(JdoIOContext_t) = nullptr;
int64_t (*read)(JdoHandleCtx_t, char *, int64_t, JdoOptions_t) = nullptr;
int64_t (*pread)(JdoHandleCtx_t, char *, int64_t, int64_t,
                 JdoOptions_t) = nullptr;
int64_t (*write)(JdoHandleCtx_t, const char *, int64_t, JdoOptions_t) = nullptr;
int64_t (*seek)(JdoHandleCtx_t, int64_t, JdoOptions_t) = nullptr;
int64_t (*tell)(JdoHandleCtx_t, JdoOptions_t) = nullptr;
int64_t (*getFileLength)(JdoHandleCtx_t, JdoOptions_t) = nullptr;
bool (*flush)(JdoHandleCtx_t, JdoOptions_t) = nullptr;

// Lock
JdoLockInfo_t (*createLockInfo)() = nullptr;
void (*freeLockInfo)(JdoLockInfo_t) = nullptr;
void (*setLockInfoOffset)(JdoLockInfo_t, int64_t) = nullptr;
int64_t (*getLockInfoOffset)(JdoLockInfo_t) = nullptr;
void (*setLockInfoLength)(JdoLockInfo_t, int64_t) = nullptr;
int64_t (*getLockInfoLength)(JdoLockInfo_t) = nullptr;
void (*setLockInfoType)(JdoLockInfo_t, int16_t) = nullptr;
int16_t (*getLockInfoType)(JdoLockInfo_t) = nullptr;
void (*setLockInfoPid)(JdoLockInfo_t, int64_t) = nullptr;
int64_t (*getLockInfoPid)(JdoLockInfo_t) = nullptr;
void (*setLockInfoOwner)(JdoLockInfo_t, uint64_t) = nullptr;
uint64_t (*getLockInfoOwner)(JdoLockInfo_t) = nullptr;
bool (*setLock)(JdoHandleCtx_t, const char *, JdoLockInfo_t,
                JdoOptions_t) = nullptr;
JdoLockInfo_t (*getLock)(JdoHandleCtx_t, const char *, JdoLockInfo_t,
                         JdoOptions_t) = nullptr;

// Symlink
bool (*createSymlink)(JdoHandleCtx_t, const char *, const char *, bool,
                      JdoOptions_t) = nullptr;
char *(*getLinkTarget)(JdoHandleCtx_t, const char *, JdoOptions_t) = nullptr;

// XAttr
JdoXAttr_t (*createXAttr)() = nullptr;
void (*freeXAttr)(JdoXAttr_t) = nullptr;
void (*setXAttrNamespace)(JdoXAttr_t, int) = nullptr;
int (*getXAttrNamespace)(JdoXAttr_t) = nullptr;
void (*setXAttrName)(JdoXAttr_t, const char *) = nullptr;
char *(*getXAttrName)(JdoXAttr_t) = nullptr;
void (*setXAttrValue)(JdoXAttr_t, const char *) = nullptr;
char *(*getXAttrValue)(JdoXAttr_t) = nullptr;
JdoXAttrList_t (*getXAttrs)(JdoHandleCtx_t, const char *,
                            JdoOptions_t) = nullptr;
void (*freeXAttrList)(JdoXAttrList_t) = nullptr;
int64_t (*getXAttrListSize)(JdoXAttrList_t) = nullptr;
JdoXAttr_t (*getXAttrsListIterator)(JdoXAttrList_t, int64_t) = nullptr;
bool (*setXAttr)(JdoHandleCtx_t, const char *, JdoXAttr_t, int32_t,
                 JdoOptions_t) = nullptr;
bool (*removeXAttr)(JdoHandleCtx_t, const char *, JdoXAttr_t,
                    JdoOptions_t) = nullptr;

// --- Loader ---

bool is_loaded() { return g_loaded.load(std::memory_order_acquire); }

ScopedCallGate::ScopedCallGate() {
  if (!g_draining.load(std::memory_order_acquire) &&
      g_loaded.load(std::memory_order_acquire)) {
    g_inflight.fetch_add(1, std::memory_order_acq_rel);
    if (g_draining.load(std::memory_order_acquire)) {
      if (g_inflight.fetch_sub(1, std::memory_order_acq_rel) == 1) {
        std::lock_guard<std::mutex> lk(g_drain_mu);
        g_drain_cv.notify_all();
      }
      active_ = false;
    } else {
      active_ = true;
    }
  }
}

ScopedCallGate::~ScopedCallGate() {
  if (active_) {
    if (g_inflight.fetch_sub(1, std::memory_order_acq_rel) == 1) {
      std::lock_guard<std::mutex> lk(g_drain_mu);
      g_drain_cv.notify_all();
    }
  }
}

uint64_t inflight_count() {
  return g_inflight.load(std::memory_order_acquire);
}

bool drain_inflight(uint64_t timeout_ms) {
  g_draining.store(true, std::memory_order_release);
  std::unique_lock<std::mutex> lk(g_drain_mu);
  bool drained = g_drain_cv.wait_for(
      lk, std::chrono::milliseconds(timeout_ms),
      []() { return g_inflight.load(std::memory_order_acquire) == 0; });
  g_draining.store(false, std::memory_order_release);
  return drained;
}

bool load() {
  // P67 (G63-P1-23): Retryable mutex-guarded loader (no permanent call_once
  // lock-in on transient dlopen failure), RTLD_LOCAL symbol isolation, and
  // dlinfo(RTLD_DI_LINKMAP) resident ELF verification.
  if (g_loaded.load(std::memory_order_acquire)) return true;
  std::lock_guard<std::mutex> lk(g_load_mu);
  if (g_loaded.load(std::memory_order_acquire)) return true;

  void *handle =
      dlopen("libjindosdk_c.so.6", RTLD_NOW | RTLD_LOCAL | RTLD_NODELETE);
  if (!handle) {
    LOG_ERROR("dlopen libjindosdk_c.so.6 failed: `", dlerror());
    return false;
  }
#ifdef __linux__
  struct link_map *lmap = nullptr;
  if (dlinfo(handle, RTLD_DI_LINKMAP, &lmap) != 0 || lmap == nullptr ||
      lmap->l_addr == 0) {
    LOG_ERROR("dlinfo resident ELF verification failed for libjindosdk_c.so.6");
    return false;
  }
  // G71-P2-12: Verify loaded .so file identity via lmap->l_name stat.
  if (lmap->l_name == nullptr || lmap->l_name[0] == '\0') {
    LOG_ERROR("dlinfo returned empty l_name for libjindosdk_c.so.6");
    return false;
  }
  struct stat so_st {};
  if (::stat(lmap->l_name, &so_st) != 0 || !S_ISREG(so_st.st_mode) ||
      so_st.st_size <= 0) {
    LOG_ERROR("Loaded JindoSDK .so identity stat failed for `", lmap->l_name);
    return false;
  }
#endif

  // G71-P2-12: Resolve all symbols into a local staging struct first so global
  // function pointers are never left half-populated on partial dlsym failure.
  struct ResolvedSyms {
    decltype(createStore) s_createStore = nullptr;
    decltype(destroyStore) s_destroyStore = nullptr;
    decltype(freeStore) s_freeStore = nullptr;
    decltype(init) s_init = nullptr;
    decltype(createHandleCtx1) s_createHandleCtx1 = nullptr;
    decltype(createHandleCtx2) s_createHandleCtx2 = nullptr;
    decltype(freeHandleCtx) s_freeHandleCtx = nullptr;
    decltype(getHandleCtxErrorCode) s_getHandleCtxErrorCode = nullptr;
    decltype(getHandleCtxErrorMsg) s_getHandleCtxErrorMsg = nullptr;
    decltype(createOptions) s_createOptions = nullptr;
    decltype(freeOptions) s_freeOptions = nullptr;
    decltype(setOption) s_setOption = nullptr;
    decltype(getFileStatus) s_getFileStatus = nullptr;
    decltype(getFileLinkStatus) s_getFileLinkStatus = nullptr;
    decltype(freeFileStatus) s_freeFileStatus = nullptr;
    decltype(getFileStatusPath) s_getFileStatusPath = nullptr;
    decltype(getFileStatusUser) s_getFileStatusUser = nullptr;
    decltype(getFileStatusGroup) s_getFileStatusGroup = nullptr;
    decltype(getFileStatusType) s_getFileStatusType = nullptr;
    decltype(getFileStatusPerm) s_getFileStatusPerm = nullptr;
    decltype(getFileStatusSize) s_getFileStatusSize = nullptr;
    decltype(getFileStatusMtime) s_getFileStatusMtime = nullptr;
    decltype(getFileStatusAtime) s_getFileStatusAtime = nullptr;
    decltype(listDir) s_listDir = nullptr;
    decltype(freeListDirResult) s_freeListDirResult = nullptr;
    decltype(getListDirResultSize) s_getListDirResultSize = nullptr;
    decltype(isListDirResultTruncated) s_isListDirResultTruncated = nullptr;
    decltype(getListDirResultNextMarker) s_getListDirResultNextMarker = nullptr;
    decltype(getListDirFileStatus) s_getListDirFileStatus = nullptr;
    decltype(mkdir) s_mkdir = nullptr;
    decltype(rename) s_rename = nullptr;
    decltype(remove) s_remove = nullptr;
    decltype(truncate) s_truncate = nullptr;
    decltype(fallocate) s_fallocate = nullptr;
    decltype(setPermission) s_setPermission = nullptr;
    decltype(setOwner) s_setOwner = nullptr;
    decltype(setTimes) s_setTimes = nullptr;
    decltype(open) s_open = nullptr;
    decltype(close) s_close = nullptr;
    decltype(freeIOContext) s_freeIOContext = nullptr;
    decltype(read) s_read = nullptr;
    decltype(pread) s_pread = nullptr;
    decltype(write) s_write = nullptr;
    decltype(seek) s_seek = nullptr;
    decltype(tell) s_tell = nullptr;
    decltype(getFileLength) s_getFileLength = nullptr;
    decltype(flush) s_flush = nullptr;
    decltype(createLockInfo) s_createLockInfo = nullptr;
    decltype(freeLockInfo) s_freeLockInfo = nullptr;
    decltype(setLockInfoOffset) s_setLockInfoOffset = nullptr;
    decltype(getLockInfoOffset) s_getLockInfoOffset = nullptr;
    decltype(setLockInfoLength) s_setLockInfoLength = nullptr;
    decltype(getLockInfoLength) s_getLockInfoLength = nullptr;
    decltype(setLockInfoType) s_setLockInfoType = nullptr;
    decltype(getLockInfoType) s_getLockInfoType = nullptr;
    decltype(setLockInfoPid) s_setLockInfoPid = nullptr;
    decltype(getLockInfoPid) s_getLockInfoPid = nullptr;
    decltype(setLockInfoOwner) s_setLockInfoOwner = nullptr;
    decltype(getLockInfoOwner) s_getLockInfoOwner = nullptr;
    decltype(setLock) s_setLock = nullptr;
    decltype(getLock) s_getLock = nullptr;
    decltype(createSymlink) s_createSymlink = nullptr;
    decltype(getLinkTarget) s_getLinkTarget = nullptr;
    decltype(createXAttr) s_createXAttr = nullptr;
    decltype(freeXAttr) s_freeXAttr = nullptr;
    decltype(setXAttrNamespace) s_setXAttrNamespace = nullptr;
    decltype(getXAttrNamespace) s_getXAttrNamespace = nullptr;
    decltype(setXAttrName) s_setXAttrName = nullptr;
    decltype(getXAttrName) s_getXAttrName = nullptr;
    decltype(setXAttrValue) s_setXAttrValue = nullptr;
    decltype(getXAttrValue) s_getXAttrValue = nullptr;
    decltype(getXAttrs) s_getXAttrs = nullptr;
    decltype(freeXAttrList) s_freeXAttrList = nullptr;
    decltype(getXAttrListSize) s_getXAttrListSize = nullptr;
    decltype(getXAttrsListIterator) s_getXAttrsListIterator = nullptr;
    decltype(setXAttr) s_setXAttr = nullptr;
    decltype(removeXAttr) s_removeXAttr = nullptr;
  } syms;

#define LOAD_JDO_LOCAL(ptr_name, c_name)                                     \
  do {                                                                       \
    syms.s_##ptr_name =                                                      \
        reinterpret_cast<decltype(ptr_name)>(dlsym(handle, #c_name));        \
    if (!syms.s_##ptr_name) {                                                \
      LOG_ERROR("dlsym failed for `", #c_name);                              \
      return false;                                                          \
    }                                                                        \
  } while (0)

  // Store lifecycle
  LOAD_JDO_LOCAL(createStore, jdo_createStore);
  LOAD_JDO_LOCAL(destroyStore, jdo_destroyStore);
  LOAD_JDO_LOCAL(freeStore, jdo_freeStore);

  // Handle context
  LOAD_JDO_LOCAL(init, jdo_init);
  LOAD_JDO_LOCAL(createHandleCtx1, jdo_createHandleCtx1);
  LOAD_JDO_LOCAL(createHandleCtx2, jdo_createHandleCtx2);
  LOAD_JDO_LOCAL(freeHandleCtx, jdo_freeHandleCtx);
  LOAD_JDO_LOCAL(getHandleCtxErrorCode, jdo_getHandleCtxErrorCode);
  LOAD_JDO_LOCAL(getHandleCtxErrorMsg, jdo_getHandleCtxErrorMsg);

  // Options
  LOAD_JDO_LOCAL(createOptions, jdo_createOptions);
  LOAD_JDO_LOCAL(freeOptions, jdo_freeOptions);
  LOAD_JDO_LOCAL(setOption, jdo_setOption);

  // File status
  LOAD_JDO_LOCAL(getFileStatus, jdo_getFileStatus);
  LOAD_JDO_LOCAL(getFileLinkStatus, jdo_getFileLinkStatus);
  LOAD_JDO_LOCAL(freeFileStatus, jdo_freeFileStatus);
  LOAD_JDO_LOCAL(getFileStatusPath, jdo_getFileStatusPath);
  LOAD_JDO_LOCAL(getFileStatusUser, jdo_getFileStatusUser);
  LOAD_JDO_LOCAL(getFileStatusGroup, jdo_getFileStatusGroup);
  LOAD_JDO_LOCAL(getFileStatusType, jdo_getFileStatusType);
  LOAD_JDO_LOCAL(getFileStatusPerm, jdo_getFileStatusPerm);
  LOAD_JDO_LOCAL(getFileStatusSize, jdo_getFileStatusSize);
  LOAD_JDO_LOCAL(getFileStatusMtime, jdo_getFileStatusMtime);
  LOAD_JDO_LOCAL(getFileStatusAtime, jdo_getFileStatusAtime);

  // List dir
  LOAD_JDO_LOCAL(listDir, jdo_listDir);
  LOAD_JDO_LOCAL(freeListDirResult, jdo_freeListDirResult);
  LOAD_JDO_LOCAL(getListDirResultSize, jdo_getListDirResultSize);
  LOAD_JDO_LOCAL(isListDirResultTruncated, jdo_isListDirResultTruncated);
  LOAD_JDO_LOCAL(getListDirResultNextMarker, jdo_getListDirResultNextMarker);
  LOAD_JDO_LOCAL(getListDirFileStatus, jdo_getListDirFileStatus);

  // File operations
  LOAD_JDO_LOCAL(mkdir, jdo_mkdir);
  LOAD_JDO_LOCAL(rename, jdo_rename);
  LOAD_JDO_LOCAL(remove, jdo_remove);
  LOAD_JDO_LOCAL(truncate, jdo_truncate);
  LOAD_JDO_LOCAL(fallocate, jdo_fallocate);

  // Permission / ownership / times
  LOAD_JDO_LOCAL(setPermission, jdo_setPermission);
  LOAD_JDO_LOCAL(setOwner, jdo_setOwner);
  LOAD_JDO_LOCAL(setTimes, jdo_setTimes);

  // IO context
  LOAD_JDO_LOCAL(open, jdo_open);
  LOAD_JDO_LOCAL(close, jdo_close);
  LOAD_JDO_LOCAL(freeIOContext, jdo_freeIOContext);
  LOAD_JDO_LOCAL(read, jdo_read);
  LOAD_JDO_LOCAL(pread, jdo_pread);
  LOAD_JDO_LOCAL(write, jdo_write);
  LOAD_JDO_LOCAL(seek, jdo_seek);
  LOAD_JDO_LOCAL(tell, jdo_tell);
  LOAD_JDO_LOCAL(getFileLength, jdo_getFileLength);
  LOAD_JDO_LOCAL(flush, jdo_flush);

  // Lock
  LOAD_JDO_LOCAL(createLockInfo, jdo_createLockInfo);
  LOAD_JDO_LOCAL(freeLockInfo, jdo_freeLockInfo);
  LOAD_JDO_LOCAL(setLockInfoOffset, jdo_setLockInfoOffset);
  LOAD_JDO_LOCAL(getLockInfoOffset, jdo_getLockInfoOffset);
  LOAD_JDO_LOCAL(setLockInfoLength, jdo_setLockInfoLength);
  LOAD_JDO_LOCAL(getLockInfoLength, jdo_getLockInfoLength);
  LOAD_JDO_LOCAL(setLockInfoType, jdo_setLockInfoType);
  LOAD_JDO_LOCAL(getLockInfoType, jdo_getLockInfoType);
  LOAD_JDO_LOCAL(setLockInfoPid, jdo_setLockInfoPid);
  LOAD_JDO_LOCAL(getLockInfoPid, jdo_getLockInfoPid);
  LOAD_JDO_LOCAL(setLockInfoOwner, jdo_setLockInfoOwner);
  LOAD_JDO_LOCAL(getLockInfoOwner, jdo_getLockInfoOwner);
  LOAD_JDO_LOCAL(setLock, jdo_setLock);
  LOAD_JDO_LOCAL(getLock, jdo_getLock);

  // Symlink
  LOAD_JDO_LOCAL(createSymlink, jdo_createSymlink);
  LOAD_JDO_LOCAL(getLinkTarget, jdo_getLinkTarget);

  // XAttr
  LOAD_JDO_LOCAL(createXAttr, jdo_createXAttr);
  LOAD_JDO_LOCAL(freeXAttr, jdo_freeXAttr);
  LOAD_JDO_LOCAL(setXAttrNamespace, jdo_setXAttrNamespace);
  LOAD_JDO_LOCAL(getXAttrNamespace, jdo_getXAttrNamespace);
  LOAD_JDO_LOCAL(setXAttrName, jdo_setXAttrName);
  LOAD_JDO_LOCAL(getXAttrName, jdo_getXAttrName);
  LOAD_JDO_LOCAL(setXAttrValue, jdo_setXAttrValue);
  LOAD_JDO_LOCAL(getXAttrValue, jdo_getXAttrValue);
  LOAD_JDO_LOCAL(getXAttrs, jdo_getXAttrs);
  LOAD_JDO_LOCAL(freeXAttrList, jdo_freeXAttrList);
  LOAD_JDO_LOCAL(getXAttrListSize, jdo_getXAttrListSize);
  LOAD_JDO_LOCAL(getXAttrsListIterator, jdo_getXAttrsListIterator);
  LOAD_JDO_LOCAL(setXAttr, jdo_setXAttr);
  LOAD_JDO_LOCAL(removeXAttr, jdo_removeXAttr);

#undef LOAD_JDO_LOCAL

  // Commit all resolved symbols together before publishing g_loaded=true.
  createStore = syms.s_createStore;
  destroyStore = syms.s_destroyStore;
  freeStore = syms.s_freeStore;
  init = syms.s_init;
  createHandleCtx1 = syms.s_createHandleCtx1;
  createHandleCtx2 = syms.s_createHandleCtx2;
  freeHandleCtx = syms.s_freeHandleCtx;
  getHandleCtxErrorCode = syms.s_getHandleCtxErrorCode;
  getHandleCtxErrorMsg = syms.s_getHandleCtxErrorMsg;
  createOptions = syms.s_createOptions;
  freeOptions = syms.s_freeOptions;
  setOption = syms.s_setOption;
  getFileStatus = syms.s_getFileStatus;
  getFileLinkStatus = syms.s_getFileLinkStatus;
  freeFileStatus = syms.s_freeFileStatus;
  getFileStatusPath = syms.s_getFileStatusPath;
  getFileStatusUser = syms.s_getFileStatusUser;
  getFileStatusGroup = syms.s_getFileStatusGroup;
  getFileStatusType = syms.s_getFileStatusType;
  getFileStatusPerm = syms.s_getFileStatusPerm;
  getFileStatusSize = syms.s_getFileStatusSize;
  getFileStatusMtime = syms.s_getFileStatusMtime;
  getFileStatusAtime = syms.s_getFileStatusAtime;
  listDir = syms.s_listDir;
  freeListDirResult = syms.s_freeListDirResult;
  getListDirResultSize = syms.s_getListDirResultSize;
  isListDirResultTruncated = syms.s_isListDirResultTruncated;
  getListDirResultNextMarker = syms.s_getListDirResultNextMarker;
  getListDirFileStatus = syms.s_getListDirFileStatus;
  mkdir = syms.s_mkdir;
  rename = syms.s_rename;
  remove = syms.s_remove;
  truncate = syms.s_truncate;
  fallocate = syms.s_fallocate;
  setPermission = syms.s_setPermission;
  setOwner = syms.s_setOwner;
  setTimes = syms.s_setTimes;
  open = syms.s_open;
  close = syms.s_close;
  freeIOContext = syms.s_freeIOContext;
  read = syms.s_read;
  pread = syms.s_pread;
  write = syms.s_write;
  seek = syms.s_seek;
  tell = syms.s_tell;
  getFileLength = syms.s_getFileLength;
  flush = syms.s_flush;
  createLockInfo = syms.s_createLockInfo;
  freeLockInfo = syms.s_freeLockInfo;
  setLockInfoOffset = syms.s_setLockInfoOffset;
  getLockInfoOffset = syms.s_getLockInfoOffset;
  setLockInfoLength = syms.s_setLockInfoLength;
  getLockInfoLength = syms.s_getLockInfoLength;
  setLockInfoType = syms.s_setLockInfoType;
  getLockInfoType = syms.s_getLockInfoType;
  setLockInfoPid = syms.s_setLockInfoPid;
  getLockInfoPid = syms.s_getLockInfoPid;
  setLockInfoOwner = syms.s_setLockInfoOwner;
  getLockInfoOwner = syms.s_getLockInfoOwner;
  setLock = syms.s_setLock;
  getLock = syms.s_getLock;
  createSymlink = syms.s_createSymlink;
  getLinkTarget = syms.s_getLinkTarget;
  createXAttr = syms.s_createXAttr;
  freeXAttr = syms.s_freeXAttr;
  setXAttrNamespace = syms.s_setXAttrNamespace;
  getXAttrNamespace = syms.s_getXAttrNamespace;
  setXAttrName = syms.s_setXAttrName;
  getXAttrName = syms.s_getXAttrName;
  setXAttrValue = syms.s_setXAttrValue;
  getXAttrValue = syms.s_getXAttrValue;
  getXAttrs = syms.s_getXAttrs;
  freeXAttrList = syms.s_freeXAttrList;
  getXAttrListSize = syms.s_getXAttrListSize;
  getXAttrsListIterator = syms.s_getXAttrsListIterator;
  setXAttr = syms.s_setXAttr;
  removeXAttr = syms.s_removeXAttr;

  g_sdk_handle = handle;
  g_loaded.store(true, std::memory_order_release);
  LOG_INFO("JindoSDK loaded successfully via dlopen (RTLD_LOCAL|RTLD_NODELETE)");
  return true;
}

}  // namespace JindoSDK
