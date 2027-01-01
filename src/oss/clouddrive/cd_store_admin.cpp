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
#include "common/ebpf_fuse_tracer.h"
#include "common/failpoint.h"
#include "common/idle_preupload.h"
#include "common/jemalloc_helper.h"
#include "common/live_config.h"
#include "common/logger.h"
#include "common/macros.h"
#include "common/mount_manager.h"
#include "common/mount_tracer.h"
#include "common/mountpoint_qos.h"
#include "common/op_amplification.h"
#include "common/pool_monitor.h"
#include "common/posix_lock_manager.h"
#include "common/request_cpu_scope.h"
#include "common/staging_fs_guard.h"
#include "common/virtiofs_transport.h"
#include "fs/node_table_budget.h"
#include "metric/metrics.h"
#include "metric/metrics_server.h"

#include "cd_store_internal.h"

namespace OssFileSystem {
namespace clouddrive {
using namespace store_detail;

namespace {

std::vector<std::string> split_ws_tokens(std::string_view s) {
  std::vector<std::string> toks;
  size_t i = 0;
  while (i < s.size()) {
    while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' ||
                            s[i] == '\n')) {
      i++;
    }
    if (i >= s.size()) break;
    size_t j = i;
    while (j < s.size() && s[j] != ' ' && s[j] != '\t' && s[j] != '\r' &&
           s[j] != '\n') {
      j++;
    }
    toks.emplace_back(s.substr(i, j - i));
    i = j;
  }
  return toks;
}

}  // namespace

int CloudDriveShared::run_admin_store_op(
    const std::function<int(CloudDriveStore *)> &fn) {
  if (!fn) return -EINVAL;
  std::function<std::unique_ptr<CloudDriveStore>()> factory;
  {
    std::lock_guard<std::mutex> lk(admin_rpc_mu);
    factory = admin_store_factory;
  }
  if (factory) {
    auto store = factory();
    if (!store) return -EIO;
    return fn(store.get());
  }
  ObjStoreOptions worker_opts;
  bool have_opts = false;
  {
    std::lock_guard<std::mutex> lk(async_mu);
    if (has_async_worker_opts) {
      worker_opts = async_worker_opts;
      have_opts = true;
    }
  }
  if (!have_opts) return -ENOTSUP;
  if (photon::CURRENT != nullptr) {
    auto store = create_worker_store(this, worker_opts);
    if (!store) return -EIO;
    return fn(store.get());
  }
  int rc = -EIO;
  std::thread t([this, worker_opts, &fn, &rc]() {
    INIT_PHOTON();
    auto store = create_worker_store(this, worker_opts);
    if (store) rc = fn(store.get());
  });
  t.join();
  return rc;
}

std::string CloudDriveShared::handle_admin_command(std::string_view cmd_line) {
  auto trim_ws = [](std::string_view s) -> std::string_view {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t' ||
                          s.front() == '\r' || s.front() == '\n')) {
      s.remove_prefix(1);
    }
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' ||
                          s.back() == '\r' || s.back() == '\n')) {
      s.remove_suffix(1);
    }
    return s;
  };
  auto unquote_arg = [](std::string_view s) -> std::string {
    if (s.size() >= 2 &&
        ((s.front() == '"' && s.back() == '"') ||
         (s.front() == '\'' && s.back() == '\''))) {
      char q = s.front();
      s = s.substr(1, s.size() - 2);
      if (q == '"') {
        std::string out;
        out.reserve(s.size());
        for (size_t i = 0; i < s.size(); i++) {
          if (s[i] == '\\' && i + 1 < s.size()) {
            out.push_back(s[++i]);
          } else {
            out.push_back(s[i]);
          }
        }
        return out;
      }
      return std::string(s);
    }
    return std::string(s);
  };
  auto split_path_and_last_arg =
      [&](std::string_view rest, std::string *arg1, std::string *arg2) -> bool {
    rest = trim_ws(rest);
    if (rest.empty()) return false;
    if (rest.front() == '"' || rest.front() == '\'') {
      char q = rest.front();
      size_t end_q = std::string_view::npos;
      for (size_t i = 1; i < rest.size(); i++) {
        if (q == '"' && rest[i] == '\\' && i + 1 < rest.size()) {
          i++;
          continue;
        }
        if (rest[i] == q) {
          end_q = i;
          break;
        }
      }
      if (end_q == std::string_view::npos) return false;
      *arg1 = unquote_arg(rest.substr(0, end_q + 1));
      std::string_view tail = trim_ws(rest.substr(end_q + 1));
      if (tail.empty()) return false;
      *arg2 = unquote_arg(tail);
      return !arg1->empty() && !arg2->empty();
    }
    size_t sp = rest.find_last_of(" \t");
    if (sp == std::string_view::npos) return false;
    std::string_view p1 = trim_ws(rest.substr(0, sp));
    std::string_view p2 = trim_ws(rest.substr(sp + 1));
    if (p1.empty() || p2.empty()) return false;
    *arg1 = unquote_arg(p1);
    *arg2 = unquote_arg(p2);
    return !arg1->empty() && !arg2->empty();
  };

  auto split_args_quoted = [&](std::string_view s) -> std::vector<std::string> {
    std::vector<std::string> out;
    size_t i = 0;
    while (i < s.size()) {
      while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) i++;
      if (i >= s.size()) break;
      if (s[i] == '"' || s[i] == '\'') {
        char q = s[i++];
        std::string tok;
        while (i < s.size() && s[i] != q) {
          if (q == '"' && s[i] == '\\' && i + 1 < s.size()) {
            tok.push_back(s[++i]);
            i++;
            continue;
          }
          tok.push_back(s[i++]);
        }
        if (i < s.size() && s[i] == q) i++;
        out.push_back(std::move(tok));
      } else {
        size_t start = i;
        while (i < s.size() && s[i] != ' ' && s[i] != '\t') i++;
        out.emplace_back(s.substr(start, i - start));
      }
    }
    return out;
  };

  std::string_view trimmed = trim_ws(cmd_line);
  if (trimmed.empty()) return "ERROR empty command\n";
  size_t first_sp = trimmed.find_first_of(" \t");
  std::string cmd(first_sp == std::string_view::npos
                      ? trimmed
                      : trimmed.substr(0, first_sp));
  std::string_view rest =
      first_sp == std::string_view::npos
          ? std::string_view()
          : trim_ws(trimmed.substr(first_sp + 1));
  auto toks = split_ws_tokens(trimmed);
  if (toks.empty()) return "ERROR empty command\n";

  if (cmd == "help") {
    return "OK commands: cd-status, cd-forget [path], cd-refresh [path], "
           "cd-poll-now, cd-queue, cd-resolve-conflict <entry_id> "
           "<discard|retry>, cd-read-cache-purge, cd-versions <path>, "
           "cd-restore-version <path> <version_id>, cd-delete-version <path> "
           "<version_id>, cd-keep-version <path> <version_id> <true|false>, "
           "cd-modify-label <path> <label_id> [remove], cd-update-perm <path> "
           "<perm_id> <role> [expiration_iso], cd-checkout <path>, "
           "cd-checkin <path> [comment], cd-rapid-upload <path> <md5> "
           "<slice_md5> <size>, cd-cloud-dl <add|list|cancel> [arg1] [arg2], "
           "cd-search <query>, cd-thumbnails <path>, cd-export-pdf <path> "
           "[out_file], cd-transfer-share <share_id> <from_uk> <randsk|-> "
           "<fs_ids_csv> <dst_dir>, cd-streaming-url <path> [transcode_type], "
           "cd-category-list <1-7|video|audio|image|doc|app|other|bt> [limit], "
           "cd-shared-drives, cd-empty-trash, cd-untrash <item_id>, "
           "cd-warmup <path|status|cancel> [max_mb], "
           "cd-inflight [threshold_ms], cd-cpu-budget, "
           "cd-accesslog <sec|status|file <path|off> [max_q]|dump|jsonl|off>, cd-inode-peek <path>, "
           "cd-mem-purge [fraction], cd-mem-prof <status|start|stop|dump [path]>, "
           "cd-qos <status|reset|set k=v...>, "
           "cd-persist-state, cd-reload-creds [path], cd-reload-ssec, "
           "cd-pool-health [stall_ms], cd-flags <list|get k|set k v>, "
           "cd-mem-stats, cd-failpoint <status|clear|set name errno|delay_ms val [times]>, "
           "cd-mounts [status|register|unregister|quota], cd-kernel-trace, cd-transport-probe\n";
  }

  if (cmd == "cd-status") {
    std::string out = "{";
    out += "\"provider\":\"" + std::string(provider_name(config.provider)) +
           "\",";
    out += "\"offline_mode\":" +
           std::string(offline_mode.load(std::memory_order_acquire) ? "true"
                                                                    : "false") +
           ",";
    out += "\"cache_entries\":" +
           std::to_string(id_cache ? id_cache->size() : 0) + ",";
    out += "\"download_url_entries\":" +
           std::to_string(download_urls ? download_urls->size() : 0) + ",";
    if (read_cache) {
      const uint64_t rc_hits = read_cache->hits();
      const uint64_t rc_misses = read_cache->misses();
      const uint64_t rc_total = rc_hits + rc_misses;
      char hr_buf[32];
      const double hit_ratio =
          (rc_total > 0)
              ? (static_cast<double>(rc_hits) / static_cast<double>(rc_total))
              : 0.0;
      std::snprintf(hr_buf, sizeof(hr_buf), "%.4f", hit_ratio);
      out += "\"read_cache_bytes\":" +
             std::to_string(read_cache->total_present_bytes()) + ",";
      out += "\"read_cache_entries\":" +
             std::to_string(read_cache->entry_count()) + ",";
      out += "\"read_cache_hits\":" + std::to_string(rc_hits) + ",";
      out += "\"read_cache_misses\":" + std::to_string(rc_misses) + ",";
      out += "\"userspace_cache_hit_ratio\":" + std::string(hr_buf) + ",";
      if (!read_cache->account_scope().empty()) {
        out += "\"read_cache_account_scope\":\"" +
               read_cache->account_scope() + "\",";
      }
    }
    if (journal) {
      auto st = journal->stats();
      out += "\"journal_pending\":" + std::to_string(st.pending_count) + ",";
      out +=
          "\"journal_uploading\":" + std::to_string(st.uploading_count) + ",";
      out += "\"journal_pending_bytes\":" + std::to_string(st.pending_bytes) +
             ",";
      out += "\"journal_staged_bytes\":" + std::to_string(st.staged_bytes) +
             ",";
      out += "\"journal_uploading_bytes\":" +
             std::to_string(st.uploading_bytes) + ",";
      out += "\"journal_confirmed_uploads\":" +
             std::to_string(st.confirmed_count) + ",";
      out += "\"journal_confirmed_bytes\":" +
             std::to_string(st.confirmed_bytes) + ",";
      out += "\"journal_retries\":" + std::to_string(st.retry_count) + ",";
      out += "\"journal_conflicts\":" + std::to_string(st.conflict_count) + ",";
      out += "\"journal_failed\":" + std::to_string(st.failed_count) + ",";
    }
    if (bw_limiter) {
      out += "\"bwlimit_up\":" + std::to_string(bw_limiter->up_bps()) + ",";
      out += "\"bwlimit_down\":" + std::to_string(bw_limiter->down_bps()) + ",";
      out += "\"bw_total_up\":" +
             std::to_string(bw_limiter->total_up_bytes()) + ",";
      out += "\"bw_total_down\":" +
             std::to_string(bw_limiter->total_down_bytes()) + ",";
    }
    bool has_tok = false;
    {
      std::lock_guard<std::mutex> lk(change_mu);
      has_tok = !change_token.empty();
    }
    out += "\"has_change_token\":" + std::string(has_tok ? "true" : "false") +
           ",";
    out += "\"poll_requested\":" +
           std::string(force_poll_requested.load(std::memory_order_acquire)
                           ? "true"
                           : "false") +
           ",";
    bool sio_conn = false;
    uint64_t sio_notifs = 0;
    {
      std::lock_guard<std::mutex> lk(socketio_mu);
      if (socketio_client) {
        sio_conn = socketio_client->connected();
        sio_notifs = socketio_client->notifications_received();
      }
    }
    out += "\"socketio_connected\":" +
           std::string(sio_conn ? "true" : "false") + ",";
    out += "\"socketio_notifications\":" + std::to_string(sio_notifs) + ",";
    const uint64_t app_rd_b = app_read_bytes.load(std::memory_order_relaxed);
    const uint64_t app_rd_n = app_read_requests.load(std::memory_order_relaxed);
    const uint64_t http_dl_b = pacer ? pacer->http_download_bytes() : 0;
    const uint64_t http_dl_n = pacer ? pacer->http_download_requests() : 0;
    const uint64_t http_meta_n = pacer ? pacer->http_meta_requests() : 0;
    const uint64_t http_redirs = pacer ? pacer->http_redirects() : 0;
    const uint64_t rl_wait_ms = pacer ? (pacer->rate_limit_wait_us() / 1000ULL) : 0;
    const uint64_t rl_retries = pacer ? pacer->rate_limit_retries() : 0;
    char amp_buf[32];
    const double read_amp =
        (app_rd_b > 0)
            ? (static_cast<double>(http_dl_b) / static_cast<double>(app_rd_b))
            : 0.0;
    std::snprintf(amp_buf, sizeof(amp_buf), "%.3f", read_amp);
    out += "\"app_read_bytes\":" + std::to_string(app_rd_b) + ",";
    out += "\"app_read_requests\":" + std::to_string(app_rd_n) + ",";
    out += "\"http_download_bytes\":" + std::to_string(http_dl_b) + ",";
    out += "\"http_download_requests\":" + std::to_string(http_dl_n) + ",";
    out += "\"http_meta_requests\":" + std::to_string(http_meta_n) + ",";
    out += "\"http_redirects\":" + std::to_string(http_redirs) + ",";
    out += "\"read_amplification\":" + std::string(amp_buf) + ",";
    out += "\"read_amplification_scope\":\"userspace_fuse_only\",";
    out += "\"rate_limit_wait_ms\":" + std::to_string(rl_wait_ms) + ",";
    out += "\"rate_limit_retries\":" + std::to_string(rl_retries) + ",";
    out += "\"range_size_drifts\":" +
           std::to_string(pacer ? pacer->range_size_drifts() : 0) + ",";
    out += "\"dlink_meta_ms\":" +
           std::to_string(pacer ? (pacer->dlink_meta_us() / 1000ULL) : 0) + ",";
    out += "\"dlink_redirect_ms\":" +
           std::to_string(pacer ? (pacer->dlink_redirect_us() / 1000ULL) : 0) +
           ",";
    out += "\"http_transfer_ms\":" +
           std::to_string(pacer ? (pacer->http_transfer_us() / 1000ULL) : 0) +
           ",";
    out += "\"err_rate_limit_403\":" +
           std::to_string(pacer ? pacer->err_rate_limit_403() : 0) + ",";
    out += "\"err_download_quota_403\":" +
           std::to_string(pacer ? pacer->err_download_quota_403() : 0) + ",";
    out += "\"err_auth_perm_403\":" +
           std::to_string(pacer ? pacer->err_auth_perm_403() : 0) + ",";
    out += "\"err_native_export\":" +
           std::to_string(pacer ? pacer->err_native_export() : 0) + ",";
    out += "\"err_http_429\":" +
           std::to_string(pacer ? pacer->err_http_429() : 0) + ",";
    out += "\"err_http_5xx\":" +
           std::to_string(pacer ? pacer->err_http_5xx() : 0) + ",";
    {
      std::lock_guard<std::mutex> wlk(warmup.mu);
      out += "\"warmup_running\":" +
             std::string(warmup.running ? "true" : "false") + ",";
      out += "\"warmup_bytes_warmed\":" +
             std::to_string(warmup.bytes_warmed) + ",";
    }
    out += "\"dlink_hits\":" +
           std::to_string(download_urls ? download_urls->hits() : 0) + ",";
    out += "\"dlink_misses\":" +
           std::to_string(download_urls ? download_urls->misses() : 0) + ",";
    out += "\"dlink_refreshes\":" +
           std::to_string(download_urls ? download_urls->refreshes() : 0) + ",";
    out += "\"dlink_invalidations\":" +
           std::to_string(download_urls ? download_urls->invalidations() : 0) +
           ",";
    out += "\"download_verify_pass\":" +
           std::to_string(download_verify_pass.load(std::memory_order_relaxed)) +
           ",";
    out += "\"download_verify_fail\":" +
           std::to_string(download_verify_fail.load(std::memory_order_relaxed)) +
           ",";
    out += "\"download_verify_skipped\":" +
           std::to_string(
               download_verify_skipped.load(std::memory_order_relaxed));
    out += ",\"remote_overwrite_refreshes\":" +
           std::to_string(
               remote_overwrite_refreshes.load(std::memory_order_relaxed));
    out += ",\"new_dir_complete_dirs\":" +
           std::to_string(id_cache ? id_cache->new_dir_complete_count() : 0);
    out += ",\"new_dir_negative_hits\":" +
           std::to_string(id_cache ? id_cache->new_dir_negative_hits() : 0);
    if (provider_shared) {
      out += ",\"s3_ambiguous_complete_verified\":" +
             std::to_string(provider_shared->s3_ambiguous_complete_verified
                                .load(std::memory_order_relaxed));
      out += ",\"s3_conditional_read_stale\":" +
             std::to_string(provider_shared->s3_conditional_read_stale.load(
                 std::memory_order_relaxed));
      out += ",\"s3_deferred_single_puts\":" +
             std::to_string(provider_shared->s3_deferred_single_puts.load(
                 std::memory_order_relaxed));
      out += ",\"s3_rename_cap_skipped\":" +
             std::to_string(provider_shared->s3_rename_cap.skipped_probes());
    }
    if (peer_cache) {
      out += ",\"peer_cache_bypass_state\":\"" +
             std::string(
                 SlidingCacheBypass::state_name(peer_cache->bypass_state())) +
             "\"";
      out += ",\"peer_cache_bypass_skips\":" +
             std::to_string(peer_cache->bypass_skips());
      out += ",\"peer_cache_rdma_enabled\":" +
             std::string(peer_cache->rdma_enabled() ? "true" : "false");
      out += ",\"peer_cache_rdma_dev\":\"" + peer_cache->rdma_device() + "\"";
      out += ",\"peer_cache_rdma_hits\":" +
             std::to_string(peer_cache->rdma_hits());
      out += ",\"peer_cache_rdma_bytes\":" +
             std::to_string(peer_cache->rdma_bytes());
      out += ",\"peer_cache_rdma_fallbacks\":" +
             std::to_string(peer_cache->rdma_fallbacks());
      out += ",\"peer_cache_rdma_served_requests\":" +
             std::to_string(peer_cache->rdma_served_requests());
      out += ",\"peer_cache_rdma_served_bytes\":" +
             std::to_string(peer_cache->rdma_served_bytes());
    }
    if (tiered_cache) {
      out += ",\"tiered_cache_chain\":\"" + tiered_cache_chain_desc + "\"";
      out += ",\"tiered_cache\":" + tiered_cache->stats_json();
    }
    out += ",\"inflight_fuse_ops\":" +
           std::to_string(InflightOpTracker::global().active_count());
    out += ",\"fuse_request_hangs\":" +
           std::to_string(InflightOpTracker::global().total_hang_alerts());
    if (read_cache) {
      out += ",\"otmpfile_spill_active\":" +
             std::string(read_cache->otmpfile_spill_active() ? "true" : "false");
      out += ",\"otmpfile_spill_writes\":" +
             std::to_string(read_cache->otmpfile_spill_writes());
      out += ",\"otmpfile_spill_hits\":" +
             std::to_string(read_cache->otmpfile_spill_hits());
    }
    {
      auto hsnap = op_latency_hist.snapshot();
      out += ",\"op_latency_p50_us\":" + std::to_string(hsnap.p50_us());
      out += ",\"op_latency_p99_us\":" + std::to_string(hsnap.p99_us());
    }
    out += ",\"access_log_active\":" +
           std::string(FuseAccessLog::global().is_active() ? "true" : "false");
    out += ",\"qos_enabled\":" +
           std::string(MountpointQosController::global().any_enabled()
                           ? "true"
                           : "false");
    out += ",\"qos_throttled_ops\":" +
           std::to_string(MountpointQosController::global().throttled_ops());
    if (persist_table && persist_table->is_open()) {
      out += ",\"persist_table_active_slots\":" +
             std::to_string(persist_table->active_slot_count());
      out += ",\"persist_table_recovered_slots\":" +
             std::to_string(persist_table->recovered_slot_count());
      out += ",\"persist_table_nodeid_watermark\":" +
             std::to_string(persist_table->nodeid_watermark());
    }
    const auto ft = get_fuse_telemetry_snapshot();
    const bool pt_bypass_active =
        ft.valid && (ft.pt_active_handles > 0 || ft.pt_attach_hits > 0 ||
                     ft.pt_attach_reuses > 0);
    out += ",\"fuse_pt_bypass_active\":" +
           std::string(pt_bypass_active ? "true" : "false");
    if (ft.valid) {
      const uint64_t total_fops = ft.uring_ops + ft.dev_fuse_ops;
      char ur_buf[32];
      const double uring_ratio =
          (total_fops > 0) ? (static_cast<double>(ft.uring_ops) /
                              static_cast<double>(total_fops))
                           : 0.0;
      std::snprintf(ur_buf, sizeof(ur_buf), "%.4f", uring_ratio);
      out += ",\"fuse_uring_negotiated\":" +
             std::string(ft.uring_negotiated ? "true" : "false");
      out += ",\"fuse_uring_bufpool_negotiated\":" +
             std::string(ft.uring_bufpool_negotiated ? "true" : "false");
      out += ",\"fuse_uring_kmbuf_negotiated\":" +
             std::string(ft.uring_kmbuf_negotiated ? "true" : "false");
      out += ",\"fuse_uring_ops\":" + std::to_string(ft.uring_ops);
      out += ",\"fuse_dev_fuse_ops\":" + std::to_string(ft.dev_fuse_ops);
      out += ",\"fuse_uring_ratio\":" + std::string(ur_buf);
      out += ",\"fuse_uring_async_offloaded\":" +
             std::to_string(ft.uring_async_offloaded);
      out += ",\"fuse_uring_async_inline_fallbacks\":" +
             std::to_string(ft.uring_async_inline_fallbacks);
      out += ",\"fuse_uring_async_workers\":" +
             std::to_string(ft.uring_async_workers);
      out += ",\"fuse_pt_attach_hits\":" + std::to_string(ft.pt_attach_hits);
      out += ",\"fuse_pt_attach_reuses\":" +
             std::to_string(ft.pt_attach_reuses);
      out += ",\"fuse_pt_attach_misses\":" +
             std::to_string(ft.pt_attach_misses);
      out += ",\"fuse_pt_active_backing_ids\":" +
             std::to_string(ft.pt_active_backing_ids);
      out += ",\"fuse_pt_pooled_backing_ids\":" +
             std::to_string(ft.pt_pooled_backing_ids);
      out += ",\"fuse_pt_pool_reuses\":" + std::to_string(ft.pt_pool_reuses);
      out += ",\"fuse_pt_pool_evictions\":" +
             std::to_string(ft.pt_pool_evictions);
      out += ",\"fuse_pt_active_handles\":" +
             std::to_string(ft.pt_active_handles);
      out += ",\"fuse_pt_peak_backing_ids\":" +
             std::to_string(ft.pt_peak_active_backing_ids);
      out += ",\"fuse_pt_peak_handles\":" +
             std::to_string(ft.pt_peak_active_handles);
      out += ",\"fuse_notify_store_injected_ops\":" +
             std::to_string(ft.notify_store_injected_ops);
      out += ",\"fuse_notify_store_injected_bytes\":" +
             std::to_string(ft.notify_store_injected_bytes);
      out += ",\"fuse_notify_store_reused_ops\":" +
             std::to_string(ft.notify_store_reused_ops);
      out += ",\"fuse_notify_store_unused_fast_closes\":" +
             std::to_string(ft.notify_store_unused_fast_closes);
      out += ",\"fuse_notify_store_skipped_backoff\":" +
             std::to_string(ft.notify_store_skipped_backoff);
      out += ",\"fuse_notify_store_failed_ops\":" +
             std::to_string(ft.notify_store_failed_ops);
      out += ",\"fuse_xattr_empty_fastpath_hits\":" +
             std::to_string(ft.xattr_empty_fastpath_hits);
    }
    out += "}\n";
    return out;
  }

  if (cmd == "cd-tiered-cache" || cmd == "tiered-cache") {
    if (!tiered_cache) {
      return "{\"enabled\":false}\n";
    }
    return tiered_cache->stats_json() + "\n";
  }

  if (cmd == "cd-tiered-cache-chain" || cmd == "tiered-cache-chain") {
    if (!tiered_cache) return "ERROR tiered_cache disabled\n";
    std::string spec = unquote_arg(rest);
    if (spec.empty()) return "ERROR usage: cd-tiered-cache-chain <spec>\n";
    std::string err;
    if (tiered_cache->apply_runtime_chain_spec(spec, &err) != 0) {
      return "ERROR " + (err.empty() ? "invalid chain spec" : err) + "\n";
    }
    return "{\"ok\":true,\"applied_chain\":\"" + spec +
           "\",\"stats\":" + tiered_cache->stats_json() + "}\n";
  }

  if (cmd == "cd-tiered-cache-roots" || cmd == "tiered-cache-roots") {
    if (!tiered_cache) return "ERROR tiered_cache disabled\n";
    std::string csv = unquote_arg(rest);
    auto roots = tiered_cache::parse_addr_list(csv);
    if (roots.empty()) {
      return "ERROR usage: cd-tiered-cache-roots <host1:port1,host2:port2>\n";
    }
    if (tiered_cache->update_p2p_roots(roots) != 0) {
      return "ERROR no P2P/Root tier active in pipeline\n";
    }
    std::string out = "{\"ok\":true,\"roots\":[";
    for (size_t i = 0; i < roots.size(); ++i) {
      if (i > 0) out += ",";
      out += "\"" + roots[i] + "\"";
    }
    out += "]}\n";
    return out;
  }

  // SHM & SSD cache ops introspection commands (/cache/status,
  // /cache/allocator, /cache/subsets, ssd-status, ssd-scrub).
  if (cmd == "cd-shm-status" || cmd == "shm-status") {
    if (!shm_cache) return "{\"enabled\":false}\n";
    return shm_cache->status_json() + "\n";
  }
  if (cmd == "cd-shm-allocator" || cmd == "shm-allocator") {
    if (!shm_cache) return "{\"enabled\":false}\n";
    return shm_cache->allocator_json() + "\n";
  }
  if (cmd == "cd-shm-subsets" || cmd == "shm-subsets") {
    if (!shm_cache) return "[]\n";
    return shm_cache->subsets_json() + "\n";
  }
  if (cmd == "cd-shm-resize" || cmd == "shm-resize" ||
      cmd == "cd-shm-rebalance" || cmd == "shm-rebalance" ||
      cmd == "cd-ssd-status" || cmd == "ssd-status" ||
      cmd == "cd-ssd-scrub" || cmd == "ssd-scrub") {
    if (!tiered_cache) return "{\"ok\":false,\"error\":\"tiered_cache disabled\"}\n";
    return tiered_cache->handle_admin_command(cmd, rest) + "\n";
  }

  if (cmd == "cd-forget") {
    std::string arg_path = unquote_arg(rest);
    if (arg_path.empty() || arg_path == "/" || arg_path == "*") {
      forget_all_caches();
      return "OK forgot all cached metadata and download URLs\n";
    }
    std::string norm = normalize_path(arg_path);
    if (config.normalize_unicode_nfc) norm = normalize_utf8_nfc_basic(norm);
    if (id_cache) id_cache->erase_subtree(norm);
    create_baseline.invalidate_prefix(norm);
    if (download_urls) download_urls->clear();
    if (tiered_cache) tiered_cache->invalidate_file(tiered_cache_scope, norm);
    record_pending_invalidation(norm);
    return "OK forgot " + norm + "\n";
  }

  if (cmd == "cd-refresh") {
    bool is_async = false;
    std::string_view arg_sv = rest;
    // Support trailing "async=true" or "--async" flag while preserving spaces in path.
    size_t last_sp = arg_sv.rfind(' ');
    if (last_sp != std::string_view::npos) {
      std::string_view tail = trim_ws(arg_sv.substr(last_sp + 1));
      if (tail == "async=true" || tail == "--async") {
        is_async = true;
        arg_sv = trim_ws(arg_sv.substr(0, last_sp));
      }
    } else if (arg_sv == "async=true" || arg_sv == "--async") {
      is_async = true;
      arg_sv = {};
    }
    std::string arg_path = unquote_arg(arg_sv);
    std::string norm = "/";
    if (arg_path.empty() || arg_path == "/" || arg_path == "*") {
      forget_all_caches();
      force_poll_requested.store(true, std::memory_order_release);
    } else {
      norm = normalize_path(arg_path);
      if (config.normalize_unicode_nfc) norm = normalize_utf8_nfc_basic(norm);
      if (id_cache) id_cache->erase_subtree(norm);
      create_baseline.invalidate_prefix(norm);
      if (download_urls) download_urls->clear();
      record_pending_invalidation(norm);
      force_poll_requested.store(true, std::memory_order_release);
    }
    if (is_async) {
      // Spawn bounded detached/best-effort refresh when requested asynchronously.
      std::string target = norm;
      bool can_run = false;
      {
        std::lock_guard<std::mutex> lk(admin_rpc_mu);
        can_run = static_cast<bool>(admin_store_factory);
      }
      if (!can_run) {
        std::lock_guard<std::mutex> lk(async_mu);
        can_run = has_async_worker_opts;
      }
      if (can_run && !shutting_down.load(std::memory_order_acquire)) {
        // Run synchronous in worker via run_admin_store_op if requested, or
        // let caller get immediate acknowledgment while scheduling warm-up.
        int r = run_admin_store_op([&](CloudDriveStore *store) {
          return store->refresh_dir_recursive(target, 256);
        });
        if (r >= 0) {
          return "OK refreshed " + norm + " (dirs=" + std::to_string(r) + ")\n";
        }
      }
      return "OK refresh scheduled for " + norm + "\n";
    }
    // Attempt immediate recursive warm-up when a store factory/worker is ready;
    // fall back to scheduled poll otherwise.
    bool has_worker = false;
    {
      std::lock_guard<std::mutex> lk(admin_rpc_mu);
      has_worker = static_cast<bool>(admin_store_factory);
    }
    if (!has_worker) {
      std::lock_guard<std::mutex> lk(async_mu);
      has_worker = has_async_worker_opts;
    }
    if (has_worker && !shutting_down.load(std::memory_order_acquire)) {
      int dirs = run_admin_store_op([&](CloudDriveStore *store) {
        return store->refresh_dir_recursive(norm, 256);
      });
      if (dirs >= 0) {
        return "OK refreshed " + norm + " (dirs=" + std::to_string(dirs) + ")\n";
      }
    }
    return "OK refresh scheduled for " + norm + "\n";
  }

  if (cmd == "cd-poll-now") {
    force_poll_requested.store(true, std::memory_order_release);
    return "OK poll scheduled\n";
  }

  if (cmd == "cd-queue") {
    if (!journal) return "{\"enabled\":false,\"entries\":[]}\n";
    auto entries = journal->list_entries();
    auto st = journal->stats();
    std::string out = "{\"enabled\":true,\"pending\":" +
                      std::to_string(st.pending_count) + ",\"uploading\":" +
                      std::to_string(st.uploading_count) +
                      ",\"staged_bytes\":" + std::to_string(st.staged_bytes) +
                      ",\"uploading_bytes\":" +
                      std::to_string(st.uploading_bytes) +
                      ",\"confirmed_uploads\":" +
                      std::to_string(st.confirmed_count) +
                      ",\"confirmed_bytes\":" +
                      std::to_string(st.confirmed_bytes) + ",\"retries\":" +
                      std::to_string(st.retry_count) + ",\"conflicts\":" +
                      std::to_string(st.conflict_count) + ",\"failed\":" +
                      std::to_string(st.failed_count) + ",\"entries\":[";
    for (size_t i = 0; i < entries.size(); i++) {
      if (i > 0) out += ',';
      const auto &e = entries[i];
      out += "{\"entry_id\":\"" + json_escape(e.entry_id) + "\",\"path\":\"" +
             json_escape(e.path) + "\",\"state\":\"" +
             std::string(journal_state_name(e.state)) + "\",\"file_size\":" +
             std::to_string(e.file_size) + ",\"attempts\":" +
             std::to_string(e.attempts) + ",\"last_error\":" +
             std::to_string(e.last_error) + "}";
    }
    out += "]}\n";
    return out;
  }

  if (cmd == "cd-resolve-conflict") {
    if (toks.size() < 3) {
      return "ERROR usage: cd-resolve-conflict <entry_id> <discard|retry>\n";
    }
    if (!journal) return "ERROR journal disabled\n";
    bool retry = false;
    if (toks[2] == "retry") {
      retry = true;
    } else if (toks[2] == "discard") {
      retry = false;
    } else {
      return "ERROR action must be discard or retry\n";
    }
    int r = journal->resolve_conflict(toks[1], retry);
    if (r < 0) return "ERROR " + std::to_string(r) + "\n";
    if (retry) {
      start_async_workers_if_needed();
      notify_async_workers();
    }
    return "OK resolved " + toks[1] + " (" + toks[2] + ")\n";
  }

  if (cmd == "cd-read-cache-purge") {
    if (!read_cache && !tiered_cache) return "OK read_cache disabled\n";
    if (read_cache) read_cache->clear();
    if (tiered_cache) tiered_cache->clear();
    return "OK read cache purged\n";
  }

  if (cmd == "cd-warmup") {
    auto args = split_args_quoted(rest);
    if (args.empty()) {
      return "ERROR usage: cd-warmup <path|status|cancel> [max_mb]\n";
    }
    const std::string &sub = args[0];
    if (sub == "status") {
      std::lock_guard<std::mutex> wlk(warmup.mu);
      std::string out = "{";
      out += "\"running\":" + std::string(warmup.running ? "true" : "false") +
             ",";
      out += "\"cancelled\":" +
             std::string(warmup.cancelled ? "true" : "false") + ",";
      out += "\"target_path\":\"" + json_escape(warmup.target_path) + "\",";
      out += "\"max_bytes\":" + std::to_string(warmup.max_bytes) + ",";
      out += "\"files_total\":" + std::to_string(warmup.files_total) + ",";
      out += "\"files_done\":" + std::to_string(warmup.files_done) + ",";
      out += "\"files_skipped\":" + std::to_string(warmup.files_skipped) + ",";
      out += "\"files_failed\":" + std::to_string(warmup.files_failed) + ",";
      out += "\"bytes_warmed\":" + std::to_string(warmup.bytes_warmed) + ",";
      out += "\"started_at_sec\":" + std::to_string(warmup.started_at_sec) +
             ",";
      out += "\"finished_at_sec\":" + std::to_string(warmup.finished_at_sec) +
             ",";
      out += "\"last_error\":\"" + json_escape(warmup.last_error) + "\"";
      out += "}\n";
      return out;
    }
    if (sub == "cancel") {
      std::lock_guard<std::mutex> wlk(warmup.mu);
      if (!warmup.running || !warmup.cancel) {
        return "OK no active warmup job\n";
      }
      warmup.cancelled = true;
      warmup.cancel->cancel();
      return "OK warmup cancel requested\n";
    }
    if (!read_cache) {
      return "ERROR read_cache is disabled\n";
    }
    ObjStoreOptions worker_opts;
    bool have_opts = false;
    {
      std::lock_guard<std::mutex> alk(async_mu);
      if (has_async_worker_opts) {
        worker_opts = async_worker_opts;
        have_opts = true;
      }
    }
    if (!have_opts) {
      return "ERROR background store factory unavailable\n";
    }
    uint64_t default_cap =
        std::min<uint64_t>(512ULL * 1024 * 1024,
                           read_cache->max_bytes() > 0
                               ? std::max<uint64_t>(4ULL * 1024 * 1024,
                                                    read_cache->max_bytes() / 2)
                               : 512ULL * 1024 * 1024);
    uint64_t max_bytes = default_cap;
    if (args.size() >= 2) {
      errno = 0;
      char *ep = nullptr;
      unsigned long long mb = std::strtoull(args[1].c_str(), &ep, 10);
      if (errno == 0 && ep && *ep == '\0' && mb > 0) {
        max_bytes = mb * 1024ULL * 1024ULL;
      }
    }
    std::string target_norm = normalize_path(sub);
    if (config.normalize_unicode_nfc) {
      target_norm = normalize_utf8_nfc_basic(target_norm);
    }
    std::thread prev_worker;
    CancelTokenPtr token = std::make_shared<CancelToken>();
    {
      std::lock_guard<std::mutex> wlk(warmup.mu);
      if (warmup.running) {
        return "ERROR warmup already running for " + warmup.target_path + "\n";
      }
      if (warmup.worker.joinable()) {
        prev_worker = std::move(warmup.worker);
      }
      warmup.running = true;
      warmup.cancelled = false;
      warmup.target_path = std::move(target_norm);
      warmup.max_bytes = max_bytes;
      warmup.files_total = 0;
      warmup.files_done = 0;
      warmup.files_skipped = 0;
      warmup.files_failed = 0;
      warmup.bytes_warmed = 0;
      warmup.started_at_sec = static_cast<uint64_t>(time(nullptr));
      warmup.finished_at_sec = 0;
      warmup.last_error.clear();
      warmup.cancel = token;
    }
    if (prev_worker.joinable()) prev_worker.join();
    std::string target = normalize_path(sub);
    std::thread th([this, worker_opts, target, max_bytes, token]() {
      INIT_PHOTON();
      auto store = create_worker_store(this, worker_opts);
      int wr = -EIO;
      if (store) {
        wr = store->warmup_path(target, max_bytes, token, nullptr, nullptr,
                                nullptr, nullptr, nullptr);
      }
      std::lock_guard<std::mutex> wlk(warmup.mu);
      warmup.running = false;
      warmup.finished_at_sec = static_cast<uint64_t>(time(nullptr));
      if (wr < 0 && wr != -ECANCELED) {
        warmup.last_error = std::string(strerror(-wr));
      }
    });
    {
      std::lock_guard<std::mutex> wlk(warmup.mu);
      warmup.worker = std::move(th);
    }
    return "OK warmup started for " + target +
           " (max_bytes=" + std::to_string(max_bytes) + ")\n";
  }

  if (cmd == "cd-versions") {
    std::string arg_path = unquote_arg(rest);
    if (arg_path.empty()) {
      return "ERROR usage: cd-versions <path>\n";
    }
    std::vector<DriveFileVersion> versions;
    int vr = run_admin_store_op([&](CloudDriveStore *store) {
      return store->list_versions(arg_path, &versions);
    });
    if (vr < 0) {
      return "ERROR " + std::to_string(vr) + " (" +
             std::string(strerror(-vr)) + ")\n";
    }
    std::string out = "{\"path\":\"" + json_escape(arg_path) +
                      "\",\"versions\":[";
    for (size_t i = 0; i < versions.size(); i++) {
      if (i > 0) out += ',';
      const auto &v = versions[i];
      out += "{\"id\":\"" + json_escape(v.id) + "\",\"size\":" +
             std::to_string(v.size) + ",\"mtime\":\"" +
             (v.mtime.tv_sec > 0 ? format_rfc3339_utc(v.mtime.tv_sec) : "") +
             "\"}";
    }
    out += "]}\n";
    return out;
  }

  if (cmd == "cd-restore-version") {
    std::string arg_path;
    std::string arg_ver;
    if (!split_path_and_last_arg(rest, &arg_path, &arg_ver)) {
      return "ERROR usage: cd-restore-version <path> <version_id>\n";
    }
    int rr = run_admin_store_op([&](CloudDriveStore *store) {
      return store->restore_version(arg_path, arg_ver);
    });
    if (rr < 0) {
      return "ERROR " + std::to_string(rr) + " (" +
             std::string(strerror(-rr)) + ")\n";
    }
    return "OK restored version " + arg_ver + " for " + arg_path + "\n";
  }

  if (cmd == "cd-empty-trash") {
    int er = run_admin_store_op(
        [](CloudDriveStore *store) { return store->empty_trash(); });
    if (er < 0) {
      return "ERROR " + std::to_string(er) + " (" +
             std::string(strerror(-er)) + ")\n";
    }
    return "OK trash emptied\n";
  }

  if (cmd == "cd-untrash") {
    if (toks.size() < 2) {
      return "ERROR usage: cd-untrash <item_id>\n";
    }
    DriveItem restored;
    int ur = run_admin_store_op([&](CloudDriveStore *store) {
      return store->untrash_item(toks[1], &restored);
    });
    if (ur < 0) {
      return "ERROR " + std::to_string(ur) + " (" +
             std::string(strerror(-ur)) + ")\n";
    }
    if (!restored.name.empty()) {
      return "OK untrashed " + toks[1] + " (name=" + restored.name + ")\n";
    }
    return "OK untrashed " + toks[1] + "\n";
  }

  if (cmd == "cd-delete-version") {
    std::string arg_path, arg_ver;
    if (!split_path_and_last_arg(rest, &arg_path, &arg_ver)) {
      return "ERROR usage: cd-delete-version <path> <version_id>\n";
    }
    int rr = run_admin_store_op([&](CloudDriveStore *store) {
      return store->delete_version(arg_path, arg_ver);
    });
    if (rr < 0) {
      return "ERROR " + std::to_string(rr) + " (" +
             std::string(strerror(-rr)) + ")\n";
    }
    return "OK deleted version " + arg_ver + " for " + arg_path + "\n";
  }

  if (cmd == "cd-keep-version") {
    if (toks.size() < 4) {
      return "ERROR usage: cd-keep-version <path> <version_id> <true|false>\n";
    }
    bool kf = (toks[3] == "true" || toks[3] == "1");
    int rr = run_admin_store_op([&](CloudDriveStore *store) {
      return store->update_version_keep_forever(unquote_arg(toks[1]), toks[2],
                                                kf);
    });
    if (rr < 0) {
      return "ERROR " + std::to_string(rr) + " (" +
             std::string(strerror(-rr)) + ")\n";
    }
    return "OK updated keepForever=" + std::string(kf ? "true" : "false") +
           " for " + toks[2] + "\n";
  }

  if (cmd == "cd-modify-label") {
    if (toks.size() < 3) {
      return "ERROR usage: cd-modify-label <path> <label_id> [remove]\n";
    }
    bool remove_lbl = (toks.size() >= 4 && toks[3] == "remove");
    int rr = run_admin_store_op([&](CloudDriveStore *store) {
      return store->modify_labels(unquote_arg(toks[1]), toks[2], remove_lbl);
    });
    if (rr < 0) {
      return "ERROR " + std::to_string(rr) + " (" +
             std::string(strerror(-rr)) + ")\n";
    }
    return "OK modified label " + toks[2] + "\n";
  }

  if (cmd == "cd-update-perm") {
    if (toks.size() < 4) {
      return "ERROR usage: cd-update-perm <path> <perm_id> <role> [expiration_iso]\n";
    }
    std::string exp = toks.size() >= 5 ? toks[4] : std::string();
    int rr = run_admin_store_op([&](CloudDriveStore *store) {
      return store->update_permission(unquote_arg(toks[1]), toks[2], toks[3],
                                      exp);
    });
    if (rr < 0) {
      return "ERROR " + std::to_string(rr) + " (" +
             std::string(strerror(-rr)) + ")\n";
    }
    return "OK updated permission " + toks[2] + "\n";
  }

  if (cmd == "cd-checkout") {
    std::string arg_path = unquote_arg(rest);
    if (arg_path.empty()) return "ERROR usage: cd-checkout <path>\n";
    int rr = run_admin_store_op([&](CloudDriveStore *store) {
      return store->checkout_item(arg_path);
    });
    if (rr < 0) {
      return "ERROR " + std::to_string(rr) + " (" +
             std::string(strerror(-rr)) + ")\n";
    }
    return "OK checked out " + arg_path + "\n";
  }

  if (cmd == "cd-checkin") {
    auto args = split_args_quoted(rest);
    if (args.empty()) return "ERROR usage: cd-checkin <path> [comment]\n";
    std::string arg_path = args[0];
    std::string comment;
    if (args.size() >= 2) {
      for (size_t i = 1; i < args.size(); i++) {
        if (i > 1) comment.push_back(' ');
        comment += args[i];
      }
    }
    int rr = run_admin_store_op([&](CloudDriveStore *store) {
      return store->checkin_item(arg_path, comment);
    });
    if (rr < 0) {
      return "ERROR " + std::to_string(rr) + " (" +
             std::string(strerror(-rr)) + ")\n";
    }
    return "OK checked in " + arg_path + "\n";
  }

  if (cmd == "cd-rapid-upload") {
    if (toks.size() < 5) {
      return "ERROR usage: cd-rapid-upload <path> <md5> <slice_md5> <size>\n";
    }
    uint64_t sz = std::strtoull(toks[4].c_str(), nullptr, 10);
    DriveItem created;
    int rr = run_admin_store_op([&](CloudDriveStore *store) {
      return store->rapid_upload(unquote_arg(toks[1]), toks[2], toks[3], sz,
                                 &created);
    });
    if (rr < 0) {
      return "ERROR " + std::to_string(rr) + " (" +
             std::string(strerror(-rr)) + ")\n";
    }
    return "OK rapid uploaded " + unquote_arg(toks[1]) + "\n";
  }

  if (cmd == "cd-cloud-dl") {
    if (toks.size() < 2) {
      return "ERROR usage: cd-cloud-dl <add|list|cancel> [arg1] [arg2]\n";
    }
    std::string method = toks[1];
    if (method == "add") method = "add_task";
    else if (method == "list") method = "list_task";
    else if (method == "cancel") method = "cancel_task";
    std::string a1 = toks.size() >= 3 ? unquote_arg(toks[2]) : std::string();
    std::string a2 = toks.size() >= 4 ? unquote_arg(toks[3]) : std::string();
    std::string body;
    int rr = run_admin_store_op([&](CloudDriveStore *store) {
      return store->cloud_dl_action(method, a1, a2, &body);
    });
    if (rr < 0) {
      return "ERROR " + std::to_string(rr) + " (" +
             std::string(strerror(-rr)) + ")\n";
    }
    return "OK " + body + "\n";
  }

  if (cmd == "cd-search") {
    std::string q = unquote_arg(rest);
    if (q.empty()) return "ERROR usage: cd-search <query>\n";
    std::vector<DriveItem> items;
    int rr = run_admin_store_op([&](CloudDriveStore *store) {
      return store->search_items(q, &items);
    });
    if (rr < 0) {
      return "ERROR " + std::to_string(rr) + " (" +
             std::string(strerror(-rr)) + ")\n";
    }
    std::string out = "{\"count\":" + std::to_string(items.size()) +
                      ",\"items\":[";
    for (size_t i = 0; i < items.size(); i++) {
      if (i > 0) out += ',';
      out += "{\"id\":\"" + json_escape(items[i].id) + "\",\"name\":\"" +
             json_escape(items[i].name) + "\",\"size\":" +
             std::to_string(items[i].size) + "}";
    }
    out += "]}\n";
    return out;
  }

  if (cmd == "cd-thumbnails") {
    std::string arg_path = unquote_arg(rest);
    if (arg_path.empty()) return "ERROR usage: cd-thumbnails <path>\n";
    std::string json_body;
    int rr = run_admin_store_op([&](CloudDriveStore *store) {
      return store->get_thumbnails(arg_path, &json_body);
    });
    if (rr < 0) {
      return "ERROR " + std::to_string(rr) + " (" +
             std::string(strerror(-rr)) + ")\n";
    }
    while (!json_body.empty() &&
           (json_body.back() == '\n' || json_body.back() == '\r')) {
      json_body.pop_back();
    }
    if (json_body.empty()) json_body = "{}";
    return json_body + "\n";
  }

  if (cmd == "cd-export-pdf") {
    auto args = split_args_quoted(rest);
    if (args.empty() || args.size() > 2) {
      return "ERROR usage: cd-export-pdf <path> [out_file]\n";
    }
    const std::string &arg_path = args[0];
    const std::string out_file = args.size() == 2 ? args[1] : std::string();
    std::string pdf_bytes;
    int rr = run_admin_store_op([&](CloudDriveStore *store) {
      return store->export_pdf(arg_path, &pdf_bytes);
    });
    if (rr < 0) {
      return "ERROR " + std::to_string(rr) + " (" +
             std::string(strerror(-rr)) + ")\n";
    }
    if (!out_file.empty()) {
      // Reject relative paths, parent traversals, and sensitive system paths.
      auto is_forbidden_export_path = [](const std::string &p) -> bool {
        if (p.empty() || p[0] != '/') return true;
        if (p.find("/../") != std::string::npos) return true;
        if (p.size() >= 3 && p.compare(p.size() - 3, 3, "/..") == 0) return true;
        if (p.back() == '/') return true;
        static constexpr const char *kForbiddenPrefixes[] = {
            "/etc/", "/usr/", "/bin/",  "/sbin/", "/lib/",
            "/lib64/", "/boot/", "/proc/", "/sys/", "/dev/"};
        for (const char *pfx : kForbiddenPrefixes) {
          if (p.compare(0, std::strlen(pfx), pfx) == 0) return true;
        }
        return false;
      };
      if (is_forbidden_export_path(out_file)) {
        return "ERROR -13 (Permission denied: unsafe export output path)\n";
      }
      // Open with O_NOFOLLOW | O_NONBLOCK (without O_TRUNC yet) so symlinks
      // fail with ELOOP and pre-existing FIFOs/devices cannot block or be
      // clobbered before fstat verifies S_ISREG.
      int fd = ::open(out_file.c_str(),
                      O_WRONLY | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
                      0600);
      if (fd < 0) {
        int err = -errno;
        return "ERROR " + std::to_string(err) + " (" +
               std::string(strerror(-err)) + ")\n";
      }
      struct stat ost {};
      if (::fstat(fd, &ost) != 0 || !S_ISREG(ost.st_mode)) {
        ::close(fd);
        return "ERROR -22 (Invalid argument: export target is not a regular file)\n";
      }
      int fl = ::fcntl(fd, F_GETFL, 0);
      if (fl >= 0 && (fl & O_NONBLOCK)) {
        ::fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
      }
      if (::fchmod(fd, 0600) != 0 || ::ftruncate(fd, 0) != 0) {
        int err = -errno;
        ::close(fd);
        return "ERROR " + std::to_string(err) + " (" +
               std::string(strerror(-err)) + ")\n";
      }
      size_t written = 0;
      int werr = 0;
      while (written < pdf_bytes.size()) {
        ssize_t n = ::write(fd, pdf_bytes.data() + written,
                            pdf_bytes.size() - written);
        if (n < 0) {
          if (errno == EINTR) continue;
          werr = -errno;
          break;
        }
        written += static_cast<size_t>(n);
      }
      if (::close(fd) != 0 && werr == 0) werr = -errno;
      if (werr < 0) {
        return "ERROR " + std::to_string(werr) + " (" +
               std::string(strerror(-werr)) + ")\n";
      }
      return "OK exported " + std::to_string(pdf_bytes.size()) +
             " bytes to " + out_file + "\n";
    }
    constexpr size_t kMaxInlinePdfBytes = 700 * 1024;
    if (pdf_bytes.size() > kMaxInlinePdfBytes) {
      return "ERROR pdf too large (" + std::to_string(pdf_bytes.size()) +
             " bytes) for inline base64; specify <out_file>\n";
    }
    std::string b64 = base64_encode(
        reinterpret_cast<const uint8_t *>(pdf_bytes.data()), pdf_bytes.size());
    return "{\"path\":\"" + json_escape(arg_path) +
           "\",\"size\":" + std::to_string(pdf_bytes.size()) +
           ",\"base64\":\"" + b64 + "\"}\n";
  }

  if (cmd == "cd-transfer-share") {
    auto args = split_args_quoted(rest);
    if (args.size() < 5) {
      return "ERROR usage: cd-transfer-share <share_id> <from_uk> <randsk|-> "
             "<fs_ids_csv> <dst_dir>\n";
    }
    const std::string &share_id = args[0];
    const std::string &from_uk = args[1];
    std::string randsk = (args[2] == "-") ? std::string() : args[2];
    const std::string &fs_csv = args[3];
    const std::string &dst_dir = args[4];
    std::vector<uint64_t> fs_ids;
    size_t pos = 0;
    while (pos <= fs_csv.size()) {
      size_t comma = fs_csv.find(',', pos);
      std::string_view part =
          (comma == std::string::npos)
              ? std::string_view(fs_csv).substr(pos)
              : std::string_view(fs_csv).substr(pos, comma - pos);
      part = trim_ws(part);
      if (part.empty()) {
        return "ERROR invalid fs_ids_csv: empty element\n";
      }
      uint64_t val = 0;
      for (char ch : part) {
        if (ch < '0' || ch > '9') {
          return "ERROR invalid fs_id: " + std::string(part) + "\n";
        }
        uint64_t digit = static_cast<uint64_t>(ch - '0');
        if (val > (UINT64_MAX - digit) / 10) {
          return "ERROR fs_id overflow: " + std::string(part) + "\n";
        }
        val = val * 10 + digit;
      }
      fs_ids.push_back(val);
      if (comma == std::string::npos) break;
      pos = comma + 1;
    }
    if (fs_ids.empty()) {
      return "ERROR usage: cd-transfer-share <share_id> <from_uk> <randsk|-> "
             "<fs_ids_csv> <dst_dir>\n";
    }
    int rr = run_admin_store_op([&](CloudDriveStore *store) {
      return store->transfer_share(share_id, from_uk, randsk, fs_ids, dst_dir);
    });
    if (rr < 0) {
      return "ERROR " + std::to_string(rr) + " (" +
             std::string(strerror(-rr)) + ")\n";
    }
    return "OK transferred " + std::to_string(fs_ids.size()) + " item(s) to " +
           dst_dir + "\n";
  }

  if (cmd == "cd-streaming-url") {
    auto args = split_args_quoted(rest);
    if (args.empty() || args.size() > 2) {
      return "ERROR usage: cd-streaming-url <path> [transcode_type]\n";
    }
    const std::string &arg_path = args[0];
    std::string ttype =
        (args.size() == 2 && !args[1].empty()) ? args[1] : std::string();
    std::string m3u8;
    int rr = run_admin_store_op([&](CloudDriveStore *store) {
      return store->get_streaming_url(arg_path, ttype, &m3u8);
    });
    if (rr < 0) {
      return "ERROR " + std::to_string(rr) + " (" +
             std::string(strerror(-rr)) + ")\n";
    }
    return "{\"path\":\"" + json_escape(arg_path) + "\",\"type\":\"" +
           json_escape(ttype.empty() ? std::string("M3U8_AUTO_1080") : ttype) +
           "\",\"content\":\"" + json_escape(m3u8) + "\"}\n";
  }

  if (cmd == "cd-category-list") {
    auto args = split_args_quoted(rest);
    if (args.empty() || args.size() > 2) {
      return "ERROR usage: cd-category-list "
             "<1-7|video|audio|image|doc|app|other|bt> [limit]\n";
    }
    std::string cat_s = args[0];
    for (char &ch : cat_s) {
      if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
    }
    int cat = 0;
    if (cat_s == "1" || cat_s == "video") cat = 1;
    else if (cat_s == "2" || cat_s == "audio") cat = 2;
    else if (cat_s == "3" || cat_s == "image") cat = 3;
    else if (cat_s == "4" || cat_s == "doc" || cat_s == "document") cat = 4;
    else if (cat_s == "5" || cat_s == "app") cat = 5;
    else if (cat_s == "6" || cat_s == "other") cat = 6;
    else if (cat_s == "7" || cat_s == "bt") cat = 7;
    if (cat < 1 || cat > 7) {
      return "ERROR invalid category: " + args[0] + " (expected 1-7 or "
             "video|audio|image|doc|app|other|bt)\n";
    }
    int limit = 100;
    if (args.size() == 2) {
      char *endp = nullptr;
      long parsed = std::strtol(args[1].c_str(), &endp, 10);
      if (!endp || *endp != '\0' || parsed <= 0) {
        return "ERROR invalid limit: " + args[1] + "\n";
      }
      limit = static_cast<int>(std::min<long>(parsed, 1000));
    }
    std::vector<DriveItem> items;
    int rr = run_admin_store_op([&](CloudDriveStore *store) {
      return store->list_by_category(cat, &items, limit);
    });
    if (rr < 0) {
      return "ERROR " + std::to_string(rr) + " (" +
             std::string(strerror(-rr)) + ")\n";
    }
    std::string out = "{\"category\":" + std::to_string(cat) +
                      ",\"count\":" + std::to_string(items.size()) +
                      ",\"items\":[";
    for (size_t i = 0; i < items.size(); i++) {
      if (i > 0) out += ',';
      out += "{\"id\":\"" + json_escape(items[i].id) + "\",\"name\":\"" +
             json_escape(items[i].name) + "\",\"size\":" +
             std::to_string(items[i].size) + ",\"is_dir\":" +
             std::string(items[i].is_dir ? "true" : "false") + "}";
    }
    out += "]}\n";
    return out;
  }

  if (cmd == "cd-shared-drives") {
    std::vector<std::pair<std::string, std::string>> drives;
    int rr = run_admin_store_op([&](CloudDriveStore *store) {
      return store->list_shared_drives(&drives);
    });
    if (rr < 0) {
      return "ERROR " + std::to_string(rr) + " (" +
             std::string(strerror(-rr)) + ")\n";
    }
    std::string out = "{\"count\":" + std::to_string(drives.size()) +
                      ",\"drives\":[";
    for (size_t i = 0; i < drives.size(); i++) {
      if (i > 0) out += ',';
      out += "{\"id\":\"" + json_escape(drives[i].first) + "\",\"name\":\"" +
             json_escape(drives[i].second) + "\"}";
    }
    out += "]}\n";
    return out;
  }

  if (cmd == "cd-inflight") {
    uint64_t threshold_ms = InflightOpTracker::global().watchdog_threshold_ms();
    if (threshold_ms == 0) threshold_ms = 30000;
    if (!rest.empty()) {
      char *endp = nullptr;
      std::string s(rest);
      unsigned long long parsed = std::strtoull(s.c_str(), &endp, 10);
      if (endp && *endp == '\0') {
        threshold_ms = static_cast<uint64_t>(parsed);
      }
    }
    return InflightOpTracker::global().format_inflight_json(threshold_ms *
                                                            1000ULL) +
           "\n";
  }

  if (cmd == "cd-cpu-budget") {
    char cpu_buf[64], cg_buf[64];
    std::snprintf(cpu_buf, sizeof(cpu_buf), "%.2f",
                  effective_cpu_info.effective_cpus);
    std::snprintf(cg_buf, sizeof(cg_buf), "%.2f",
                  effective_cpu_info.cgroup_quota_cpus);
    std::string out = "{";
    out += "\"online_cpus\":" + std::to_string(effective_cpu_info.online_cpus);
    out += ",\"affinity_cpus\":" +
           std::to_string(effective_cpu_info.affinity_cpus);
    out += ",\"cgroup_quota_cpus\":" + std::string(cg_buf);
    out += ",\"effective_cpus\":" + std::string(cpu_buf);
    out += ",\"source\":\"" + json_escape(effective_cpu_info.source) + "\"";
    out += ",\"auto_enabled\":" +
           std::string(config.auto_resource_budget ? "true" : "false");
    out += ",\"fuse_max_background\":" +
           std::to_string(auto_budget.fuse_max_background);
    out += ",\"fuse_congestion_threshold\":" +
           std::to_string(auto_budget.fuse_congestion_threshold);
    out += ",\"http_max_host_connections\":" +
           std::to_string(config.http_max_host_connections);
    out += ",\"upload_concurrency\":" +
           std::to_string(config.upload_concurrency);
    out += ",\"parallel_download_concurrency\":" +
           std::to_string(config.parallel_download_concurrency);
    out += "}\n";
    return out;
  }

  if (cmd == "cd-accesslog") {
    if (rest.empty() || rest == "status") {
      return FuseAccessLog::global().format_status_json() + "\n";
    }
    if (rest == "off" || rest == "0") {
      FuseAccessLog::global().disable();
      return FuseAccessLog::global().format_status_json() + "\n";
    }
    if (rest == "dump" || rest.rfind("dump ", 0) == 0) {
      size_t limit = 128;
      if (rest.size() > 5) {
        std::string s(trim_ws(rest.substr(5)));
        char *ep = nullptr;
        unsigned long v = std::strtoul(s.c_str(), &ep, 10);
        if (ep && *ep == '\0' && v > 0) limit = std::min<size_t>(v, 4096);
      }
      return FuseAccessLog::global().format_dump_json(limit) + "\n";
    }
    if (rest == "jsonl" || rest.rfind("jsonl ", 0) == 0) {
      size_t limit = 1024;
      if (rest.size() > 6) {
        std::string s(trim_ws(rest.substr(6)));
        char *ep = nullptr;
        unsigned long v = std::strtoul(s.c_str(), &ep, 10);
        if (ep && *ep == '\0' && v > 0) limit = std::min<size_t>(v, 4096);
      }
      return FuseAccessLog::global().format_jsonl_v2(limit);
    }
    if (rest.rfind("file ", 0) == 0) {
      auto ftoks = split_ws_tokens(trim_ws(rest.substr(5)));
      if (ftoks.empty()) {
        return "ERROR usage: cd-accesslog file <path|off> [max_q]\n";
      }
      if (ftoks[0] == "off" || ftoks[0] == "disable") {
        FuseAccessLog::global().disable_async_file_sink();
        return FuseAccessLog::global().format_status_json() + "\n";
      }
      size_t max_q =
          (ftoks.size() >= 2)
              ? static_cast<size_t>(std::strtoull(ftoks[1].c_str(), nullptr, 10))
              : FuseAccessLog::kDefaultAsyncQueueBytes;
      bool ok = FuseAccessLog::global().enable_async_file_sink(ftoks[0], max_q);
      return std::string("{\"ok\":") + (ok ? "true" : "false") +
             ",\"status\":" + FuseAccessLog::global().format_status_json() +
             "}\n";
    }
    std::string s(rest);
    char *ep = nullptr;
    unsigned long sec = std::strtoul(s.c_str(), &ep, 10);
    if (!ep || *ep != '\0') {
      return "ERROR usage: cd-accesslog <seconds|status|file <path|off> [max_q]|dump [limit]|jsonl [limit]|off>\n";
    }
    FuseAccessLog::global().enable_for_seconds(sec);
    return FuseAccessLog::global().format_status_json() + "\n";
  }

  if (cmd == "cd-inode-peek") {
    if (rest.empty()) return "ERROR usage: cd-inode-peek <path>\n";
    std::string p = normalize_path(unquote_arg(rest));
    DriveItem item;
    bool in_new_dir = false;
    auto st = id_cache ? id_cache->try_peek_readonly(p, &item, &in_new_dir)
                       : IdPathCache::PeekStatus::kAbsent;
    const char *st_str = "absent";
    switch (st) {
      case IdPathCache::PeekStatus::kPresent:
        st_str = "present";
        break;
      case IdPathCache::PeekStatus::kNegative:
        st_str = "negative";
        break;
      case IdPathCache::PeekStatus::kExpired:
        st_str = "expired";
        break;
      case IdPathCache::PeekStatus::kLockBusy:
        st_str = "lock_busy";
        break;
      case IdPathCache::PeekStatus::kAbsent:
        st_str = "absent";
        break;
    }
    std::string out = "{\"path\":\"" + json_escape(p) + "\",\"status\":\"" +
                      st_str + "\",\"in_new_dir_set\":" +
                      std::string(in_new_dir ? "true" : "false");
    if (st == IdPathCache::PeekStatus::kPresent ||
        st == IdPathCache::PeekStatus::kExpired) {
      out += ",\"is_dir\":" + std::string(item.is_dir ? "true" : "false") +
             ",\"size\":" + std::to_string(item.size) + ",\"version\":\"" +
             json_escape(item.version) + "\"";
    }
    out += "}\n";
    return out;
  }

  if (cmd == "cd-mem-purge") {
    auto read_rss_kb = []() -> uint64_t {
      FILE *fp = std::fopen("/proc/self/status", "r");
      if (!fp) return 0;
      char line[256];
      uint64_t rss = 0;
      while (std::fgets(line, sizeof(line), fp)) {
        if (std::strncmp(line, "VmRSS:", 6) == 0) {
          rss = std::strtoull(line + 6, nullptr, 10);
          break;
        }
      }
      std::fclose(fp);
      return rss;
    };
    double frac = 0.5;
    JemallocHelper::ReclaimMode rmode =
        JemallocHelper::ReclaimMode::kDecayAndPurge;
    for (const auto &tok : split_ws_tokens(rest)) {
      if (tok == "decay") {
        rmode = JemallocHelper::ReclaimMode::kDecay;
      } else if (tok == "purge") {
        rmode = JemallocHelper::ReclaimMode::kPurge;
      } else if (tok == "both" || tok == "all") {
        rmode = JemallocHelper::ReclaimMode::kDecayAndPurge;
      } else {
        char *ep = nullptr;
        double v = std::strtod(tok.c_str(), &ep);
        if (ep && *ep == '\0' && v >= 0.0 && v <= 1.0) frac = v;
      }
    }
    const uint64_t rss_before = read_rss_kb();
    const auto jm_before = JemallocHelper::read_stats();
    const size_t evicted =
        id_cache ? id_cache->trim_for_memory_pressure(frac) : 0;
    if (download_urls) download_urls->clear();
    auto rres = JemallocHelper::reclaim(rmode);
    const uint64_t rss_after = read_rss_kb();
    const auto jm_after = JemallocHelper::read_stats();
    const uint64_t reclaimed_res =
        (jm_before.resident_bytes > jm_after.resident_bytes)
            ? (jm_before.resident_bytes - jm_after.resident_bytes)
            : 0ULL;
    std::string out =
        "{\"rss_before_kb\":" + std::to_string(rss_before) +
        ",\"rss_after_kb\":" + std::to_string(rss_after) +
        ",\"allocated_before_bytes\":" +
        std::to_string(jm_before.allocated_bytes) +
        ",\"allocated_after_bytes\":" +
        std::to_string(jm_after.allocated_bytes) +
        ",\"reclaimed_resident_bytes\":" + std::to_string(reclaimed_res) +
        ",\"evicted_entries\":" + std::to_string(evicted) +
        ",\"malloc_trim_ret\":" + std::to_string(rres.malloc_trim_ret) +
        ",\"busy_skipped\":" +
        std::string(rres.busy_skipped ? "true" : "false") +
        ",\"used_jemalloc\":" +
        std::string(rres.used_jemalloc ? "true" : "false") +
        ",\"decay_ok\":" + std::string(rres.decay_ok ? "true" : "false") +
        ",\"purge_ok\":" + std::string(rres.purge_ok ? "true" : "false") +
        ",\"duration_us\":" + std::to_string(rres.duration_us) + "}\n";
    return out;
  }

  if (cmd == "cd-mem-prof") {
    auto toks = split_ws_tokens(rest);
    if (toks.empty() || toks[0] == "status") {
      return JemallocHelper::format_prof_status_json() + "\n";
    }
    std::string err;
    if (toks[0] == "start" || toks[0] == "on") {
      bool ok = JemallocHelper::set_prof_active(true, &err);
      return std::string("{\"ok\":") + (ok ? "true" : "false") +
             ",\"error\":\"" + json_escape(err) + "\",\"status\":" +
             JemallocHelper::format_prof_status_json() + "}\n";
    }
    if (toks[0] == "stop" || toks[0] == "off") {
      bool ok = JemallocHelper::set_prof_active(false, &err);
      return std::string("{\"ok\":") + (ok ? "true" : "false") +
             ",\"error\":\"" + json_escape(err) + "\",\"status\":" +
             JemallocHelper::format_prof_status_json() + "}\n";
    }
    if (toks[0] == "dump") {
      std::string target = (toks.size() >= 2) ? toks[1] : std::string();
      std::string actual;
      bool ok = JemallocHelper::dump_heap_profile(target, &actual, &err);
      return std::string("{\"ok\":") + (ok ? "true" : "false") +
             ",\"path\":\"" + json_escape(actual) + "\",\"error\":\"" +
             json_escape(err) + "\",\"status\":" +
             JemallocHelper::format_prof_status_json() + "}\n";
    }
    return "{\"error\":\"usage: cd-mem-prof <status|start|stop|dump [path]>\"}\n";
  }

  if (cmd == "cd-qos") {
    auto &qos = MountpointQosController::global();
    if (rest.empty() || rest == "status") {
      return qos.format_status_json() + "\n";
    }
    if (rest == "reset" || rest == "off") {
      qos.reset_all();
      return qos.format_status_json() + "\n";
    }
    std::string_view spec = rest;
    if (spec.rfind("set ", 0) == 0) {
      spec = trim_ws(spec.substr(4));
    }
    std::string qerr;
    if (!qos.apply_spec(spec, &qerr)) {
      return "ERROR " + qerr + "\n";
    }
    return qos.format_status_json() + "\n";
  }

  if (cmd == "cd-persist-state") {
    std::string out = "{";
    bool open_any = (persist_table && persist_table->is_open()) ||
                    (flat_table && flat_table->is_open());
    out += "\"open\":" + std::string(open_any ? "true" : "false");
    if (persist_table && persist_table->is_open()) {
      out += ",\"slot_table\":" + persist_table->format_status_json();
    }
    if (flat_table && flat_table->is_open()) {
      out += ",\"flat_table\":{\"active_slots\":" +
             std::to_string(flat_table->active_slots()) +
             ",\"capacity\":" + std::to_string(flat_table->slot_capacity()) +
             ",\"grows\":" + std::to_string(flat_table->grow_count()) +
             ",\"torn_recoveries\":" +
             std::to_string(flat_table->torn_header_recoveries()) +
             ",\"reclaimed_bytes\":" +
             std::to_string(
                 flat_table_reclaimed_bytes.load(std::memory_order_relaxed)) +
             "}";
    }
    if (op_log) {
      out += ",\"op_log\":{\"uncommitted_recovered\":" +
             std::to_string(recovered_uncommitted_ops.size()) +
             ",\"committed_total\":" +
             std::to_string(
                 oplog_committed_total.load(std::memory_order_relaxed)) +
             "}";
    }
    out += "}\n";
    return out;
  }

  if (cmd == "cd-reload-creds") {
    if (!provider_shared || !provider_shared->s3_creds) {
      return "ERROR s3 hazard credential store not active\n";
    }
    std::string path =
        rest.empty() ? config.s3_credentials_file : std::string(rest);
    std::string err;
    if (!provider_shared->s3_creds->reload_from_json_file(path, &err)) {
      return "ERROR " + err + "\n";
    }
    return "{\"ok\":true,\"version\":" +
           std::to_string(provider_shared->s3_creds->current_version()) +
           ",\"reloads_ok\":" +
           std::to_string(provider_shared->s3_creds->reloads_ok()) +
           ",\"reloads_failed\":" +
           std::to_string(provider_shared->s3_creds->reloads_failed()) +
           "}\n";
  }

  if (cmd == "cd-reload-ssec") {
    if (!provider_shared || !provider_shared->s3_sse_mgr) {
      return "ERROR s3 SSE manager not active\n";
    }
    std::string err;
    if (!provider_shared->s3_sse_mgr->reload_key_file(&err)) {
      return "ERROR " + err + "\n";
    }
    return "{\"ok\":true,\"reloads_ok\":" +
           std::to_string(provider_shared->s3_sse_mgr->reloads_ok()) +
           ",\"reloads_failed\":" +
           std::to_string(provider_shared->s3_sse_mgr->reloads_failed()) +
           ",\"fail_closed\":" +
           (provider_shared->s3_sse_mgr->is_failed_closed() ? "true" : "false") +
           "}\n";
  }

  if (cmd == "cd-pool-health") {
    uint64_t stall_ms = 60000;
    if (!rest.empty()) {
      uint64_t v = std::strtoull(std::string(rest).c_str(), nullptr, 10);
      if (v > 0) stall_ms = v;
    }
    return OpAmplificationRecorder::global().format_json(stall_ms) + "\n";
  }

  if (cmd == "cd-flags") {
    auto &reg = LiveConfigRegistry::global();
    if (rest.empty() || rest == "list") {
      return reg.format_list_json() + "\n";
    }
    std::vector<std::string> toks;
    size_t p = 0;
    while (p < rest.size()) {
      while (p < rest.size() && rest[p] == ' ') ++p;
      size_t q = p;
      while (q < rest.size() && rest[q] != ' ') ++q;
      if (q > p) toks.emplace_back(rest.substr(p, q - p));
      p = q;
    }
    if (toks.size() >= 3 && toks[0] == "get" && toks[1] == "--prefix") {
      return reg.format_prefix_json(toks[2]) + "\n";
    }
    if (toks.size() >= 2 && toks[0] == "get") {
      int64_t val = 0;
      if (!reg.get(toks[1], &val)) return "ERROR unknown flag: " + toks[1] + "\n";
      return "{\"name\":\"" + toks[1] + "\",\"value\":" + std::to_string(val) +
             "}\n";
    }
    if (toks.size() >= 3 && toks[0] == "set") {
      char *endp = nullptr;
      int64_t val = std::strtoll(toks[2].c_str(), &endp, 10);
      if (endp == toks[2].c_str() || *endp != '\0') {
        return "ERROR invalid integer value: " + toks[2] + "\n";
      }
      std::string ferr;
      if (!reg.set(toks[1], val, &ferr)) return "ERROR " + ferr + "\n";
      return "{\"ok\":true,\"name\":\"" + toks[1] + "\",\"value\":" +
             std::to_string(val) + "}\n";
    }
    return "ERROR usage: cd-flags <list|get <name>|set <name> <val>>\n";
  }

  if (cmd == "cd-mem-stats") {
    return JemallocHelper::format_stats_json() + "\n";
  }

  if (cmd == "cd-failpoint") {
    auto &fp = FailpointRegistry::global();
    if (rest.empty() || rest == "status") {
      return fp.format_status_json() + "\n";
    }
    if (rest == "clear") {
      fp.clear_all();
      return "{\"ok\":true,\"active\":0}\n";
    }
    std::vector<std::string> toks;
    size_t p = 0;
    while (p < rest.size()) {
      while (p < rest.size() && rest[p] == ' ') ++p;
      size_t q = p;
      while (q < rest.size() && rest[q] != ' ') ++q;
      if (q > p) toks.emplace_back(rest.substr(p, q - p));
      p = q;
    }
    if (toks.size() >= 4 && toks[0] == "set") {
      FailpointRegistry::Action act = FailpointRegistry::Action::kNone;
      if (toks[2] == "errno") {
        act = FailpointRegistry::Action::kReturnErrno;
      } else if (toks[2] == "delay_ms" || toks[2] == "delay") {
        act = FailpointRegistry::Action::kDelayMs;
      } else if (toks[2] == "abort") {
        act = FailpointRegistry::Action::kAbort;
      } else {
        return "ERROR unsupported action (use errno, delay, delay_ms, or abort)\n";
      }
      int val = std::atoi(toks[3].c_str());
      int times = toks.size() >= 5 ? std::atoi(toks[4].c_str()) : -1;
      fp.set(toks[1], act, val, times);
      return fp.format_status_json() + "\n";
    }
    return "ERROR usage: cd-failpoint <status|clear|set name errno|delay_ms val [times]>\n";
  }

  if (cmd == "cd-mounts") {
    auto &mgr = MountInstanceManager::global();
    auto ft = get_fuse_telemetry_snapshot();
    if (ft.valid) {
      std::string mid = "pid-" + std::to_string(::getpid());
      mgr.update_transport(mid, ft.uring_negotiated
                                    ? FuseTransportKind::kFuseIoUring
                                    : FuseTransportKind::kNativeFuse);
      mgr.update_ops_count(mid, ft.uring_ops + ft.dev_fuse_ops);
    }
    if (!rest.empty()) {
      // P47-7: Sanitize mount registration / admin parameters against NUL
      // bytes, ASCII control characters (< 0x20 or 0x7F), and path traversal
      // (`..` segments), returning -EINVAL cleanly on any violation.
      auto has_nul_or_ctrl = [](std::string_view s) -> bool {
        for (unsigned char c : s) {
          if (c < 0x20 || c == 0x7F) return true;
        }
        return false;
      };
      auto has_dotdot_segment = [](std::string_view s) -> bool {
        size_t i = 0;
        while (i <= s.size()) {
          size_t sep = s.find_first_of("/\\", i);
          std::string_view seg = (sep == std::string_view::npos)
                                     ? s.substr(i)
                                     : s.substr(i, sep - i);
          if (seg == "..") return true;
          if (sep == std::string_view::npos) break;
          i = sep + 1;
        }
        return false;
      };
      auto is_safe_mount_ident = [&](std::string_view s) -> bool {
        if (s.empty() || s.size() > 256) return false;
        if (has_nul_or_ctrl(s)) return false;
        if (s.find('/') != std::string_view::npos ||
            s.find('\\') != std::string_view::npos) {
          return false;
        }
        if (s == "." || s == ".." || s.find("..") != std::string_view::npos) {
          return false;
        }
        return true;
      };
      auto is_safe_mount_path = [&](std::string_view s) -> bool {
        if (s.empty() || s.size() > 4096) return false;
        if (has_nul_or_ctrl(s)) return false;
        if (s.front() != '/') return false;
        if (s.find('\\') != std::string_view::npos) return false;
        if (has_dotdot_segment(s)) return false;
        return true;
      };
      auto einval_reply = [](const char *msg) -> std::string {
        std::string out = "ERROR ";
        out += std::to_string(-EINVAL);
        out += " (EINVAL: ";
        out += msg;
        out += ")\n";
        return out;
      };
      if (cmd_line.find('\0') != std::string_view::npos ||
          has_nul_or_ctrl(rest)) {
        return einval_reply(
            "NUL byte or control character in cd-mounts arguments");
      }

      std::vector<std::string> toks;
      size_t p = 0;
      while (p < rest.size()) {
        while (p < rest.size() && rest[p] == ' ') ++p;
        size_t q = p;
        while (q < rest.size() && rest[q] != ' ') ++q;
        if (q > p) toks.emplace_back(rest.substr(p, q - p));
        p = q;
      }
      if (toks.size() >= 4 && toks[0] == "register") {
        if (!is_safe_mount_ident(toks[1])) {
          return einval_reply("unsafe mount_id");
        }
        if (!is_safe_mount_path(toks[2])) {
          return einval_reply("unsafe mountpoint path");
        }
        if (!is_safe_mount_ident(toks[3])) {
          return einval_reply("unsafe backend name");
        }
        MountInstanceDescriptor d;
        d.mount_id = toks[1];
        d.mountpoint = toks[2];
        d.backend = toks[3];
        for (size_t idx = 4; idx < toks.size(); ++idx) {
          const std::string &arg = toks[idx];
          if (has_nul_or_ctrl(arg) || has_dotdot_segment(arg)) {
            return einval_reply("unsafe mount register parameter");
          }
          size_t eq = arg.find('=');
          if (eq != std::string::npos) {
            std::string_view k = std::string_view(arg).substr(0, eq);
            std::string_view v = std::string_view(arg).substr(eq + 1);
            if (!is_safe_mount_ident(k) || v.empty() || has_nul_or_ctrl(v) ||
                has_dotdot_segment(v)) {
              return einval_reply("unsafe mount config parameter");
            }
            if (k == "bucket") {
              if (!is_safe_mount_ident(v)) {
                return einval_reply("unsafe bucket name");
              }
              d.bucket.assign(v.data(), v.size());
            } else if (k == "endpoint" || k == "transport_endpoint") {
              // P55 (P2-08): Reject control chars, spaces, or commas in endpoint.
              bool bad_ep = false;
              for (unsigned char ch : v) {
                if (ch <= 0x20u || ch == ',' || ch == ';' || ch == '\\') {
                  bad_ep = true;
                  break;
                }
              }
              if (bad_ep) {
                return einval_reply("unsafe endpoint delimiter");
              }
              d.transport_endpoint.assign(v.data(), v.size());
            } else if (k == "readonly") {
              if (v == "true" || v == "1") {
                d.readonly = true;
              } else if (v == "false" || v == "0") {
                d.readonly = false;
              } else {
                return einval_reply("invalid readonly flag");
              }
            }
          } else if (idx == 4) {
            if (arg == "native" || arg == "native_dev_fuse") {
              d.transport = FuseTransportKind::kNativeFuse;
            } else if (arg == "uring" || arg == "fuse_io_uring") {
              d.transport = FuseTransportKind::kFuseIoUring;
            } else if (arg == "vduse" || arg == "vduse_virtiofs") {
              d.transport = FuseTransportKind::kVduse;
            } else if (arg == "vhost" || arg == "vhost_user_fs") {
              d.transport = FuseTransportKind::kVhostUser;
            } else if (!is_safe_mount_ident(arg)) {
              return einval_reply("unsafe transport argument");
            }
          } else if (!is_safe_mount_ident(arg)) {
            return einval_reply("unsafe mount register argument");
          }
        }
        if (!mgr.register_mount(std::move(d))) {
          return "ERROR mount_id already registered\n";
        }
      } else if (toks.size() >= 2 && toks[0] == "unregister") {
        if (!is_safe_mount_ident(toks[1])) {
          return einval_reply("unsafe mount_id");
        }
        mgr.unregister_mount(toks[1]);
      } else if (toks.size() >= 2 && toks[0] == "quota") {
        // P55 (P2-08): Strict unsigned integer parsing (reject negatives & tail).
        const std::string &qs = toks[1];
        if (qs.empty() || qs[0] == '-' || qs[0] == '+') {
          return einval_reply("invalid quota MB");
        }
        errno = 0;
        char *ep = nullptr;
        unsigned long long mb = std::strtoull(qs.c_str(), &ep, 10);
        if (errno != 0 || ep != qs.c_str() + qs.size() || mb == 0) {
          return einval_reply("quota MB must be positive integer");
        }
        mgr.shared_quota().set_total_limit(static_cast<uint64_t>(mb) * 1024ULL *
                                           1024ULL);
      } else if (toks[0] != "status") {
        return "ERROR usage: cd-mounts [status|register <id> <mnt> <backend> [transport] [bucket=<name>]|unregister <id>|quota <mb>]\n";
      }
    }
    return mgr.format_json();
  }

  if (cmd == "cd-kernel-trace") {
    return KernelFuseTracer::global().format_json();
  }

  if (cmd == "cd-transport-probe") {
    auto vduse = virtiofs::probe_vduse_kernel();
    auto rdma = probe_rdma_devices();
    auto rstats = get_rdma_transport_global_stats();
    std::string out = "{";
    out += "\"vduse\":{\"control_dev_present\":" +
           std::string(vduse.control_dev_present ? "true" : "false") +
           ",\"control_dev_accessible\":" +
           std::string(vduse.control_dev_accessible ? "true" : "false") +
           ",\"api_version\":" + std::to_string(vduse.api_version) + "}";
    out += ",\"vhost_user_fs\":{\"supported\":true,\"protocol_version\":1"
           ",\"virtiofs_requests_total\":" +
           std::to_string(
               virtiofs::global_virtiofs_requests_total().load(
                   std::memory_order_relaxed)) +
           "}";
    out += ",\"rdma\":{\"libibverbs_loaded\":" +
           std::string(rdma.libibverbs_loaded ? "true" : "false") +
           ",\"ibv_device_count\":" + std::to_string(rdma.ibv_device_count) +
           ",\"sysfs_device_count\":" + std::to_string(rdma.devices.size()) +
           ",\"requests_total\":" + std::to_string(rstats.requests_total) +
           ",\"tcp_fallback_total\":" +
           std::to_string(rstats.tcp_fallback_total) +
           ",\"mr_pool_bytes\":" + std::to_string(rstats.mr_pool_bytes) +
           ",\"devices\":[";
    for (size_t i = 0; i < rdma.devices.size(); ++i) {
      if (i > 0) out += ",";
      const auto &d = rdma.devices[i];
      out += "{\"name\":\"" + d.name + "\",\"link_layer\":\"" + d.link_layer +
             "\",\"port_state\":\"" + d.port_state + "\",\"active_mtu\":" +
             std::to_string(d.active_mtu) + ",\"rate\":\"" + d.rate + "\"}";
    }
    out += "]}}\n";
    return out;
  }

  if (cmd == "lock-list") {
    auto recs = PosixLockManager::global().export_all_locks();
    std::ostringstream oss;
    oss << "{\"count\":" << recs.size() << ",\"locks\":[";
    for (size_t i = 0; i < recs.size(); ++i) {
      if (i > 0) oss << ',';
      oss << "{\"ino\":" << recs[i].ino << ",\"owner\":" << recs[i].owner
          << ",\"pid\":" << recs[i].pid << ",\"type\":" << recs[i].type
          << ",\"start\":" << recs[i].start << ",\"end\":" << recs[i].end
          << ",\"is_flock\":" << (recs[i].is_flock ? "true" : "false") << "}";
    }
    oss << "]}\n";
    return oss.str();
  }

  if (cmd == "lock-clear") {
    auto parse_strict_u64 = [](const std::string &s, uint64_t *out) -> bool {
      if (s.empty() || s[0] == '-' || s[0] == '+') return false;
      errno = 0;
      char *ep = nullptr;
      unsigned long long v = std::strtoull(s.c_str(), &ep, 10);
      if (errno != 0 || ep != s.c_str() + s.size()) return false;
      *out = static_cast<uint64_t>(v);
      return true;
    };
    auto toks = split_ws_tokens(rest);
    if (toks.size() >= 2) {
      uint64_t ino = 0, owner = 0;
      if (!parse_strict_u64(toks[0], &ino) ||
          !parse_strict_u64(toks[1], &owner)) {
        return "{\"ok\":false,\"error\":\"invalid ino or owner\"}\n";
      }
      size_t n1 = PosixLockManager::global().release_owner(ino, owner);
      size_t n2 = PosixLockManager::global().release_flock_owner(ino, owner);
      return "{\"ok\":true,\"cleared\":" + std::to_string(n1 + n2) + "}\n";
    }
    PosixLockManager::global().clear();
    return "{\"ok\":true,\"cleared_all\":true}\n";
  }

  if (cmd == "debug-bundle") {
    // P25 (P2-2): Unified UDS admin parity with OssFs::process_uds_request so
    // `ossfs2 admin --socket <sock> debug-bundle` & `sysinfo_collector.sh`
    // work seamlessly across BOTH CloudDriveAdminServer and /run/ossfs2 UDS.
    auto nb = NodeTableBudget::global().snapshot();
    auto dm = DiskMonitor::global().snapshot();
    auto lk = PosixLockManager::global().stats();
    auto ph = PoolHealthMonitor::global().snapshot(5000);
    auto rd_amp = WindowedOpAmplificationRecorder::global().snapshot(
        AmplifiedOpKind::kReaddir);
    auto rn_amp = WindowedOpAmplificationRecorder::global().snapshot(
        AmplifiedOpKind::kRename);
    auto cpu_r = RequestCpuTracker::global().stats(CpuOpCategory::kRead);
    auto cpu_w = RequestCpuTracker::global().stats(CpuOpCategory::kWrite);
    auto cpu_m = RequestCpuTracker::global().stats(CpuOpCategory::kMeta);
    auto cpu_a = RequestCpuTracker::global().stats(CpuOpCategory::kAdmin);
    std::ostringstream oss;
    oss << "{\"mount_tracer\":" << MountTracer::global().format_json()
        << ",\"memory\":" << JemallocHelper::format_stats_json()
        << ",\"qos\":" << MountpointQosController::global().format_status_json()
        << ",\"accesslog\":" << FuseAccessLog::global().format_status_json()
        << ",\"pool_health\":{\"lanes\":" << ph.lanes
        << ",\"stalled_lanes\":" << ph.stalled_lanes
        << ",\"pending_diff\":" << ph.pending_accounting_diff
        << ",\"stalled_lane_indices\":[";
    for (size_t i = 0; i < ph.stalled_lane_indices.size(); ++i) {
      if (i > 0) oss << ',';
      oss << ph.stalled_lane_indices[i];
    }
    oss << "]}"
        << ",\"node_budget\":{\"active_nodes\":" << nb.active_nodes
        << ",\"active_bytes\":" << nb.active_bytes
        << ",\"max_nodes\":" << nb.max_nodes
        << ",\"max_bytes\":" << nb.max_bytes
        << ",\"ordinary_rejects\":" << nb.ordinary_rejects
        << ",\"readdir_rejects\":" << nb.readdir_rejects << "}"
        << ",\"disk_monitor\":{\"avail_bytes\":" << dm.avail_bytes
        << ",\"avail_inodes\":" << dm.avail_inodes
        << ",\"space_alerts\":" << dm.space_alerts
        << ",\"inode_alerts\":" << dm.inode_alerts << "}"
        << ",\"locks\":{\"active_inodes\":" << lk.active_inodes
        << ",\"active_ranges\":" << lk.active_ranges
        << ",\"active_flocks\":" << lk.active_flocks << "}"
        << ",\"cpu_ns\":{\"read\":" << cpu_r.total_cpu_ns
        << ",\"write\":" << cpu_w.total_cpu_ns
        << ",\"meta\":" << cpu_m.total_cpu_ns
        << ",\"admin\":" << cpu_a.total_cpu_ns << "}"
        << ",\"op_amplification\":{\"readdir\":{\"samples\":" << rd_amp.samples
        << ",\"avg\":" << rd_amp.avg << ",\"p99\":" << rd_amp.p99
        << ",\"max\":" << rd_amp.max
        << "},\"rename\":{\"samples\":" << rn_amp.samples
        << ",\"avg\":" << rn_amp.avg << ",\"p99\":" << rn_amp.p99
        << ",\"max\":" << rn_amp.max << "}}}\n";
    return oss.str();
  }

  return "ERROR unknown command: " + cmd + "\n";
}

}  // namespace clouddrive
}  // namespace OssFileSystem
