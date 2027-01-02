# OSSFS2 Production Operations Runbook & POSIX Semantics Matrix

## 1. Metrics-to-Root-Cause Playbook

| Symptom / Metric | Alert Threshold | Primary Root Causes | Immediate Mitigation |
|---|---|---|---|
| `ossfs2_qos_queue_wait_us{quantile="0.99"}` high while `ossfs2_qos_exec_latency_us` low | `> 50ms` | Per-mount QoS IOPS/BW limit saturated or hot metadata key contention | Inspect `ossfs2 admin cd-qos status`, raise limits or `reset-to-base` |
| `ossfs2_http_pool_acquire_timeouts_total` rising | `> 0/min` | SharedCurlPool partition saturated (`max_per_partition`) or upstream tail stall | Raise `--http_max_host_connections`, verify DNS/VIP balance (`curl_dns_probe`) |
| `ossfs2_cd_api_errors_total{http_status="429"}` / `"503"` | `> 1%` | Object-store throttling / noisy neighbor | Enable adaptive pacer, inspect `ossfs2_bandwidth_governor` metrics |
| `ossfs2_cred_refresh_fail_total` > 0 | `> 0` | STS/RAM/OAuth token endpoint unreachable or expired secret | Inspect `dmesg` / journalctl, verify metadata server connectivity |
| `ossfs2_vduse_transport_errors_total` rising | `> 0` | VDUSE IOTLB/ring corruption or VMM disconnect (expected `-ENOENT` negative lookups are excluded) | Run `vduse_doctor.py` or `ossfs2 kctl del_vduse <dev>` |
| `ossfs2_staging_quota_rejected_total` rising | `> 0` | Shared staging disk full (`ENOSPC` / `f_favail`) or orphaned temp files | Inspect `ossfs2-cache-parser --mode=inspect`, check `df -h` & `df -i` |
| Hung D-state FUSE mount (`waiting > 0` in `/sys/fs/fuse/connections/<minor>/waiting`) | `> 30s` | Crashed daemon without FDSTORE / deadlocked transport | Run `tools/force_umount.py <mnt> --lazy --abort-conn` |

## 2. POSIX Semantics Guarantees & Explicit Non-Goals

| Capability | Guarantee | Notes / Constraints |
|---|---|---|
| Close-to-open (CTO) consistency | Supported | `open()` refreshes stale remote attrs and invalidates kernel attr cache on ETag/mtime drift |
| Atomic `O_CREAT \| O_EXCL` | Supported | Enforced via S3 `If-None-Match: *` |
| Read-only mount (`--readonly`) | Strict (`-EROFS`) | Enforced uniformly across data writes, `setattr`, `mknod`, `setxattr`, `removexattr` |
| Open-then-unlink (`open_unlink`) | Supported | Mount-scoped `.ossfs2-hidden/` + `UnlinkIntentJournal` v2 + `OverwriteRetentionTable` |
| Hard links (`link()`) | Supported (bucket/FNS policy dependent) | Anchor/alias metadata headers capped at 8 KiB with `If-None-Match: *` guard |
| POSIX byte-range locks (`fcntl`) & `flock` | Local-node strong / optional remote lease | Caller PID forwarded from `fuse_req_ctx->pid`; `INT64_MAX` overflow clamped |
| SSE-C encryption | Fail-closed cache isolation | Local disk/memory read caches disabled or strictly scoped by `sse_mode + key_md5` |
| Cross-node POSIX lock coherence without lock service | Non-goal | Use single-writer partitioning or external lock coordinator |
| Arbitrary in-place random write to immutable S3 object without staging | Non-goal | Buffered in `O_TMPFILE` staging + multipart upload on flush/close |
| Multi-daemon zero-downtime upgrade | Supported | `FDSTORE=1` or `ossfs2 upgrade` (SCM_RIGHTS) or blue/green systemd rollover (`tools/reload_ossfs2_daemon.sh`) |

## 3. FaaS Multi-Daemon Pool Architecture & Rollover

1. **Control-Plane Topology (`ossfs2.target`)**:
   - `ossfs2-pool.slice` (`MemoryMax=infinity`, `PartOf=ossfs2.target`): accounts all pool daemons so admission is driven by `ResourceGuard` (`deploy/profiles/quota.json`) rather than sudden kernel OOM kills.
   - `ossfs2-monitor.service` (exec'd via `/usr/local/lib/ossfs2/fusemonitor_run`, `ExecStartPre=/usr/local/bin/ossfs2_prepare.sh`, `ExecStartPost=check_uds_ready.sh --http /run/ossfs2/monitor.sock 15`): holds exclusive `/run/ossfs2/monitor.lock`, reconciles live slots against `/run/ossfs2/mounts/*.json`, aggregates Prometheus `/metrics`, and exposes `/v1/slots`, `/v1/status`, `/healthz`.
   - `ossfs2-controller.service` (`/run/ossfs2/controller.socket`, `KillMode=mixed`): routes `/v1/mount`, `/v1/umount`, `/v1/switchbackend`, `/v1/metrics` to pool slots.
   - Canonical slot UDS naming: `<socket_dir>/ossfs2-slot-<slot_id>.sock` across `ossfs2 monitor`, `ossfs2 controller`, and `tools/start_ossfs2_daemon.sh`.
   - Per-instance template (`ossfs2@.service`): runs via `/usr/local/lib/ossfs2/fusedaemon_run` (where operator `MALLOC_CONF` overrides defaults via last-wins ordering) and optional per-instance `/etc/ossfs2/%i.env` (`OSSFS2_EXTRA_ARGS`) to avoid metrics port collisions.
2. **Unified Boot-Epoch Reconciliation**:
   - `tools/ossfs2_prepare.sh` delegates to `tools/pool_control.py reconcile-boot` under `boot_epoch.json.lock` (`flock`), archiving stale `/run/ossfs2/*.json` and `/run/ossfs2/mounts/*.json` only when `/proc/sys/kernel/random/boot_id` changes and probing UDS socket liveness before removing dead `.sock` files.
3. **Blue/Green Rollover (`tools/reload_ossfs2_daemon.sh`)**:
   - Preserves existing unit `ExecStart` flags, writes the candidate unit with `dd conv=fsync,notrunc`, stops the previous leader and waits for `monitor.lock` release before starting the candidate, and gates cutover on `check_uds_ready.sh` + `ActiveState=active` (preventing `Type=simple` false success on `EX_TEMPFAIL=75`). Failed candidates are preserved as `.retired` and the previous unit is automatically restored.

## 4. Rollback & Downgrade Seal Protocol

1. **Build-Time Capability Manifest (`/usr/local/share/ossfs2/ossfs2.capability`)**:
   - Stamped at build time by `cmake/stamp_capability.sh` directly from `src/fuse_upgrade.h` (`schema_version`, `capability_mask`).
   - Package upgrades (`deploy/packaging/pre_install.sh` / `post_install.sh`) automatically back up `/usr/local/bin/ossfs2`, `ossfs2-prctl-exec`, and `ossfs2.capability`, run `pre_upgrade.sh` (`tools/precheck_faas_pool_upgrade.py`), and warn on schema downgrades in `post_upgrade.sh`.
2. **Two-Phase Downgrade Protocol (`tools/ossfs2_rollback.sh`)**:
   - Auto-discovers `/usr/local/share/ossfs2/ossfs2.capability` (or `--capability-file`) for target version and hex capability mask.
   - **Phase 1 (`GETVERSION` -> `PREPARE_ROLLBACK`)**: verifies compatibility and flushes dirty inodes online while keeping writes open.
   - **Phase 2 (`SEAL_ROLLBACK`)**: freezes mutating writes with bounded TTL and re-flushes before binary swap/handoff.
   - Retries automatically on transient `EX_TEMPFAIL=75` and executes `THAW` on all already-prepared slots if any slot aborts.

## 5. VDUSE / VirtioFS Recovery & Hung-Mount Playbook

1. **Orphan Detection & Safe Cleanup (`tools/vduse_doctor.py`)**:
   - Scans both `/dev/vduse/*` and versioned `/dev/hpvs_vduse*/*` directories (with their per-directory `control` nodes).
   - Cross-checks live `ossfs2` processes, active `virtiofs`/`hpvs_fs*` mounts, AND persistent mount records under `--mounts-dir /run/ossfs2/mounts` (with an immediate pre-ioctl TOCTOU re-read, failing closed on unreadable/corrupt JSON) so recovering devices are never destroyed.
   - Verifies post-ioctl device disappearance across both `/dev/vduse/` and `/dev/hpvs_vduse*/`.
2. **Hung-Mount Force Unmount (`tools/force_umount.py` & `/usr/sbin/umount.ossfs2`)**:
   - `/usr/sbin/umount.ossfs2` always invokes `umount -i` (preventing self-recursion) and probes `/usr/local/share/ossfs2/tools/force_umount.py` for cross-mount-namespace residue.
   - For hung VDUSE mounts, `tools/force_umount.py`:
     1. Preserves `FSX_CTL_LOCK_FD` across child `umount` via `pass_fds` (clearing `FD_CLOEXEC`) so D-state timeouts retain lock exclusion.
     2. Refuses to stop any systemd unit hosting active native FUSE mounts.
     3. Stops `ossfs2-monitor.service` before stopping the daemon unit (with `SIGKILL` escalation on stop timeout / lingering cgroup processes).
     4. Aborts and destroys the VDUSE device (`ossfs2 kctl abort_vduse`/`del_vduse`, `vdpa dev del`, and direct `VDUSE_DESTROY_DEV` ioctl) **before** `umount -i -c`.
     5. Restarts in `finally:` **only** the systemd units that were actually stopped.

## 6. QoS, AccessLog, eBPF 5-Stage & NodeTable Diagnostics

- **Live Admin & Directory Cache Inspection**:
  - `ossfs2 admin --socket <sock> cd-qos status` / `debug-nodetable` / `nodetable-exact` (`EX_TEMPFAIL=75` on transient lock contention).
  - `ossfs2-get-dir-state <mounted_dir>`: invokes `FSX_IOC_GET_DIR_STATE` and prints live JSON (`nodeid`, `lookup_cnt`, `open_ref_cnt`, `cached_entries`, `generation`, `flags`).
  - `tools/nodetable_probe.py`: live UDS convergence & inode/open-ref leak oracle.
- **Offline Mmap & Cache/WAL Forensics**:
  - `tools/flatmap_tool.py <file> [--json] [--dump]` & `alter`: verifies dual-header CRC32 and v1 (128 B) / v2 A/B (256 B) `MmapNodeTable` slots across 4 KiB and 64 KiB ARM64 pages.
  - `ossfs2-cache-parser --mode=inspect|verify|repair|seal|abandon|export [--remote-url=https://host:port/key] <path>`: validates local disk-cache/WAL/staging artifacts with IPv6 & HTTPS remote HEAD reconciliation.
- **AccessLog & 5-Stage Kernel Latency Tracing**:
  - `tools/accesslog_analyze.py <log1.jsonl> [log2.jsonl ...] [--include-enoent] [--io-model] [--by-path-csv out.csv] [--report-dir dir]`: streaming multi-file analyzer with 9-class workload classification, lifecycle leak replay, and consistent ENOENT/ENODATA filtering.
  - `tools/fuse_latency_5stage.bt` / `tools/fuse_latency_5stage.bpf.c`: traces all 5 FUSE kernel stages (`start -> init -> issue -> finish -> end`) keyed by `struct fuse_req *` pointer across `/dev/fuse` and `io_uring`.

## 7. Multi-Tier Cache, P2P Cluster Hardening & HTTP Gateway Operations

- **Live Traffic Shaping & Emergency Scope Shutoff (Zero-Restart)**:
  - Root/Agent egress cap: `--egress-mbps <MB/s>` at startup or live `POST /p2p/v1/admin/egress?mbps=<N>`.
  - Dynamic prefix / POSIX ERE regex breaker: `--scope-breaker "/models/=500;^/hot/.*=0"` at startup or live `POST /p2p/v1/admin/breaker` (body or `?rules=...`). Rules with `=0` return `503 Service Unavailable` immediately without blacklisting the serving peer; positive values cap per-request egress MB/s.
- **Graceful Drain, Live Root Reload & Discovery Resiliency**:
  - Send `SIGUSR1` to `ossfs2 p2p-root` / `p2p-agent` to invoke `P2pHttpServer::graceful_stop()`, emit `POST /p2p/v1/leave` to upstream parents (preserving grandchildren via tree re-parenting), and drain in-flight RPCs cleanly.
  - Send `SIGHUP` to reload Root lists from `file:<path>` / `--root-backup-file` (`.rootlist` atomic backup survives DNS/SRV control-plane outages).
  - Use `--domain <az_or_vpc>` to enforce VPC/AZ tree isolation, `--root-prefix-groups` for `PrefixMux` multi-cluster Root routing, and `--enable-primary-self-root` for symmetric hybrid self-root deployments.
- **Control-Plane & Data-Plane CLI (`ossfs2 p2p`)**:
  - `ossfs2 p2p query --roots <r1,r2> --scope <sc> --path <p>`: inspect HRW Root ranking and large-file stripe mapping.
  - `ossfs2 p2p hit --addr <host:port> --scope <sc> --path <p> --size <sz> --blk <idx>`: zero-payload cache residency probe (`GET /p2p/v1/hit`).
  - `ossfs2 p2p prefetch --addr <host:port> --scope <sc> --path <p> --size <sz> --start-blk 0 --count 16`: server-side warm-up (`POST /p2p/v1/prefetch`).
  - `ossfs2 p2p put --addr <host:port> --scope <sc> --path <p> --file <local> [--skip-if-cached]`: push-seed local artifacts into Root/Agent cache (`PUT /p2p/v1/block`).
  - `ossfs2 p2p cat --addr <host:port> --scope <sc> --path <p> [--range bytes=0-65535] [-o out]`: fetch via RFC 7233 HTTP Range gateway (`GET /p2p/v1/object?scope=...&path=...`) without FUSE mount.
- **Local Cache Engine, Virtual Archives & Host Observability**:
  - Heterogeneous NVMe striping: `--ssd_device_path=/dev/nvme0n1:3,/dev/nvme1n1:1` (or `--ssd-dir /data00/s0:3,/data01/s1:1`) routes blocks via O(log N) CDF proportional to `:weight` with per-shard fault isolation.
  - Wired SSD policy flags (`mount` / `p2p-root` / `p2p-agent`): `--ssd_crc_mode=always|once_per_boot|off`, `--ssd_high_priority_reserve_pct=<0..50>` (auto-tagged `cache_priority=1` on OverlayBD/archive headers, footers & small metadata reads), `--ssd_seq_cutoff_bytes=<size>` (with `--ssd_admission_policy=seq_cutoff`), and `--ssd_scope_quotas="s3:tenantA=1GiB"` (hot-updatable via UDS `ssd-scope-quota <scope> <size>` or HTTP `POST /p2p/v1/admin/ssd-quota?scope=...&bytes=...`).
  - Read-only SHM ShortCircuit LRU refresh: pass `--shm_readonly_touch_addr=<owner_host:port|unix:path>` so read-only attached processes asynchronously forward throttled `POST /p2p/v1/admin/shm-touch` notifications to the writer process without blocking lock-free reads.
  - Virtual archive FUSE mount: `ossfs2 archive-mount <mnt> --archive <shard.tar|shard.tar.gz> [--gzip-index <shard.gzidx>] [--ssd-dir ...] [--roots ...]` exposes WebDataset/OCI tar archives as read-only POSIX directories without extraction.
  - Cross-process host Prometheus rollup: pass `--host_metrics_shm=/dev/shm/ossfs2_host.shm` across co-located `mount` / `p2p-agent` / `p2p-root` processes; the `flock`-elected leader automatically reaps dead `SIGKILL`ed PIDs and appends `ossfs2_host_*` metrics to `/p2p/v1/metrics` (supports `Accept-Encoding: gzip`) and UDS `host-metrics`.

## 8. Hot-Path Safety, Subhealth Arbitration, Lossless UDS Hot-Upgrade & Controlled Verification

- **Photon vCPU Anti-Jitter & Native Hang Stack Capture**:
  - CPU-heavy compression kernels (>= 256 KiB) invoked from Photon coroutines are offloaded onto `ComputeOffloadPool` (`src/common/compute_offload.{h,cpp}`) with cooperative coroutine yields, pre-enqueue/pre-run deadline pruning (`DeadlineBudget`), and post-yield state revalidation; `WorkThreadBusyAdmission` enforces per-thread CPU busy budgets with high-priority debt borrowing and low-priority starvation floors. Inspect via `ossfs2 admin --socket <sock> compute-offload-stats`.
  - `WorkerThreadHangWatchdog` (`src/common/op_hang_monitor.{h,cpp}`) monitors registered worker/Photon OS thread heartbeats and captures up to 64 native stack frames via an async-signal-safe `SIGRTMIN+2` `backtrace()` handler (`dladdr` symbolization runs safely outside the signal handler), exposed inside `cd-inflight` JSON (`thread_watchdog`).
- **Compression Overload Bypass, RDMA Receive Fence & SPDK DMA Quarantine**:
  - `CompressInflightLimiter` guards `p2p_wire_compress_adaptive()` with per-thread/global inflight caps and a consecutive-slow silent bypass circuit breaker, falling back to raw wire transfer under CPU pressure to protect P99 tail latency (`ossfs2_tiered_cache_p2p_compress_bypassed_*`).
  - On RDMA timeout or CQ error, `RdmaRcEndpoint::fence_qp_to_error()` + `RdmaReceiveFence` (`src/common/dma_safety.h`) retire the QP generation and move the RC QP to `IBV_QPS_ERR` before resetting the connection or reusing receive MR memory (`ossfs2_tiered_cache_p2p_rdma_fence_resets_total`).
  - Timed-out or hot-removed SPDK NVMe I/Os are pinned in `DmaTimeoutQuarantine` until late hardware completion arrives or `close_target()` guarantees quiescence, preventing late DMA UAF and tripping `SpdkIoEngine::health_check()` when active quarantined ops breach threshold (`*_io_engine_dma_quarantined_active`, `*_io_engine_dma_quarantined_bytes`).
- **P2P Monotonic Budget, Cross-Request Read Coalescing & 4-Stage Subhealth Arbitration**:
  - `TierReadContext::deadline_us` propagates across Agent/Peer/Root hops via `X-Ossfs2-P2P-Budget-Ms`, clamping redirects, retries, and backoff to one shared monotonic budget and pruning already-expired requests with `-ETIMEDOUT` / `504 Gateway Timeout`.
  - `AdjacentReadCoalescer` (`enable_cross_req_coalesce`) merges concurrent adjacent block misses into a single `read_blocks_batch()` RPC and slices responses per waiter.
  - `P2pSubhealthArbitrator` runs 4 stages before peer blacklisting: `LocalClientSlow` (suppresses false peer blacklisting when >= 60% of >= 2 distinct peers are simultaneously slow) -> `FileOriginSlow` (suppresses peer ejection when only one file is slow across multiple nodes) -> `EjectSlowPeer` -> `QuarantineBlackhole` (immediate quarantine on repeated zero-byte timeouts). Exported via `ossfs2_tiered_cache_p2p_subhealth_*` Prometheus counters.
- **Cache Intelligence, Standalone UDS Hot-Upgrade & Remote Fault/Coverage Controls**:
  - `OnDemandReadaheadTracker` (`SequenceFlowSlot` watermark readahead with hit/miss feedback), 2-tier `HierarchicalHotspotAnalyzer` (inspect live Top-K via `ossfs2 admin --socket <sock> tiered-cache-hotspots 32`), and `UnalignedRangeLocker` (4K overlapping RMW range serialization without global lock).
  - `DirectUdsHotUpgradeServer` / `DirectUdsHotUpgradeClient` (`src/common/hot_upgrade_protocol.{h,cpp}`) provide systemd-free 3-phase UDS `SCM_RIGHTS` FD handoff (`UPGRADE_HANDSHAKE -> UPGRADE_MIGRATE_DEVICE -> UPGRADE_EXIT`) with deterministic rollback if capability negotiation or state restore fails.
  - Runtime descriptor fault injection (`DynamicFaultRegistry`) and sharded path coverage observation (`CoverageObservationManager`) are controllable over live UDS admin sockets with zero hot-path overhead when idle:
    - `fault-list` / `fault-apply <name> [prob=1.0] [duration_ms=0] [max=0] [delay_us=0]` / `fault-disable <name>` / `fault-disable-all`
    - `coverage-enable` / `coverage-disable` / `coverage-stats` / `coverage-points` / `coverage-dump [cursor[,limit]]` / `coverage-reset`
