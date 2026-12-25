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
