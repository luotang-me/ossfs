# OSSFS2 Production Monitoring & Alerting Suite

This directory provides ready-to-import Prometheus alerting rules and a Grafana v10+ dashboard calibrated against the exact live metrics exported by `ossfs2 --metrics_port` and `ossfs2 ebpf-trace --prom_textfile`.

## Files
- `ossfs2-grafana-dashboard.json`: 6-row / 15-panel Grafana dashboard covering Mount Health, Linux 7.3+ `FUSE_IO_URING` / `FUSE_PASSTHROUGH` / `FDSTORE=1` crash-reuse, native `bpf(2)` eBPF 5-stage kernel latency, 4-QP RoCEv2 Peer Cache, SparseReadCache/LZ4, and RustFS/CloudDrive errors & writeback journal.
- `ossfs2-alert-rules.yml`: Prometheus & Alertmanager alert rules across 5 rule groups (`ossfs2-availability`, `ossfs2-fuse-kernel-health`, `ossfs2-ebpf-latency`, `ossfs2-roce-peercache`, `ossfs2-storage-errors-and-writeback`).

## 1. Prometheus Scrape Configuration
```yaml
scrape_configs:
  - job_name: ossfs2
    scrape_interval: 15s
    static_configs:
      - targets:
          - 10.140.43.151:19120
          - 10.140.48.33:19120

rule_files:
  - /etc/prometheus/rules/ossfs2-alert-rules.yml
```

## 2. Exporting Native `bpf(2)` eBPF 5-Stage Latency to Prometheus (Zero `bpftrace` Dependency)
Run `ossfs2 ebpf-trace` with `--prom_textfile` so `node_exporter --collector.textfile.directory=/var/lib/node_exporter/textfile_collector` scrapes live Linux kernel FUSE latency percentiles and histograms:

```bash
# Continuous 1-hour capture flushing atomically every 15s (wrap in a simple systemd Restart=always unit):
/usr/local/bin/ossfs2 ebpf-trace \
  --duration=3600 \
  --interval=15 \
  --prom_textfile=/var/lib/node_exporter/textfile_collector/ossfs2_ebpf.prom \
  --format=prometheus > /dev/null
```

## 3. Importing into Grafana
1. Open Grafana → **Dashboards → New → Import**.
2. Upload `ossfs2-grafana-dashboard.json` and bind `DS_PROMETHEUS` to your Prometheus datasource.
3. Use the top `$instance` dropdown to inspect single-host or cluster-wide FUSE / RoCEv2 / RustFS health.
