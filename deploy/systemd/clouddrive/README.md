# `ossfs2` CloudDrive Systemd Units

本目录维护 Google Drive、OneDrive 与百度网盘的 `ossfs2` FUSE 挂载 systemd 服务单元，按宿主机内存规格分为两套配置：

## 1. 标准主机（4C8G 主节点）

位于 `deploy/systemd/clouddrive/`：
- `ossfs2-gdrive.service`：挂载 `/root/gdrive`（`memory_target=256MiB`、`fuse_threads=4`、`fuse_io_uring_async_workers=4`、`--enable_symlink=true`、`metrics :19102`）
- `ossfs2-onedrive.service`：挂载 `/root/onedrive`（`memory_target=256MiB`、`fuse_threads=4`、`metrics :19101`）
- `ossfs2-baidu.service`：挂载 `/root/baidu`（`memory_target=256MiB`、`fuse_threads=4`、`metrics :19103`）

## 2. 轻量备机（1C1G，优先保障 `gdrive`）

位于 `deploy/systemd/clouddrive/1c1g/`：
- `ossfs2-gdrive.service`：`memory_target=256MiB`、`fuse_threads=2`、`fuse_io_uring_async_workers=2`
- `ossfs2-onedrive.service`：`memory_target=128MiB`、`fuse_threads=1`、`fuse_io_uring_async_workers=1`
- `ossfs2-baidu.service`：`memory_target=128MiB`、`fuse_threads=1`、`fuse_io_uring_async_workers=1`

## 安装与启用

```bash
# 标准节点：
install -m 0644 deploy/systemd/clouddrive/ossfs2-*.service /etc/systemd/system/

# 或 1C1G 轻量备机：
install -m 0644 deploy/systemd/clouddrive/1c1g/ossfs2-*.service /etc/systemd/system/

systemctl daemon-reload
systemctl enable --now ossfs2-gdrive.service ossfs2-onedrive.service ossfs2-baidu.service
```

> **安全说明**：各网盘的 OAuth 凭证配置文件（`/root/web/ossfs/conf/{gdrive,onedrive,baidu}.json`）包含敏感 token，仅保存在宿主机 `0600` 目录，**不纳入版本库**。
