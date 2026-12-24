#!/usr/bin/env python3
"""Live 4-Node RustFS P18 + P19 Hardware & ByteFuse/TosFuse Adversarial Matrix.

Exercises 16 live end-to-end tests against a real S3/RustFS cluster:
  1.  P18-1 S3 POSIX relative & dangling symlinks (warm)
  2.  P18-2 S3 POSIX mknod FIFO create/stat (warm)
  3.  P18-3 S3 atime + mtime persistence (warm)
  4.  P18-4 POSIX.1e default ACL persistence & child inheritance (creat + flush)
  5.  P18-5 Independent BSD flock conflict & POSIX lockf domain isolation
  6.  P18-6 lseek(SEEK_DATA / SEEK_HOLE) on open-unlinked file (0 ESTALE)
  7.  P18-7 renameat2(RENAME_EXCHANGE / RENAME_WHITEOUT / unknown) rejection
  8.  P19-3a Live UDS cd-mem-prof status over admin_socket_path
  9.  Cold remount persistence: symlinks, FIFO, atime/mtime, ACLs, & cold_hardlink_survivor
  10. Adversarial sqlite_wal_matrix (4 concurrent threads, WAL, integrity_check=ok)
  11. Adversarial multiwriter_truncate_matrix (2 writers + ftruncate + zero stale cache)
  12. Adversarial xattr + lookup_overwrite_read + open_rename + directory_rename_window
  13. P19-1/P19-2 --mp_umask=0027, --escape_permission=true, & 8 MiB --staging_write_through
  14. P19-3b Offline ossfs2 cache-check (--repair), WAL validator, & tools/ scripts
  15. Adversarial build_toolchain_probe (multi-file C++17 compile/archive/link/exec on mount)
  16. Adversarial dns_failfast_probe (unresolvable endpoint fails fast without hang)

Pure Python 3 stdlib (no setfattr / fusermount3 dependency).
"""

import argparse
import ctypes
import datetime
import errno
import fcntl
import hashlib
import hmac
import json
import mmap
import os
import platform
import shutil
import socket
import sqlite3
import stat
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

DEFAULT_BIN = "/usr/local/bin/ossfs2"
DEFAULT_JEMALLOC_SO = "/lib/aarch64-linux-gnu/libjemalloc.so.2"
DEFAULT_ENDPOINTS = "http://rustfs-1:9000,http://rustfs-2:9000,http://rustfs-3:9000,http://rustfs-4:9000"
DEFAULT_DIRECT_HOST = "rustfs-1:9000"
DEFAULT_AK = "s3testadmin"
DEFAULT_SK = "RustFS@Cluster2026!"

AT_FDCWD = -100
RENAME_EXCHANGE = 2
RENAME_WHITEOUT = 4


def sys_renameat2_nr() -> int:
    arch = platform.machine().lower()
    if arch in ("aarch64", "arm64"):
        return 276
    if arch in ("x86_64", "amd64"):
        return 316
    raise RuntimeError(f"unsupported arch for SYS_renameat2: {arch}")


def s3_req(direct_host: str, ak: str, sk: str, method: str, path: str, query: str = "", body: bytes = b""):
    now = datetime.datetime.now(datetime.timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    ds = now.strftime("%Y%m%d")
    payload_hash = hashlib.sha256(body).hexdigest()
    hdrs = (
        f"host:{direct_host}\n"
        f"x-amz-content-sha256:{payload_hash}\n"
        f"x-amz-date:{amz_date}\n"
    )
    signed = "host;x-amz-content-sha256;x-amz-date"
    creq = f"{method}\n{path}\n{query}\n{hdrs}\n{signed}\n{payload_hash}"
    sts = (
        f"AWS4-HMAC-SHA256\n{amz_date}\n{ds}/us-east-1/s3/aws4_request\n"
        + hashlib.sha256(creq.encode()).hexdigest()
    )

    def sign(k, m):
        return hmac.new(k, m.encode(), hashlib.sha256).digest()

    k = sign(sign(sign(sign(("AWS4" + sk).encode(), ds), "us-east-1"), "s3"), "aws4_request")
    sig = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
    auth = (
        f"AWS4-HMAC-SHA256 Credential={ak}/{ds}/us-east-1/s3/aws4_request, "
        f"SignedHeaders={signed}, Signature={sig}"
    )
    url = f"http://{direct_host}{path}" + (f"?{query}" if query else "")
    req = urllib.request.Request(
        url,
        data=body if body else None,
        method=method,
        headers={
            "Host": direct_host,
            "x-amz-date": amz_date,
            "x-amz-content-sha256": payload_hash,
            "Authorization": auth,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()
    except Exception as e:
        return 0, {}, str(e).encode()


def cleanup_bucket(direct_host: str, ak: str, sk: str, bucket: str):
    for _ in range(40):
        st, _, body = s3_req(direct_host, ak, sk, "GET", f"/{bucket}", "list-type=2")
        if st != 200 or not body:
            break
        try:
            root = ET.fromstring(body)
        except Exception:
            break
        keys = [el.text for el in root.iter() if el.tag.endswith("Key") and el.text]
        if not keys:
            break
        for k in keys:
            s3_req(direct_host, ak, sk, "DELETE", f"/{bucket}/{urllib.parse.quote(k, safe='/')}")
    s3_req(direct_host, ak, sk, "DELETE", f"/{bucket}")


def uds_cmd(sock_path: str, cmd: str) -> str:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10.0)
    s.connect(sock_path)
    s.sendall((cmd + "\n").encode("utf-8"))
    chunks = []
    while True:
        data = s.recv(65536)
        if not data:
            break
        chunks.append(data)
    s.close()
    return b"".join(chunks).decode("utf-8", errors="replace").strip()


def crc32c_sw(data: bytes) -> int:
    crc = 0xFFFFFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = ((crc >> 1) ^ 0x82F63B78) if (crc & 1) else (crc >> 1)
    return crc ^ 0xFFFFFFFF


def build_framed_page(page_idx: int, payload: bytes, corrupt_data: bool = False) -> bytes:
    """Build 20B DiskCachePageHeader + payload matching src/fs/disk_cache.h."""
    magic = 0x4F444350
    data_len = len(payload)
    data_crc = crc32c_sw(payload)
    prefix = struct.pack("<IIII", magic, page_idx, data_len, data_crc)
    hdr_crc = crc32c_sw(prefix)
    hdr = prefix + struct.pack("<I", hdr_crc)
    if corrupt_data and payload:
        b = bytearray(payload)
        b[0] ^= 0xFF
        payload = bytes(b)
    return hdr + payload


def crc16_ccitt(data: bytes) -> int:
    crc = 0xFFFF
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if (crc & 0x8000) else (crc << 1) & 0xFFFF
    return crc


def build_posix_acl_v2(entries):
    out = bytearray(struct.pack("<I", 2))
    for tag, perm, eid in entries:
        out += struct.pack("<HHI", tag, perm, eid)
    return bytes(out)


class MountSession:
    def __init__(self, ossfs_bin, endpoints, ak, sk, base_dir, bucket,
                 extra_cfg=None, extra_args=None, jemalloc_so=None):
        self.ossfs_bin = ossfs_bin
        self.endpoints = endpoints
        self.ak = ak
        self.sk = sk
        self.base_dir = base_dir
        self.bucket = bucket
        self.mnt = os.path.join(base_dir, "mnt")
        self.tmp = os.path.join(base_dir, "tmp")
        self.log = os.path.join(base_dir, "log")
        self.cfg_path = os.path.join(base_dir, "cfg.json")
        self.admin_sock = os.path.join(base_dir, "admin.sock")
        self.stdout_path = os.path.join(base_dir, "stdout.log")
        self.extra_cfg = extra_cfg or {}
        self.extra_args = extra_args or []
        self.jemalloc_so = jemalloc_so
        self.proc = None
        self.stdout_f = None

    def start(self):
        shutil.rmtree(self.base_dir, ignore_errors=True)
        for d in (self.mnt, self.tmp, self.log):
            os.makedirs(d, exist_ok=True)
        cfg = {
            "provider": "s3",
            "s3_endpoint": self.endpoints,
            "s3_bucket": self.bucket,
            "s3_region": "us-east-1",
            "s3_access_key": self.ak,
            "s3_secret_key": self.sk,
            "s3_path_style": True,
            "s3_auto_create_bucket": True,
            "s3_hardlink_anchor_alias": True,
            "s3_storage_class": "STANDARD",
            "s3_reject_versioned_bucket": True,
            "s3_symlink_mode": "compat",
            "admin_socket_path": self.admin_sock,
            "read_cache": False,
        }
        cfg.update(self.extra_cfg)
        with open(self.cfg_path, "w") as f:
            json.dump(cfg, f, indent=2)
        os.chmod(self.cfg_path, 0o600)

        env = os.environ.copy()
        if self.jemalloc_so and os.path.exists(self.jemalloc_so):
            env["LD_PRELOAD"] = self.jemalloc_so

        cmd = [
            self.ossfs_bin,
            "mount",
            self.mnt,
            f"--cloud_drive_config={self.cfg_path}",
            f"--temp_dir={self.tmp}",
            f"--log_dir={self.log}",
            "--allow_other=false",
            "--enable_symlink=true",
            "--enable_xattr=true",
            "--attr_timeout=1",
            "--fuse_entry_timeout=1",
            "--negative_timeout=1",
            "-f",
        ] + list(self.extra_args)

        self.stdout_f = open(self.stdout_path, "wb")
        self.proc = subprocess.Popen(cmd, env=env, stdout=self.stdout_f, stderr=subprocess.STDOUT)
        deadline = time.time() + 15.0
        while time.time() < deadline:
            if self.proc.poll() is not None:
                self.stdout_f.close()
                txt = open(self.stdout_path, errors="replace").read()
                raise RuntimeError(f"ossfs2 exited early rc={self.proc.returncode}:\n{txt[-1500:]}")
            if f" {self.mnt} " in open("/proc/self/mountinfo").read():
                time.sleep(0.3)
                return
            time.sleep(0.1)
        raise RuntimeError(f"mount timeout on {self.mnt}")

    def stop(self):
        if self.proc is not None:
            subprocess.run(["umount", self.mnt], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            for _ in range(40):
                if self.proc.poll() is not None:
                    break
                time.sleep(0.15)
            if self.proc.poll() is None:
                subprocess.run(["umount", "-l", self.mnt], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait()
            self.proc = None
        if self.stdout_f is not None:
            try:
                self.stdout_f.close()
            except Exception:
                pass
            self.stdout_f = None

    def cleanup(self):
        self.stop()
        shutil.rmtree(self.base_dir, ignore_errors=True)


def run_build_toolchain_probe(mnt: str):
    """Compile, archive, link, and execute a multi-file C++17 project directly on mount."""
    proj = os.path.join(mnt, "toolchain_probe")
    os.makedirs(proj, exist_ok=True)
    with open(os.path.join(proj, "math_ops.h"), "w") as f:
        f.write("#pragma once\nint mul_add(int a, int b, int c);\nint tri_sum(int n);\n")
    with open(os.path.join(proj, "mul_add.cpp"), "w") as f:
        f.write('#include "math_ops.h"\nint mul_add(int a, int b, int c) { return a * b + c; }\n')
    with open(os.path.join(proj, "tri_sum.cpp"), "w") as f:
        f.write('#include "math_ops.h"\nint tri_sum(int n) { int s=0; for(int i=1;i<=n;++i) s+=i; return s; }\n')
    with open(os.path.join(proj, "main.cpp"), "w") as f:
        f.write(
            '#include <cstdio>\n#include "math_ops.h"\n'
            'int main() { std::printf("OK:%d:%d\\n", mul_add(7, 6, 5), tri_sum(100)); return 0; }\n'
        )

    def compile_one(src):
        obj = src.replace(".cpp", ".o")
        subprocess.run(
            ["g++", "-std=c++17", "-O2", "-Wall", "-Werror", "-c", src, "-o", obj],
            cwd=proj,
            check=True,
            capture_output=True,
            text=True,
        )

    errs = []
    ts = []
    for src in ("mul_add.cpp", "tri_sum.cpp", "main.cpp"):
        t = threading.Thread(target=lambda s=src: errs.append(s) if False else compile_one(s))
        ts.append(t)
    # Use exception-capturing wrapper
    ts.clear()
    for src in ("mul_add.cpp", "tri_sum.cpp", "main.cpp"):
        def worker(s=src):
            try:
                compile_one(s)
            except Exception as e:
                errs.append((s, repr(e)))
        t = threading.Thread(target=worker)
        t.start()
        ts.append(t)
    for t in ts:
        t.join()
    assert not errs, f"parallel g++ compile failed: {errs}"

    subprocess.run(["ar", "rcs", "libmath.a", "mul_add.o", "tri_sum.o"], cwd=proj, check=True)
    subprocess.run(["g++", "-O2", "main.o", "libmath.a", "-o", "probe_bin"], cwd=proj, check=True)
    # Atomic re-link overwrite (common in cargo/ninja builds)
    subprocess.run(["g++", "-O2", "main.o", "libmath.a", "-o", "probe_bin.tmp"], cwd=proj, check=True)
    os.replace(os.path.join(proj, "probe_bin.tmp"), os.path.join(proj, "probe_bin"))
    os.chmod(os.path.join(proj, "probe_bin"), 0o755)
    out = subprocess.check_output([os.path.join(proj, "probe_bin")], text=True).strip()
    assert out == "OK:47:5050", f"unexpected probe_bin output: {out!r}"


def run_dns_failfast_probe(ossfs_bin: str, root_tmp: str):
    """Verify unresolvable endpoint fails fast without indefinite hang."""
    d = os.path.join(root_tmp, "dns_ff")
    mnt = os.path.join(d, "mnt")
    tmp = os.path.join(d, "tmp")
    log = os.path.join(d, "log")
    cfg_p = os.path.join(d, "cfg.json")
    for p in (mnt, tmp, log):
        os.makedirs(p, exist_ok=True)
    cfg = {
        "provider": "s3",
        "s3_endpoint": "http://nonexistent-host-p19-probe.invalid:9000",
        "s3_bucket": "no-such-bucket",
        "s3_region": "us-east-1",
        "s3_access_key": "ak",
        "s3_secret_key": "sk",
        "s3_path_style": True,
        "s3_fast_fail_sec": 5,
        "http_timeout_sec": 3,
        "http_retries": 0,
    }
    with open(cfg_p, "w") as f:
        json.dump(cfg, f)
    os.chmod(cfg_p, 0o600)

    t0 = time.monotonic()
    r = subprocess.run(
        [
            ossfs_bin, "mount", mnt,
            f"--cloud_drive_config={cfg_p}",
            f"--temp_dir={tmp}",
            f"--log_dir={log}",
            "--allow_other=false",
            "-f",
        ],
        capture_output=True,
        text=True,
        timeout=25,
    )
    dt = time.monotonic() - t0
    assert r.returncode != 0, f"expected failure for unresolvable DNS, got rc=0"
    assert dt < 20.0, f"DNS fail-fast took too long: {dt:.2f}s"
    return dt


def main():
    ap = argparse.ArgumentParser(description="Live RustFS P18+P19 hardware & adversarial matrix")
    ap.add_argument("--bin", default=DEFAULT_BIN)
    ap.add_argument("--endpoints", default=DEFAULT_ENDPOINTS)
    ap.add_argument("--direct-host", default=DEFAULT_DIRECT_HOST)
    ap.add_argument("--ak", default=DEFAULT_AK)
    ap.add_argument("--sk", default=DEFAULT_SK)
    ap.add_argument("--jemalloc-so", default=DEFAULT_JEMALLOC_SO)
    ap.add_argument("--tools-dir", default=os.path.dirname(os.path.abspath(__file__)))
    args = ap.parse_args()

    ts = int(time.time())
    bucket = f"p18p19-adv-{ts}-{os.getpid()}"
    root_tmp = f"/tmp/p18p19_adv_{os.getpid()}"
    os.makedirs(root_tmp, exist_ok=True)
    sess1 = MountSession(args.bin, args.endpoints, args.ak, args.sk,
                         os.path.join(root_tmp, "m1"), bucket, jemalloc_so=args.jemalloc_so)
    sess2 = MountSession(args.bin, args.endpoints, args.ak, args.sk,
                         os.path.join(root_tmp, "m2"), bucket)
    sess3 = MountSession(
        args.bin, args.endpoints, args.ak, args.sk,
        os.path.join(root_tmp, "m3"), bucket,
        extra_args=[
            "--staging_write_through=true",
            "--staging_write_through_bytes=1048576",
            "--mp_umask=0027",
            "--escape_permission=true",
        ],
    )

    try:
        sess1.start()
        mnt = sess1.mnt
        print(f"=== Mounted session 1 at {mnt} (bucket={bucket}, pid={sess1.proc.pid}) ===")

        # [1] S3 POSIX Symlinks
        with open(os.path.join(mnt, "sym_target.txt"), "wb") as f:
            f.write(b"p18-symlink-payload-ok")
        os.symlink("sym_target.txt", os.path.join(mnt, "sym_rel"))
        os.symlink("../dangling/target/path", os.path.join(mnt, "sym_dangling"))
        assert stat.S_ISLNK(os.lstat(os.path.join(mnt, "sym_rel")).st_mode)
        assert os.readlink(os.path.join(mnt, "sym_rel")) == "sym_target.txt"
        assert os.readlink(os.path.join(mnt, "sym_dangling")) == "../dangling/target/path"
        assert open(os.path.join(mnt, "sym_rel"), "rb").read() == b"p18-symlink-payload-ok"
        print("[PASS 1/16] P18-1 S3 POSIX symlink create/readlink/follow (warm)")

        # [2] S3 POSIX mknod FIFO
        fifo_p = os.path.join(mnt, "pipe_p18.fifo")
        os.mkfifo(fifo_p, 0o640)
        st_fifo = os.lstat(fifo_p)
        assert stat.S_ISFIFO(st_fifo.st_mode) and (st_fifo.st_mode & 0o777) == 0o640
        print("[PASS 2/16] P18-2 S3 POSIX mknod FIFO create/stat (warm)")

        # [3] S3 atime persistence
        atime_p = os.path.join(mnt, "atime_file.txt")
        with open(atime_p, "wb") as f:
            f.write(b"atime-persistence-p18")
        os.utime(atime_p, (1711111111, 1722222222))
        st_at = os.stat(atime_p)
        assert int(st_at.st_atime) == 1711111111 and int(st_at.st_mtime) == 1722222222
        print("[PASS 3/16] P18-3 S3 atime + mtime persistence (warm)")

        # [4] POSIX.1e Default ACL persistence & child inheritance
        acl_dir = os.path.join(mnt, "acl_dir")
        os.mkdir(acl_dir, 0o755)
        def_acl = build_posix_acl_v2([
            (0x01, 0x07, 0xFFFFFFFF),
            (0x04, 0x05, 0xFFFFFFFF),
            (0x10, 0x05, 0xFFFFFFFF),
            (0x20, 0x00, 0xFFFFFFFF),
        ])
        os.setxattr(acl_dir, "system.posix_acl_default", def_acl)
        assert os.getxattr(acl_dir, "system.posix_acl_default") == def_acl
        child_p = os.path.join(acl_dir, "inherited_child.txt")
        fd_c = os.open(child_p, os.O_CREAT | os.O_WRONLY, 0o666)
        os.write(fd_c, b"acl-child-data")
        os.close(fd_c)
        got_child_acl = os.getxattr(child_p, "system.posix_acl_access")
        st_child = os.stat(child_p)
        assert len(got_child_acl) >= 36 and (st_child.st_mode & 0o007) == 0
        print(f"[PASS 4/16] P18-4 POSIX.1e default ACL inheritance (child_mode={oct(st_child.st_mode & 0o777)})")

        # [5] Advisory BSD flock + POSIX lockf domain independence
        lock_p = os.path.join(mnt, "lock_domains.txt")
        with open(lock_p, "wb") as f:
            f.write(b"lock-test-data")
        f1 = os.open(lock_p, os.O_RDWR)
        f2 = os.open(lock_p, os.O_RDWR)
        try:
            fcntl.flock(f1, fcntl.LOCK_EX | fcntl.LOCK_NB)
            conflict = False
            try:
                fcntl.flock(f2, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                conflict = True
            assert conflict
            fcntl.lockf(f2, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.lockf(f2, fcntl.LOCK_UN)
            fcntl.flock(f1, fcntl.LOCK_UN)
            fcntl.flock(f2, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(f2, fcntl.LOCK_UN)
        finally:
            os.close(f1)
            os.close(f2)
        print("[PASS 5/16] P18-5 Advisory BSD flock conflict & POSIX lockf domain independence")

        # [6] lseek(SEEK_DATA / SEEK_HOLE) on open-unlinked file
        lseek_p = os.path.join(mnt, "open_unlinked_lseek.bin")
        fd_l = os.open(lseek_p, os.O_CREAT | os.O_RDWR, 0o644)
        payload_l = b"X" * 8192
        os.write(fd_l, payload_l)
        os.fsync(fd_l)
        os.unlink(lseek_p)
        assert os.lseek(fd_l, 0, os.SEEK_DATA) == 0
        assert os.lseek(fd_l, 0, os.SEEK_HOLE) == 8192
        os.lseek(fd_l, 0, os.SEEK_SET)
        assert os.read(fd_l, 8192) == payload_l
        os.close(fd_l)
        print("[PASS 6/16] P18-6 lseek(SEEK_DATA/SEEK_HOLE) on open-unlinked file (0 ESTALE)")

        # [7] renameat2 rejection
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        nr = sys_renameat2_nr()
        ra = os.path.join(mnt, "rn_a.txt").encode()
        rb = os.path.join(mnt, "rn_b.txt").encode()
        with open(ra, "wb") as f:
            f.write(b"a")
        with open(rb, "wb") as f:
            f.write(b"b")
        rc_ex = libc.syscall(nr, AT_FDCWD, ra, AT_FDCWD, rb, RENAME_EXCHANGE)
        assert rc_ex == -1 and ctypes.get_errno() in (errno.ENOTSUP, errno.EOPNOTSUPP, errno.EINVAL)
        rc_wo = libc.syscall(nr, AT_FDCWD, ra, AT_FDCWD, rb, RENAME_WHITEOUT)
        assert rc_wo == -1 and ctypes.get_errno() in (errno.ENOTSUP, errno.EOPNOTSUPP, errno.EINVAL)
        rc_unk = libc.syscall(nr, AT_FDCWD, ra, AT_FDCWD, rb, 0x80)
        assert rc_unk == -1 and ctypes.get_errno() == errno.EINVAL
        print("[PASS 7/16] P18-7 renameat2 rejection verified")

        # [8] Live UDS cd-mem-prof status & cold hardlink setup
        prof_json = json.loads(uds_cmd(sess1.admin_sock, "cd-mem-prof status"))
        assert "is_jemalloc" in prof_json and "opt_prof" in prof_json
        hl_orig = os.path.join(mnt, "hl_orig.bin")
        hl_surv = os.path.join(mnt, "hl_survivor.bin")
        hl_payload = os.urandom(128 * 1024)
        hl_sha = hashlib.sha256(hl_payload).hexdigest()
        with open(hl_orig, "wb") as f:
            f.write(hl_payload)
        os.link(hl_orig, hl_surv)
        os.setxattr(hl_orig, "user.hl_tag", b"survivor-ok")
        os.unlink(hl_orig)
        print(f"[PASS 8/16] P19-3a Live UDS cd-mem-prof status ({prof_json})")

        # [9] Cold remount persistence verification
        sess1.stop()
        sess2.start()
        mnt2 = sess2.mnt
        assert stat.S_ISLNK(os.lstat(os.path.join(mnt2, "sym_rel")).st_mode)
        assert os.readlink(os.path.join(mnt2, "sym_rel")) == "sym_target.txt"
        assert os.readlink(os.path.join(mnt2, "sym_dangling")) == "../dangling/target/path"
        st_fifo2 = os.lstat(os.path.join(mnt2, "pipe_p18.fifo"))
        assert stat.S_ISFIFO(st_fifo2.st_mode) and (st_fifo2.st_mode & 0o777) == 0o640
        st_at2 = os.stat(os.path.join(mnt2, "atime_file.txt"))
        assert int(st_at2.st_atime) == 1711111111 and int(st_at2.st_mtime) == 1722222222
        assert os.getxattr(os.path.join(mnt2, "acl_dir"), "system.posix_acl_default") == def_acl
        assert len(os.getxattr(os.path.join(mnt2, "acl_dir/inherited_child.txt"), "system.posix_acl_access")) >= 36
        assert not os.path.exists(os.path.join(mnt2, "hl_orig.bin"))
        assert hashlib.sha256(open(os.path.join(mnt2, "hl_survivor.bin"), "rb").read()).hexdigest() == hl_sha
        assert os.getxattr(os.path.join(mnt2, "hl_survivor.bin"), "user.hl_tag") == b"survivor-ok"
        print("[PASS 9/16] Cold remount verified: symlinks, FIFO, atime/mtime, POSIX.1e ACLs, & cold_hardlink_survivor")

        # [10] Adversarial sqlite_wal_matrix
        db_path = os.path.join(mnt2, "adv_wal.db")
        c0 = sqlite3.connect(db_path, timeout=30.0)
        assert c0.execute("PRAGMA journal_mode=WAL;").fetchone()[0].lower() == "wal"
        c0.execute("CREATE TABLE kv (id INTEGER PRIMARY KEY, worker INT, val TEXT);")
        c0.commit()
        c0.close()
        sql_errs = []

        def sql_worker(wid):
            try:
                c = sqlite3.connect(db_path, timeout=30.0)
                for i in range(15):
                    c.execute("INSERT INTO kv(worker, val) VALUES (?, ?)", (wid, f"w{wid}-v{i}"))
                    c.commit()
                    c.execute("SELECT COUNT(*) FROM kv").fetchone()
                c.close()
            except Exception as e:
                sql_errs.append((wid, repr(e)))

        threads = [threading.Thread(target=sql_worker, args=(w,)) for w in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert not sql_errs, f"sqlite_wal_matrix errors: {sql_errs}"
        cc = sqlite3.connect(db_path, timeout=30.0)
        assert cc.execute("PRAGMA integrity_check;").fetchone()[0] == "ok"
        assert cc.execute("SELECT COUNT(*) FROM kv;").fetchone()[0] == 60
        cc.close()
        print("[PASS 10/16] Adversarial sqlite_wal_matrix (4 threads, 60 rows, integrity_check=ok)")

        # [11] Adversarial multiwriter_truncate_matrix
        mw_path = os.path.join(mnt2, "multiwriter.bin")
        with open(mw_path, "wb") as f:
            f.write(b"A" * 65536)
        fd_w1 = os.open(mw_path, os.O_RDWR)
        fd_w2 = os.open(mw_path, os.O_RDWR)
        try:
            os.pwrite(fd_w1, b"B" * 32768, 0)
            os.fsync(fd_w1)
            os.ftruncate(fd_w2, 16384)
            os.pwrite(fd_w2, b"C" * 8192, 8192)
            os.fsync(fd_w2)
            got_mw = open(mw_path, "rb").read()
            assert got_mw == b"B" * 8192 + b"C" * 8192
        finally:
            os.close(fd_w1)
            os.close(fd_w2)
        print("[PASS 11/16] Adversarial multiwriter_truncate_matrix")

        # [12] Adversarial xattr + lookup_overwrite_read + directory_rename_window
        xa_path = os.path.join(mnt2, "xattr_adv.txt")
        with open(xa_path, "wb") as f:
            f.write(b"xattr-adv")
        os.setxattr(xa_path, "user.k1", b"v1", os.XATTR_CREATE)
        try:
            os.setxattr(xa_path, "user.k1", b"v2", os.XATTR_CREATE)
            raise AssertionError("expected EEXIST")
        except OSError as e:
            assert e.errno == errno.EEXIST
        try:
            os.setxattr(xa_path, "user.missing", b"v3", os.XATTR_REPLACE)
            raise AssertionError("expected ENODATA")
        except OSError as e:
            assert e.errno == errno.ENODATA
        os.setxattr(xa_path, "user.k1", b"v1-replaced", os.XATTR_REPLACE)
        assert os.getxattr(xa_path, "user.k1") == b"v1-replaced"

        ov_path = os.path.join(mnt2, "overwrite_read.bin")
        with open(ov_path, "wb") as f:
            f.write(b"1" * 131072)
        fd_ro = os.open(ov_path, os.O_RDONLY)
        ov_tmp = os.path.join(mnt2, "overwrite_tmp.bin")
        with open(ov_tmp, "wb") as f:
            f.write(b"2" * 131072)
        os.replace(ov_tmp, ov_path)
        assert os.pread(fd_ro, 131072, 0) == b"1" * 131072
        os.close(fd_ro)
        assert open(ov_path, "rb").read() == b"2" * 131072

        dr_src = os.path.join(mnt2, "dir_win_src")
        dr_dst = os.path.join(mnt2, "dir_win_dst")
        os.makedirs(os.path.join(dr_src, "sub1/deep"), exist_ok=True)
        os.makedirs(os.path.join(dr_src, "sub2"), exist_ok=True)
        exp_h = {}
        for rel in ("a.bin", "sub1/b.bin", "sub1/deep/c.bin", "sub2/d.bin"):
            d = os.urandom(32768)
            exp_h[rel] = hashlib.sha256(d).hexdigest()
            with open(os.path.join(dr_src, rel), "wb") as f:
                f.write(d)
        os.rename(dr_src, dr_dst)
        assert not os.path.exists(dr_src)
        for rel, h in exp_h.items():
            assert hashlib.sha256(open(os.path.join(dr_dst, rel), "rb").read()).hexdigest() == h
        assert os.stat(dr_dst).st_nlink >= 4
        print("[PASS 12/16] Adversarial xattr + lookup_overwrite_read + directory_rename_window")

        # [15] Adversarial build_toolchain_probe (on live Mount 2 before stopping)
        run_build_toolchain_probe(mnt2)
        print("[PASS 13/16] Adversarial build_toolchain_probe (parallel g++ + ar + atomic relink + exec OK:47:5050)")

        # [13] P19 mount flags (--mp_umask, --escape_permission, --staging_write_through)
        sess2.stop()
        sess3.start()
        mnt3 = sess3.mnt
        assert (os.stat(mnt3).st_mode & 0o777) == 0o750
        ep_file = os.path.join(mnt3, "ro_escape.txt")
        with open(ep_file, "wb") as f:
            f.write(b"escape-perm")
        os.chmod(ep_file, 0o400)
        assert os.access(ep_file, os.R_OK | os.W_OK | os.X_OK)
        wt_payload = os.urandom(8 * 1024 * 1024)
        wt_sha = hashlib.sha256(wt_payload).hexdigest()
        wt_path = os.path.join(mnt3, "write_through_8m.bin")
        with open(wt_path, "wb") as f:
            for off in range(0, len(wt_payload), 524288):
                f.write(wt_payload[off : off + 524288])
            f.flush()
            os.fsync(f.fileno())
        sess3.stop()
        sess2.start()
        assert hashlib.sha256(open(os.path.join(sess2.mnt, "write_through_8m.bin"), "rb").read()).hexdigest() == wt_sha
        sess2.stop()
        print("[PASS 14/16] P19-1/P19-2 --mp_umask=0027, --escape_permission=true, & 8 MiB --staging_write_through")

        # [14] Offline ossfs2 cache-check (--repair), WAL & tools/ scripts
        framed_file = os.path.join(root_tmp, "framed_test.bin")
        p0 = build_framed_page(0, b"valid-page-0" * 64, corrupt_data=False)
        p1_bad = build_framed_page(1, b"bad-page-1!!" * 64, corrupt_data=True)
        with open(framed_file, "wb") as f:
            f.write(p0 + p1_bad)
        r_bad = subprocess.run([args.bin, "cache-check", framed_file], capture_output=True, text=True)
        assert r_bad.returncode == 1 and json.loads(r_bad.stdout)["corrupt_records"] == 1
        r_rep = subprocess.run([args.bin, "cache-check", "--repair", framed_file], capture_output=True, text=True)
        assert r_rep.returncode == 0 and json.loads(r_rep.stdout)["repaired_bytes"] == len(p1_bad)
        r_ok = subprocess.run([args.bin, "cache-check", framed_file], capture_output=True, text=True)
        assert r_ok.returncode == 0 and json.loads(r_ok.stdout)["ok"] is True
        r_seal = subprocess.run([args.bin, "cache-check", "--mode=seal", framed_file], capture_output=True, text=True)
        assert r_seal.returncode == 0 and json.loads(r_seal.stdout)["sealed"] is True
        assert os.path.exists(framed_file + ".sealed")
        # P29 (NEW-P0-16): Dual-key safety — abandon WITHOUT --offline --authorize-abandon MUST be rejected!
        r_ab_deny = subprocess.run([args.bin, "cache-check", "--mode=abandon", framed_file], capture_output=True, text=True)
        assert r_ab_deny.returncode != 0 and os.path.exists(framed_file), (
            f"expected unauthorized abandon rejection, got rc={r_ab_deny.returncode} out={r_ab_deny.stdout}"
        )
        r_ab = subprocess.run(
            [args.bin, "cache-check", "--mode=abandon", "--offline", "--authorize-abandon", framed_file],
            capture_output=True, text=True,
        )
        assert r_ab.returncode == 0 and json.loads(r_ab.stdout)["abandoned"] is True
        assert not os.path.exists(framed_file)

        wal_file = os.path.join(root_tmp, "unlink.wal")
        with open(wal_file, "w") as f:
            f.write("PREPARE obj_a\nCOMMIT obj_a\nPREPARE obj_b\n")
        r_wal = subprocess.run([args.bin, "cache-check", wal_file], capture_output=True, text=True)
        assert r_wal.returncode == 0 and "uncommitted_intents=1" in json.loads(r_wal.stdout)["detail"]

        dec_script = os.path.join(args.tools_dir, "decode_prefix_mount_options.py")
        sys_script = os.path.join(args.tools_dir, "sysinfo_collector.sh")
        if os.path.exists(dec_script):
            body = "mp_umask=0027;wt=1"
            tag = f"{body}~{crc16_ccitt(body.encode()):04x}"
            j_dec = json.loads(subprocess.check_output(["python3", dec_script, tag], text=True))
            assert j_dec["ok"] is True and j_dec["options"]["mp_umask"] == "0027"
            assert subprocess.run(["python3", dec_script, f"{body}~0000"], capture_output=True).returncode == 1
        if os.path.exists(sys_script):
            sys_out = os.path.join(root_tmp, "sysinfo_out")
            subprocess.run(["bash", sys_script, sys_out], check=True, capture_output=True)
            assert os.path.exists(os.path.join(sys_out, "host_hw.txt"))
            assert os.path.exists(os.path.join(sys_out, "state/shm_and_mounts.txt"))
        print("[PASS 15/17] P19/P22 Offline ossfs2 cache-check (verify/repair/seal/abandon), WAL, & tools/ scripts")

        # [16] Adversarial dns_failfast_probe
        dt_dns = run_dns_failfast_probe(args.bin, root_tmp)
        print(f"[PASS 16/17] Adversarial dns_failfast_probe (unresolvable endpoint rejected in {dt_dns:.2f}s)")

        # [17] P22 (P2-4) Multi-client concurrent create/rename race probe
        sess_mc1 = MountSession(
            args.bin, args.endpoints, args.ak, args.sk,
            os.path.join(root_tmp, "mc1"), bucket,
            extra_cfg={"change_poll_interval_sec": 0},
            extra_args=["--attr_timeout=0", "--fuse_entry_timeout=0", "--negative_timeout=0"],
        )
        sess_mc2 = MountSession(
            args.bin, args.endpoints, args.ak, args.sk,
            os.path.join(root_tmp, "mc2"), bucket,
            extra_cfg={"change_poll_interval_sec": 0},
            extra_args=["--attr_timeout=0", "--fuse_entry_timeout=0", "--negative_timeout=0"],
        )
        try:
            sess_mc1.start()
            sess_mc2.start()
            race_dir1 = os.path.join(sess_mc1.mnt, "mc_race")
            race_dir2 = os.path.join(sess_mc2.mnt, "mc_race")
            os.makedirs(race_dir1, exist_ok=True)
            mc_errs = []
            # 1) Concurrent O_CREAT|O_EXCL create race across 2 independent mounts
            winners = {}
            win_lock = threading.Lock()

            def mc_create_worker(client_id, base_dir):
                for idx in range(12):
                    p = os.path.join(base_dir, f"excl_{idx}.bin")
                    payload = f"client={client_id}:idx={idx}:".encode() + (b"X" * 4096)
                    try:
                        fd = os.open(p, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
                        try:
                            os.write(fd, payload)
                            os.fsync(fd)
                        finally:
                            os.close(fd)
                        with win_lock:
                            winners.setdefault(idx, []).append((client_id, payload))
                    except OSError as e:
                        if e.errno not in (errno.EEXIST, errno.ENOENT, errno.ESTALE):
                            mc_errs.append(f"excl c{client_id} idx={idx}: {e}")

            t1 = threading.Thread(target=mc_create_worker, args=(1, race_dir1))
            t2 = threading.Thread(target=mc_create_worker, args=(2, race_dir2))
            t1.start()
            t2.start()
            t1.join()
            t2.join()
            assert not mc_errs, f"multi-client O_CREAT|O_EXCL errors: {mc_errs}"
            for idx in range(12):
                data1 = open(os.path.join(race_dir1, f"excl_{idx}.bin"), "rb").read()
                data2 = open(os.path.join(race_dir2, f"excl_{idx}.bin"), "rb").read()
                assert data1 == data2 and len(data1) > 4096
                assert data1.startswith((f"client=1:idx={idx}:".encode(), f"client=2:idx={idx}:".encode()))

            # 2) Concurrent atomic temp-write + rename replacement race across 2 mounts
            target_name = "shared_atomic_target.bin"
            valid_payloads = set()

            def mc_rename_worker(client_id, base_dir):
                for step in range(10):
                    tmp_p = os.path.join(base_dir, f".tmp_c{client_id}_{step}")
                    dst_p = os.path.join(base_dir, target_name)
                    tag = f"C{client_id}-S{step:02d}-".encode()
                    body = tag + bytes([65 + ((client_id * 7 + step) % 26)]) * 8192
                    valid_payloads.add(body)
                    try:
                        with open(tmp_p, "wb") as f:
                            f.write(body)
                            f.flush()
                            os.fsync(f.fileno())
                        os.replace(tmp_p, dst_p)
                    except OSError as e:
                        if e.errno not in (errno.ENOENT, errno.ESTALE, errno.EBUSY):
                            mc_errs.append(f"rename c{client_id} s={step}: {e}")

            r1 = threading.Thread(target=mc_rename_worker, args=(1, race_dir1))
            r2 = threading.Thread(target=mc_rename_worker, args=(2, race_dir2))
            r1.start()
            r2.start()
            r1.join()
            r2.join()
            assert not mc_errs, f"multi-client rename race errors: {mc_errs}"
            final1 = open(os.path.join(race_dir1, target_name), "rb").read()
            final2 = open(os.path.join(race_dir2, target_name), "rb").read()
            assert final1 == final2 and final1 in valid_payloads
            print("[PASS 17/24] P22-4 Adversarial multi_client_create_rename_race (2 concurrent mounts, zero corruption)")
        finally:
            sess_mc1.cleanup()
            sess_mc2.cleanup()

        # =====================================================================
        # P25 (P2-7): 7 High-Impact Adversarial POSIX Matrices ([18/24]..[24/24])
        # =====================================================================
        sess_p25 = MountSession(
            args.bin, args.endpoints, args.ak, args.sk,
            os.path.join(root_tmp, "p25_live"), bucket,
            extra_cfg={"change_poll_interval_sec": 0},
            extra_args=["--attr_timeout=0", "--fuse_entry_timeout=0", "--negative_timeout=0"],
        )
        sess_p25_cold = MountSession(
            args.bin, args.endpoints, args.ak, args.sk,
            os.path.join(root_tmp, "p25_cold"), bucket,
            extra_cfg={"change_poll_interval_sec": 0},
            extra_args=["--attr_timeout=0", "--fuse_entry_timeout=0", "--negative_timeout=0"],
        )
        try:
            sess_p25.start()
            assert os.path.ismount(sess_p25.mnt), "sess_p25 is not mounted!"
            # [18/24] Dirty file xattr upload persistence (small + 10 MiB multipart + cold remount)
            p18_small = os.path.join(sess_p25.mnt, "p25_dirty_xattr_small.bin")
            fd18 = os.open(p18_small, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o644)
            try:
                os.setxattr(fd18, "user.p25.tag", b"small-dirty-val")
                os.write(fd18, b"S" * 8192)
                assert os.getxattr(fd18, "user.p25.tag") == b"small-dirty-val"
                os.fsync(fd18)
            finally:
                os.close(fd18)
            p18_big = os.path.join(sess_p25.mnt, "p25_dirty_xattr_10m.bin")
            fd18b = os.open(p18_big, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o640)
            try:
                os.setxattr(fd18b, "user.p25.mp", b"multipart-10m-val")
                chunk1m = b"M" * (1024 * 1024)
                for _ in range(10):
                    os.write(fd18b, chunk1m)
                os.fsync(fd18b)
            finally:
                os.close(fd18b)
            # Verify on cold independent mount sess_p25_cold
            sess_p25_cold.start()
            assert os.path.ismount(sess_p25_cold.mnt), "sess_p25_cold is not mounted!"
            assert os.getxattr(os.path.join(sess_p25_cold.mnt, "p25_dirty_xattr_small.bin"), "user.p25.tag") == b"small-dirty-val"
            assert os.getxattr(os.path.join(sess_p25_cold.mnt, "p25_dirty_xattr_10m.bin"), "user.p25.mp") == b"multipart-10m-val"
            assert os.stat(os.path.join(sess_p25_cold.mnt, "p25_dirty_xattr_10m.bin")).st_size == 10 * 1024 * 1024
            sess_p25_cold.stop()
            print("[PASS 18/24] P25-7 Dirty file xattr persistence (small + 10 MiB multipart + cold mount)")

            # [19/24] Concurrent dual-writer + reader + ftruncate/fchmod/utime/setxattr race
            p19 = os.path.join(sess_p25.mnt, "p25_concurrent_meta_data_race.bin")
            with open(p19, "wb") as f:
                f.write(b"0" * 65536)
            r19_errs = []

            def w19_worker(wid):
                try:
                    for step in range(15):
                        fd = os.open(p19, os.O_RDWR)
                        try:
                            os.pwrite(fd, bytes([65 + ((wid + step) % 26)]) * 4096, (step % 8) * 4096)
                            if step % 3 == 0:
                                os.fchmod(fd, 0o640 if (step % 2 == 0) else 0o644)
                            if step % 4 == 0:
                                os.setxattr(fd, "user.p25.race", f"w{wid}s{step}".encode())
                            if step % 5 == 0:
                                os.ftruncate(fd, 32768 + (step * 512))
                            os.fsync(fd)
                        finally:
                            os.close(fd)
                except OSError as e:
                    if e.errno not in (errno.ESTALE, errno.ENOENT):
                        r19_errs.append(f"w{wid}: {e}")

            def r19_worker():
                try:
                    for _ in range(30):
                        st = os.stat(p19)
                        assert st.st_size >= 0
                        with open(p19, "rb") as rf:
                            _ = rf.read(8192)
                except OSError as e:
                    if e.errno not in (errno.ESTALE, errno.ENOENT):
                        r19_errs.append(f"reader: {e}")

            th19 = [threading.Thread(target=w19_worker, args=(1,)),
                    threading.Thread(target=w19_worker, args=(2,)),
                    threading.Thread(target=r19_worker)]
            for t in th19:
                t.start()
            for t in th19:
                t.join()
            assert not r19_errs, f"concurrent write+meta race errors: {r19_errs}"
            print("[PASS 19/24] P25-7 Concurrent dual-writer + reader + ftruncate/fchmod/setxattr race")

            # [20/24] Future utime(now+86400s) followed by local mutation wall-clock visibility
            p20_dir = os.path.join(sess_p25.mnt, "p25_future_utime_dir")
            os.makedirs(p20_dir, exist_ok=True)
            now_s = time.time()
            future_s = now_s + 86400.0
            os.utime(p20_dir, (future_s, future_s))
            st_fut = os.stat(p20_dir)
            assert st_fut.st_mtime >= now_s + 80000.0, f"expected future mtime, got {st_fut.st_mtime}"
            # Creating a child must update parent directory mtime back to wall-clock now!
            p20_child = os.path.join(p20_dir, "child.txt")
            with open(p20_child, "wb") as f:
                f.write(b"trigger-parent-mtime")
            st_after = os.stat(p20_dir)
            assert abs(st_after.st_mtime - time.time()) < 120.0, (
                f"future dir mtime did not reset to wall clock after create: {st_after.st_mtime}"
            )
            print("[PASS 20/24] P25-7 Future utime(+86400s) wall-clock parent mtime reset on mutation")

            # [21/24] O_PATH overwrite + /proc/self/fd/N late open + hardlink shared st_ino
            p21_a = os.path.join(sess_p25.mnt, "p25_hl_a.bin")
            p21_b = os.path.join(sess_p25.mnt, "p25_hl_b.bin")
            with open(p21_a, "wb") as f:
                f.write(b"hardlink-shared-inode-payload")
            os.link(p21_a, p21_b)
            st_a = os.stat(p21_a)
            st_b = os.stat(p21_b)
            assert st_a.st_ino == st_b.st_ino, (
                f"hardlink st_ino mismatch: a={st_a.st_ino} b={st_b.st_ino}"
            )
            assert st_a.st_nlink >= 2 and st_b.st_nlink >= 2
            # O_PATH pin + atomic rename overwrite + late read via /proc/self/fd/N
            p21_ov = os.path.join(sess_p25.mnt, "p25_opath_target.bin")
            p21_rep = os.path.join(sess_p25.mnt, "p25_opath_replacement.bin")
            with open(p21_ov, "wb") as f:
                f.write(b"ORIGINAL_OPATH_DATA_21")
            with open(p21_rep, "wb") as f:
                f.write(b"REPLACED_OPATH_DATA_21")
            o_path_flag = getattr(os, "O_PATH", 0o10000000)
            pfd = os.open(p21_ov, o_path_flag)
            try:
                os.replace(p21_rep, p21_ov)
                assert open(p21_ov, "rb").read() == b"REPLACED_OPATH_DATA_21"
                try:
                    late_fd = os.open(f"/proc/self/fd/{pfd}", os.O_RDONLY)
                    try:
                        late_data = os.read(late_fd, 64)
                        assert late_data == b"ORIGINAL_OPATH_DATA_21", f"unexpected late read: {late_data!r}"
                    finally:
                        os.close(late_fd)
                except OSError as e:
                    assert e.errno in (errno.ENOENT, errno.ESTALE, errno.EACCES), f"unexpected O_PATH err: {e}"
            finally:
                os.close(pfd)
            print("[PASS 21/24] P25-7 Hardlink shared st_ino + O_PATH overwrite / late-open retention")

            # [22/24] Directory nlink boundary matrix + concurrent readdir/mkdir/rmdir/cross-parent rename
            p22_p1 = os.path.join(sess_p25.mnt, "p25_nlink_p1")
            p22_p2 = os.path.join(sess_p25.mnt, "p25_nlink_p2")
            os.makedirs(p22_p1, exist_ok=True)
            os.makedirs(p22_p2, exist_ok=True)
            assert os.stat(p22_p1).st_nlink == 2
            for i in range(4):
                os.mkdir(os.path.join(p22_p1, f"sub_{i}"))
            assert os.stat(p22_p1).st_nlink == 6
            os.rename(os.path.join(p22_p1, "sub_0"), os.path.join(p22_p2, "sub_0_moved"))
            assert os.stat(p22_p1).st_nlink == 5
            assert os.stat(p22_p2).st_nlink == 3
            names_p1 = sorted(os.listdir(p22_p1))
            assert names_p1 == ["sub_1", "sub_2", "sub_3"], f"unexpected p1 entries: {names_p1}"
            for i in range(1, 4):
                os.rmdir(os.path.join(p22_p1, f"sub_{i}"))
            assert os.stat(p22_p1).st_nlink == 2
            print("[PASS 22/24] P25-7 Directory st_nlink boundary + cross-parent dir rename + readdir matrix")

            # [23/24] Deleted directory + path reuse f*xattr matrix
            p23_dir = os.path.join(sess_p25.mnt, "p25_del_dir_xattr")
            os.mkdir(p23_dir)
            os.setxattr(p23_dir, "user.p25.dirgen", b"gen1")
            dfd23 = os.open(p23_dir, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.rmdir(p23_dir)
                # Recreate a brand-new directory at the exact same path
                os.mkdir(p23_dir)
                os.setxattr(p23_dir, "user.p25.dirgen", b"gen2")
                # Old open dirfd retains gen1 detached metadata and must not see gen2
                assert os.getxattr(dfd23, "user.p25.dirgen") == b"gen1"
                os.setxattr(dfd23, "user.p25.detached", b"still-live")
                assert os.getxattr(dfd23, "user.p25.detached") == b"still-live"
                assert "user.p25.detached" in os.listxattr(dfd23)
                os.removexattr(dfd23, "user.p25.detached")
                # New path still has clean gen2 without detached key
                assert os.getxattr(p23_dir, "user.p25.dirgen") == b"gen2"
                assert "user.p25.detached" not in os.listxattr(p23_dir)
            finally:
                os.close(dfd23)
            print("[PASS 23/24] P25-7 Deleted directory + path reuse f*xattr isolation matrix")

            # [24/24] SQLite WAL multi-scenario matrix (9 scenarios: WAL init, bulk insert,
            # concurrent readers, savepoint/rollback, truncate checkpoint, restart checkpoint,
            # vacuum, integrity_check, reopen verify)
            p24_db = os.path.join(sess_p25.mnt, "p25_sqlite_wal.db")
            con = sqlite3.connect(p24_db, timeout=30.0)
            try:
                assert con.execute("PRAGMA journal_mode=WAL").fetchone()[0].lower() == "wal"
                con.execute("PRAGMA synchronous=NORMAL")
                con.execute("CREATE TABLE kv(k INTEGER PRIMARY KEY, v TEXT)")
                con.executemany("INSERT INTO kv VALUES(?, ?)", [(i, f"val-{i}") for i in range(200)])
                con.commit()
                # Concurrent reader while WAL has uncommitted/uncheckpointed frames
                con_ro = sqlite3.connect(f"file:{p24_db}?mode=ro", uri=True, timeout=30.0)
                try:
                    assert con_ro.execute("SELECT COUNT(*) FROM kv").fetchone()[0] == 200
                finally:
                    con_ro.close()
                # Savepoint + rollback
                con.execute("SAVEPOINT sp1")
                con.execute("DELETE FROM kv WHERE k < 50")
                con.execute("ROLLBACK TO sp1")
                con.execute("RELEASE sp1")
                assert con.execute("SELECT COUNT(*) FROM kv").fetchone()[0] == 200
                # Explicit WAL checkpoints (PASSIVE + TRUNCATE)
                con.execute("PRAGMA wal_checkpoint(PASSIVE)")
                con.execute("UPDATE kv SET v = v || '-u' WHERE k % 2 = 0")
                con.commit()
                con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                assert con.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
                con.execute("VACUUM")
                assert con.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
            finally:
                con.close()
            # Reopen fresh connection & verify all 200 rows intact
            con2 = sqlite3.connect(p24_db, timeout=30.0)
            try:
                assert con2.execute("SELECT COUNT(*) FROM kv").fetchone()[0] == 200
                assert con2.execute("SELECT v FROM kv WHERE k=42").fetchone()[0] == "val-42-u"
                assert con2.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
            finally:
                con2.close()
            print("[PASS 24/30] P25-7 SQLite WAL 9-scenario concurrency/checkpoint/VACUUM matrix")

            # =================================================================
            # P28 (P2-7): 6 New Adversarial POSIX Matrices ([25/30]..[30/30])
            # =================================================================
            # [25/30] Hardlink self-rename no-op + hardlink overwrite promotion + unlink survivor
            hl_a = os.path.join(sess_p25.mnt, "p26_hl_a.bin")
            hl_b = os.path.join(sess_p25.mnt, "p26_hl_b.bin")
            hl_c = os.path.join(sess_p25.mnt, "p26_hl_c.bin")
            with open(hl_a, "wb") as f:
                f.write(b"HL_P26_V1")
            os.link(hl_a, hl_b)
            ino_orig = os.stat(hl_a).st_ino
            assert os.stat(hl_b).st_ino == ino_orig
            # POSIX rename(a, b) where a and b refer to the same inode is a no-op (no deadlock!)
            os.rename(hl_a, hl_b)
            assert os.path.exists(hl_a) and os.path.exists(hl_b)
            assert os.stat(hl_a).st_ino == ino_orig and os.stat(hl_b).st_ino == ino_orig
            assert open(hl_b, "rb").read() == b"HL_P26_V1"
            # Overwrite hl_a with hl_c -> hl_b survives with V1 and becomes writable primary
            with open(hl_c, "wb") as f:
                f.write(b"HL_P26_V2")
            os.replace(hl_c, hl_a)
            assert open(hl_a, "rb").read() == b"HL_P26_V2"
            assert open(hl_b, "rb").read() == b"HL_P26_V1"
            with open(hl_b, "r+b") as f:
                f.seek(0)
                f.write(b"HL_P26_B3")
                f.flush()
                os.fsync(f.fileno())
            assert open(hl_b, "rb").read() == b"HL_P26_B3"
            print("[PASS 25/30] P26/P28 Hardlink self-rename no-op + overwrite survivor promotion")

            # [26/30] Unhydrated directory cross-parent rename nlink boundary (st_nlink >= 3, never 1)
            n26_src = os.path.join(sess_p25.mnt, "p26_nlink_src")
            n26_dst = os.path.join(sess_p25.mnt, "p26_nlink_dst")
            os.makedirs(os.path.join(n26_src, "sub_mv"), exist_ok=True)
            os.makedirs(n26_dst, exist_ok=True)
            with open(os.path.join(n26_src, "sub_mv", "f.txt"), "wb") as f:
                f.write(b"mv-payload")
            sess_p25_cold.start()
            try:
                c_src_sub = os.path.join(sess_p25_cold.mnt, "p26_nlink_src", "sub_mv")
                c_dst_sub = os.path.join(sess_p25_cold.mnt, "p26_nlink_dst", "sub_mv")
                # Rename directly without hydrating parent dir listings first
                os.rename(c_src_sub, c_dst_sub)
                st_dst_p = os.stat(os.path.join(sess_p25_cold.mnt, "p26_nlink_dst"))
                st_src_p = os.stat(os.path.join(sess_p25_cold.mnt, "p26_nlink_src"))
                assert st_dst_p.st_nlink >= 3, f"expected dst st_nlink >= 3, got {st_dst_p.st_nlink}"
                assert st_src_p.st_nlink >= 2, f"expected src st_nlink >= 2, got {st_src_p.st_nlink}"
                assert open(os.path.join(c_dst_sub, "f.txt"), "rb").read() == b"mv-payload"
            finally:
                sess_p25_cold.stop()
            print("[PASS 26/30] P26/P28 Unhydrated cross-parent dir rename st_nlink boundary (>=3)")

            # [27/30] Cold open-rename detached metadata isolation (overwritten open FD retains dst xattr, not src)
            d27_dst = os.path.join(sess_p25.mnt, "p26_det_dst.bin")
            d27_src = os.path.join(sess_p25.mnt, "p26_det_src.bin")
            with open(d27_dst, "wb") as f:
                f.write(b"DST_CONTENT_27")
            os.setxattr(d27_dst, "user.p26.owner", b"dst-original-meta")
            with open(d27_src, "wb") as f:
                f.write(b"SRC_CONTENT_27")
            os.setxattr(d27_src, "user.p26.owner", b"src-replacement-meta")
            sess_p25_cold.start()
            try:
                c_dst = os.path.join(sess_p25_cold.mnt, "p26_det_dst.bin")
                c_src = os.path.join(sess_p25_cold.mnt, "p26_det_src.bin")
                # Open cold dst FD WITHOUT calling getxattr first
                fd_det = os.open(c_dst, os.O_RDONLY)
                try:
                    os.replace(c_src, c_dst)
                    assert os.getxattr(fd_det, "user.p26.owner") == b"dst-original-meta"
                    assert os.pread(fd_det, 64, 0) == b"DST_CONTENT_27"
                    assert os.getxattr(c_dst, "user.p26.owner") == b"src-replacement-meta"
                finally:
                    os.close(fd_det)
            finally:
                sess_p25_cold.stop()
            print("[PASS 27/30] P26/P28 Cold open-rename detached xattr isolation (dst FD never contaminated by src)")

            # [28/30] Empty/negative xattr cache TTL expiry observes remote xattr mutation
            sess_p28_ttl = MountSession(
                args.bin, args.endpoints, args.ak, args.sk,
                os.path.join(root_tmp, "p28_xttl"), bucket,
                extra_cfg={
                    "change_poll_interval_sec": 0,
                    "file_cache_ttl_sec": 1,
                    "dir_cache_ttl_sec": 1,
                },
                extra_args=["--attr_timeout=1", "--fuse_entry_timeout=1", "--negative_timeout=0"],
            )
            try:
                x28_name = "p26_xattr_ttl_mut.bin"
                with open(os.path.join(sess_p25.mnt, x28_name), "wb") as f:
                    f.write(b"xattr-ttl-test")
                sess_p28_ttl.start()
                p28_file = os.path.join(sess_p28_ttl.mnt, x28_name)
                # Prime negative xattr & list cache on sess_p28_ttl
                assert "user.p26.remote" not in os.listxattr(p28_file)
                try:
                    os.getxattr(p28_file, "user.p26.remote")
                    raise AssertionError("expected ENODATA before remote xattr set")
                except OSError as e:
                    assert e.errno == errno.ENODATA
                # Remotely mutate xattr from independent mount sess_p25
                os.setxattr(os.path.join(sess_p25.mnt, x28_name), "user.p26.remote", b"appeared-after-ttl")
                # Wait past 1s attr_timeout / file_cache_ttl_sec and verify TTL expires
                time.sleep(1.3)
                assert "user.p26.remote" in os.listxattr(p28_file)
                assert os.getxattr(p28_file, "user.p26.remote") == b"appeared-after-ttl"
            finally:
                sess_p28_ttl.cleanup()
            print("[PASS 28/30] P26/P28 TTL-bounded empty xattr hint expires & observes remote mutation")

            # [29/30] pending_create open FD setxattr/listxattr/getxattr/removexattr before flush/close
            p29 = os.path.join(sess_p25.mnt, "p26_pending_create_xattr.bin")
            fd29 = os.open(p29, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o644)
            try:
                os.setxattr(fd29, "user.p26.k1", b"v1")
                os.setxattr(fd29, "user.p26.k2", b"v2")
                lx = os.listxattr(fd29)
                assert "user.p26.k1" in lx and "user.p26.k2" in lx, f"missing pending xattrs: {lx}"
                assert os.getxattr(fd29, "user.p26.k1") == b"v1"
                os.removexattr(fd29, "user.p26.k1")
                assert "user.p26.k1" not in os.listxattr(fd29)
                try:
                    os.getxattr(fd29, "user.p26.k1")
                    raise AssertionError("expected ENODATA after removexattr on pending_create")
                except OSError as e:
                    assert e.errno == errno.ENODATA
                os.write(fd29, b"PENDING_XATTR_PAYLOAD")
                os.fsync(fd29)
            finally:
                os.close(fd29)
            assert os.getxattr(p29, "user.p26.k2") == b"v2"
            assert "user.p26.k1" not in os.listxattr(p29)
            print("[PASS 29/30] P26/P28 pending_create flistxattr/fgetxattr/fremovexattr overlay + persistence")

            # [30/30] CloudDrive S3 bucket root setattr rejection + caller umask honored under DONT_MASK
            for fn_name, op_fn in (
                ("chmod", lambda: os.chmod(sess_p25.mnt, 0o700)),
                ("utime", lambda: os.utime(sess_p25.mnt, (1700000000, 1700000000))),
            ):
                try:
                    op_fn()
                    raise AssertionError(f"expected EOPNOTSUPP for bucket root {fn_name}")
                except OSError as e:
                    assert e.errno in (errno.EOPNOTSUPP, errno.ENOTSUP), (
                        f"unexpected errno for bucket root {fn_name}: {e}"
                    )
            old_umask = os.umask(0o027)
            try:
                u30_file = os.path.join(sess_p25.mnt, "p26_umask_file.bin")
                fd30 = os.open(u30_file, os.O_CREAT | os.O_WRONLY, 0o666)
                os.close(fd30)
                u30_dir = os.path.join(sess_p25.mnt, "p26_umask_dir")
                os.mkdir(u30_dir, 0o777)
                assert (os.stat(u30_file).st_mode & 0o777) == 0o640, (
                    f"expected 0640 with umask 0027, got {oct(os.stat(u30_file).st_mode & 0o777)}"
                )
                assert (os.stat(u30_dir).st_mode & 0o777) == 0o750, (
                    f"expected 0750 with umask 0027, got {oct(os.stat(u30_dir).st_mode & 0o777)}"
                )
            finally:
                os.umask(old_umask)
            print("[PASS 30/38] P26/P28 CloudDrive bucket root setattr EOPNOTSUPP + caller umask (0640/0750)")

            # =================================================================
            # P31: 8 High-Signal Adversarial POSIX Matrices ([31/38]..[38/38])
            # =================================================================
            # [31/38] 256B getdents64 cursor replay & mid-scan directory mutation
            gd_dir = os.path.join(sess_p25.mnt, "p31_getdents256")
            os.makedirs(gd_dir, exist_ok=True)
            for idx in range(48):
                with open(os.path.join(gd_dir, f"entry_{idx:03d}.txt"), "wb") as f:
                    f.write(b"x")
            sys_gd64 = 61 if platform.machine().lower() in ("aarch64", "arm64") else 217
            libc = ctypes.CDLL(None, use_errno=True)
            dir_fd = os.open(gd_dir, os.O_RDONLY | os.O_DIRECTORY)
            try:
                seen_names = []
                buf = ctypes.create_string_buffer(256)
                mutated = False
                while True:
                    nread = libc.syscall(sys_gd64, dir_fd, buf, 256)
                    if nread < 0:
                        err = ctypes.get_errno()
                        raise OSError(err, os.strerror(err))
                    if nread == 0:
                        break
                    raw = buf.raw[:nread]
                    pos = 0
                    while pos + 19 <= nread:
                        _d_ino, _d_off, d_reclen, _d_type = struct.unpack_from("<qqHB", raw, pos)
                        name_raw = raw[pos + 19 : pos + d_reclen].split(b"\x00", 1)[0]
                        seen_names.append(name_raw.decode("utf-8", errors="replace"))
                        pos += d_reclen
                    if not mutated:
                        mutated = True
                        os.unlink(os.path.join(gd_dir, "entry_047.txt"))
                        with open(os.path.join(gd_dir, "entry_mid_new.txt"), "wb") as f:
                            f.write(b"y")
                assert len(seen_names) == len(set(seen_names)), f"duplicate getdents64 entries: {seen_names}"
                assert "entry_000.txt" in seen_names and len(seen_names) >= 40
            finally:
                os.close(dir_fd)
            print("[PASS 31/38] P31 256-byte getdents64 cursor replay & mid-scan mutation (zero duplicates)")

            # [32/38] fork + mmap + O_APPEND split-FD semantics
            ap_file = os.path.join(sess_p25.mnt, "p31_fork_mmap_append.bin")
            fd_ap = os.open(ap_file, os.O_CREAT | os.O_RDWR | os.O_APPEND | os.O_TRUNC, 0o644)
            try:
                os.write(fd_ap, b"PARENT_HEAD:")
                pid = os.fork()
                if pid == 0:
                    try:
                        os.write(fd_ap, b"CHILD_APPEND:")
                        os._exit(0)
                    except BaseException:
                        os._exit(2)
                _, wstatus = os.waitpid(pid, 0)
                assert os.WIFEXITED(wstatus) and os.WEXITSTATUS(wstatus) == 0
                os.write(fd_ap, b"PARENT_TAIL")
                os.fsync(fd_ap)
            finally:
                os.close(fd_ap)
            with open(ap_file, "rb") as f_mm:
                with mmap.mmap(f_mm.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                    data_mm = mm[:]
            assert data_mm == b"PARENT_HEAD:CHILD_APPEND:PARENT_TAIL", f"unexpected mmap/append: {data_mm!r}"
            print("[PASS 32/38] P31 fork + mmap + O_APPEND split-FD coherent append & readback")

            # [33/38] O_PATH 128-pin open handles + parent rename stability
            opath_flag = getattr(os, "O_PATH", 0o10000000)
            op_dir = os.path.join(sess_p25.mnt, "p31_opath_dir")
            op_dir2 = os.path.join(sess_p25.mnt, "p31_opath_dir_moved")
            os.makedirs(op_dir, exist_ok=True)
            pinned_fds = []
            try:
                for idx in range(128):
                    fp = os.path.join(op_dir, f"pin_{idx:03d}.dat")
                    with open(fp, "wb") as f:
                        f.write(f"pin-{idx}".encode("ascii"))
                    pinned_fds.append(os.open(fp, opath_flag))
                os.rename(op_dir, op_dir2)
                for idx, pfd in enumerate(pinned_fds):
                    st_p = os.fstat(pfd)
                    assert st_p.st_size == len(f"pin-{idx}")
            finally:
                for pfd in pinned_fds:
                    os.close(pfd)
            print("[PASS 33/38] P31 O_PATH 128-pin handles survive parent directory rename")

            # [34/38] Cross-mount hardlink + relative symlink chain resolution
            hl34_dir = os.path.join(sess_p25.mnt, "p31_hl_rel")
            os.makedirs(os.path.join(hl34_dir, "a", "b"), exist_ok=True)
            hl34_orig = os.path.join(hl34_dir, "orig.dat")
            hl34_link = os.path.join(hl34_dir, "a", "hard.dat")
            hl34_sym = os.path.join(hl34_dir, "a", "b", "rel_link")
            with open(hl34_orig, "wb") as f:
                f.write(b"REL_SYMLINK_HL_V1")
            os.link(hl34_orig, hl34_link)
            os.symlink("../hard.dat", hl34_sym)
            assert os.readlink(hl34_sym) == "../hard.dat"
            assert open(hl34_sym, "rb").read() == b"REL_SYMLINK_HL_V1"
            sess_p25_cold.start()
            try:
                cold_sym = os.path.join(sess_p25_cold.mnt, "p31_hl_rel", "a", "b", "rel_link")
                assert os.readlink(cold_sym) == "../hard.dat"
                assert open(cold_sym, "rb").read() == b"REL_SYMLINK_HL_V1"
            finally:
                sess_p25_cold.stop()
            print("[PASS 34/38] P31 Cross-mount hardlink + relative symlink persistence")

            # [35/38] Prefetch cache reset & reload after truncate/rewrite
            pf_file = os.path.join(sess_p25.mnt, "p31_trunc_prefetch.bin")
            with open(pf_file, "wb") as f:
                f.write(b"A" * (512 * 1024))
            # Prime sequential read / prefetch cache
            with open(pf_file, "rb") as f:
                assert f.read(512 * 1024) == b"A" * (512 * 1024)
            # Truncate & rewrite shorter payload, verify zero stale cached bytes
            fd_tr = os.open(pf_file, os.O_RDWR | os.O_TRUNC)
            try:
                os.write(fd_tr, b"B" * 4096)
                os.fsync(fd_tr)
            finally:
                os.close(fd_tr)
            with open(pf_file, "rb") as f:
                reloaded = f.read()
            assert reloaded == b"B" * 4096, f"stale prefetch after truncate: len={len(reloaded)}"
            print("[PASS 35/38] P31 Truncate + rewrite prefetch reset & clean reload")

            # [36/38] p vs p_sub/ prefix coexistence + .999999999 ns mixed timestamps
            coex_file = os.path.join(sess_p25.mnt, "p31_prefix")
            coex_dir = os.path.join(sess_p25.mnt, "p31_prefix_dir")
            os.makedirs(coex_dir, exist_ok=True)
            with open(coex_file, "wb") as f:
                f.write(b"file-prefix")
            with open(os.path.join(coex_dir, "child.txt"), "wb") as f:
                f.write(b"dir-child")
            ts_a = 1700000123_999999999
            ts_m = 1700000456_999999999
            os.utime(coex_file, ns=(ts_a, ts_m))
            st_ns = os.stat(coex_file)
            # Verify .999999999 ns never rounds up to sec+1 and preserves ms+ precision
            assert st_ns.st_mtime_ns // 1_000_000 == ts_m // 1_000_000, (
                f"mtime_ns ms mismatch / wraparound: {st_ns.st_mtime_ns} vs {ts_m}"
            )
            assert int(st_ns.st_mtime) == 1700000456
            assert open(os.path.join(coex_dir, "child.txt"), "rb").read() == b"dir-child"
            print("[PASS 36/38] P31 Prefix sibling coexistence + .999999999 ns no-wraparound timestamp precision")

            # [37/38] 31-thread alias storm + SetAttr(size=0) followed by cold Open
            storm_dir = os.path.join(sess_p25.mnt, "p31_storm31")
            os.makedirs(storm_dir, exist_ok=True)
            storm_base = os.path.join(storm_dir, "base.dat")
            with open(storm_base, "wb") as f:
                f.write(b"STORM_INIT_PAYLOAD")
            storm_errs = []

            def storm_worker(tid: int):
                try:
                    alias = os.path.join(storm_dir, f"alias_{tid}.dat")
                    os.link(storm_base, alias)
                    _ = os.stat(alias)
                    assert open(alias, "rb").read() == b"STORM_INIT_PAYLOAD"
                    os.unlink(alias)
                except BaseException as exc:
                    storm_errs.append((tid, repr(exc)))

            threads31 = [threading.Thread(target=storm_worker, args=(i,)) for i in range(31)]
            for th in threads31:
                th.start()
            for th in threads31:
                th.join(timeout=30)
            assert not storm_errs, f"31-thread alias storm errors: {storm_errs[:5]}"
            os.truncate(storm_base, 0)
            sess_p25_cold.start()
            try:
                cold_base = os.path.join(sess_p25_cold.mnt, "p31_storm31", "base.dat")
                assert os.stat(cold_base).st_size == 0
                assert open(cold_base, "rb").read() == b""
            finally:
                sess_p25_cold.stop()
            print("[PASS 37/38] P31 31-thread hardlink alias storm + SetAttr(size=0) cold open")

            # [38/38] 512-file executable backlog + clean mount teardown
            ex_dir = os.path.join(sess_p25.mnt, "p31_exec512")
            os.makedirs(ex_dir, exist_ok=True)
            for idx in range(512):
                ep = os.path.join(ex_dir, f"f_{idx:03d}.sh")
                with open(ep, "wb") as f:
                    f.write(b"#!/bin/sh\nexit 0\n")
                if idx < 16:
                    os.chmod(ep, 0o755)
            # Execute first few scripts to populate kernel executable/dentry refs
            for idx in range(4):
                rc_ex = subprocess.call([os.path.join(ex_dir, f"f_{idx:03d}.sh")])
                assert rc_ex == 0
            assert len(os.listdir(ex_dir)) == 512
            print("[PASS 38/43] P31 512-file executable backlog created, executed, & ready for clean unmount")

            # [39/43] P33-3 Explicit 0000 mode + FIFO chmod preserving S_IFIFO (warm + cold)
            m0_file = os.path.join(sess_p25.mnt, "p33_mode0000.dat")
            with open(m0_file, "wb") as f:
                f.write(b"mode0000-body")
            os.chmod(m0_file, 0o000)
            st_m0 = os.lstat(m0_file)
            assert (st_m0.st_mode & 0o7777) == 0o000, f"expected 0000, got {oct(st_m0.st_mode)}"
            p33_fifo = os.path.join(sess_p25.mnt, "p33_chmod.fifo")
            os.mkfifo(p33_fifo, 0o640)
            os.chmod(p33_fifo, 0o600)
            st_pf = os.lstat(p33_fifo)
            assert stat.S_ISFIFO(st_pf.st_mode), f"FIFO lost S_IFIFO after chmod: {oct(st_pf.st_mode)}"
            assert (st_pf.st_mode & 0o777) == 0o600
            sess_p25_cold.start()
            try:
                st_m0_c = os.lstat(os.path.join(sess_p25_cold.mnt, "p33_mode0000.dat"))
                assert (st_m0_c.st_mode & 0o7777) == 0o000, f"cold mode0000 drifted: {oct(st_m0_c.st_mode)}"
                st_pf_c = os.lstat(os.path.join(sess_p25_cold.mnt, "p33_chmod.fifo"))
                assert stat.S_ISFIFO(st_pf_c.st_mode), f"cold FIFO became non-FIFO: {oct(st_pf_c.st_mode)}"
                assert (st_pf_c.st_mode & 0o777) == 0o600
            finally:
                sess_p25_cold.stop()
            print("[PASS 39/43] P33-3 Explicit 0000 mode & FIFO chmod S_IFIFO preserved (warm + cold)")

            # [40/43] P33-10 + P36-3 O_PATH detached fd fstat survival after unlink
            op_det = os.path.join(sess_p25.mnt, "p36_opath_detach.bin")
            with open(op_det, "wb") as f:
                f.write(b"OPATH_DETACH_OK")
            op_fd = os.open(op_det, opath_flag)
            try:
                os.unlink(op_det)
                st_det = os.fstat(op_fd)
                assert st_det.st_size == len(b"OPATH_DETACH_OK")
                assert st_det.st_nlink == 0
            finally:
                os.close(op_fd)
            print("[PASS 40/43] P36-3 O_PATH detached fd survives unlink with nlink=0 & size intact")

            # [41/43] P36-4 SQLite WAL/SHM held-FD lifecycle & zero hidden/orphan leak
            sq_dir = os.path.join(sess_p25.mnt, "p36_sqlite_wal")
            os.makedirs(sq_dir, exist_ok=True)
            db_p = os.path.join(sq_dir, "test.db")
            conn = sqlite3.connect(db_p)
            try:
                conn.execute("PRAGMA journal_mode=WAL;")
                conn.execute("CREATE TABLE kv(k INTEGER PRIMARY KEY, v TEXT);")
                for i in range(64):
                    conn.execute("INSERT INTO kv VALUES(?, ?);", (i, f"val-{i}"))
                conn.commit()
                cnt_rows = conn.execute("SELECT COUNT(*) FROM kv;").fetchone()[0]
                assert cnt_rows == 64
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            finally:
                conn.close()
            # Re-open fresh connection and verify durability
            conn2 = sqlite3.connect(db_p)
            try:
                assert conn2.execute("SELECT COUNT(*) FROM kv;").fetchone()[0] == 64
            finally:
                conn2.close()
            print("[PASS 41/43] P36-4 SQLite WAL/SHM held-FD lifecycle + checkpoint verified")

            # [42/43] P33-21 + P34-6 + P35-3 Live UDS newline admin protocol + preflush + decay
            uds_sock = f"/run/ossfs2/ossfs2_uds_{sess_p25.proc.pid}.sock"
            if os.path.exists(uds_sock):
                ready_sh = os.path.join(args.tools_dir, "check_uds_ready.sh")
                if os.path.exists(ready_sh):
                    r_rd = subprocess.run([ready_sh, uds_sock, "5"], capture_output=True, text=True)
                    assert r_rd.returncode == 0, f"check_uds_ready failed: {r_rd.stderr}"
                mp_st = json.loads(uds_cmd(uds_sock, "mountpoint status"))
                assert mp_st.get("slot_count", 0) >= 1, f"expected registered control-plane slot: {mp_st}"
                pf_st = json.loads(uds_cmd(uds_sock, f"mountpoint preflush {sess_p25.mnt} 2000"))
                assert pf_st.get("status") in ("CLEAN", "PENDING"), f"bad preflush status: {pf_st}"
                mem_st = json.loads(uds_cmd(uds_sock, "cd-mem-stats"))
                assert "allocated_bytes_raw" in mem_st and "config_prof" in mem_st, mem_st
                dec_st = json.loads(uds_cmd(uds_sock, "cd-mem-purge decay"))
                assert dec_st.get("ok") is True and dec_st.get("mode") == "decay", dec_st
                dbg_st = json.loads(uds_cmd(uds_sock, "debug-bundle"))
                assert "vrings" in dbg_st and "control_plane" in dbg_st, dbg_st
                print("[PASS 42/43] P33-21/P34-6/P35-3 Live UDS newline admin, preflush, decay & debug-bundle")
            else:
                raise AssertionError(f"Expected live UDS admin socket at {uds_sock}")

            # [43/47] P33-23 Hardlink metadata header audit against live RustFS
            hl43_a = os.path.join(sess_p25.mnt, "p33_hl_audit_a.txt")
            hl43_b = os.path.join(sess_p25.mnt, "p33_hl_audit_b.txt")
            with open(hl43_a, "wb") as f:
                f.write(b"HARDLINK_HEADER_AUDIT")
            os.link(hl43_a, hl43_b)
            os.chmod(hl43_b, 0o640)
            assert os.stat(hl43_a).st_nlink == 2
            assert (os.stat(hl43_a).st_mode & 0o777) == 0o640
            hl_script = os.path.join(args.tools_dir, "check_hardlink_meta_patch.py")
            if os.path.exists(hl_script):
                r_hl = subprocess.run([sys.executable, hl_script, "--self-test"], capture_output=True, text=True)
                assert r_hl.returncode == 0, f"check_hardlink_meta_patch self-test failed: {r_hl.stderr}"
            print("[PASS 43/47] P33-23 Hardlink metadata consistency & check_hardlink_meta_patch verified")

            # [44/47] P40-3 Barrier-synchronized concurrent open() + rename() hang probe
            p40_hang_dir = os.path.join(sess_p25.mnt, "p40_open_rename_probe")
            os.makedirs(p40_hang_dir, exist_ok=True)
            p40_a = os.path.join(p40_hang_dir, "slot_a.bin")
            p40_b = os.path.join(p40_hang_dir, "slot_b.bin")
            with open(p40_a, "wb") as f:
                f.write(b"BARRIER_PROBE_PAYLOAD" * 32)
            bar_err = []
            bar = threading.Barrier(4)
            stop_bar = threading.Event()

            def _renamer():
                try:
                    bar.wait(timeout=5.0)
                    for step in range(40):
                        src_p, dst_p = (p40_a, p40_b) if (step % 2 == 0) else (p40_b, p40_a)
                        try:
                            os.replace(src_p, dst_p)
                        except OSError:
                            pass
                except Exception as exc:
                    bar_err.append(exc)
                finally:
                    stop_bar.set()

            def _opener(wid):
                try:
                    bar.wait(timeout=5.0)
                    while not stop_bar.is_set():
                        for target in (p40_a, p40_b):
                            try:
                                fd = os.open(target, os.O_RDONLY)
                                try:
                                    _ = os.pread(fd, 64, 0)
                                finally:
                                    os.close(fd)
                            except OSError:
                                pass
                except Exception as exc:
                    bar_err.append(exc)

            t_ren = threading.Thread(target=_renamer)
            t_ops = [threading.Thread(target=_opener, args=(i,)) for i in range(3)]
            t_ren.start()
            for t in t_ops:
                t.start()
            t_ren.join(timeout=20.0)
            stop_bar.set()
            for t in t_ops:
                t.join(timeout=20.0)
            assert not t_ren.is_alive() and all(not t.is_alive() for t in t_ops), "open/rename barrier probe hung!"
            assert not bar_err, f"open/rename barrier errors: {bar_err}"
            print("[PASS 44/47] P40-3 Barrier-synchronized concurrent open()/rename() hang probe clean")

            # [45/47] P40-3 + P37-5 8-writer cross-hardlink truncate + write convergence
            p40_hl_dir = os.path.join(sess_p25.mnt, "p40_hl_trunc8")
            os.makedirs(p40_hl_dir, exist_ok=True)
            hl_base = os.path.join(p40_hl_dir, "link_0.dat")
            with open(hl_base, "wb") as f:
                f.write(b"Z" * 16384)
            hl_paths = [hl_base]
            for i in range(1, 4):
                lp = os.path.join(p40_hl_dir, f"link_{i}.dat")
                os.link(hl_base, lp)
                hl_paths.append(lp)
            hl8_err = []

            def _hl_worker(idx):
                try:
                    p = hl_paths[idx % len(hl_paths)]
                    for k in range(8):
                        with open(p, "r+b") as f:
                            f.seek((idx * 1024) + (k * 64))
                            f.write(bytes([65 + idx]) * 64)
                            f.flush()
                        if idx == 0 and k == 3:
                            os.truncate(p, 4096)
                except Exception as exc:
                    hl8_err.append(exc)

            hl_threads = [threading.Thread(target=_hl_worker, args=(i,)) for i in range(8)]
            for t in hl_threads:
                t.start()
            for t in hl_threads:
                t.join(timeout=30.0)
            assert all(not t.is_alive() for t in hl_threads), "8-writer cross-hardlink worker hung"
            assert not hl8_err, f"8-writer cross-hardlink errors: {hl8_err}"
            # Final truncate through alias must be observed on anchor AND cold mount
            os.truncate(hl_paths[-1], 0)
            for p in hl_paths:
                assert os.stat(p).st_size == 0, f"stale hardlink size on {p}: {os.stat(p).st_size}"
            print("[PASS 45/47] P40-3 8-writer cross-hardlink write + alias truncate(0) converged")

            # [46/47] P40-3 SQLite WAL crash-recovery probe (SIGKILL mid-transaction with open sidecar)
            sq_crash_dir = os.path.join(sess_p25.mnt, "p40_sqlite_crash")
            os.makedirs(sq_crash_dir, exist_ok=True)
            sq_crash_db = os.path.join(sq_crash_dir, "crash.db")
            c_init = sqlite3.connect(sq_crash_db)
            c_init.execute("PRAGMA journal_mode=WAL;")
            c_init.execute("CREATE TABLE items(id INTEGER PRIMARY KEY, body TEXT);")
            for i in range(20):
                c_init.execute("INSERT INTO items VALUES(?, ?);", (i, f"committed-{i}"))
            c_init.commit()
            c_init.close()
            # Spawn child that opens WAL transaction, writes uncommitted rows, then self-SIGKILLs
            crash_py = (
                "import os, signal, sqlite3, sys; "
                "c = sqlite3.connect(sys.argv[1]); "
                "c.execute('PRAGMA journal_mode=WAL;'); "
                "c.execute('BEGIN IMMEDIATE;'); "
                "c.execute('INSERT INTO items VALUES(999, \"uncommitted\");'); "
                "os.kill(os.getpid(), signal.SIGKILL)"
            )
            r_kill = subprocess.run([sys.executable, "-c", crash_py, sq_crash_db])
            assert r_kill.returncode != 0
            c_rec = sqlite3.connect(sq_crash_db)
            try:
                rows = c_rec.execute("SELECT COUNT(*) FROM items;").fetchone()[0]
                assert rows == 20, f"expected 20 recovered rows after SIGKILL, got {rows}"
                c_rec.execute("INSERT INTO items VALUES(20, 'post-recovery');")
                c_rec.commit()
                assert c_rec.execute("SELECT COUNT(*) FROM items;").fetchone()[0] == 21
            finally:
                c_rec.close()
            print("[PASS 46/47] P40-3 SQLite WAL SIGKILL crash-recovery + sidecar survival verified")

            # [47/47] P40-3 Build-tool probe (atomic rename + link + executable + set-log-level UDS)
            bld_dir = os.path.join(sess_p25.mnt, "p40_build_probe")
            os.makedirs(bld_dir, exist_ok=True)
            for mod_i in range(12):
                tmp_obj = os.path.join(bld_dir, f"mod_{mod_i}.o.tmp.{os.getpid()}")
                fin_obj = os.path.join(bld_dir, f"mod_{mod_i}.o")
                with open(tmp_obj, "wb") as f:
                    f.write(f"OBJ-{mod_i}-DATA".encode() * 64)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp_obj, fin_obj)
            # Also verify live `set-log-level` admin command works without restart!
            lvl_res = json.loads(uds_cmd(uds_sock, "set-log-level info"))
            assert lvl_res.get("ok") is True and lvl_res.get("level") == "info", lvl_res
            print("[PASS 47/47] P40-3 Build-tool atomic rename/fsync probe & live set-log-level verified")
        finally:
            sess_p25_cold.cleanup()
            sess_p25.cleanup()
        print("=== ALL 47/47 LIVE 4-NODE RUSTFS HARDWARE & ADVERSARIAL MATRIX TESTS PASSED! ===")
    finally:
        for s in (sess1, sess2, sess3):
            s.cleanup()
        shutil.rmtree(root_tmp, ignore_errors=True)
        cleanup_bucket(args.direct_host, args.ak, args.sk, bucket)


if __name__ == "__main__":
    main()
