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
        print("[PASS 15/16] P19-3b Offline ossfs2 cache-check (--repair), WAL validator, & tools/ scripts")

        # [16] Adversarial dns_failfast_probe
        dt_dns = run_dns_failfast_probe(args.bin, root_tmp)
        print(f"[PASS 16/16] Adversarial dns_failfast_probe (unresolvable endpoint rejected in {dt_dns:.2f}s)")
        print("=== ALL 16/16 LIVE 4-NODE RUSTFS HARDWARE & ADVERSARIAL MATRIX TESTS PASSED! ===")
    finally:
        for s in (sess1, sess2, sess3):
            s.cleanup()
        shutil.rmtree(root_tmp, ignore_errors=True)
        cleanup_bucket(args.direct_host, args.ak, args.sk, bucket)


if __name__ == "__main__":
    main()
