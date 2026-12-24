#!/usr/bin/env python3
"""P31: Hermetic unit tests for ossfs2 ops & diagnostic tools (`tools/*.py`).

Runs offline with zero root/network/FUSE dependencies so `ctest` executes it
on every build and prevents regressions in operational tooling (e.g. D-state
umount deadlock, 64K ARM64 flatmap offset mismatch, zip-bomb tag parsing).
"""

import importlib.util
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
TOOLS_DIR = os.path.join(REPO_ROOT, "tools")


def load_tool(module_name: str, filename: str):
    path = os.path.join(TOOLS_DIR, filename)
    spec = importlib.util.spec_from_file_location(module_name, path)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


force_umount = load_tool("force_umount", "force_umount.py")
vduse_doctor = load_tool("vduse_doctor", "vduse_doctor.py")
flatmap_tool = load_tool("flatmap_tool", "flatmap_tool.py")
accesslog_analyze = load_tool("accesslog_analyze", "accesslog_analyze.py")
decode_opts = load_tool("decode_prefix_mount_options", "decode_prefix_mount_options.py")
gtest_evidence = load_tool("run_gtest_evidence", "run_gtest_evidence.py")
hardlink_meta = load_tool("check_hardlink_meta_patch", "check_hardlink_meta_patch.py")
nodetable_probe = load_tool("nodetable_probe", "nodetable_probe.py")
capture_cov = load_tool("capture_coverage", "capture_coverage.py")
observe_io = load_tool("observe_large_io", "observe_large_io.py")
wal_staging_tool = load_tool("wal_staging_tool", "wal_staging_tool.py")


def build_flatmap_image(page_size: int, slots_data) -> bytes:
    hdr_region = flatmap_tool.align_up(flatmap_tool.FLAT_DUAL_HEADER_BYTES, page_size)
    cap = max(16, len(slots_data) + 4)
    buf = bytearray(hdr_region + cap * flatmap_tool.FLAT_SLOT_BYTES)

    # Write Header A (seq=1) and Header B (seq=2 -> active)
    for idx, seq in ((0, 1), (1, 2)):
        off = idx * flatmap_tool.FLAT_HEADER_BYTES
        prefix = struct.pack(
            "<QIIQQQQ",
            flatmap_tool.FLAT_MAGIC,
            flatmap_tool.FLAT_VERSION,
            0,
            seq,
            cap,
            len(slots_data),
            100,
        )
        crc = flatmap_tool.crc32_ieee(prefix)
        struct.pack_into("<48sII", buf, off, prefix, crc, 0)

    for i, (nid, pid, size, mtime, is_dir, name) in enumerate(slots_data):
        off = hdr_region + i * flatmap_tool.FLAT_SLOT_BYTES
        flags = flatmap_tool.FLAT_FLAG_OCCUPIED | (
            flatmap_tool.FLAT_FLAG_IS_DIR if is_dir else 0
        )
        raw_slot = bytearray(flatmap_tool.FLAT_SLOT_BYTES)
        struct.pack_into("<QQQqII", raw_slot, 0, nid, pid, size, mtime, flags, 0)
        enc = name.encode("utf-8")[:207]
        raw_slot[40 : 40 + len(enc)] = enc
        scrc = flatmap_tool.flat_slot_crc(bytes(raw_slot))
        struct.pack_into("<I", raw_slot, 36, scrc)
        buf[off : off + flatmap_tool.FLAT_SLOT_BYTES] = raw_slot
    return bytes(buf)


class ForceUmountToolTests(unittest.TestCase):
    def test_octal_unescape(self):
        raw = r"/mnt/my\040dir\011tab\134slash\012nl"
        self.assertEqual(force_umount.unescape_mountinfo_path(raw), "/mnt/my dir\ttab\\slash\nnl")

    def test_nonblocking_timeout_kills_slow_child(self):
        rc = force_umount.run_cmd([sys.executable, "-c", "import time; time.sleep(10)"], timeout=0.15)
        self.assertEqual(rc, 124)

    def test_scan_mount_namespaces_dedups_and_parses(self):
        with tempfile.TemporaryDirectory() as td:
            for pid, ns, mnt in (
                ("101", "mnt:[4026531840]", "/mnt/oss\\040a"),
                ("102", "mnt:[4026531840]", "/mnt/oss\\040a"),
                ("205", "mnt:[4026539999]", "/mnt/sandbox"),
            ):
                os.makedirs(os.path.join(td, pid, "ns"))
                os.symlink(ns, os.path.join(td, pid, "ns", "mnt"))
                with open(os.path.join(td, pid, "mountinfo"), "w", encoding="utf-8") as fp:
                    fp.write(f"55 20 0:99 / {mnt} rw - fuse.ossfs2 ossfs2 rw\n")
            res = force_umount.scan_mount_namespaces(proc_root=td)
            self.assertEqual(len(res), 2)
            by_ns = {x["mnt_ns"]: x for x in res}
            self.assertEqual(by_ns["mnt:[4026531840]"]["sample_pids"], [101, 102])
            self.assertEqual(by_ns["mnt:[4026531840]"]["mounts"][0]["mountpoint"], "/mnt/oss a")
            self.assertEqual(by_ns["mnt:[4026539999]"]["ossfs_mount_count"], 1)


class VduseDoctorTests(unittest.TestCase):
    def test_reject_invalid_device_names(self):
        ok, msg = vduse_doctor.destroy_vduse_device_ioctl("bad/name")
        self.assertFalse(ok)
        self.assertIn("invalid", msg)
        ok2, _ = vduse_doctor.destroy_vduse_device_ioctl("a" * 300)
        self.assertFalse(ok2)

    def test_unescape_mountinfo(self):
        self.assertEqual(vduse_doctor._unescape_mountinfo(r"/mnt/v\040fs"), "/mnt/v fs")


class FlatmapToolTests(unittest.TestCase):
    def test_4k_and_64k_page_auto_detection(self):
        sample = [(2, 1, 4096, 1700000000, False, "alpha.bin"), (3, 1, 0, 1700000001, True, "sub")]
        for ps in (4096, 65536):
            img = build_flatmap_image(ps, sample)
            rep = flatmap_tool.inspect_bytes(img)
            self.assertTrue(rep["healthy"], f"failed for page_size={ps}: {rep}")
            self.assertEqual(rep["active_header"], "B")
            self.assertEqual(rep["header_region_bytes"], max(8192, ps))
            self.assertEqual(rep["valid_occupied_slots"], 2)
            self.assertEqual(rep["corrupt_slots"], 0)
            self.assertEqual(rep["entries"][0]["name"], "alpha.bin")

    def test_detects_corrupt_slot_crc(self):
        img = bytearray(build_flatmap_image(65536, [(2, 1, 128, 1700, False, "corrupt_me")]))
        img[65536 + 42] ^= 0xFF
        rep = flatmap_tool.inspect_bytes(bytes(img))
        self.assertFalse(rep["healthy"])
        self.assertEqual(rep["corrupt_slots"], 1)


class AccesslogAnalyzeTests(unittest.TestCase):
    def test_workload_classes_and_lifecycle_replay(self):
        self.assertEqual(accesslog_analyze.classify_workload([])["class"], "idle")
        err_recs = [{"op": "read", "err": -5, "latency_us": 100}] * 10
        self.assertEqual(accesslog_analyze.classify_workload(err_recs)["class"], "error_storm")
        seq_r = [
            {"op": "read", "ino": 2, "offset": i * 131072, "size": 131072, "latency_us": 50,
             "stages": {"queue_us": 5, "cache_us": 10, "prefetch_us": 30, "rpc_us": 5, "callback_us": 0}}
            for i in range(10)
        ]
        rep = accesslog_analyze.analyze(seq_r, top_n=3)
        self.assertEqual(rep["workload"]["class"], "seq_read")
        self.assertEqual(rep["stage_attribution"]["dominant_stage"], "prefetch_us")

        rand_r = [{"op": "read", "ino": 2, "offset": (i * 997) % 10000000, "size": 4096, "latency_us": 50} for i in range(10)]
        self.assertEqual(accesslog_analyze.classify_workload(rand_r)["class"], "rand_read")

        dir_recs = [{"op": "readdir", "ino": 1, "latency_us": 20}] * 10
        self.assertEqual(accesslog_analyze.classify_workload(dir_recs)["class"], "dir_scan")

        lc_recs = [
            {"op": "open", "ino": 10, "err": 0},
            {"op": "write", "ino": 10, "err": 0},
            {"op": "open", "ino": 11, "err": 0},
            {"op": "release", "ino": 11, "err": 0},
            {"op": "release", "ino": 12, "err": 0},
        ]
        lc = accesslog_analyze.replay_lifecycle(lc_recs)
        self.assertEqual(lc["unclosed_inodes"], [10])
        self.assertEqual(lc["orphan_releases"], [12])
        self.assertEqual(lc["unflushed_writers"], [10])


class PrefixMountOptionsDecoderTests(unittest.TestCase):
    def test_roundtrip_and_zip_bomb_guards(self):
        body = "bucket=demo;cache=1;uring=0"
        crc = decode_opts.crc16_ccitt(body.encode("utf-8"))
        tag = f"{body}~{crc:04x}"
        self.assertEqual(decode_opts.decode_tag(tag), {"bucket": "demo", "cache": "1", "uring": "0"})
        with self.assertRaises(ValueError):
            decode_opts.decode_tag(f"{body}~0000")
        with self.assertRaises(ValueError):
            decode_opts.decode_tag("a=" + ("x" * 600) + "~0000")
        with self.assertRaises(ValueError):
            decode_opts.decode_tag("a=b\x00c~0000")


class EvidenceHardlinkAndProbeTests(unittest.TestCase):
    def test_evidence_runner_env_scrub_redaction_and_pgid_timeout(self):
        env = gtest_evidence.build_clean_env({
            "PATH": "/usr/bin",
            "http_proxy": "http://127.0.0.1:8080",
            "GTEST_SHARD_INDEX": "0",
            "KEEP": "1",
        })
        self.assertNotIn("http_proxy", env)
        self.assertNotIn("GTEST_SHARD_INDEX", env)
        self.assertEqual(env["KEEP"], "1")
        red = gtest_evidence.redact_secrets("Authorization: Bearer tok12345 secret=mysecret")
        self.assertNotIn("tok12345", red)
        self.assertNotIn("mysecret", red)
        rc, _, _, timed_out, _ = gtest_evidence.run_in_pgid(
            [sys.executable, "-c", "import time; time.sleep(10)"], env, timeout_sec=0.15
        )
        self.assertTrue(timed_out)
        self.assertEqual(rc, 124)

    def test_hardlink_meta_patch_self_test(self):
        res = hardlink_meta.run_self_test()
        self.assertTrue(res["ok"], res)

    def test_nodetable_leak_oracle(self):
        before = {"nodes": [{"nodeid": 1, "lookup_cnt": 1, "open_ref_cnt": 0}]}
        clean_after = {"nodes": [{"nodeid": 1, "lookup_cnt": 1, "open_ref_cnt": 0}]}
        self.assertTrue(nodetable_probe.detect_leaks(before, clean_after)["ok"])
        leaked_after = {
            "nodes": [
                {"nodeid": 1, "lookup_cnt": 1, "open_ref_cnt": 0},
                {"nodeid": 42, "lookup_cnt": 1, "open_ref_cnt": 1},
            ]
        }
        rep = nodetable_probe.detect_leaks(before, leaked_after)
        self.assertFalse(rep["ok"])
        self.assertEqual(rep["node_delta"], 1)
        self.assertEqual(len(rep["leaked_open_refs"]), 1)

    def test_flatmap_persist_slot_ossfsps1_and_nodetable_dual_header_b(self):
        # P33-24: Real `OSSFSPS1` persist slot header
        pbuf = bytearray(4096)
        struct.pack_into(
            "<QIIQQQ",
            pbuf,
            0,
            flatmap_tool.PERSIST_MAGIC,
            1,
            256,
            64,
            100,
            7,
        )
        prep = flatmap_tool.inspect_bytes(bytes(pbuf))
        self.assertEqual(prep["format"], "MmapPersistSlotTable")
        self.assertTrue(prep["healthy"], prep)
        self.assertEqual(prep["slot_count"], 64)
        self.assertEqual(prep["generation"], 7)

        # P33-24: MmapNodeTable Dual Header B (seq=9 > Header A seq=3)
        nbuf = bytearray(8192 + 4 * 128)
        for off, seq in ((0, 3), (4096, 9)):
            pfx = struct.pack(
                "<QIIQQQQ",
                flatmap_tool.NODETABLE_MAGIC,
                1,
                4096,
                seq,
                4,
                0,
                10,
            )
            crc = flatmap_tool.crc32_ieee(pfx)
            struct.pack_into("<48sIIQ", nbuf, off, pfx, crc, 0, seq)
        nrep = flatmap_tool.inspect_bytes(bytes(nbuf))
        self.assertEqual(nrep["format"], "MmapNodeTable")
        self.assertTrue(nrep["healthy"], nrep)
        self.assertEqual(nrep["active_header"], "B")
        self.assertEqual(nrep["seq"], 9)

    def test_hardlink_meta_patch_real_ossfs_headers(self):
        self.assertIn("x-amz-meta-ossfs-hardlink-group", hardlink_meta.REQUIRED_HARDLINK_HEADERS)
        self.assertIn("x-amz-meta-ossfs-mode", hardlink_meta.REQUIRED_HARDLINK_HEADERS)

    def test_gtest_evidence_filters_disabled_notrun_and_skipped(self):
        # P34-9: DISABLED_ suite must be filtered; status="notrun" must NOT count
        # as executed; unexpected_skipped fails unless allow_skipped=True.
        listed = gtest_evidence.parse_gtest_manifest(
            "DISABLED_BrokenSuite.\n  Test1\nGoodSuite.\n  PassOne\n  DISABLED_SkipMe\n"
        )
        self.assertEqual(listed, {"GoodSuite.PassOne"})
        with tempfile.TemporaryDirectory() as td:
            xml_p = os.path.join(td, "gtest.xml")
            with open(xml_p, "w", encoding="utf-8") as fp:
                fp.write(
                    '<?xml version="1.0" encoding="UTF-8"?>\n'
                    '<testsuites tests="3" failures="0" disabled="1">\n'
                    '  <testsuite name="SuiteA" tests="3" failures="0">\n'
                    '    <testcase name="PassOne" classname="SuiteA" status="run" result="completed" />\n'
                    '    <testcase name="NotRunOne" classname="SuiteA" status="notrun" result="suppressed" />\n'
                    '    <testcase name="SkipOne" classname="SuiteA" status="run" result="completed"><skipped/></testcase>\n'
                    '  </testsuite>\n'
                    '</testsuites>\n'
                )
            executed, failed, skipped = gtest_evidence.parse_junit_xml(xml_p)
            self.assertEqual(executed, {"SuiteA.PassOne", "SuiteA.SkipOne"})
            self.assertEqual(failed, [])
            self.assertEqual(skipped, ["SuiteA.NotRunOne", "SuiteA.SkipOne"])

    def test_accesslog_p36_paths_io_kinds_report_dir_and_fusetrace(self):
        recs = [
            {"op": "create", "ino": 2, "parent": 1, "name": "a.txt", "err": 0, "latency_us": 10},
            {"op": "rename", "ino": 2, "src_path": "/a.txt", "dst_path": "/b.txt", "err": 0, "latency_us": 20},
            {"op": "read", "ino": 2, "size": 4096, "err": 0, "latency_us": 30},
            {"op": "unlink", "ino": 2, "err": 0, "latency_us": 15},
        ]
        rep = accesslog_analyze.analyze(recs, top_n=5)
        self.assertEqual(rep["paths"]["inode_paths"]["2"], "/b.txt (deleted)")
        self.assertEqual(rep["io_kinds"]["read_data"]["bytes"], 4096)
        self.assertEqual(rep["io_kinds"]["metadata"]["ops"], 3)

        with tempfile.TemporaryDirectory() as td:
            arts = accesslog_analyze.export_report_dir(rep, td)
            self.assertEqual(len(arts), 3)
            for p in arts:
                self.assertTrue(os.path.exists(p))

        ft = accesslog_analyze.convert_fusetrace_lines([
            "ts=1000 op=READ ino=7 offset=4096 size=8192 lat_us=55 err=0",
            "ts=2000 op=LOOKUP ino=8 name=\"foo.txt\" latency_us=12 err=0",
        ])
        self.assertEqual(len(ft), 2)
        self.assertEqual(ft[0]["op"], "read")
        self.assertEqual(ft[0]["size"], 8192)
        self.assertEqual(ft[1]["name"], "foo.txt")

    def test_nodetable_live_uds_poll_and_check_uds_ready_script(self):
        import socket
        import subprocess
        import threading

        with tempfile.TemporaryDirectory() as td:
            sock_p = os.path.join(td, "mock_admin.sock")
            stop_ev = threading.Event()

            def serve():
                srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                srv.bind(sock_p)
                srv.listen(8)
                srv.settimeout(0.1)
                try:
                    while not stop_ev.is_set():
                        try:
                            conn, _ = srv.accept()
                        except socket.timeout:
                            continue
                        with conn:
                            data = conn.recv(1024).decode("utf-8", errors="replace").strip()
                            if data.startswith("help"):
                                conn.sendall(b'{"commands":["help","debug-nodetable"]}\n')
                            elif data.startswith("debug-nodetable"):
                                conn.sendall(
                                    b'{"runtime_id":7,"total":1,"next_cursor":0,'
                                    b'"nodes":[{"nodeid":1,"lookup_cnt":1,"open_ref_cnt":0}]}\n'
                                )
                finally:
                    srv.close()

            th = threading.Thread(target=serve, daemon=True)
            th.start()
            try:
                # Wait for bind
                import time
                for _ in range(30):
                    if os.path.exists(sock_p):
                        break
                    time.sleep(0.02)
                # Test check_uds_ready.sh
                sh_p = os.path.join(TOOLS_DIR, "check_uds_ready.sh")
                rc = subprocess.run([sh_p, sock_p, "3"], capture_output=True, text=True)
                self.assertEqual(rc.returncode, 0, rc.stderr)
                self.assertIn("READY", rc.stdout)

                # Test nodetable_probe live convergence oracle
                conv = nodetable_probe.poll_until_converged(
                    sock_p,
                    baseline={"nodes": [{"nodeid": 1, "lookup_cnt": 1, "open_ref_cnt": 0}]},
                    poll_ms=20,
                    timeout_ms=1000,
                    stable_polls=2,
                )
                self.assertTrue(conv["converged"], conv)
                self.assertEqual(conv["runtime_id"], 7)
            finally:
                stop_ev.set()
                th.join(timeout=2)

    def test_vduse_doctor_exact_device_matching_and_auto_clean(self):
        """P40-1: Verify fs1 NEVER collides with fs10 in mounts or proc argv."""
        mounts = [
            {"mountpoint": "/mnt/fs10", "tag": "fs10", "fstype": "fuse.virtiofs"},
            {"mountpoint": "/mnt/fs1", "tag": "fs1", "fstype": "fuse.virtiofs"},
            {"mountpoint": "/mnt/prefix_fs1_other", "tag": "other", "fstype": "fuse.virtiofs"},
        ]
        acts = vduse_doctor.plan_cleanup_actions("fs1", mounts)
        umount_targets = [cmd[-1] for cmd in acts if cmd[0] == "umount"]
        self.assertEqual(umount_targets, ["/mnt/fs1"])

        p_fs10 = {"pid": 100, "cmdline": "ossfs2 mount /mnt/fs10 --vduse_dev=fs10", "argv": ["ossfs2", "mount", "/mnt/fs10", "--vduse_dev=fs10"]}
        p_fs1_eq = {"pid": 101, "cmdline": "ossfs2 mount /mnt/fs1 --vduse_dev=fs1", "argv": ["ossfs2", "mount", "/mnt/fs1", "--vduse_dev=fs1"]}
        p_fs1_sep = {"pid": 102, "cmdline": "ossfs2 mount /mnt/x --vduse_tag fs1", "argv": ["ossfs2", "mount", "/mnt/x", "--vduse_tag", "fs1"]}
        self.assertFalse(vduse_doctor.proc_references_device(p_fs10, "fs1"))
        self.assertTrue(vduse_doctor.proc_references_device(p_fs1_eq, "fs1"))
        self.assertTrue(vduse_doctor.proc_references_device(p_fs1_sep, "fs1"))
        # CLI dry-run auto-clean must not crash even when host has no /dev/vduse
        rc = subprocess.run(
            [sys.executable, os.path.join(TOOLS_DIR, "vduse_doctor.py"), "--auto-clean", "--dry-run"],
            capture_output=True, text=True,
        )
        self.assertEqual(rc.returncode, 0, rc.stderr)

    def test_flatmap_tool_alter_and_p37_nodetable_crc(self):
        """P40-1 + P37-25: Verify MmapNodeTable SuperHeader 56-byte CRC & `alter`."""
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "nodetable.bin")
            buf = bytearray(8192 + 4 * 128)
            # Pack SuperHeader A with checkpoint_lsn BEFORE crc32 (P37-25)
            body = struct.pack("<QIIQQQQQ", flatmap_tool.NODETABLE_MAGIC, 1, 4096, 5, 4, 0, 10, 42)
            crc = flatmap_tool.crc32_ieee(body)
            hdr = body + struct.pack("<II", crc, 0)
            buf[0:64] = hdr
            buf[4096:4096 + 64] = hdr
            with open(p, "wb") as fp:
                fp.write(buf)

            rep = flatmap_tool.inspect_bytes(bytes(buf))
            self.assertTrue(rep["healthy"], rep)
            self.assertEqual(rep["checkpoint_lsn"], 42)

            # Corrupt header A via `alter` subcommand; B must stay valid for failover!
            res = subprocess.run(
                [sys.executable, os.path.join(TOOLS_DIR, "flatmap_tool.py"),
                 "alter", p, "--corrupt-header", "A", "--json"],
                capture_output=True, text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            out = json.loads(res.stdout)
            self.assertTrue(out["ok"])
            self.assertFalse(out["after"]["header_a"]["valid"])
            self.assertTrue(out["after"]["header_b"]["valid"])
            self.assertEqual(out["after"]["active_header"], "B")

    def test_capture_coverage_and_observe_large_io_hermetic(self):
        """P40-3: Verify capture_coverage.py dry-run & observe_large_io.py PID guard."""
        with tempfile.TemporaryDirectory() as td:
            # Create synthetic .gcno marker and run capture_coverage --dry-run
            sub = os.path.join(td, "obj")
            os.makedirs(sub)
            open(os.path.join(sub, "foo.gcno"), "wb").close()
            rc = subprocess.run(
                [sys.executable, os.path.join(TOOLS_DIR, "capture_coverage.py"),
                 "--build-dir", td, "--dry-run", "--json"],
                capture_output=True, text=True,
            )
            self.assertEqual(rc.returncode, 0, rc.stderr)
            plan = json.loads(rc.stdout)
            self.assertEqual(plan["gcno_dirs"], [sub])
            # Parse synthetic lcov info summary
            info_p = os.path.join(td, "test.info")
            with open(info_p, "w") as fp:
                fp.write("SF:/src/a.cpp\nLF:100\nLH:85\nend_of_record\n")
            s = capture_cov.parse_lcov_summary(info_p)
            self.assertEqual(s["lines_found"], 100)
            self.assertEqual(s["lines_hit"], 85)
            self.assertEqual(s["line_pct"], 85.0)

        # Verify observe_large_io.py start_ticks parsing (with spaces/parens in comm!)
        line = "1234 (my (proc) name) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 987654321 100"
        self.assertEqual(observe_io.parse_proc_stat_start_ticks(line), 987654321)
        gdb_cmd = observe_io.build_privacy_safe_gdb_cmd(os.getpid())
        self.assertIn("set print frame-arguments none", gdb_cmd)
        # Verify real PID-reuse mismatch rejection
        live = observe_io.observe_pid(os.getpid(), expected_start_ticks=1, dry_run=True)
        self.assertFalse(live["ok"])
        self.assertEqual(live["error"], "pid_reused")
        ok_res = observe_io.observe_pid(os.getpid(), dry_run=True)
        self.assertTrue(ok_res["ok"])
        self.assertGreater(ok_res["start_ticks"], 0)

    def test_vduse_doctor_nonblocking_timeout(self):
        """P43-9 / P44-5: Verify vduse_doctor.run_cmd kills stalled child via non-blocking poll."""
        res = vduse_doctor.run_cmd(
            [sys.executable, "-c", "import time; time.sleep(10)"], timeout=0.15
        )
        self.assertEqual(res["rc"], 124)

    def test_flatmap_tool_v2_ab_slots_and_equal_seq_corruption(self):
        """P43-1 / P44-5: Verify MmapNodeTable v2 A/B slot recovery & equal-seq detection."""
        hdr_region = 8192
        slot_bytes = flatmap_tool.NODETABLE_SLOT_BYTES * 2  # 256 B A/B
        buf = bytearray(hdr_region + 4 * slot_bytes)

        # Write SuperHeader A (version=2, seq=1) and B (version=2, seq=2 -> active)
        for idx, seq in ((0, 1), (1, 2)):
            body = struct.pack(
                "<QIIQQQQQ",
                flatmap_tool.NODETABLE_MAGIC,
                2,
                4096,
                seq,
                4,
                2,
                10,
                99,
            )
            crc = flatmap_tool.crc32_ieee(body)
            buf[idx * 4096 : idx * 4096 + 64] = body + struct.pack("<II", crc, 0)

        def make_v2_half(nid, pid, slot_seq, name, corrupt=False):
            half = bytearray(128)
            flags = flatmap_tool.FLAT_FLAG_OCCUPIED
            enc = name.encode("utf-8")[:39]
            struct.pack_into(
                "<QQQQqiIIIIIIBBHI",
                half,
                0,
                nid,
                pid,
                1,
                512,
                1700000000,
                0,
                0o100644,
                0,
                0,
                1,
                0,
                flags,
                0,
                0,
                len(enc),
                0,
            )
            struct.pack_into("<Q", half, 80, slot_seq)
            half[88 : 88 + len(enc)] = enc
            c1 = flatmap_tool.crc32_ieee(bytes(half[:76]))
            c2 = flatmap_tool.crc32_ieee(bytes(half[80:128]))
            crc = (c1 ^ ((c2 * 2654435761) & 0xFFFFFFFF)) & 0xFFFFFFFF
            if corrupt:
                crc ^= 0x12345678
            struct.pack_into("<I", half, 76, crc)
            return bytes(half)

        # Slot 0: Half A (seq=1, "old.txt") + Half B (seq=2, "new.txt" -> winner)
        s0 = hdr_region
        buf[s0 : s0 + 128] = make_v2_half(2, 1, 1, "old.txt")
        buf[s0 + 128 : s0 + 256] = make_v2_half(2, 1, 2, "new.txt")

        # Slot 1: Half A (seq=5, valid "torn_ok.txt") + Half B (seq=6, torn CRC)
        s1 = hdr_region + slot_bytes
        buf[s1 : s1 + 128] = make_v2_half(3, 1, 5, "torn_ok.txt")
        buf[s1 + 128 : s1 + 256] = make_v2_half(3, 1, 6, "torn_bad.txt", corrupt=True)

        rep = flatmap_tool.inspect_bytes(bytes(buf))
        self.assertTrue(rep["healthy"], rep)
        self.assertEqual(rep["valid_occupied_slots"], 2)
        self.assertEqual(rep["corrupt_slots"], 0)
        names = [e["inline_name"] for e in rep["entries"]]
        self.assertEqual(names, ["new.txt", "torn_ok.txt"])

        # Inject equal-seq corruption in Slot 0 (both A & B valid with seq=2)
        buf[s0 : s0 + 128] = make_v2_half(2, 1, 2, "dup_seq.txt")
        rep_bad = flatmap_tool.inspect_bytes(bytes(buf))
        self.assertFalse(rep_bad["healthy"], rep_bad)
        self.assertEqual(rep_bad["corrupt_slots"], 1)

    def test_build_version_cmake_idempotency_mtime_and_label_rejection(self):
        """P44-5: Verify cmake/build_version.cmake idempotency, mtime preservation & invalid label rejection."""
        import shutil
        cmake_bin = shutil.which("cmake")
        if not cmake_bin:
            self.skipTest("cmake not available on PATH")
        script = os.path.join(REPO_ROOT, "cmake", "build_version.cmake")
        self.assertTrue(os.path.exists(script))
        with tempfile.TemporaryDirectory() as td:
            out_cpp = os.path.join(td, "build_version_generated.cpp")
            cmd = [
                cmake_bin,
                f"-DSOURCE_DIR={REPO_ROOT}",
                "-DVERSION_ID=2.0.11-rc1+build44",
                f"-DOUTPUT_CPP={out_cpp}",
                "-P",
                script,
            ]
            r1 = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertTrue(os.path.exists(out_cpp))
            with open(out_cpp, encoding="utf-8") as fp:
                c1 = fp.read()
            self.assertIn("2.0.11-rc1+build44", c1)
            self.assertIn("ossfs2_commit_id", c1)

            # Backdate mtime by 30s and re-run: copy_if_different MUST preserve mtime!
            past = os.stat(out_cpp).st_mtime - 30.0
            os.utime(out_cpp, (past, past))
            mtime_before = os.stat(out_cpp).st_mtime_ns
            r2 = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(r2.returncode, 0, r2.stderr)
            mtime_after = os.stat(out_cpp).st_mtime_ns
            self.assertEqual(mtime_before, mtime_after)
            with open(out_cpp, encoding="utf-8") as fp:
                self.assertEqual(fp.read(), c1)

            # Reject unsafe VERSION_ID labels (shell metacharacters / quotes / spaces)
            for bad_label in ('2.0"inject', "2.0;rm", "2.0 space", "2.0/slash"):
                rb = subprocess.run(
                    [
                        cmake_bin,
                        f"-DSOURCE_DIR={REPO_ROOT}",
                        f"-DVERSION_ID={bad_label}",
                        f"-DOUTPUT_CPP={out_cpp}",
                        "-P",
                        script,
                    ],
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(rb.returncode, 0, f"expected reject for {bad_label!r}")


def _encode_global_meta_slot(seq: int, mount_id: int, epoch: int, max_nodeid: int) -> bytes:
    buf = bytearray(wal_staging_tool.GLOBAL_META_SLOT_BYTES)
    struct.pack_into(
        "<QIIQQQQ",
        buf,
        0,
        wal_staging_tool.GLOBAL_META_MAGIC,
        wal_staging_tool.GLOBAL_META_VERSION,
        0,
        seq,
        mount_id,
        epoch,
        max_nodeid,
    )
    crc = wal_staging_tool.crc32c(bytes(buf[:48]))
    struct.pack_into("<I", buf, 12, crc)
    return bytes(buf)


def _encode_oplog_record(
    status: int,
    opcode: int,
    slot_id: int,
    result_err: int,
    unique: int,
    epoch: int,
    seq: int,
    payload: bytes = b"",
) -> bytes:
    rec = bytearray(wal_staging_tool.OPLOG_RECORD_BYTES)
    struct.pack_into(
        "<HHIiiQQQIIQ",
        rec,
        0,
        wal_staging_tool.OPLOG_VERSION,
        status,
        opcode,
        slot_id,
        result_err,
        unique,
        epoch,
        seq,
        len(payload),
        0,
        0,
    )
    rec[56 : 56 + len(payload)] = payload
    crc = wal_staging_tool.crc32c(bytes(rec))
    struct.pack_into("<I", rec, 44, crc)
    return bytes(rec)


def _build_oplog_table(mount_id: int, capacity: int, slot_copies) -> bytes:
    buf = bytearray(
        wal_staging_tool.OPLOG_HEADER_BYTES + capacity * wal_staging_tool.OPLOG_SLOT_BYTES
    )
    struct.pack_into(
        "<QHHIQQ",
        buf,
        0,
        wal_staging_tool.OPLOG_TABLE_MAGIC,
        wal_staging_tool.OPLOG_VERSION,
        wal_staging_tool.OPLOG_SLOT_BYTES,
        0,
        mount_id,
        capacity,
    )
    hcrc = wal_staging_tool.crc32c(bytes(buf[:32]))
    struct.pack_into("<I", buf, 12, hcrc)
    for idx, copy_idx, raw_rec in slot_copies:
        off = (
            wal_staging_tool.OPLOG_HEADER_BYTES
            + idx * wal_staging_tool.OPLOG_SLOT_BYTES
            + copy_idx * wal_staging_tool.OPLOG_RECORD_BYTES
        )
        buf[off : off + len(raw_rec)] = raw_rec
    return bytes(buf)


def _encode_dir_cursor_copy(
    seq: int, fh: int, dir_nodeid: int, offset: int, marker: str, occupied: bool = True, is_eof: bool = False
) -> bytes:
    raw = bytearray(wal_staging_tool.DIR_CURSOR_COPY_BYTES)
    mbytes = marker.encode("utf-8")[:255]
    flags = (1 if occupied else 0) | (2 if is_eof else 0)
    struct.pack_into(
        "<IIQQQQII",
        raw,
        0,
        wal_staging_tool.DIR_CURSOR_COPY_MAGIC,
        flags,
        seq,
        fh,
        dir_nodeid,
        offset,
        len(mbytes),
        0,
    )
    raw[64 : 64 + len(mbytes)] = mbytes
    crc = wal_staging_tool.crc32c(bytes(raw))
    struct.pack_into("<I", raw, 44, crc)
    return bytes(raw)


def _build_dir_cursor_file(capacity: int, slot_copies) -> bytes:
    buf = bytearray(
        wal_staging_tool.DIR_CURSOR_HEADER_BYTES + capacity * wal_staging_tool.DIR_CURSOR_SLOT_BYTES
    )
    struct.pack_into(
        "<QQII",
        buf,
        0,
        wal_staging_tool.DIR_CURSOR_FILE_MAGIC,
        capacity,
        wal_staging_tool.DIR_CURSOR_HEADER_VERSION,
        0,
    )
    hcrc = wal_staging_tool.crc32c(bytes(buf[:20]))
    struct.pack_into("<I", buf, 20, hcrc)
    for idx, copy_idx, raw_copy in slot_copies:
        off = (
            wal_staging_tool.DIR_CURSOR_HEADER_BYTES
            + idx * wal_staging_tool.DIR_CURSOR_SLOT_BYTES
            + copy_idx * wal_staging_tool.DIR_CURSOR_COPY_BYTES
        )
        buf[off : off + len(raw_copy)] = raw_copy
    return bytes(buf)


def _encode_wal_record(op: int, lsn: int, nodeid: int, name: str = "", fuse_unique: int = 0) -> bytes:
    nbytes = name.encode("utf-8")
    hdr = bytearray(wal_staging_tool.WAL_RECORD_BYTES)
    struct.pack_into(
        wal_staging_tool.WAL_RECORD_FMT,
        hdr,
        0,
        wal_staging_tool.WAL_MAGIC,
        op,
        0,
        len(nbytes),
        lsn,
        nodeid,
        1,
        1,
        1024,
        1700000000,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        fuse_unique,
        0,
        0,
        1,
        0,
        0o100644,
        0,
    )
    crc = wal_staging_tool.crc32_ieee(bytes(hdr[:100]))
    if nbytes:
        crc = (crc ^ ((wal_staging_tool.crc32_ieee(nbytes) * 2654435761) & 0xFFFFFFFF)) & 0xFFFFFFFF
    struct.pack_into("<I", hdr, 100, crc)
    return bytes(hdr) + nbytes


def _encode_odcp_page(page_idx: int, payload: bytes) -> bytes:
    dcrc = wal_staging_tool.crc32c(payload) if payload else 0
    hdr16 = struct.pack(
        "<IIII",
        wal_staging_tool.DISKCACHE_PAGE_MAGIC,
        page_idx,
        len(payload),
        dcrc,
    )
    hcrc = wal_staging_tool.crc32c(hdr16)
    return hdr16 + struct.pack("<I", hcrc) + payload


class WalStagingToolTests(unittest.TestCase):
    def setUp(self):
        self.tool = os.path.join(TOOLS_DIR, "wal_staging_tool.py")

    def test_crc32c_standard_vector(self):
        self.assertEqual(wal_staging_tool.crc32c(b"123456789"), 0xE3069283)
        self.assertEqual(wal_staging_tool.crc32c(b""), 0)

    def test_osgmeta1_valid_and_dual_corrupt(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "meta")
            valid_img = _encode_global_meta_slot(1, 77, 3, 1024) + _encode_global_meta_slot(
                2, 77, 4, 2048
            )
            with open(p, "wb") as fp:
                fp.write(valid_img)

            r_ins = subprocess.run(
                [sys.executable, self.tool, "inspect", p, "--json"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ins.returncode, 0, r_ins.stderr)
            rep = json.loads(r_ins.stdout)
            self.assertEqual(rep["format"], "GlobalMetaStore")
            self.assertTrue(rep["healthy"])
            self.assertEqual(rep["active_copy"], "B")
            self.assertEqual(rep["seq"], 2)
            self.assertEqual(rep["mount_id"], 77)
            self.assertEqual(rep["epoch"], 4)
            self.assertEqual(rep["max_nodeid"], 2048)

            r_ver = subprocess.run(
                [sys.executable, self.tool, "verify", p, "--json"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ver.returncode, 0, r_ver.stderr)

            # Equal-seq corruption must fail verification with exit 2
            eq_img = _encode_global_meta_slot(5, 77, 4, 2048) + _encode_global_meta_slot(
                5, 77, 4, 2048
            )
            with open(p, "wb") as fp:
                fp.write(eq_img)
            r_eq = subprocess.run(
                [sys.executable, self.tool, "verify", p, "--json"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_eq.returncode, 2)
            eq_rep = json.loads(r_eq.stdout)
            self.assertFalse(eq_rep["healthy"])
            self.assertTrue(eq_rep["equal_seq_corruption"])

            # Dual-copy corruption (flip bytes in both A and B) must exit 2
            bad = bytearray(valid_img)
            bad[20] ^= 0xFF
            bad[4096 + 20] ^= 0xFF
            with open(p, "wb") as fp:
                fp.write(bad)
            r_bad = subprocess.run(
                [sys.executable, self.tool, "verify", p, "--json"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_bad.returncode, 2)
            bad_rep = json.loads(r_bad.stdout)
            self.assertFalse(bad_rep["healthy"])
            self.assertEqual(bad_rep["dual_corruptions"], 1)

    def test_osoplog1_valid_and_dual_corrupt(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "oplog.table")
            rec_a = _encode_oplog_record(1, 10, 3, 0, 9001, 2, 1, b"ready")
            rec_b = _encode_oplog_record(2, 10, 3, 0, 9001, 2, 2, b"done_reply")
            img = _build_oplog_table(mount_id=55, capacity=8, slot_copies=[(0, 0, rec_a), (0, 1, rec_b)])
            with open(p, "wb") as fp:
                fp.write(img)

            r_ver = subprocess.run(
                [sys.executable, self.tool, "verify", p, "--json"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ver.returncode, 0, r_ver.stderr)
            rep = json.loads(r_ver.stdout)
            self.assertEqual(rep["format"], "OpLogStore")
            self.assertTrue(rep["healthy"])
            self.assertEqual(rep["active_entries"], 1)
            self.assertEqual(rep["entries"][0]["status_name"], "DONE")
            self.assertEqual(rep["entries"][0]["active_copy"], "B")

            # Dual-corrupt slot 1 (non-zero garbage in both copies) -> exit 2
            corrupt = bytearray(img)
            slot1_off = wal_staging_tool.OPLOG_HEADER_BYTES + wal_staging_tool.OPLOG_SLOT_BYTES
            corrupt[slot1_off + 10] = 0xAA
            corrupt[slot1_off + 256 + 10] = 0xBB
            with open(p, "wb") as fp:
                fp.write(corrupt)
            r_bad = subprocess.run(
                [sys.executable, self.tool, "verify", p, "--json"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_bad.returncode, 2)
            bad_rep = json.loads(r_bad.stdout)
            self.assertFalse(bad_rep["healthy"])
            self.assertEqual(bad_rep["dual_corruptions"], 1)

    def test_osdircur_valid_and_dual_corrupt(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "dir_cursors.bin")
            c_a = _encode_dir_cursor_copy(1, fh=101, dir_nodeid=5, offset=10, marker="a.txt")
            c_b = _encode_dir_cursor_copy(2, fh=101, dir_nodeid=5, offset=42, marker="m.txt")
            img = _build_dir_cursor_file(capacity=4, slot_copies=[(0, 0, c_a), (0, 1, c_b)])
            with open(p, "wb") as fp:
                fp.write(img)

            r_ver = subprocess.run(
                [sys.executable, self.tool, "verify", p, "--json"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ver.returncode, 0, r_ver.stderr)
            rep = json.loads(r_ver.stdout)
            self.assertEqual(rep["format"], "PersistedDirCursorStore")
            self.assertTrue(rep["healthy"])
            self.assertEqual(rep["occupied_slots"], 1)
            self.assertEqual(rep["entries"][0]["offset"], 42)
            self.assertEqual(rep["entries"][0]["last_marker_name"], "m.txt")

            # Dual-corrupt slot 2 (non-zero garbage in both halves) -> exit 2
            corrupt = bytearray(img)
            slot2_off = (
                wal_staging_tool.DIR_CURSOR_HEADER_BYTES
                + 2 * wal_staging_tool.DIR_CURSOR_SLOT_BYTES
            )
            corrupt[slot2_off + 5] = 0xDE
            corrupt[slot2_off + wal_staging_tool.DIR_CURSOR_COPY_BYTES + 5] = 0xAD
            with open(p, "wb") as fp:
                fp.write(corrupt)
            r_bad = subprocess.run(
                [sys.executable, self.tool, "verify", p, "--json"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_bad.returncode, 2)
            bad_rep = json.loads(r_bad.stdout)
            self.assertFalse(bad_rep["healthy"])
            self.assertEqual(bad_rep["dual_corruptions"], 1)

    def test_nodes_wal_verify_and_torn_tail(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "nodes.wal")
            w1 = _encode_wal_record(1, lsn=1, nodeid=2, name="alpha.bin")
            w2 = _encode_wal_record(4, lsn=2, nodeid=2, fuse_unique=777)
            with open(p, "wb") as fp:
                fp.write(w1 + w2)
            r_ok = subprocess.run(
                [sys.executable, self.tool, "verify", p, "--json"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
            rep = json.loads(r_ok.stdout)
            self.assertEqual(rep["valid_records"], 2)
            self.assertEqual(rep["max_lsn"], 2)

            # Append truncated torn tail -> verify must exit 2
            with open(p, "ab") as fp:
                fp.write(w1[:20])
            r_bad = subprocess.run(
                [sys.executable, self.tool, "verify", p, "--json"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_bad.returncode, 2)
            bad_rep = json.loads(r_bad.stdout)
            self.assertEqual(bad_rep["torn_tail_bytes"], 20)

    def test_osndtbl1_v2_and_staging_dir_verify(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "nodes.tbl")
            buf = bytearray(8192 + 4 * 256)
            for idx, seq in ((0, 1), (1, 2)):
                body = struct.pack(
                    "<QIIQQQQQ",
                    wal_staging_tool.NODETABLE_MAGIC,
                    2,
                    4096,
                    seq,
                    4,
                    1,
                    10,
                    7,
                )
                crc = wal_staging_tool.crc32_ieee(body)
                buf[idx * 4096 : idx * 4096 + 64] = body + struct.pack("<II", crc, 0)
                # SuperHeaderExt ("NTEX") at +64
                ext_body = struct.pack("<IIQ", wal_staging_tool.NODETABLE_EXT_MAGIC, 1, 134217728)
                ext_crc = wal_staging_tool.crc32_ieee(ext_body)
                buf[idx * 4096 + 64 : idx * 4096 + 88] = ext_body + struct.pack("<II", ext_crc, 0)

            half = bytearray(128)
            enc = b"hello.bin"
            struct.pack_into(
                "<QQQQqiIIIIIIBBHI",
                half, 0,
                2, 1, 1, 64, 1700000000, 0, 0o100644, 0, 0, 1, 0,
                wal_staging_tool.NODETABLE_FLAG_OCCUPIED, 0, 0, len(enc), 0,
            )
            struct.pack_into("<Q", half, 80, 3)
            half[88 : 88 + len(enc)] = enc
            c1 = wal_staging_tool.crc32_ieee(bytes(half[:76]))
            c2 = wal_staging_tool.crc32_ieee(bytes(half[80:128]))
            struct.pack_into("<I", half, 76, (c1 ^ ((c2 * 2654435761) & 0xFFFFFFFF)) & 0xFFFFFFFF)
            buf[8192 : 8192 + 128] = half

            with open(p, "wb") as fp:
                fp.write(buf)
            r_ok = subprocess.run(
                [sys.executable, self.tool, "verify", p, "--json"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
            rep = json.loads(r_ok.stdout)
            self.assertEqual(rep["format"], "MmapNodeTable")
            self.assertEqual(rep["reserved_va_bytes"], 134217728)
            self.assertEqual(rep["occupied_slots"], 1)

            # Directory inspect across mixed persistence + staging file
            with open(os.path.join(td, "dirty.staging"), "wb") as fp:
                fp.write(b"dirty-bytes")
            r_dir = subprocess.run(
                [sys.executable, self.tool, "verify", td, "--json"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_dir.returncode, 0, r_dir.stderr)
            drep = json.loads(r_dir.stdout)
            self.assertEqual(drep["file_count"], 2)
            self.assertEqual(drep["staging_file_count"], 1)

            # Dual-corrupt slot 1 (non-zero garbage in both halves) -> exit 2
            buf[8192 + 256 + 10] = 0xEE
            buf[8192 + 256 + 128 + 10] = 0xDD
            with open(p, "wb") as fp:
                fp.write(buf)
            r_bad = subprocess.run(
                [sys.executable, self.tool, "verify", p, "--json"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_bad.returncode, 2)
            self.assertEqual(json.loads(r_bad.stdout)["dual_corruptions"], 1)

    def test_export_with_sha256_manifest_and_security_guards(self):
        import hashlib

        with tempfile.TemporaryDirectory() as td:
            src_dir = os.path.join(td, "staging")
            os.makedirs(src_dir)
            payload_a = b"dirty-staging-payload-alpha-0123456789" * 64
            file_a = os.path.join(src_dir, "inode_42.staging")
            with open(file_a, "wb") as fp:
                fp.write(payload_a)
            with open(file_a + ".meta.json", "w", encoding="utf-8") as fp:
                json.dump(
                    {
                        "nodeid": 42,
                        "object_key": "data/alpha.bin",
                        "size": len(payload_a),
                        "sha256": hashlib.sha256(payload_a).hexdigest(),
                        "crc32c": hex(wal_staging_tool.crc32c(payload_a)),
                    },
                    fp,
                )

            payload_b = b"framed-odcp-page-zero" + b"framed-odcp-page-one"
            file_b = os.path.join(src_dir, "chunk_01.staging")
            with open(file_b, "wb") as fp:
                fp.write(
                    _encode_odcp_page(0, b"framed-odcp-page-zero")
                    + _encode_odcp_page(1, b"framed-odcp-page-one")
                )

            out_dir = os.path.join(td, "exported")
            r_exp = subprocess.run(
                [sys.executable, self.tool, "export", src_dir, "--out", out_dir, "--json"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_exp.returncode, 0, r_exp.stderr)
            eres = json.loads(r_exp.stdout)
            self.assertTrue(eres["ok"])
            self.assertEqual(eres["file_count"], 2)

            manifest_p = os.path.join(out_dir, "manifest.json")
            self.assertTrue(os.path.isfile(manifest_p))
            with open(manifest_p, encoding="utf-8") as fp:
                manifest = json.load(fp)
            by_rel = {f["relative_path"]: f for f in manifest["files"]}
            self.assertEqual(
                by_rel["inode_42.staging"]["sha256"],
                hashlib.sha256(payload_a).hexdigest(),
            )
            self.assertEqual(
                by_rel["chunk_01.staging"]["sha256"],
                hashlib.sha256(payload_b).hexdigest(),
            )
            with open(os.path.join(out_dir, "chunk_01.staging"), "rb") as fp:
                self.assertEqual(fp.read(), payload_b)

            # Refuses overwrite without --force, succeeds with --force
            r_no_force = subprocess.run(
                [sys.executable, self.tool, "export", src_dir, "--out", out_dir, "--json"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_no_force.returncode, 2)
            r_force = subprocess.run(
                [sys.executable, self.tool, "export", src_dir, "--out", out_dir, "--force", "--json"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_force.returncode, 0, r_force.stderr)

            # Reject '..' traversal and symlink inside staging source
            r_trav = subprocess.run(
                [sys.executable, self.tool, "export", src_dir, "--out", os.path.join(td, "..", "escape"), "--json"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_trav.returncode, 2)

            os.symlink("/etc/hosts", os.path.join(src_dir, "evil.staging"))
            r_sym = subprocess.run(
                [sys.executable, self.tool, "export", src_dir, "--out", os.path.join(td, "out2"), "--json"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_sym.returncode, 2)

    def test_abandon_two_key_safety_guard(self):
        with tempfile.TemporaryDirectory() as td:
            target = os.path.join(td, "corrupt_nodes.wal")
            with open(target, "wb") as fp:
                fp.write(b"corrupt-wal-bytes-for-abandon-test")

            r_ins = subprocess.run(
                [sys.executable, self.tool, "inspect", target, "--json"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ins.returncode, 0)
            token = json.loads(r_ins.stdout)["abandon_token"]
            self.assertEqual(len(token), 8)

            # Missing both keys -> refused
            r1 = subprocess.run(
                [sys.executable, self.tool, "abandon", target, "--json"],
                capture_output=True, text=True,
            )
            self.assertEqual(r1.returncode, 2)
            self.assertTrue(os.path.exists(target))

            # Only --confirm-abandon (no token) -> refused
            r2 = subprocess.run(
                [sys.executable, self.tool, "abandon", target, "--confirm-abandon", "--json"],
                capture_output=True, text=True,
            )
            self.assertEqual(r2.returncode, 2)
            self.assertTrue(os.path.exists(target))

            # Only --confirm-token (no --confirm-abandon) -> refused
            r3 = subprocess.run(
                [sys.executable, self.tool, "abandon", target, "--confirm-token", token, "--json"],
                capture_output=True, text=True,
            )
            self.assertEqual(r3.returncode, 2)
            self.assertTrue(os.path.exists(target))

            # Wrong token with --confirm-abandon -> refused
            wrong = "00000000" if token != "00000000" else "ffffffff"
            r4 = subprocess.run(
                [
                    sys.executable, self.tool, "abandon", target,
                    "--confirm-abandon", "--confirm-token", wrong, "--json",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r4.returncode, 2)
            self.assertTrue(os.path.exists(target))

            # Quarantine with BOTH keys -> succeeds and moves target
            qdir = os.path.join(td, "quarantine")
            r5 = subprocess.run(
                [
                    sys.executable, self.tool, "abandon", target,
                    "--confirm-abandon", "--confirm-token", token,
                    "--quarantine-dir", qdir, "--json",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r5.returncode, 0, r5.stderr)
            qres = json.loads(r5.stdout)
            self.assertTrue(qres["ok"])
            self.assertEqual(qres["action"], "quarantined")
            self.assertFalse(os.path.exists(target))
            self.assertTrue(os.path.exists(qres["quarantine_path"]))

            # Direct delete with BOTH keys -> succeeds and removes target
            target2 = os.path.join(td, "abandoned.staging")
            with open(target2, "wb") as fp:
                fp.write(b"abandoned-dirty-chunk")
            tok2 = wal_staging_tool.compute_abandon_token(target2)
            r6 = subprocess.run(
                [
                    sys.executable, self.tool, "abandon", target2,
                    "--confirm-abandon", "--confirm-token", tok2, "--json",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r6.returncode, 0, r6.stderr)
            self.assertFalse(os.path.exists(target2))


class ArchiveLogsAndCmakeGuardTests(unittest.TestCase):
    def setUp(self):
        self.archive_sh = os.path.join(TOOLS_DIR, "archive_ossfs2_logs.sh")

    def test_archive_logs_5stage_happy_path_and_active_skip(self):
        import gzip

        with tempfile.TemporaryDirectory() as td:
            log_dir = os.path.join(td, "logs")
            arch_dir = os.path.join(td, "archive")
            remote_dir = os.path.join(td, "remote")
            os.makedirs(log_dir)
            os.makedirs(arch_dir)
            os.makedirs(remote_dir)

            # Active log (must be skipped!) and two rotated logs
            with open(os.path.join(log_dir, "ossfs2.log"), "w", encoding="utf-8") as fp:
                fp.write("active log line\n")
            with open(os.path.join(log_dir, "ossfs2.log.1"), "w", encoding="utf-8") as fp:
                fp.write("rotated log one\n" * 20)
            with open(os.path.join(log_dir, "ossfs2.log.2"), "w", encoding="utf-8") as fp:
                fp.write("rotated log two\n" * 20)
            # Leftover broken partial .gz.tmp residue from prior crash
            with open(os.path.join(arch_dir, "crashed.log.9.gz.tmp"), "wb") as fp:
                fp.write(b"partial-corrupt-gzip")

            stub = os.path.join(td, "stub_upload.sh")
            with open(stub, "w", encoding="utf-8") as fp:
                fp.write(
                    "#!/usr/bin/env bash\n"
                    "set -euo pipefail\n"
                    f"cp -- \"$1\" \"{remote_dir}/${{OSSFS_ARCHIVE_NAME}}\"\n"
                )
            os.chmod(stub, 0o755)

            # Dry-run must not mutate anything
            r_dry = subprocess.run(
                [
                    self.archive_sh,
                    "--log-dir", log_dir,
                    "--archive-dir", arch_dir,
                    "--upload-cmd", stub,
                    "--once", "--dry-run",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_dry.returncode, 0, r_dry.stderr)
            self.assertTrue(os.path.exists(os.path.join(arch_dir, "crashed.log.9.gz.tmp")))
            self.assertTrue(os.path.exists(os.path.join(log_dir, "ossfs2.log.1")))

            # Real run: 5-stage happy path
            r_run = subprocess.run(
                [
                    self.archive_sh,
                    "--log-dir", log_dir,
                    "--archive-dir", arch_dir,
                    "--upload-cmd", stub,
                    "--once",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_run.returncode, 0, r_run.stderr + r_run.stdout)
            self.assertFalse(os.path.exists(os.path.join(arch_dir, "crashed.log.9.gz.tmp")))
            self.assertTrue(os.path.exists(os.path.join(log_dir, "ossfs2.log")))
            self.assertFalse(os.path.exists(os.path.join(log_dir, "ossfs2.log.1")))
            self.assertFalse(os.path.exists(os.path.join(log_dir, "ossfs2.log.2")))
            self.assertEqual(os.listdir(arch_dir), [])

            for name, expected_sub in (
                ("ossfs2.log.1.gz", "rotated log one"),
                ("ossfs2.log.2.gz", "rotated log two"),
            ):
                rp = os.path.join(remote_dir, name)
                self.assertTrue(os.path.isfile(rp), f"missing uploaded {name}")
                with gzip.open(rp, "rt", encoding="utf-8") as gz:
                    self.assertIn(expected_sub, gz.read())

    def test_archive_logs_upload_failure_retains_ready_and_resumes(self):
        import gzip

        with tempfile.TemporaryDirectory() as td:
            log_dir = os.path.join(td, "logs")
            arch_dir = os.path.join(td, "archive")
            remote_dir = os.path.join(td, "remote")
            fail_flag = os.path.join(td, "fail_upload")
            os.makedirs(log_dir)
            os.makedirs(arch_dir)
            os.makedirs(remote_dir)
            open(fail_flag, "w").close()

            with open(os.path.join(log_dir, "ossfs2.log.1"), "w", encoding="utf-8") as fp:
                fp.write("must survive upload failure\n")

            stub = os.path.join(td, "flaky_upload.sh")
            with open(stub, "w", encoding="utf-8") as fp:
                fp.write(
                    "#!/usr/bin/env bash\n"
                    "set -euo pipefail\n"
                    f"if [[ -f \"{fail_flag}\" ]]; then exit 1; fi\n"
                    f"cp -- \"$1\" \"{remote_dir}/${{OSSFS_ARCHIVE_NAME}}\"\n"
                )
            os.chmod(stub, 0o755)

            # Run 1: upload fails -> MUST retain .gz.ready AND original rotated log!
            r1 = subprocess.run(
                [
                    self.archive_sh,
                    "--log-dir", log_dir,
                    "--archive-dir", arch_dir,
                    "--upload-cmd", f"{stub} {{file}}",
                    "--once",
                ],
                capture_output=True, text=True,
            )
            self.assertNotEqual(r1.returncode, 0)
            ready_p = os.path.join(arch_dir, "ossfs2.log.1.gz.ready")
            self.assertTrue(os.path.isfile(ready_p), "failed upload must retain .gz.ready")
            self.assertTrue(os.path.isfile(os.path.join(log_dir, "ossfs2.log.1")))

            # Also simulate crash mid-upload (.gz.uploading leftover)
            uploading_p = os.path.join(arch_dir, "ossfs2.log.2.gz.uploading")
            with gzip.open(uploading_p, "wt", encoding="utf-8") as gz:
                gz.write("interrupted upload recovered\n")

            # Run 2: backend recovers -> Stage 1 resumes BOTH archives cleanly!
            os.unlink(fail_flag)
            r2 = subprocess.run(
                [
                    self.archive_sh,
                    "--log-dir", log_dir,
                    "--archive-dir", arch_dir,
                    "--upload-cmd", f"{stub} {{file}}",
                    "--once",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r2.returncode, 0, r2.stderr + r2.stdout)
            self.assertFalse(os.path.exists(ready_p))
            self.assertFalse(os.path.exists(uploading_p))
            self.assertFalse(os.path.exists(os.path.join(log_dir, "ossfs2.log.1")))
            self.assertTrue(os.path.isfile(os.path.join(remote_dir, "ossfs2.log.1.gz")))
            self.assertTrue(os.path.isfile(os.path.join(remote_dir, "ossfs2.log.2.gz")))

    def test_archive_logs_rejects_symlinks_and_enforces_quota(self):
        with tempfile.TemporaryDirectory() as td:
            log_dir = os.path.join(td, "logs")
            arch_dir = os.path.join(td, "archive")
            remote_dir = os.path.join(td, "remote")
            outside = os.path.join(td, "secret_outside.txt")
            os.makedirs(log_dir)
            os.makedirs(arch_dir)
            os.makedirs(remote_dir)
            with open(outside, "w", encoding="utf-8") as fp:
                fp.write("do-not-archive-or-delete\n")

            # Symlinked --log-dir must be rejected immediately
            sym_dir = os.path.join(td, "sym_logs")
            os.symlink(log_dir, sym_dir)
            r_symdir = subprocess.run(
                [self.archive_sh, "--log-dir", sym_dir, "--archive-dir", arch_dir, "--once"],
                capture_output=True, text=True,
            )
            self.assertNotEqual(r_symdir.returncode, 0)

            # Symlinked file inside --log-dir must never be compressed/uploaded/deleted
            os.symlink(outside, os.path.join(log_dir, "ossfs2.log.9"))
            stub = os.path.join(td, "stub.sh")
            with open(stub, "w", encoding="utf-8") as fp:
                fp.write(f"#!/usr/bin/env bash\ncp -- \"$1\" \"{remote_dir}/${{OSSFS_ARCHIVE_NAME}}\"\n")
            os.chmod(stub, 0o755)

            r_symf = subprocess.run(
                [
                    self.archive_sh,
                    "--log-dir", log_dir,
                    "--archive-dir", arch_dir,
                    "--upload-cmd", stub,
                    "--once",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_symf.returncode, 0, r_symf.stderr)
            self.assertEqual(os.listdir(remote_dir), [])
            self.assertTrue(os.path.isfile(outside))
            self.assertTrue(os.path.islink(os.path.join(log_dir, "ossfs2.log.9")))

            # Stage 5 bounded local quota prune (--max-bytes) trims oldest local archive
            old_arc = os.path.join(arch_dir, "old.log.1.gz")
            new_arc = os.path.join(arch_dir, "new.log.2.gz")
            with open(old_arc, "wb") as fp:
                fp.write(b"A" * 512)
            with open(new_arc, "wb") as fp:
                fp.write(b"B" * 512)
            old_t = os.stat(old_arc).st_mtime - 600
            os.utime(old_arc, (old_t, old_t))
            r_prune = subprocess.run(
                [
                    self.archive_sh,
                    "--log-dir", log_dir,
                    "--archive-dir", arch_dir,
                    "--max-bytes", "600",
                    "--retention-hours", "0",
                    "--once",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_prune.returncode, 0, r_prune.stderr)
            self.assertFalse(os.path.exists(old_arc))
            self.assertTrue(os.path.exists(new_arc))

    def test_cmake_sha256_upgrade_and_symlink_overlap_guards(self):
        import shutil

        cmake_bin = shutil.which("cmake")
        if not cmake_bin:
            self.skipTest("cmake not available on PATH")

        # Verify URL_MD5 is completely upgraded to URL_HASH SHA256=... in both CMake files
        for rel in ("cmake/build-from-src.cmake", "CMakeLists.txt"):
            with open(os.path.join(REPO_ROOT, rel), encoding="utf-8") as fp:
                txt = fp.read()
            self.assertNotIn("URL_MD5", txt, f"{rel} still contains legacy URL_MD5")
            self.assertIn("URL_HASH SHA256=", txt, f"{rel} missing URL_HASH SHA256=")

        # Verify cmake/build-from-src.cmake guards via `cmake -P`
        bfs = os.path.join(REPO_ROOT, "cmake", "build-from-src.cmake")
        with tempfile.TemporaryDirectory() as td:
            cache_dir = os.path.join(td, "cache")
            build_dir = os.path.join(td, "build")
            outside = os.path.join(td, "outside.tar.gz")
            os.makedirs(cache_dir)
            os.makedirs(build_dir)
            open(outside, "wb").close()
            good_tar = os.path.join(cache_dir, "good.tar.gz")
            open(good_tar, "wb").close()
            sym_tar = os.path.join(cache_dir, "sym.tar.gz")
            os.symlink(outside, sym_tar)

            def run_guard(snippet: str):
                sc = os.path.join(td, "test_guard.cmake")
                with open(sc, "w", encoding="utf-8") as fp:
                    fp.write(
                        f'include("{bfs}")\n'
                        f'set(OSSFS_DEPS_CACHE_DIR "{cache_dir}")\n'
                        f'set(DEPS_SOURCE_DIR "{os.path.join(td, "deps_src")}")\n'
                        + snippet
                    )
                return subprocess.run([cmake_bin, "-P", sc], capture_output=True, text=True)

            # Valid local tarball & non-overlapping build dir -> pass
            ok = run_guard(f'ossfs_guard_local_source_path("gflags" "file://{good_tar}" "{build_dir}")\n')
            self.assertEqual(ok.returncode, 0, ok.stderr)

            # Symlinked tarball -> reject
            bad_sym = run_guard(f'ossfs_guard_local_source_path("gflags" "file://{sym_tar}" "{build_dir}")\n')
            self.assertNotEqual(bad_sym.returncode, 0)

            # Overlapping cache & build dir -> reject
            bad_ovl = run_guard(f'ossfs_guard_cached_dir("cache" "{cache_dir}" "" "{os.path.join(cache_dir, "subbuild")}")\n')
            self.assertNotEqual(bad_ovl.returncode, 0)

            # Parent traversal '..' -> reject
            bad_trav = run_guard(f'ossfs_guard_local_source_path("gflags" "file://{cache_dir}/../outside.tar.gz" "{build_dir}")\n')
            self.assertNotEqual(bad_trav.returncode, 0)

            # Intermediate symlink escaping OSSFS_DEPS_CACHE_DIR -> reject
            esc_dir = os.path.join(td, "outside_dir")
            os.makedirs(esc_dir)
            open(os.path.join(esc_dir, "escaped.tar.gz"), "wb").close()
            os.symlink(esc_dir, os.path.join(cache_dir, "sub_link"))
            bad_esc = run_guard(f'ossfs_guard_local_source_path("gflags" "file://{cache_dir}/sub_link/escaped.tar.gz" "{build_dir}")\n')
            self.assertNotEqual(bad_esc.returncode, 0)

        # Verify P48-1 static c-ares + curl OpenSSL dependency & GNU ld link order
        with open(os.path.join(REPO_ROOT, "cmake", "cares.cmake"), encoding="utf-8") as fp:
            cares_txt = fp.read()
        self.assertIn("list(APPEND _CURL_STATIC_DEPS openssl)", cares_txt)
        self.assertIn("OPENSSL_ROOT_DIR", cares_txt)
        self.assertIn("PKG_CONFIG_PATH=", cares_txt)
        self.assertIn("BUILD_BYPRODUCTS", cares_txt)

        with open(os.path.join(REPO_ROOT, "CMakeLists.txt"), encoding="utf-8") as fp:
            cm_txt = fp.read()
        for target_anchor in (
            "target_link_libraries(ossfs2 ",
            "target_link_libraries(ossfs2-test ",
            "target_link_libraries(curl_dns_probe ",
        ):
            idx = cm_txt.find(target_anchor)
            self.assertGreater(idx, 0, f"missing {target_anchor}")
            stmt = cm_txt[idx : cm_txt.find(")", idx) + 1]
            curl_pos = stmt.find("${CURL_LIBRARIES}")
            ssl_pos = stmt.find("${OPENSSL_LIBRARIES}")
            if ssl_pos < 0:
                ssl_pos = stmt.find("${_CURL_DNS_PROBE_SSL_LIBS}")
            self.assertGreater(curl_pos, 0, f"missing CURL_LIBRARIES in {target_anchor}")
            self.assertGreater(ssl_pos, curl_pos, f"OpenSSL must follow libcurl in {target_anchor}")


if __name__ == "__main__":
    unittest.main()
