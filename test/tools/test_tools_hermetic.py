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


if __name__ == "__main__":
    unittest.main()
