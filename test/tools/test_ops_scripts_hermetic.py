#!/usr/bin/env python3
"""P55 (P2-36) + P56 (P0-B03/B04): Hermetic ops scripts, packaging hooks,
blue/green rollover, rollback orchestration, bundle security, and flock tests.
"""

import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))


def run_script(argv, env_extra=None):
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    return subprocess.run(argv, capture_output=True, text=True, env=env, check=False)


class OpsScriptsHermeticTests(unittest.TestCase):
    def test_pre_uninstall_blocks_active_mount_and_allows_clean_or_override(self):
        script = os.path.join(REPO_ROOT, "deploy", "packaging", "pre_uninstall.sh")
        with tempfile.TemporaryDirectory() as td:
            mi = os.path.join(td, "mountinfo")
            with open(mi, "w", encoding="utf-8") as fp:
                fp.write("42 20 0:99 / /mnt/data rw - fuse.ossfs2 ossfs2 rw\n")
            r_block = run_script(["bash", script, "0"], {"OSSFS2_MOUNTINFO_PATH": mi})
            self.assertNotEqual(r_block.returncode, 0)
            self.assertIn("refusing to uninstall", r_block.stderr)

            # Upgrade ($1=1 in RPM) must succeed even with active mounts.
            r_upg = run_script(["bash", script, "1"], {"OSSFS2_MOUNTINFO_PATH": mi})
            self.assertEqual(r_upg.returncode, 0)

            # Explicit override allows erase.
            r_ovr = run_script(
                ["bash", script, "0"],
                {"OSSFS2_MOUNTINFO_PATH": mi, "OSSFS2_ALLOW_UNINSTALL_WITH_ACTIVE_MOUNTS": "1"},
            )
            self.assertEqual(r_ovr.returncode, 0)

    def test_fusedaemon_run_clamps_nr_open_and_sets_malloc_conf(self):
        wrapper = os.path.join(REPO_ROOT, "deploy", "bin", "fusedaemon_run")
        with tempfile.TemporaryDirectory() as td:
            nr = os.path.join(td, "nr_open")
            rlog = os.path.join(td, "restart.jsonl")
            with open(nr, "w", encoding="utf-8") as fp:
                fp.write("65536\n")
            res = run_script(
                ["bash", wrapper, "mount", "/mnt/test"],
                {
                    "OSSFS2_DRY_RUN": "1",
                    "OSSFS2_NR_OPEN_FILE": nr,
                    "OSSFS2_LIMIT_NOFILE": "1048576",
                    "OSSFS2_RESTART_LOG": rlog,
                },
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            self.assertIn("nofile=65536", res.stdout)
            self.assertIn("background_thread:true", res.stdout)
            with open(rlog, "r", encoding="utf-8") as fp:
                ev = json.loads(fp.readline())
            self.assertEqual(ev["event"], "daemon_start")
            self.assertEqual(ev["nofile"], 65536)

    def test_inject_ctl_fault_script_errno_sockdir_displace_and_recover_all(self):
        inj = os.path.join(REPO_ROOT, "tools", "inject_ctl_fault.sh")
        with tempfile.TemporaryDirectory() as td:
            sdir = os.path.join(td, "state")
            sockdir = os.path.join(td, "socks")
            os.makedirs(sockdir)
            tgt = os.path.join(td, "dummy.sh")
            with open(tgt, "w", encoding="utf-8") as fp:
                fp.write("#!/usr/bin/env bash\necho ORIGINAL\n")
            os.chmod(tgt, 0o755)

            r1 = run_script(["bash", inj, "--state-dir", sdir, "script-errno", tgt, "42"])
            self.assertEqual(r1.returncode, 0, msg=r1.stderr)
            r_run = run_script(["bash", tgt])
            self.assertEqual(r_run.returncode, 42)

            r2 = run_script(["bash", inj, "--state-dir", sdir, "sockdir-displace", sockdir])
            self.assertEqual(r2.returncode, 0, msg=r2.stderr)
            self.assertFalse(os.path.exists(sockdir))

            r3 = run_script(["bash", inj, "--state-dir", sdir, "recover-all"])
            self.assertEqual(r3.returncode, 0, msg=r3.stderr)
            self.assertTrue(os.path.isdir(sockdir))
            r_orig = run_script(["bash", tgt])
            self.assertEqual(r_orig.returncode, 0)
            self.assertIn("ORIGINAL", r_orig.stdout)

    def test_ttp_runtime_bundle_pack_verify_unpack_and_symlink_rejection(self):
        bundler = os.path.join(REPO_ROOT, "scripts", "ttp_runtime_bundle.py")
        with tempfile.TemporaryDirectory() as td:
            bin_src = os.path.join(td, "fakebin")
            with open(bin_src, "wb") as fp:
                fp.write(b"#!/bin/sh\necho hi\n")
            os.chmod(bin_src, 0o755)
            bundle = os.path.join(td, "bundle.tar.gz")
            dest = os.path.join(td, "unpacked")

            r_pack = run_script([sys.executable, bundler, "pack", "--binary", bin_src, "--output", bundle])
            self.assertEqual(r_pack.returncode, 0, msg=r_pack.stderr)
            r_ver = run_script([sys.executable, bundler, "verify", "--bundle", bundle])
            self.assertEqual(r_ver.returncode, 0, msg=r_ver.stderr)
            r_unp = run_script([sys.executable, bundler, "unpack", "--bundle", bundle, "--dest", dest])
            self.assertEqual(r_unp.returncode, 0, msg=r_unp.stderr)
            self.assertTrue(os.path.isfile(os.path.join(dest, "bin", "fakebin")))

            # Poisoned archive containing a symlink MUST be rejected!
            evil = os.path.join(td, "evil.tar.gz")
            with tarfile.open(evil, "w:gz") as tf:
                ti = tarfile.TarInfo(name="bin/escape")
                ti.type = tarfile.SYMTYPE
                ti.linkname = "/etc/passwd"
                tf.addfile(ti)
                mb = b'{"format_version":1,"files":{}}'
                mi = tarfile.TarInfo(name="manifest.json")
                mi.size = len(mb)
                tf.addfile(mi, io.BytesIO(mb))
            r_evil = run_script([sys.executable, bundler, "verify", "--bundle", evil])
            self.assertNotEqual(r_evil.returncode, 0)

    def test_blue_green_reload_prepare_pool_control_and_rollback_dry_run(self):
        with tempfile.TemporaryDirectory() as td:
            # 1. Boot prepare archival across boot_id change
            prep = os.path.join(REPO_ROOT, "tools", "ossfs2_prepare.sh")
            rt = os.path.join(td, "run")
            arch = os.path.join(td, "arch")
            bf = os.path.join(td, "boot_id")
            os.makedirs(rt)
            with open(os.path.join(rt, ".boot_id"), "w", encoding="utf-8") as fp:
                fp.write("boot-old-111\n")
            with open(os.path.join(rt, "mnt1.json"), "w", encoding="utf-8") as fp:
                fp.write('{"mount_id":"mnt1"}\n')
            with open(bf, "w", encoding="utf-8") as fp:
                fp.write("boot-new-222\n")
            r_prep = run_script(
                ["bash", prep],
                {"OSSFS2_RUNTIME_DIR": rt, "OSSFS2_ARCHIVE_DIR": arch, "OSSFS2_BOOT_ID_FILE": bf},
            )
            self.assertEqual(r_prep.returncode, 0, msg=r_prep.stderr)
            self.assertTrue(os.path.isfile(os.path.join(arch, "boot_boot-old-111", "mnt1.json")))

            # 2. Blue/green reload dry-run success AND simulated failure -> .retired
            rel = os.path.join(REPO_ROOT, "tools", "reload_ossfs2_daemon.sh")
            udir = os.path.join(td, "systemd")
            r_ok = run_script(["bash", rel, "ossfs2-test"], {"OSSFS2_DRY_RUN": "1", "OSSFS2_SYSTEMD_DIR": udir})
            self.assertEqual(r_ok.returncode, 0, msg=r_ok.stderr)
            self.assertTrue(os.path.islink(os.path.join(udir, "ossfs2-test-active.service")))

            r_fail = run_script(
                ["bash", rel, "ossfs2-fail"],
                {"OSSFS2_DRY_RUN": "1", "OSSFS2_SIMULATE_CANDIDATE_FAIL": "1", "OSSFS2_SYSTEMD_DIR": udir},
            )
            self.assertNotEqual(r_fail.returncode, 0)
            self.assertIn(".retired", r_fail.stdout)

            # 3. pool_control.py plan-resize & legacy-takeover
            pc = os.path.join(REPO_ROOT, "tools", "pool_control.py")
            r_plan = run_script([sys.executable, pc, "plan-resize", "--active-mounts", "17", "--soft-limit", "8", "--current-running", "1"])
            self.assertEqual(r_plan.returncode, 0, msg=r_plan.stderr)
            plan = json.loads(r_plan.stdout)
            self.assertEqual(plan["desired_running"], 3)
            self.assertEqual(plan["scale_up"], 2)

            # 4. ossfs2_rollback.sh dry-run
            rb = os.path.join(REPO_ROOT, "tools", "ossfs2_rollback.sh")
            r_rb = run_script(
                ["bash", rb, "--target-ver", "1", "--socket", "/tmp/s1.sock", "--socket", "/tmp/s2.sock"],
                {"OSSFS2_DRY_RUN": "1"},
            )
            self.assertEqual(r_rb.returncode, 0, msg=r_rb.stderr)
            self.assertIn("ROLLBACK_OK slots=2", r_rb.stdout)

    def test_one_access_point_and_vke_umount_idempotent(self):
        oap = os.path.join(REPO_ROOT, "tools", "one_access_point_tool.py")
        with tempfile.TemporaryDirectory() as td:
            r = run_script([sys.executable, oap, "--what", "s3://bucket", "--where", "/mnt/ai data", "--output-dir", td])
            self.assertEqual(r.returncode, 0, msg=r.stderr)
            out_path = r.stdout.strip()
            self.assertTrue(os.path.isfile(out_path))
            with open(out_path, "r", encoding="utf-8") as fp:
                unit = fp.read()
            self.assertIn("Type=ossfs2", unit)
            self.assertIn("Where=/mnt/ai data", unit)

            # vke_umount.sh is idempotent when mountpoint is absent from mountinfo
            mi = os.path.join(td, "mountinfo")
            with open(mi, "w", encoding="utf-8") as fp:
                fp.write("20 1 8:1 / / rw - ext4 /dev/sda1 rw\n")
            vke = os.path.join(REPO_ROOT, "tools", "vke_umount.sh")
            rv = run_script(["bash", vke, "/mnt/already-gone"], {"OSSFS2_MOUNTINFO_PATH": mi, "OSSFS2_VKE_LOCK_DIR": td})
            self.assertEqual(rv.returncode, 0, msg=rv.stderr)

    def test_p62_non_dry_run_controller_rollback_bundle_dup_and_prctl_exit_codes(self):
        """P62 (N-P1-33 / N-P1-37): Real non-dry-run E2E checks (no OSSFS2_DRY_RUN!)."""
        import socket
        import threading
        import time

        # 1. ttp_runtime_bundle.py MUST reject duplicate tar member spoofing!
        bundler = os.path.join(REPO_ROOT, "scripts", "ttp_runtime_bundle.py")
        with tempfile.TemporaryDirectory() as td:
            dup_tar = os.path.join(td, "dup.tar.gz")
            with tarfile.open(dup_tar, "w:gz") as tf:
                payload1 = b"good-data"
                t1 = tarfile.TarInfo(name="bin/app")
                t1.size = len(payload1)
                tf.addfile(t1, io.BytesIO(payload1))
                payload2 = b"evil-overwrite"
                t2 = tarfile.TarInfo(name="bin/app")
                t2.size = len(payload2)
                tf.addfile(t2, io.BytesIO(payload2))
                import hashlib
                h2 = hashlib.sha256(payload2).hexdigest()
                mb = json.dumps({"format_version": 1, "files": {"bin/app": h2}}).encode()
                mi = tarfile.TarInfo(name="manifest.json")
                mi.size = len(mb)
                tf.addfile(mi, io.BytesIO(mb))
            r_dup = run_script([sys.executable, bundler, "verify", "--bundle", dup_tar])
            self.assertNotEqual(r_dup.returncode, 0, msg="duplicate tar member must be rejected")

            # 2. run_gtest_evidence.py MUST reject 0-test runs (never vacuous pass)!
            ev_script = os.path.join(REPO_ROOT, "tools", "run_gtest_evidence.py")
            fake_gtest = os.path.join(td, "fake_gtest.sh")
            with open(fake_gtest, "w", encoding="utf-8") as fp:
                fp.write("#!/bin/sh\necho '[==========] 0 tests from 0 test suites ran.'\nexit 0\n")
            os.chmod(fake_gtest, 0o755)
            r_zero = run_script([sys.executable, ev_script, fake_gtest, "--filter", "NoSuchSuite.*"])
            self.assertEqual(r_zero.returncode, 1, msg=f"0-test run must exit 1: {r_zero.stdout} {r_zero.stderr}")
            ev_res = json.loads(r_zero.stdout)
            self.assertFalse(ev_res["ok"])
            self.assertEqual(ev_res["executed_count"], 0)

            # 3. Live non-dry-run check_uds_ready.sh --http against a real HTTP-over-UDS server!
            http_sock = os.path.join(td, "ctrl_http.sock")
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(http_sock)
            srv.listen(4)
            stop_flag = [False]
            def serve_http():
                srv.settimeout(0.5)
                while not stop_flag[0]:
                    try:
                        conn, _ = srv.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    with conn:
                        _ = conn.recv(1024)
                        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"ok\":true}")
            th = threading.Thread(target=serve_http, daemon=True)
            th.start()
            try:
                chk = os.path.join(REPO_ROOT, "tools", "check_uds_ready.sh")
                r_chk = run_script(["bash", chk, "--http", http_sock, "3"])
                self.assertEqual(r_chk.returncode, 0, msg=f"http UDS check failed: {r_chk.stderr}")
            finally:
                stop_flag[0] = True
                srv.close()
                th.join(timeout=2)

            # 4. Live non-dry-run ossfs2_rollback.sh --seal-only against a real UDS socket
            #    when built ossfs2 binary is available in OSSFS2_BUILD_DIR or PATH!
            build_dir = os.environ.get("OSSFS2_BUILD_DIR", "")
            ossfs2_bin = os.path.join(build_dir, "ossfs2") if build_dir else ""
            if not (ossfs2_bin and os.path.isfile(ossfs2_bin)):
                ossfs2_bin = shutil.which("ossfs2") or ""
            if ossfs2_bin:
                up_sock = os.path.join(td, "upgrade.sock")
                usrv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                usrv.bind(up_sock)
                usrv.listen(4)
                ustop = [False]
                def serve_upgrade():
                    usrv.settimeout(0.5)
                    while not ustop[0]:
                        try:
                            conn, _ = usrv.accept()
                        except socket.timeout:
                            continue
                        except OSError:
                            break
                        with conn:
                            raw = conn.recv(512).decode("utf-8", errors="replace").strip()
                            if raw.startswith("PREPARE_ROLLBACK"):
                                conn.sendall(b"OK prepared=1\n")
                            elif raw.startswith("SEAL_ROLLBACK"):
                                conn.sendall(b"OK SEALED\n")
                            elif raw.startswith("THAW"):
                                conn.sendall(b"OK thawed=1\n")
                            else:
                                conn.sendall(b"OK version=2.0.11 schema=2 caps=0x1f\n")
                uth = threading.Thread(target=serve_upgrade, daemon=True)
                uth.start()
                try:
                    rb = os.path.join(REPO_ROOT, "tools", "ossfs2_rollback.sh")
                    r_rb = run_script(
                        ["bash", rb, "--target-ver", "1", "--socket", up_sock],
                        {"OSSFS2_BIN": ossfs2_bin, "OSSFS2_DRY_RUN": "0"},
                    )
                    self.assertEqual(r_rb.returncode, 0, msg=f"live rollback failed: {r_rb.stdout} {r_rb.stderr}")
                    self.assertIn("ROLLBACK_OK slots=1", r_rb.stdout)
                finally:
                    ustop[0] = True
                    usrv.close()
                    uth.join(timeout=2)

            # 5. Live ossfs2-prctl-exec 127 (ENOENT) & 126 (EACCES) exit codes!
            prctl_bin = os.path.join(build_dir, "ossfs2-prctl-exec") if build_dir else ""
            if not (prctl_bin and os.path.isfile(prctl_bin)):
                prctl_bin = shutil.which("ossfs2-prctl-exec") or ""
            if prctl_bin and os.path.isfile(prctl_bin):
                r127 = run_script([prctl_bin, "--", "/nonexistent_ossfs2_cmd_xyz"])
                self.assertEqual(r127.returncode, 127)
                nonexec = os.path.join(td, "not_exec.txt")
                with open(nonexec, "w", encoding="utf-8") as fp:
                    fp.write("hello\n")
                os.chmod(nonexec, 0o644)
                r126 = run_script([prctl_bin, "--", nonexec])
                self.assertEqual(r126.returncode, 126)

    def test_p70_ops_tools_and_scripts_regressions(self):
        import importlib.util

        def load_mod(rel_path: str, mod_name: str):
            spec = importlib.util.spec_from_file_location(
                mod_name, os.path.join(REPO_ROOT, rel_path)
            )
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod

        # 1. accesslog_analyze.py: seq_read recommendations + ENOENT excluded
        ala = load_mod("tools/accesslog_analyze.py", "ala_p70")
        recs = [
            {"op": "read", "ino": 1, "offset": i * 131072, "size": 131072, "latency_us": 50, "err": 0}
            for i in range(6)
        ] + [
            {"op": "lookup", "ino": 1, "size": 0, "latency_us": 10, "err": -2}
            for _ in range(4)
        ]
        rep = ala.analyze(recs, top_n=3)
        self.assertEqual(rep["workload"]["class"], "seq_read")
        self.assertEqual(rep["ops"]["lookup"]["errors"], 0)
        rec_out = ala.build_io_model_recommendations(rep)
        self.assertTrue(len(rec_out["recommendations"]) >= 1)

        # 2. run_gtest_evidence.py: NO_PROXY & GTEST_* scrub
        rge = load_mod("tools/run_gtest_evidence.py", "rge_p70")
        cleaned = rge.build_clean_env({
            "PATH": "/usr/bin",
            "NO_PROXY": "localhost",
            "GTEST_FILTER": "Foo*",
            "GTEST_CUSTOM_VAR": "1",
        })
        self.assertNotIn("NO_PROXY", cleaned)
        self.assertNotIn("GTEST_FILTER", cleaned)
        self.assertNotIn("GTEST_CUSTOM_VAR", cleaned)

        # 3. observe_large_io.py: redact hex addresses & cap thread stacks
        oli = load_mod("tools/observe_large_io.py", "oli_p70")
        bt = "Thread 1\n#0 0x7fff1234 at /home/secret/app.cpp:10\nThread 2\n#0 fn\nThread 3\n#0 hidden"
        red = oli.redact_backtrace(bt, max_threads=2)
        self.assertNotIn("0x7fff1234", red)
        self.assertNotIn("/home/secret/", red)
        self.assertNotIn("Thread 3", red)

        # 4. ttp_runtime_bundle.py: filters libstdc++ & libgcc_s
        trb = load_mod("scripts/ttp_runtime_bundle.py", "trb_p70")
        parsed = trb.parse_ldd_output(
            "  libstdc++.so.6 => /lib/x86_64-linux-gnu/libstdc++.so.6 (0x1)\n"
            "  libgcc_s.so.1 => /lib/x86_64-linux-gnu/libgcc_s.so.1 (0x2)\n",
            exclude_libc=True,
        )
        self.assertEqual(parsed, [])

        # 5. precheck_faas_pool_upgrade.py & fusemonitor_run dry-run
        with tempfile.TemporaryDirectory(prefix="ossfs2_p70_ops_") as td:
            cap = os.path.join(td, "ossfs2.capability")
            with open(cap, "w", encoding="utf-8") as fp:
                fp.write("format_version=1\ncap_mask=0xff\n")
            mi = os.path.join(td, "mountinfo")
            with open(mi, "w", encoding="utf-8") as fp:
                fp.write("21 1 0:42 / /mnt/a rw - fuse.ossfs2 ossfs2 rw\n")
            pfu = load_mod("tools/precheck_faas_pool_upgrade.py", "pfu_p70")
            res = pfu.run_precheck("/bin/sh", cap, td, mi, min_free_mb=1)
            self.assertTrue(res["ok"])
            self.assertEqual(res["active_mounts"], 1)

            r_mon = run_script(
                ["bash", os.path.join(REPO_ROOT, "deploy/bin/fusemonitor_run"), "--port=9091"],
                env_extra={"OSSFS2_DRY_RUN": "1"},
            )
            self.assertEqual(r_mon.returncode, 0)
            self.assertIn("DRY_RUN monitor", r_mon.stdout)

    def test_p71_p78_ops_scripts_systemd_packaging_and_tools_remediations(self):
        """Waves P71-P78: Verify G71-P0-27/30/33/35/36/37, G71-P1-31/32/33/36/37/38, G71-P2-16/17."""
        import fcntl
        import hashlib
        import importlib.util
        import socket
        import struct

        def load_mod(rel_path: str, mod_name: str):
            spec = importlib.util.spec_from_file_location(
                mod_name, os.path.join(REPO_ROOT, rel_path)
            )
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod

        with tempfile.TemporaryDirectory(prefix="ossfs2_p71_ops_") as td:
            # 1. G71-P0-27: Canonical slot socket path `<socket_dir>/ossfs2-slot-<slot_id>.sock`
            start_sh = os.path.join(REPO_ROOT, "tools", "start_ossfs2_daemon.sh")
            for raw_slot in ("0", "slot-0", "ossfs2-slot-0"):
                r_st = run_script(
                    ["bash", start_sh, raw_slot],
                    {"OSSFS2_DRY_RUN": "1", "OSSFS2_SOCK_DIR": td},
                )
                self.assertEqual(r_st.returncode, 0, msg=r_st.stderr)
                self.assertIn(f"sock={td}/ossfs2-slot-0.sock", r_st.stdout)

            # 2. G71-P0-30: ossfs2_rollback.sh capability auto-discovery & EX_TEMPFAIL=75 retry
            cap_p = os.path.join(td, "ossfs2.capability")
            r_stamp = run_script(
                ["bash", os.path.join(REPO_ROOT, "cmake", "stamp_capability.sh"), cap_p, "2.0.11", "auto"]
            )
            self.assertEqual(r_stamp.returncode, 0, msg=r_stamp.stderr)
            with open(cap_p, "r", encoding="utf-8") as fp:
                cap_txt = fp.read()
            self.assertIn("schema_version=2", cap_txt)
            self.assertIn("capability_mask=0x0000001f", cap_txt)

            # Fail closed on unreadable/missing header in stamp_capability.sh
            r_bad_stamp = run_script(
                ["bash", os.path.join(REPO_ROOT, "cmake", "stamp_capability.sh"),
                 os.path.join(td, "bad.cap"), "2.0.11", "auto", os.path.join(td, "nonexistent.h")]
            )
            self.assertNotEqual(r_bad_stamp.returncode, 0)

            # Stub ossfs2 binary returning EX_TEMPFAIL=75 on first attempt then 0
            count_file = os.path.join(td, "rb_attempts")
            fake_ossfs = os.path.join(td, "fake_ossfs2.sh")
            with open(fake_ossfs, "w", encoding="utf-8") as fp:
                fp.write(
                    "#!/usr/bin/env bash\n"
                    f"c=$(cat '{count_file}' 2>/dev/null || echo 0)\n"
                    "c=$((c + 1))\n"
                    f"echo \"$c\" > '{count_file}'\n"
                    "if [ \"$c\" -eq 1 ]; then exit 75; fi\n"
                    "echo \"OK args=$*\"\n"
                    "exit 0\n"
                )
            os.chmod(fake_ossfs, 0o755)
            r_rb = run_script(
                ["bash", os.path.join(REPO_ROOT, "tools", "ossfs2_rollback.sh"),
                 "--capability-file", cap_p, "--socket", os.path.join(td, "s0.sock")],
                {"OSSFS2_BIN": fake_ossfs, "OSSFS2_DRY_RUN": "0", "OSSFS2_RETRY_SLEEP_SEC": "0.01"},
            )
            self.assertEqual(r_rb.returncode, 0, msg=r_rb.stdout + r_rb.stderr)
            self.assertIn("ROLLBACK_OK slots=1 target_ver=2 caps=0x1f", r_rb.stdout)

            # 3. G71-P0-33: mount.ossfs2 standard mount(8) flags (-n, -v, missing -o, -r)
            mnt_sh = os.path.join(REPO_ROOT, "tools", "mount.ossfs2")
            r_m1 = run_script(["bash", mnt_sh, "mybucket", "/mnt/b", "-n", "-v"], {"OSSFS2_DRY_RUN": "1"})
            self.assertEqual(r_m1.returncode, 0, msg=r_m1.stderr)
            self.assertIn("spec=mybucket dir=/mnt/b opts= verbose=1", r_m1.stdout)
            r_m2 = run_script(["bash", mnt_sh, "mybucket", "/mnt/b", "-nv", "-r", "-o", "allow_other"], {"OSSFS2_DRY_RUN": "1"})
            self.assertEqual(r_m2.returncode, 0, msg=r_m2.stderr)
            self.assertIn("opts=ro,allow_other", r_m2.stdout)

            # 4. G71-P0-35: umount.ossfs2 NEVER strips -i (stub umount verifies -i is passed)
            umnt_log = os.path.join(td, "umount_args.txt")
            fake_umnt = os.path.join(td, "fake_umount.sh")
            with open(fake_umnt, "w", encoding="utf-8") as fp:
                fp.write(f"#!/usr/bin/env bash\nprintf '%s\\n' \"$*\" > '{umnt_log}'\nexit 0\n")
            os.chmod(fake_umnt, 0o755)
            r_um = run_script(
                ["bash", os.path.join(REPO_ROOT, "tools", "umount.ossfs2"), "-i", "-l", "/mnt/test"],
                {"OSSFS2_UMOUNT_BIN": fake_umnt, "OSSFS2_FORCE_UMOUNT_PY": os.path.join(td, "none.py")},
            )
            self.assertEqual(r_um.returncode, 0, msg=r_um.stderr)
            with open(umnt_log, "r", encoding="utf-8") as fp:
                self.assertEqual(fp.read().strip(), "-i -l /mnt/test")

            # 5. G71-P0-36: reload_ossfs2_daemon.sh preserves ExecStart & detects Type=simple exit 75
            udir = os.path.join(td, "sysd")
            os.makedirs(udir)
            orig_u = os.path.join(udir, "ossfs2-mon.service")
            with open(orig_u, "w", encoding="utf-8") as fp:
                fp.write(
                    "[Unit]\nDescription=Orig\n[Service]\n"
                    f"ExecStart=/usr/local/lib/ossfs2/fusemonitor_run --pool-size 12 --lock {td}/mon.lock --metrics-socket {td}/mon.sock\n"
                )
            fake_sctl = os.path.join(td, "fake_systemctl.sh")
            with open(fake_sctl, "w", encoding="utf-8") as fp:
                fp.write(
                    "#!/usr/bin/env bash\n"
                    "case \"$1\" in\n"
                    "  show) echo 'ActiveState=failed'; echo 'ExecMainStatus=75'; exit 0 ;;\n"
                    "  *) exit 0 ;;\n"
                    "esac\n"
                )
            os.chmod(fake_sctl, 0o755)
            r_rel75 = run_script(
                ["bash", os.path.join(REPO_ROOT, "tools", "reload_ossfs2_daemon.sh"), "ossfs2-mon"],
                {
                    "OSSFS2_SYSTEMD_DIR": udir,
                    "OSSFS2_SYSTEMCTL_BIN": fake_sctl,
                    "OSSFS2_CHECK_UDS_READY": "/bin/true",
                },
            )
            self.assertNotEqual(r_rel75.returncode, 0)
            self.assertIn("ROLLOVER_FAILED", r_rel75.stdout)
            retired = [f for f in os.listdir(udir) if f.endswith(".retired")]
            self.assertEqual(len(retired), 1)
            with open(os.path.join(udir, retired[0]), "r", encoding="utf-8") as fp:
                self.assertIn("--pool-size 12", fp.read())

            # 6. G71-P0-37: fusedaemon_run MALLOC_CONF last-wins precedence + packaging upgrade hooks
            r_mc = run_script(
                ["bash", os.path.join(REPO_ROOT, "deploy", "bin", "fusedaemon_run"), "mount", "/mnt/x"],
                {"OSSFS2_DRY_RUN": "1", "MALLOC_CONF": "dirty_decay_ms:1000"},
            )
            self.assertEqual(r_mc.returncode, 0, msg=r_mc.stderr)
            self.assertIn("MALLOC_CONF=background_thread:true,dirty_decay_ms:5000,muzzy_decay_ms:5000,dirty_decay_ms:1000", r_mc.stdout)

            pkg_prefix = os.path.join(td, "usr_local")
            pkg_run = os.path.join(td, "pkg_run")
            pkg_bak = os.path.join(td, "pkg_bak")
            os.makedirs(os.path.join(pkg_prefix, "bin"))
            os.makedirs(os.path.join(pkg_prefix, "share", "ossfs2"))
            os.makedirs(pkg_run)
            for bname in ("ossfs2", "ossfs2-prctl-exec"):
                bp = os.path.join(pkg_prefix, "bin", bname)
                with open(bp, "w", encoding="utf-8") as fp:
                    fp.write("#!/bin/sh\nexit 0\n")
                os.chmod(bp, 0o755)
            shutil.copyfile(cap_p, os.path.join(pkg_prefix, "share", "ossfs2", "ossfs2.capability"))
            r_pre = run_script(
                ["bash", os.path.join(REPO_ROOT, "deploy", "packaging", "pre_install.sh"), "2"],
                {
                    "OSSFS2_PREFIX": pkg_prefix,
                    "OSSFS2_RUN_DIR": pkg_run,
                    "OSSFS2_BACKUP_DIR": pkg_bak,
                    "OSSFS2_UPGRADE_MIN_FREE_MB": "1",
                },
            )
            self.assertEqual(r_pre.returncode, 0, msg=r_pre.stderr)
            self.assertTrue(os.path.isfile(os.path.join(pkg_bak, "ossfs2.prev.bak")))
            self.assertTrue(os.path.isfile(os.path.join(pkg_bak, "ossfs2-prctl-exec.prev.bak")))
            self.assertTrue(os.path.isfile(os.path.join(pkg_bak, "ossfs2.capability.prev.bak")))
            r_post = run_script(
                ["bash", os.path.join(REPO_ROOT, "deploy", "packaging", "post_install.sh"), "configure", "2.0.10"],
                {"OSSFS2_PREFIX": pkg_prefix, "OSSFS2_RUN_DIR": pkg_run},
            )
            self.assertEqual(r_post.returncode, 0, msg=r_post.stderr)

            # 7. G71-P1-31: vduse_doctor.py --mounts-dir protection + /dev/hpvs_vduse* dirs
            vd = load_mod("tools/vduse_doctor.py", "vd_p77")
            fake_dev = os.path.join(td, "dev")
            os.makedirs(os.path.join(fake_dev, "vduse"))
            os.makedirs(os.path.join(fake_dev, "hpvs_vduse_202501"))
            open(os.path.join(fake_dev, "vduse", "control"), "wb").close()
            open(os.path.join(fake_dev, "vduse", "rec_dev"), "wb").close()
            open(os.path.join(fake_dev, "hpvs_vduse_202501", "control"), "wb").close()
            open(os.path.join(fake_dev, "hpvs_vduse_202501", "orphan_hpvs"), "wb").close()
            mdir = os.path.join(td, "mounts")
            os.makedirs(mdir)
            with open(os.path.join(mdir, "m1.json"), "w", encoding="utf-8") as fp:
                json.dump({"mount_id": "m1", "vduse_dev": "rec_dev"}, fp)
            diag = vd.diagnose(mounts_dir=mdir, dev_root=fake_dev)
            self.assertIn("rec_dev", diag["vduse_devices"])
            self.assertIn("orphan_hpvs", diag["vduse_devices"])
            self.assertNotIn("hpvs_vduse_202501", diag["vduse_devices"])
            self.assertNotIn("rec_dev", diag["orphaned_devices"])
            self.assertIn("orphan_hpvs", diag["orphaned_devices"])
            # Cleanup must refuse rec_dev even with --yes because mount record protects it
            self.assertEqual(vd.cleanup_device("rec_dev", yes=True, force=False, mounts_dir=mdir, dev_root=fake_dev), 3)

            # 8. G71-P1-32: force_umount.py pass_fds lock inheritance & native FUSE guard
            fu = load_mod("tools/force_umount.py", "fu_p77")
            lpath = os.path.join(td, "ctl.lock")
            lfd = fu.acquire_ctl_lock(lpath)
            try:
                chk_rc = fu.run_cmd(
                    [sys.executable, "-c", f"import os, sys; os.fstat({lfd}); sys.exit(0)"],
                    timeout=5.0,
                    pass_lock_fd=lfd,
                )
                self.assertEqual(chk_rc, 0)
            finally:
                os.close(lfd)
            self.assertTrue(fu.unit_hosts_native_fuse_mounts("ossfs2@a.service", [{"fstype": "fuse.ossfs2"}]))
            self.assertFalse(fu.unit_hosts_native_fuse_mounts("ossfs2@a.service", [{"fstype": "virtiofs"}]))

            # 9. G71-P1-33: one_access_point_tool control char + comma rejection & ossfs2_prepare live sock
            oap = load_mod("tools/one_access_point_tool.py", "oap_p77")
            with self.assertRaises(ValueError):
                oap.render_mount_unit("s3://b\nExecStart=/bin/evil", "/mnt/a", ["allow_other"])
            with self.assertRaises(ValueError):
                oap.render_mount_unit("s3://b", "/mnt/a", ["allow_other,suid"])
            with self.assertRaises(ValueError):
                oap.render_mount_unit("s3://b", "/mnt/a", ["allow_other"], description="ok\x7fbad")

            # ossfs2_prepare.sh preserves live listening UDS socket & archives mounts/*.json
            prep_rt = os.path.join(td, "prep_rt")
            prep_arch = os.path.join(td, "prep_arch")
            prep_bf = os.path.join(td, "prep_bid")
            os.makedirs(os.path.join(prep_rt, "mounts"))
            with open(os.path.join(prep_rt, "boot_epoch.json"), "w", encoding="utf-8") as fp:
                json.dump({"boot_id": "boot-old"}, fp)
            with open(os.path.join(prep_rt, "mounts", "m2.json"), "w", encoding="utf-8") as fp:
                json.dump({"mount_id": "m2", "boot_id": "boot-old"}, fp)
            with open(prep_bf, "w", encoding="utf-8") as fp:
                fp.write("boot-new\n")
            live_sock = os.path.join(prep_rt, "live.sock")
            lsrv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            lsrv.bind(live_sock)
            lsrv.listen(1)
            try:
                r_pr = run_script(
                    ["bash", os.path.join(REPO_ROOT, "tools", "ossfs2_prepare.sh")],
                    {"OSSFS2_RUNTIME_DIR": prep_rt, "OSSFS2_ARCHIVE_DIR": prep_arch, "OSSFS2_BOOT_ID_FILE": prep_bf},
                )
                self.assertEqual(r_pr.returncode, 0, msg=r_pr.stderr)
                self.assertTrue(os.path.exists(live_sock))
                self.assertTrue(os.path.isfile(os.path.join(prep_arch, "boot_boot-old", "mounts", "m2.json")))
            finally:
                lsrv.close()

            # 10. G71-P1-36: capture_coverage.py worker isolation flags & unexecuted initial record filter
            cc = load_mod("tools/capture_coverage.py", "cc_p77")
            cap_cmd = cc._build_capture_cmd("/tmp/d", "/tmp/o.info", "/tmp/wb", initial=False)
            self.assertIn("--base-directory", cap_cmd)
            self.assertIn("geninfo_auto_base=0", cap_cmd)
            run_inf = os.path.join(td, "run.info")
            init_inf = os.path.join(td, "init.info")
            unex_inf = os.path.join(td, "unex.info")
            with open(run_inf, "w", encoding="utf-8") as fp:
                fp.write("SF:/src/a.cpp\nDA:1,5\nLF:1\nLH:1\nend_of_record\n")
            with open(init_inf, "w", encoding="utf-8") as fp:
                fp.write(
                    "SF:/src/a.cpp\nDA:1,0\nLF:1\nLH:0\nend_of_record\n"
                    "SF:/src/b.cpp\nDA:1,0\nLF:1\nLH:0\nend_of_record\n"
                )
            kept = cc.filter_unexecuted_initial_records(run_inf, init_inf, unex_inf)
            self.assertEqual(kept, 1)
            with open(unex_inf, "r", encoding="utf-8") as fp:
                utxt = fp.read()
            self.assertNotIn("SF:/src/a.cpp", utxt)
            self.assertIn("SF:/src/b.cpp", utxt)

            # 11. G71-P1-37: observe_large_io.py GDB -iex flags, attach safety & minimal env
            oli = load_mod("tools/observe_large_io.py", "oli_p77")
            gcmd = oli.build_privacy_safe_gdb_cmd(12345)
            self.assertIn("--nx", gcmd)
            self.assertIn("--nh", gcmd)
            self.assertIn("--batch", gcmd)
            self.assertIn("set auto-load off", gcmd)
            self.assertIn("set print entry-values no", gcmd)
            self.assertLess(gcmd.index("set print frame-arguments none"), gcmd.index("-p"))
            self.assertFalse(oli.is_safe_to_attach_gdb({"state": "T", "threads": 4, "tracer_pid": 0})[0])
            self.assertFalse(oli.is_safe_to_attach_gdb({"state": "S", "threads": 300, "tracer_pid": 0})[0])
            self.assertTrue(oli.is_safe_to_attach_gdb({"state": "S", "threads": 8, "tracer_pid": 0})[0])
            menv = oli.build_minimal_gdb_env({"PATH": "/usr/bin", "SECRET_TOKEN": "nope"})
            self.assertNotIn("SECRET_TOKEN", menv)

            # 12. G71-P1-38: ttp_runtime_bundle.py rejects ./ dup & unmanifested extra file
            trb = load_mod("scripts/ttp_runtime_bundle.py", "trb_p77")
            dotdup = os.path.join(td, "dotdup.tar.gz")
            with tarfile.open(dotdup, "w:gz") as tf:
                p = b"abc"
                for nm in ("bin/app", "./bin/app"):
                    ti = tarfile.TarInfo(name=nm)
                    ti.size = len(p)
                    tf.addfile(ti, io.BytesIO(p))
                mb = json.dumps({"format_version": 1, "files": {"bin/app": hashlib.sha256(p).hexdigest()}}).encode()
                mi = tarfile.TarInfo(name="manifest.json")
                mi.size = len(mb)
                tf.addfile(mi, io.BytesIO(mb))
            with self.assertRaises(ValueError):
                trb.safe_unpack_and_verify(dotdup, td, verify_only=True)

            extratar = os.path.join(td, "extra.tar.gz")
            with tarfile.open(extratar, "w:gz") as tf:
                p = b"abc"
                for nm in ("bin/app", "bin/sneaky"):
                    ti = tarfile.TarInfo(name=nm)
                    ti.size = len(p)
                    tf.addfile(ti, io.BytesIO(p))
                mb = json.dumps({"format_version": 1, "files": {"bin/app": hashlib.sha256(p).hexdigest()}}).encode()
                mi = tarfile.TarInfo(name="manifest.json")
                mi.size = len(mb)
                tf.addfile(mi, io.BytesIO(mb))
            with self.assertRaises(ValueError):
                trb.safe_unpack_and_verify(extratar, td, verify_only=True)

            # 13. G71-P2-17: flatmap_tool.py v2 256B alter stride & accesslog_analyze multi-file + ENOENT
            fm = load_mod("tools/flatmap_tool.py", "fm_p78")
            nt_p = os.path.join(td, "v2_nt.bin")
            buf = bytearray(8192 + 4 * 256)
            for idx, seq in ((0, 1), (1, 2)):
                body = struct.pack("<QIIQQQQQ", fm.NODETABLE_MAGIC, 2, 4096, seq, 4, 2, 10, 1)
                crc = fm.crc32_ieee(body)
                buf[idx * 4096 : idx * 4096 + 64] = body + struct.pack("<II", crc, 0)
            for sidx, nid, nm in ((0, 2, b"slot0"), (1, 3, b"slot1")):
                half = bytearray(128)
                struct.pack_into("<QQQQqiIIIIIIBBHI", half, 0, nid, 1, 1, 100, 1700, 0, 0o100644, 0, 0, 1, 0, fm.FLAT_FLAG_OCCUPIED, 0, 0, len(nm), 0)
                struct.pack_into("<Q", half, 80, 1)
                half[88 : 88 + len(nm)] = nm
                c1 = fm.crc32_ieee(bytes(half[:76]))
                c2 = fm.crc32_ieee(bytes(half[80:128]))
                struct.pack_into("<I", half, 76, (c1 ^ ((c2 * 2654435761) & 0xFFFFFFFF)) & 0xFFFFFFFF)
                buf[8192 + sidx * 256 : 8192 + sidx * 256 + 128] = half
            with open(nt_p, "wb") as fp:
                fp.write(buf)
            ares = fm.alter_file(nt_p, set_slot_size="1:8192")
            self.assertTrue(ares["ok"], ares)
            self.assertTrue(ares["after"]["healthy"], ares)
            sizes_by_slot = {e["slot"]: e["size"] for e in ares["after"]["entries"]}
            self.assertEqual(sizes_by_slot[0], 100)
            self.assertEqual(sizes_by_slot[1], 8192)

            ala = load_mod("tools/accesslog_analyze.py", "ala_p78")
            l1 = os.path.join(td, "a1.jsonl")
            l2 = os.path.join(td, "a2.jsonl")
            csv_p = os.path.join(td, "paths.csv")
            with open(l1, "w", encoding="utf-8") as fp:
                fp.write(json.dumps({"op": "lookup", "ino": 2, "path": "/miss", "err": -2, "latency_us": 10}) + "\n")
            with open(l2, "w", encoding="utf-8") as fp:
                fp.write(json.dumps({"op": "read", "ino": 3, "path": "/ok", "size": 4096, "err": 0, "latency_us": 20}) + "\n")
            r_multi = run_script([sys.executable, os.path.join(REPO_ROOT, "tools", "accesslog_analyze.py"),
                                  l1, l2, "--by-path-csv", csv_p, "--json"])
            self.assertEqual(r_multi.returncode, 0, msg=r_multi.stderr)
            mrep = json.loads(r_multi.stdout)
            self.assertEqual(mrep["total_records"], 2)
            self.assertEqual(mrep["io_kinds"]["metadata"]["errors"], 0)
            with open(csv_p, "r", encoding="utf-8") as fp:
                csv_txt = fp.read()
            self.assertIn('"/miss",1,0,10,0', csv_txt)
            r_inc = run_script([sys.executable, os.path.join(REPO_ROOT, "tools", "accesslog_analyze.py"),
                                l1, l2, "--include-enoent", "--json"])
            self.assertEqual(r_inc.returncode, 0, msg=r_inc.stderr)
            self.assertEqual(json.loads(r_inc.stdout)["io_kinds"]["metadata"]["errors"], 1)


if __name__ == "__main__":
    unittest.main()
