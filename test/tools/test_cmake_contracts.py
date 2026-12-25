#!/usr/bin/env python3
"""P55 (P2-35): CMake & Build Packaging Contract Tests.

Verifies static repository invariants offline so build/packaging hardening
regressions (e.g. losing ENABLE_THREADED_RESOLVER=OFF, URL_HASH support,
coverage -O2 CRC64, CPack active-mount uninstall guard, prctl launcher wiring)
are caught immediately in CTest.
"""

import os
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))


def read_repo_file(*parts: str) -> str:
    with open(os.path.join(REPO_ROOT, *parts), "r", encoding="utf-8") as fp:
        return fp.read()


class CMakeAndPackagingContractTests(unittest.TestCase):
    def test_cares_cmake_enforces_ares_and_optional_url_hash(self):
        txt = read_repo_file("cmake", "cares.cmake")
        self.assertIn("-DENABLE_ARES=ON", txt)
        self.assertIn("-DENABLE_THREADED_RESOLVER=OFF", txt)
        self.assertIn("CARES_URL_HASH", txt)
        self.assertIn("CURL_URL_HASH", txt)
        self.assertIn("URL_HASH", txt)

    def test_coverage_crc64_cmake_module_wired(self):
        mod = read_repo_file("cmake", "coverage_crc64.cmake")
        self.assertIn("ossfs_apply_coverage_crc64_opt", mod)
        self.assertIn('COMPILE_OPTIONS "-O2"', mod)
        cm = read_repo_file("CMakeLists.txt")
        self.assertIn("include(cmake/coverage_crc64.cmake)", cm)
        self.assertIn("ossfs_apply_coverage_crc64_opt(", cm)

    def test_cpack_packaging_hooks_and_active_mount_guard(self):
        cm = read_repo_file("CMakeLists.txt")
        self.assertIn("CPACK_RPM_MAIN_PRE_UNINSTALL_SCRIPT_FILE", cm)
        self.assertIn("CPACK_DEBIAN_MAIN_PACKAGE_CONTROL_EXTRA", cm)
        # P59 (N-P0-25): Debian dpkg requires exact `preinst`/`prerm` filenames
        # and runtime scripts installed into `/usr/local/bin` + `fusedaemon_run`.
        self.assertIn("deb_ctrl/preinst", cm)
        self.assertIn("deb_ctrl/prerm", cm)
        self.assertIn("ossfs2_prepare.sh", cm)
        self.assertIn("fusedaemon_run", cm)
        self.assertIn("umount.ossfs2", cm)
        self.assertIn("ossfs2.capability", cm)
        pre_un = read_repo_file("deploy", "packaging", "pre_uninstall.sh")
        self.assertIn("mountinfo", pre_un)
        self.assertIn("OSSFS2_ALLOW_UNINSTALL_WITH_ACTIVE_MOUNTS", pre_un)

    def test_systemd_units_hardened_with_prctl_and_res_options(self):
        for unit in (
            "ossfs2@.service",
            "ossfs2-monitor.service",
            "ossfs2-controller.service",
        ):
            txt = read_repo_file("deploy", "systemd", unit)
            self.assertIn("ossfs2-prctl-exec", txt, msg=f"missing prctl in {unit}")
            self.assertIn("RES_OPTIONS=timeout:1 attempts:1", txt, msg=f"missing RES_OPTIONS in {unit}")
        ctrl = read_repo_file("deploy", "systemd", "ossfs2-controller.service")
        self.assertIn("KillMode=mixed", ctrl)
        self.assertIn("check_uds_ready.sh --http", ctrl)
        sl = read_repo_file("deploy", "systemd", "ossfs2-pool.slice")
        self.assertIn("MemoryMax=infinity", sl)

    def test_ctest_registers_dns_probe_and_offline_cache_parser(self):
        cm = read_repo_file("CMakeLists.txt")
        self.assertIn("add_executable(ossfs2-cache-parser", cm)
        self.assertIn("ossfs2_curl_dns_probe_info", cm)
        self.assertIn("stamp_capability.sh", cm)


if __name__ == "__main__":
    unittest.main()
