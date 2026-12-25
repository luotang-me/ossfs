#!/usr/bin/env python3
"""P55 (P2-32): ELF transitive dependency closure bundler + SHA-256 manifest +
symlink-safe extractor (inspired by TosFuse scripts/ttp_runtime_bundle.py).

Usage:
  ttp_runtime_bundle.py pack --binary <elf> --output <bundle.tar.gz> [--exclude-libc]
  ttp_runtime_bundle.py verify --bundle <bundle.tar.gz>
  ttp_runtime_bundle.py unpack --bundle <bundle.tar.gz> --dest <dir>
"""

import argparse
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from typing import Any, Dict, List, Set, Tuple

MAX_MANIFEST_BYTES = 1024 * 1024  # 1 MiB cap on manifest.json
_ELF_MAGIC = b"\x7fELF"

_LIBC_PREFIXES = (
    "libc.so",
    "libm.so",
    "libpthread.so",
    "libdl.so",
    "librt.so",
    "libstdc++.so",
    "libgcc_s.so",
    "ld-linux",
    "linux-vdso.so",
)

_LDD_LINE_RE = re.compile(r"^\s*([^\s]+)\s+=>\s+(/[^\s]+)\s+\(")
_READELF_NEEDED_RE = re.compile(r"\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]")
_READELF_SONAME_RE = re.compile(r"\(SONAME\)\s+Library soname:\s+\[([^\]]+)\]")


def _is_elf_file(path: str) -> bool:
    try:
        with open(path, "rb") as fp:
            return fp.read(4) == _ELF_MAGIC
    except OSError:
        return False


def _is_libc_name(soname: str) -> bool:
    return any(soname.startswith(p) for p in _LIBC_PREFIXES)


def _normalize_arcname(raw: str) -> str:
    """Strip leading `./` segments so `bin/app` and `./bin/app` normalize identically."""
    name = raw
    while name.startswith("./"):
        name = name[2:]
    return name


def read_elf_needed_and_soname(elf_path: str) -> Tuple[List[str], str]:
    """P70 (G63-P1-28) + P77 (G71-P1-38): Parse DT_NEEDED & DT_SONAME via
    `readelf -dW` under `LC_ALL=C`."""
    if not _is_elf_file(elf_path):
        return [], ""
    clean_env = dict(os.environ, LC_ALL="C")
    try:
        proc = subprocess.run(
            ["readelf", "-dW", elf_path],
            capture_output=True,
            text=True,
            env=clean_env,
            check=False,
        )
    except OSError:
        return [], ""
    if proc.returncode != 0:
        return [], ""
    needed = _READELF_NEEDED_RE.findall(proc.stdout)
    sm = _READELF_SONAME_RE.search(proc.stdout)
    return needed, (sm.group(1) if sm else "")


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fp:
        while True:
            chunk = fp.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def parse_ldd_output(text: str, exclude_libc: bool = True) -> List[tuple]:
    """Returns sorted list of `(soname, real_path)` tuples.
    Raises RuntimeError if any required library shows `not found` or resolves
    to two conflicting files on disk."""
    entries: Dict[str, str] = {}
    for line in text.splitlines():
        if "=> not found" in line:
            raise RuntimeError(f"missing ELF shared library dependency: {line.strip()}")
        m = _LDD_LINE_RE.match(line)
        if not m:
            continue
        soname, resolved = os.path.basename(m.group(1)), m.group(2)
        if exclude_libc and _is_libc_name(soname):
            continue
        real = os.path.realpath(resolved)
        if os.path.isfile(real):
            if soname in entries and entries[soname] != real:
                raise RuntimeError(
                    f"conflicting resolution for {soname}: {entries[soname]} vs {real}"
                )
            entries[soname] = real
    return sorted(entries.items())


def collect_elf_closure(binary_path: str, exclude_libc: bool = True) -> List[tuple]:
    # P59 (N-P1-33) + P77 (G71-P1-38): Strip LD_PRELOAD/LD_AUDIT and force
    # LC_ALL=C so localized ldd output or ambient preload shims never break
    # ELF transitive closure resolution.
    clean_env = {
        k: v for k, v in os.environ.items()
        if k not in ("LD_PRELOAD", "LD_AUDIT")
    }
    clean_env["LC_ALL"] = "C"
    proc = subprocess.run(
        ["ldd", binary_path],
        capture_output=True,
        text=True,
        env=clean_env,
        check=False,
    )
    if proc.returncode != 0:
        combined = f"{proc.stdout}\n{proc.stderr}"
        if "not a dynamic executable" in combined or "statically linked" in combined:
            return []
        raise RuntimeError(f"ldd failed on {binary_path}: {proc.stderr.strip()}")
    return parse_ldd_output(proc.stdout, exclude_libc=exclude_libc)


def pack_bundle(binary_path: str, output_tar: str, extra_files: List[str],
                exclude_libc: bool = True) -> Dict[str, str]:
    manifest: Dict[str, str] = {}
    elf_meta: Dict[str, Dict[str, Any]] = {}
    deps = collect_elf_closure(binary_path, exclude_libc=exclude_libc)
    resolved_by_soname: Dict[str, str] = {}
    for soname, lib_real in deps:
        if soname in resolved_by_soname and resolved_by_soname[soname] != lib_real:
            raise RuntimeError(
                f"conflicting resolution for {soname}: {resolved_by_soname[soname]} vs {lib_real}"
            )
        resolved_by_soname[soname] = lib_real

    # P77 (G71-P1-38): Inspect ELF DT_SONAME & DT_NEEDED via readelf and check
    # for conflicting SONAME declarations across the transitive closure.
    bin_real = os.path.realpath(binary_path)
    bin_arc = f"bin/{os.path.basename(binary_path)}"
    if _is_elf_file(bin_real):
        b_needed, b_soname = read_elf_needed_and_soname(bin_real)
        elf_meta[bin_arc] = {"soname": b_soname, "needed": b_needed}

    seen_declared_sonames: Dict[str, str] = {}
    for soname, lib_real in deps:
        arc = f"lib/{soname}"
        if _is_elf_file(lib_real):
            lib_needed, lib_soname = read_elf_needed_and_soname(lib_real)
            if lib_soname and lib_soname != soname:
                raise RuntimeError(
                    f"conflicting DT_SONAME for {lib_real}: ldd={soname} readelf={lib_soname}"
                )
            eff_soname = lib_soname or soname
            if eff_soname in seen_declared_sonames and seen_declared_sonames[eff_soname] != lib_real:
                raise RuntimeError(
                    f"conflicting library paths for SONAME {eff_soname}: "
                    f"{seen_declared_sonames[eff_soname]} vs {lib_real}"
                )
            seen_declared_sonames[eff_soname] = lib_real
            elf_meta[arc] = {"soname": eff_soname, "needed": lib_needed}

    with tarfile.open(output_tar, "w:gz") as tf:
        tf.add(bin_real, arcname=bin_arc, recursive=False)
        manifest[bin_arc] = sha256_file(bin_real)
        for soname, lib_real in deps:
            # P59 (N-P1-33): Store under DT_SONAME (e.g. libcurl.so.4), NOT
            # realpath versioned filename (libcurl.so.4.8.0), so ld.so resolves
            # DT_NEEDED entries cleanly after unpack!
            arc = f"lib/{soname}"
            if arc in manifest:
                continue
            tf.add(lib_real, arcname=arc, recursive=False)
            manifest[arc] = sha256_file(lib_real)
        for ef in extra_files:
            if not os.path.isfile(ef):
                continue
            arc = f"extra/{os.path.basename(ef)}"
            tf.add(os.path.realpath(ef), arcname=arc, recursive=False)
            manifest[arc] = sha256_file(ef)
        manifest_doc: Dict[str, Any] = {
            "format_version": 1,
            "files": manifest,
        }
        if elf_meta:
            manifest_doc["elf_meta"] = elf_meta
        manifest_bytes = json.dumps(manifest_doc, sort_keys=True, indent=2).encode("utf-8")
        if len(manifest_bytes) > MAX_MANIFEST_BYTES:
            raise ValueError(f"manifest.json exceeds {MAX_MANIFEST_BYTES} byte limit")
        ti = tarfile.TarInfo(name="manifest.json")
        ti.size = len(manifest_bytes)
        ti.mode = 0o644
        tf.addfile(ti, io.BytesIO(manifest_bytes))
    return manifest


def _verify_elf_metadata(path: str, arc: str, expected_meta: Dict[str, Any]) -> None:
    if not expected_meta:
        return
    if not _is_elf_file(path):
        raise ValueError(f"expected ELF binary for {arc}, got non-ELF payload")
    actual_needed, actual_soname = read_elf_needed_and_soname(path)
    exp_soname = str(expected_meta.get("soname", ""))
    exp_needed = list(expected_meta.get("needed", []))
    if exp_soname and actual_soname != exp_soname:
        raise ValueError(
            f"ELF DT_SONAME mismatch for {arc}: expected={exp_soname!r} actual={actual_soname!r}"
        )
    if actual_needed != exp_needed:
        raise ValueError(
            f"ELF DT_NEEDED mismatch for {arc}: expected={exp_needed!r} actual={actual_needed!r}"
        )


def safe_unpack_and_verify(bundle_path: str, dest_dir: str,
                           verify_only: bool = False) -> Dict[str, object]:
    """Extracts bundle strictly rejecting symlinks, hardlinks, device nodes,
    duplicate or `./`-aliased archive member names, unmanifested extra files,
    oversized `manifest.json` (> 1 MiB), absolute paths, or `..` traversal,
    and verifies every file's SHA-256 and recorded ELF SONAME/DT_NEEDED headers."""
    with tarfile.open(bundle_path, "r:gz") as tf:
        members = tf.getmembers()
        by_name: Dict[str, tarfile.TarInfo] = {}
        for m in members:
            if m.issym() or m.islnk() or m.isdev() or m.isfifo():
                raise ValueError(f"unsafe non-regular tar member rejected: {m.name}")
            norm = _normalize_arcname(m.name)
            if not norm or norm == ".":
                if m.isdir():
                    continue
                raise ValueError(f"invalid empty/dot tar member rejected: {m.name!r}")
            if m.name.startswith("/") or norm.startswith("/") or ".." in norm.split("/"):
                raise ValueError(f"path traversal member rejected: {m.name}")
            if norm in by_name:
                raise ValueError(f"duplicate tar member name rejected: {norm} (raw={m.name})")
            if m.isdir():
                continue
            if not m.isfile():
                raise ValueError(f"unsupported non-file tar member rejected: {m.name}")
            by_name[norm] = m

        if "manifest.json" not in by_name:
            raise ValueError("missing manifest.json in bundle")
        manifest_member = by_name["manifest.json"]
        if manifest_member.size > MAX_MANIFEST_BYTES:
            raise ValueError(
                f"manifest.json exceeds {MAX_MANIFEST_BYTES} byte limit ({manifest_member.size} bytes)"
            )
        mfp = tf.extractfile(manifest_member)
        assert mfp is not None
        raw_manifest = mfp.read(MAX_MANIFEST_BYTES + 1)
        if len(raw_manifest) > MAX_MANIFEST_BYTES:
            raise ValueError(f"manifest.json exceeds {MAX_MANIFEST_BYTES} byte limit")
        manifest = json.loads(raw_manifest.decode("utf-8"))
        files_map: Dict[str, str] = manifest.get("files", {})
        if not isinstance(files_map, dict):
            raise ValueError("manifest.json 'files' must be an object")
        elf_meta_map: Dict[str, Any] = manifest.get("elf_meta", {})
        if not isinstance(elf_meta_map, dict):
            raise ValueError("manifest.json 'elf_meta' must be an object")

        # Normalize & reject unmanifested extra archive members!
        expected_set: Set[str] = set()
        for arc in files_map.keys():
            norm_arc = _normalize_arcname(arc)
            if norm_arc != arc or norm_arc.startswith("/") or ".." in norm_arc.split("/"):
                raise ValueError(f"unsafe manifest path rejected: {arc!r}")
            expected_set.add(norm_arc)
        extra_members = sorted(set(by_name.keys()) - expected_set - {"manifest.json"})
        if extra_members:
            raise ValueError(f"unmanifested extra tar member(s) rejected: {extra_members}")

        verified = 0
        has_readelf = shutil.which("readelf") is not None
        for arc, expected_sha in files_map.items():
            if arc not in by_name:
                raise ValueError(f"manifest file missing from archive: {arc}")
            efp = tf.extractfile(by_name[arc])
            assert efp is not None
            data = efp.read()
            actual_sha = hashlib.sha256(data).hexdigest()
            if actual_sha != expected_sha:
                raise ValueError(
                    f"sha256 mismatch for {arc}: expected={expected_sha} actual={actual_sha}"
                )
            exp_elf = elf_meta_map.get(arc)
            if verify_only:
                if exp_elf and has_readelf:
                    tmp_fd, tmp_check = tempfile.mkstemp(prefix="ttp_elf_chk_")
                    try:
                        with os.fdopen(tmp_fd, "wb") as cfp:
                            tmp_fd = -1
                            cfp.write(data)
                        _verify_elf_metadata(tmp_check, arc, exp_elf)
                    finally:
                        if tmp_fd >= 0:
                            os.close(tmp_fd)
                        try:
                            os.unlink(tmp_check)
                        except OSError:
                            pass
            else:
                out_path = os.path.realpath(os.path.join(dest_dir, arc))
                root_real = os.path.realpath(dest_dir)
                if not out_path.startswith(root_real + os.sep):
                    raise ValueError(f"escape outside dest_dir rejected: {arc}")
                os.makedirs(os.path.dirname(out_path), exist_ok=True)
                # P70 (G63-P1-28) + P77 (G71-P1-38): Atomic temp-file + ELF
                # header verification + guaranteed temp cleanup on any failure.
                tmp_path = f"{out_path}.tmp.{os.getpid()}"
                replaced = False
                try:
                    with open(tmp_path, "wb") as out_fp:
                        out_fp.write(data)
                    if exp_elf and has_readelf:
                        _verify_elf_metadata(tmp_path, arc, exp_elf)
                    os.chmod(tmp_path, by_name[arc].mode & 0o755)
                    os.replace(tmp_path, out_path)
                    replaced = True
                finally:
                    if not replaced and os.path.exists(tmp_path):
                        try:
                            os.unlink(tmp_path)
                        except OSError:
                            pass
            verified += 1
    return {"ok": True, "verified_files": verified}


def main(argv: List[str]) -> int:
    ap = argparse.ArgumentParser(description="ossfs2 ELF runtime bundle tool")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p_pack = sub.add_parser("pack")
    p_pack.add_argument("--binary", required=True)
    p_pack.add_argument("--output", required=True)
    p_pack.add_argument("--extra", action="append", default=[])
    p_pack.add_argument("--include-libc", action="store_true")

    p_ver = sub.add_parser("verify")
    p_ver.add_argument("--bundle", required=True)

    p_unp = sub.add_parser("unpack")
    p_unp.add_argument("--bundle", required=True)
    p_unp.add_argument("--dest", required=True)

    args = ap.parse_args(argv)
    if args.cmd == "pack":
        manifest = pack_bundle(args.binary, args.output, args.extra,
                               exclude_libc=not args.include_libc)
        print(json.dumps({"ok": True, "files": len(manifest)}))
        return 0
    if args.cmd == "verify":
        res = safe_unpack_and_verify(args.bundle, "", verify_only=True)
        print(json.dumps(res))
        return 0
    os.makedirs(args.dest, exist_ok=True)
    res = safe_unpack_and_verify(args.bundle, args.dest, verify_only=False)
    print(json.dumps(res))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
