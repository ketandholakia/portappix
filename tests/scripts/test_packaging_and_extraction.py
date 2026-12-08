#!/usr/bin/env python3
"""R34/R35 regression tests: recipe extraction containment and release exclusions.

Hand-rolled assertion harness in the same spirit as tests/PortappixTests.dpr
(no test framework). Imports tools/build_recipe.py and scripts/make_release.py
directly; no network access and no real keys are involved.

Exit code 0 = all checks passed, 1 = any failure.
"""

from __future__ import annotations

import sys
import tempfile
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "tools"))
sys.path.insert(0, str(REPO / "scripts"))

import build_recipe  # noqa: E402
import make_release  # noqa: E402
import package_guard  # noqa: E402

Passed = 0
Failed = 0


def check(condition: bool, name: str) -> None:
    global Passed, Failed
    if condition:
        Passed += 1
        print(f"PASS: {name}")
    else:
        Failed += 1
        print(f"FAIL: {name}")


def build_zip(path: Path, names: list[str], payload: bytes = b"x") -> None:
    with zipfile.ZipFile(path, "w") as zf:
        for name in names:
            zf.writestr(name, payload)


def test_safe_extract() -> None:
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        # A sibling directory whose name shares the destination prefix: the old
        # string-prefix style check would have accepted writes into it.
        destination = root / "out"
        sibling = root / "out-evil"
        sibling.mkdir()
        destination.mkdir()

        hostile = root / "hostile.zip"
        build_zip(hostile, ["../escape.txt"])
        rejected = False
        try:
            build_recipe.safe_extract(hostile, destination)
        except SystemExit:
            rejected = True
        check(rejected, "safe_extract rejects a member that resolves outside the destination")
        check(not (root / "escape.txt").exists(),
              "safe_extract leaves no file outside the destination")

        prefix_escape = root / "prefix.zip"
        build_zip(prefix_escape, ["../out-evil/pwned.txt"])
        rejected = False
        try:
            build_recipe.safe_extract(prefix_escape, destination)
        except SystemExit:
            rejected = True
        check(rejected, "safe_extract rejects a sibling directory sharing the prefix")
        check(not (sibling / "pwned.txt").exists(),
              "safe_extract never writes into a sibling directory")

        good = root / "good.zip"
        build_zip(good, ["bin/tool.exe", "docs/readme.txt"])
        build_recipe.safe_extract(good, destination)
        check((destination / "bin" / "tool.exe").exists(),
              "safe_extract still extracts a well-formed archive")


def test_release_exclusions() -> None:
    excluded = [
        ".zwork/attachments/pasted.txt",
        ".zcode/session.json",
        ".commandcode/config",
        "__pycache__/module.pyc",
        "src/Portappix.Common.dcu",
        "keys/private.pem",
        ".git/config",
    ]
    for entry in excluded:
        check(make_release.is_excluded_source_path(entry, False),
              f"release zip excludes {entry}")

    kept = ["Launcher.exe", "catalog.json", "icons/app.ico", "LICENSE"]
    for entry in kept:
        check(not make_release.is_excluded_source_path(entry, False),
              f"release zip keeps {entry}")


def test_release_staging_guard() -> None:
    with tempfile.TemporaryDirectory() as temp:
        source = Path(temp)
        (source / "Launcher.exe").write_bytes(b"release launcher")
        nested_binary = source / "bin" / "LauncherTestCrash.exe"
        nested_binary.parent.mkdir()
        nested_binary.write_bytes(b"not a marked binary")
        findings = make_release.release_staging_findings(source)
        check(any("LauncherTestCrash.exe" in finding for finding in findings),
              "release staging rejects a known test executable in a subdirectory")
        marked_executable = source / "bin" / "helper.exe"
        marked_executable.write_bytes(
            make_release.TESTCRASH_MARKER.encode("utf-16-le"))
        findings = make_release.release_staging_findings(source)
        check(any("helper.exe" in finding and "TESTCRASH" in finding
                  for finding in findings),
              "release staging scans nested executables for test-build markers")
        library = source / "plugins" / "support.dll"
        library.parent.mkdir()
        library.write_bytes(make_release.TESTUPDATE_MARKER.encode("utf-8"))
        findings = make_release.release_staging_findings(source)
        check(any("support.dll" in finding and "TESTUPDATE" in finding
                  for finding in findings),
              "release staging scans DLL contents for test-build markers")

    for archive_name, expected in (
        ("bundled.zip", "nested ZIP"),
        ("portappix.zip", "legacy archive"),
    ):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp)
            (source / "Launcher.exe").write_bytes(b"release launcher")
            (source / "archives").mkdir()
            (source / "archives" / archive_name).write_bytes(b"archive")
            findings = make_release.release_staging_findings(source)
            check(any(expected in finding for finding in findings),
                  f"release staging rejects {archive_name}")

    with tempfile.TemporaryDirectory() as temp:
        source = Path(temp)
        (source / "portappix.zip").mkdir()
        findings = make_release.release_staging_findings(source)
        check(any("legacy archive" in finding for finding in findings),
              "release staging rejects a directory using the legacy archive name")


def test_package_guard_archive_rules_and_streaming() -> None:
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        nested = root / "nested.zip"
        build_zip(nested, [
            "lib/vendor.zip", "archives/portappix.zip", "portappix.zip/",
        ])
        findings = package_guard.check_archive(nested)
        check(any(f.rule == "NESTED_ARCHIVE" for f in findings),
              "package guard rejects nested ZIP entries")
        check(any(f.rule == "LEGACY_ARCHIVE" for f in findings),
              "package guard rejects the legacy portappix.zip entry")

        marker = package_guard.TEST_BUILD_MARKERS[0].encode("utf-8")
        boundary = 11 * package_guard.SCAN_CHUNK_SIZE
        marker_start = boundary - len(marker) // 2
        payload = b"x" * marker_start + marker + b"y" * 32
        large_archive = root / "large-marker.zip"
        build_zip(large_archive, ["bin/launcher.dll"], payload)
        findings = package_guard.check_archive(large_archive)
        check(any(f.entry == "bin/launcher.dll" and
                  f.rule == "TEST_BUILD_MARKER" for f in findings),
              "package guard finds a test marker past 10 MB across a stream chunk boundary")


# Synthetic material only: assembled at runtime so no PEM marker appears
# verbatim in this file, and the body is not a key.
_BEGIN = b"-----BEGIN " + b"RSA " + b"PRIVATE KEY-----"
_BODY = b"c2ltdWxhdGVkIHRlc3QgZml4dHVyZTogbmV2ZXIgYSB2YWxpZCBrZXk="


def test_package_guard_pem_blocks() -> None:
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)

        # A key-handling binary (WinSCP, PuTTY) carries the marker as a string
        # constant with no key body after it. That is not a leaked key.
        constant_only = b"MZ\x00" + _BEGIN + b"\x00%s\x00" + _BEGIN + b"\n\x00\x00"
        archive = root / "tool.zip"
        build_zip(archive, ["App/tool.exe"], constant_only)
        findings = package_guard.check_archive(archive)
        check(not any(f.rule == "PEM_MARKER" for f in findings),
              "package guard ignores a bare PEM marker constant inside a binary")

        # An actual key block is still reported.
        block = b"notes\n" + _BEGIN + b"\n" + _BODY + b"\n"
        archive = root / "leak.zip"
        build_zip(archive, ["App/config.txt"], block)
        findings = package_guard.check_archive(archive)
        check(any(f.rule == "PEM_MARKER" for f in findings),
              "package guard reports a PEM private-key block with a body")

        # Encrypted (RFC 1421 header) keys with CRLF endings are reported too.
        encrypted = (_BEGIN + b"\r\nProc-Type: 4,ENCRYPTED\r\n"
                     b"DEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\r\n\r\n"
                     + _BODY + b"\r\n")
        archive = root / "enc.zip"
        build_zip(archive, ["App/key.txt"], encrypted)
        findings = package_guard.check_archive(archive)
        check(any(f.rule == "PEM_MARKER" for f in findings),
              "package guard reports an encrypted PEM key block with headers")

        # A block split across a scan chunk boundary is still found.
        boundary = 2 * package_guard.SCAN_CHUNK_SIZE
        split = (b"x" * (boundary - 20)) + _BEGIN + b"\n" + _BODY + b"\n"
        archive = root / "split.zip"
        build_zip(archive, ["App/big.bin"], split)
        findings = package_guard.check_archive(archive)
        check(any(f.rule == "PEM_MARKER" for f in findings),
              "package guard finds a PEM key block across a stream chunk boundary")


def main() -> int:
    print("Portappix packaging/extraction tests")
    print("------------------------------------")
    test_safe_extract()
    test_release_exclusions()
    test_release_staging_guard()
    test_package_guard_archive_rules_and_streaming()
    test_package_guard_pem_blocks()
    print()
    print(f"Result: {Passed} passed, {Failed} failed")
    return 1 if Failed else 0


if __name__ == "__main__":
    sys.exit(main())
