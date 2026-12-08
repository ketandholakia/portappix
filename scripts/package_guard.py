#!/usr/bin/env python3
"""Distribution package security guard for Portappix archives.

Verifies that a distribution archive (release zip, app package zip) contains
no forbidden material:

- Git metadata (any ``.git`` path component).
- Private-key directories (``keys/``, ``.ssh/`` components).
- Private-key files (``.pem``, ``.pfx``, ``.p12``, ``.key``, ``.pvk``
  extensions; bare ``id_rsa``-style names).
- Known secret-bearing configuration files (``.env*``, ``secrets.*``,
  ``credentials.json``).
- PEM private-key blocks inside file contents (``-----BEGIN ... PRIVATE
  KEY-----`` followed by a base64 body) and test-build markers, scanned
  incrementally for every entry. A bare marker string with no key body (as
  compiled into tools that parse keys, e.g. WinSCP or PuTTY) is not a key and
  is not reported.
- Nested ZIP archives and the legacy ``portappix.zip`` filename.

Checks are case-insensitive and both ``\\`` and ``/`` separators are
normalized before matching. Violations are reported as paths plus rule
names only — file contents are never printed.

Library use:
    from package_guard import check_archive
    findings = check_archive(Path("portappix-1.0.0-stable.zip"))

CLI use (exit 0 = clean, 1 = violation or unreadable archive):
    python scripts/package_guard.py <archive.zip> [<more.zips>...]
"""

from __future__ import annotations

import re
import sys
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Iterable

SCAN_CHUNK_SIZE = 1024 * 1024

PUBLIC_KEY_PEM_PATH = "keys/catalog_public.pem"
PEM_PUBLIC_KEY_MARKER = re.compile(rb"-----BEGIN[A-Z0-9 ]*PUBLIC KEY-----")
PEM_PRIVATE_KEY_MARKER = re.compile(rb"-----BEGIN[A-Z0-9 ]*PRIVATE KEY-----")
# A real PEM private key: the BEGIN line, optional RFC 1421 headers (e.g.
# "Proc-Type:" / "DEK-Info:" on encrypted keys) and a blank line, then at
# least one base64 line of 32+ characters. Key-handling programs contain the
# marker as a constant (typically followed by NUL or a format specifier); only
# an actual key body is reported.
PEM_PRIVATE_KEY_BLOCK = re.compile(
    rb"-----BEGIN[A-Z0-9 ]*PRIVATE KEY-----[ \t]*\r?\n"
    rb"(?:[A-Za-z0-9-]+:[^\r\n]*\r?\n)*"
    rb"(?:[ \t]*\r?\n)?"
    rb"[ \t]*[A-Za-z0-9+/=]{32,}")
# Bytes of trailing context kept between scan chunks: enough for the BEGIN
# line, encrypted-key headers and the first base64 line of a block.
PEM_BLOCK_OVERLAP = 4096
TEST_BUILD_MARKERS = (
    "PORTAPPIX-TESTCRASH-BUILD-2026-11-10",
    "PORTAPPIX-TESTUPDATE-BUILD-2026-11-10",
    "PORTAPPIX-TESTINJECT-BUILD-2026-11-11",
    "PORTAPPIX_CRASH_AT",
    "allow-insecure-release-urls",
    "AllowUnsignedCatalogs",
)
TEST_BUILD_MARKER_BYTES = tuple(
    marker.encode(encoding)
    for marker in TEST_BUILD_MARKERS
    for encoding in ("utf-8", "utf-16-le")
)

FORBIDDEN_DIR_COMPONENTS = {".ssh"}
FORBIDDEN_FILE_EXTENSIONS = {".pem", ".pfx", ".p12", ".key", ".pvk"}
FORBIDDEN_FILE_BASENAMES = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"}
FORBIDDEN_SECRET_BASENAMES = {"secrets.json", "secrets.yaml", "secrets.yml",
                              "credentials.json"}


@dataclass(frozen=True)
class Finding:
    archive: str
    entry: str
    rule: str
    detail: str


def normalize_archive_path(name: str) -> str:
    """Normalize an archive entry name for security checks.

    Backslashes become forward slashes, drive letters are stripped, and
    leading ``/`` or ``./`` prefixes are removed so nested Windows-style
    entries cannot dodge component matching.
    """
    normalized = name.replace("\\", "/")
    if len(normalized) >= 2 and normalized[1] == ":":
        normalized = normalized[2:]
    return normalized.lstrip("/").removeprefix("./")


def path_findings(entry: str) -> list[tuple[str, str]]:
    """Return (rule, detail) findings for an entry name, or an empty list."""
    normalized = normalize_archive_path(entry)
    lowered = normalized.lower()
    if not lowered:
        return []

    components = [c for c in lowered.split("/") if c]
    basename = components[-1] if components else ""
    if basename == "portappix.zip":
        return [("LEGACY_ARCHIVE", f"legacy archive filename '{normalized}'")]
    if not normalized.endswith("/") and basename.endswith(".zip"):
        return [("NESTED_ARCHIVE", f"nested ZIP archive '{normalized}'")]
    if ".git" in components:
        return [("GIT_METADATA", f"'.git' path component in '{normalized}'")]

    # Explicitly allowed: the catalog public key PEM and its parent directory entry.
    if lowered == PUBLIC_KEY_PEM_PATH:
        return []
    if lowered in ("keys", "keys/"):
        return []

    # Any other entry containing or under a 'keys' or forbidden directory component is rejected.
    if "keys" in components:
        return [("PRIVATE_KEY_DIR", f"non-public entry under 'keys/' in '{normalized}'")]
    if any(component in FORBIDDEN_DIR_COMPONENTS for component in components):
        offending = next(c for c in components if c in FORBIDDEN_DIR_COMPONENTS)
        return [("PRIVATE_KEY_DIR", f"'{offending}/' directory component in '{normalized}'")]

    stem, dot, extension = basename.rpartition(".")
    if dot and ("." + extension) in FORBIDDEN_FILE_EXTENSIONS:
        return [("PRIVATE_KEY_FILE", f"'*.{extension}' private-key file '{normalized}'")]
    if basename in FORBIDDEN_FILE_BASENAMES:
        return [("PRIVATE_KEY_FILE", f"private-key file '{normalized}'")]
    if basename == ".env" or basename.startswith(".env."):
        return [("SECRET_CONFIG", f"secret-bearing environment file '{normalized}'")]
    if basename in FORBIDDEN_SECRET_BASENAMES:
        return [("SECRET_CONFIG", f"secret-bearing configuration file '{normalized}'")]
    return []


def content_findings(entry: str, data: bytes) -> list[tuple[str, str]]:
    """Return (rule, detail) findings for an entry's bytes, or an empty list."""
    normalized = normalize_archive_path(entry)
    if PEM_PRIVATE_KEY_BLOCK.search(data):
        return [("PEM_MARKER",
                 f"PEM private-key marker inside '{normalized}'")]
    if any(marker in data for marker in TEST_BUILD_MARKER_BYTES):
        return [("TEST_BUILD_MARKER",
                 f"test-build marker inside '{normalized}'")]
    if normalized.lower() == PUBLIC_KEY_PEM_PATH:
        if not PEM_PUBLIC_KEY_MARKER.search(data):
            return [("INVALID_PUBLIC_KEY",
                     f"expected public key PEM in '{normalized}'")]
    return []


def _scan_entry(stream: BinaryIO) -> tuple[bool, bool, bool]:
    """Scan a ZIP member in bounded chunks, retaining enough overlap for markers."""
    markers = (PEM_PRIVATE_KEY_MARKER.pattern, PEM_PUBLIC_KEY_MARKER.pattern,
               *TEST_BUILD_MARKER_BYTES)
    overlap_size = max(PEM_BLOCK_OVERLAP, max(map(len, markers)) - 1)
    overlap = b""
    private_found = False
    public_found = False
    test_found = False
    while True:
        chunk = stream.read(SCAN_CHUNK_SIZE)
        if not chunk:
            break
        data = overlap + chunk
        private_found = private_found or PEM_PRIVATE_KEY_BLOCK.search(data) is not None
        public_found = public_found or PEM_PUBLIC_KEY_MARKER.search(data) is not None
        test_found = test_found or any(marker in data for marker in TEST_BUILD_MARKER_BYTES)
        if private_found and public_found and test_found:
            break
        overlap = data[-overlap_size:] if overlap_size else b""
    return private_found, public_found, test_found


def check_archive(archive: Path) -> list[Finding]:
    """Check one archive. Returns a list of findings; empty means clean.

    Archives or entries that cannot be read fail closed with an UNREADABLE
    finding rather than being silently skipped.
    """
    findings: list[Finding] = []
    try:
        with zipfile.ZipFile(archive) as zf:
            for info in zf.infolist():
                entry = info.filename
                entry_path_findings = path_findings(entry)
                for rule, detail in entry_path_findings:
                    findings.append(Finding(str(archive), entry, rule, detail))
                if entry_path_findings or info.is_dir():
                    continue
                try:
                    with zf.open(info) as stream:
                        private_found, public_found, test_found = _scan_entry(stream)
                except Exception as exc:
                    findings.append(Finding(
                        str(archive), entry, "UNREADABLE",
                        f"entry could not be read for content scan: "
                        f"{exc.__class__.__name__}"))
                    continue
                normalized = normalize_archive_path(entry)
                if private_found:
                    findings.append(Finding(
                        str(archive), entry, "PEM_MARKER",
                        f"PEM private-key marker inside '{normalized}'"))
                if test_found:
                    findings.append(Finding(
                        str(archive), entry, "TEST_BUILD_MARKER",
                        f"test-build marker inside '{normalized}'"))
                if (normalized.lower() == PUBLIC_KEY_PEM_PATH and
                        not public_found):
                    findings.append(Finding(
                        str(archive), entry, "INVALID_PUBLIC_KEY",
                        f"expected public key PEM in '{normalized}'"))
    except zipfile.BadZipFile:
        findings.append(Finding(str(archive), "", "UNREADABLE",
                                "not a readable zip archive"))
    return findings


def format_findings(findings: Iterable[Finding]) -> str:
    lines = []
    for finding in findings:
        entry = finding.entry if finding.entry else "(archive)"
        lines.append(f"  FORBIDDEN [{finding.rule}] {entry}: {finding.detail}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    if not argv:
        print("Usage: package_guard.py <archive.zip> [<more.zips>...]")
        return 1

    all_findings: list[Finding] = []
    for argument in argv:
        archive = Path(argument)
        if not archive.exists():
            print(f"ERROR: archive not found: {archive}")
            all_findings.append(Finding(str(archive), "", "UNREADABLE",
                                        "archive not found"))
            continue
        findings = check_archive(archive)
        all_findings.extend(findings)
        if findings:
            print(f"FAILED: {archive} ({len(findings)} violation(s))")
            print(format_findings(findings))
        else:
            print(f"OK: {archive} contains no forbidden material")

    if all_findings:
        total = len(all_findings)
        print(f"Package guard: FAILED ({total} violation(s) across "
              f"{len(argv)} archive(s)); contents were NOT printed.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
