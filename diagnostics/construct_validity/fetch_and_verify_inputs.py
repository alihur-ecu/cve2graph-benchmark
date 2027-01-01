#!/usr/bin/env python3
"""Fetch official diagnostic source files and install only hash-matching copies.

Live NVD, KEV, and CWE "latest" downloads are expected to drift from the
23 May 2026 snapshot. A mismatch is reported and is not installed. Prefer the
redistributed files in reviewer_inputs/ when a live download has drifted.

This script does not rebuild the historical 2008-2022 NVD graph.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import shutil
import ssl
import sys
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BUNDLE = HERE / "reviewer_inputs"

# stored-byte hashes are the Appendix B / snapshot pins.
# content hashes are SHA-256 of uncompressed ATT&CK 19.1 JSON, checked on
# 31 December 2026 against the official versioned GitHub files.
SOURCES = (
    {
        "name": "cwe",
        "url": "https://cwe.mitre.org/data/xml/cwec_v4.20.xml.zip",
        "dest": ROOT / "data" / "snapshot_2026-05-23" / "cwec_latest.xml.zip",
        "bundle": BUNDLE / "snapshot_2026-05-23" / "cwec_latest.xml.zip",
        "sha256": "3976f599e5e5200219a3108bb896d06e2a88fbb293369e1883cb423a5e9d7d50",
    },
    {
        "name": "capec",
        "url": "https://capec.mitre.org/data/xml/views/1000.xml.zip",
        "dest": ROOT / "data" / "snapshot_2026-05-23" / "capec_latest.xml.zip",
        "bundle": BUNDLE / "snapshot_2026-05-23" / "capec_latest.xml.zip",
        "sha256": "8094b71c29a475fe3bae438ee56c3f7c7b0a9619a48929d38d344c14a8890c62",
    },
    {
        "name": "attack-enterprise",
        "url": "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/v19.1/enterprise-attack/enterprise-attack-19.1.json",
        "dest": ROOT / "data" / "snapshot_2026-05-23" / "enterprise-attack.json",
        "bundle": BUNDLE / "snapshot_2026-05-23" / "enterprise-attack.json",
        "sha256": "49528ba4cb96e9f3c228f44db4fb49fd83fee11d275ff97b7c113cb47aaeba4a",
        "content_sha256": "bdf1ce86a4e604214c5076d37ae4dcb322678afc528df8492e6fdc1b554f5da3",
        "gzip_snapshot": True,
    },
    {
        "name": "attack-mobile",
        "url": "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/v19.1/mobile-attack/mobile-attack-19.1.json",
        "dest": ROOT / "data" / "mobile-attack.json",
        "bundle": BUNDLE / "mobile-attack.json",
        "sha256": "416d79bcbba75979be40baf3c663cfde72385191f2f0cc32aff711dd38423314",
        "content_sha256": "423cbceb604770c8997845151fe7cc4813de01033b8cc50c84dd3bd0d96d8322",
        "gzip_snapshot": True,
    },
    {
        "name": "attack-ics",
        "url": "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/v19.1/ics-attack/ics-attack-19.1.json",
        "dest": ROOT / "data" / "ics-attack.json",
        "bundle": BUNDLE / "ics-attack.json",
        "sha256": "3722c803c22e2df643938064df9c82e8dbf7a655ce7d6990a02a3d93e6282f47",
        "content_sha256": "a91f659d6d03095e84089630b098edb2ed9d5cd5b1ea41369b27846cd32f2a43",
        "gzip_snapshot": True,
    },
    {
        "name": "nvd-2023",
        "url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2023.json.gz",
        "dest": ROOT / "data" / "snapshot_2026-05-23" / "nvd" / "nvdcve-2.0-2023.json.gz",
        "bundle": BUNDLE / "snapshot_2026-05-23" / "nvd" / "nvdcve-2.0-2023.json.gz",
        "sha256": "a6cc906dda292d6c88f681386d11aad1b5cd1e7e6c85ba6e8901e2ffa1cbf707",
    },
    {
        "name": "nvd-2024",
        "url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2024.json.gz",
        "dest": ROOT / "data" / "snapshot_2026-05-23" / "nvd" / "nvdcve-2.0-2024.json.gz",
        "bundle": BUNDLE / "snapshot_2026-05-23" / "nvd" / "nvdcve-2.0-2024.json.gz",
        "sha256": "e1676474a81b4a83339c80d077031ef16afc64e2bf2689d3f8ec12dbf24c0c67",
    },
    {
        "name": "nvd-2025",
        "url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2025.json.gz",
        "dest": ROOT / "data" / "snapshot_2026-05-23" / "nvd" / "nvdcve-2.0-2025.json.gz",
        "bundle": BUNDLE / "snapshot_2026-05-23" / "nvd" / "nvdcve-2.0-2025.json.gz",
        "sha256": "373d3d2ce747a217defe922f25cc3f041bda5844722e0eeed1d96d4949bae028",
    },
    {
        "name": "nvd-2026",
        "url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2026.json.gz",
        "dest": ROOT / "data" / "snapshot_2026-05-23" / "nvd" / "nvdcve-2.0-2026.json.gz",
        "bundle": BUNDLE / "snapshot_2026-05-23" / "nvd" / "nvdcve-2.0-2026.json.gz",
        "sha256": "24c0c6878a574fa77b2c3cfd0075f14be447aa0952abf739d0c591b353383b8f",
    },
    {
        "name": "kev",
        "url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        "dest": ROOT / "data" / "snapshot_2026-05-23" / "known_exploited_vulnerabilities.json",
        "bundle": BUNDLE / "snapshot_2026-05-23" / "known_exploited_vulnerabilities.json",
        "sha256": "67b895521e08553c59c1bc3e5aa7bd5a0cbd8130e75179984e4f7c67dfc4449c",
    },
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "cve2graph-diagnostic-fetch"})
    context = ssl.create_default_context()
    with urllib.request.urlopen(request, context=context, timeout=120) as response:
        return response.read()


def maybe_decompress(data: bytes) -> bytes:
    if data[:2] == b"\x1f\x8b":
        return gzip.decompress(data)
    return data


def install_bytes(dest: Path, data: bytes, expected: str) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists():
        current = sha256_file(dest)
        if current == expected:
            print(f"present {dest.relative_to(ROOT)}")
            return
        raise FileExistsError(f"Refusing to overwrite {dest} (hash {current})")
    dest.write_bytes(data)
    actual = sha256_file(dest)
    if actual != expected:
        dest.unlink()
        raise ValueError(f"Installed hash mismatch for {dest}")
    print(f"installed {dest.relative_to(ROOT)}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--download", action="store_true", help="Attempt official downloads")
    parser.add_argument(
        "--from-bundle",
        action="store_true",
        help="Install the redistributed hashed files instead of downloading",
    )
    args = parser.parse_args()
    if not args.download and not args.from_bundle:
        parser.error("Specify --from-bundle and/or --download")

    failures = 0
    for item in SOURCES:
        dest = item["dest"]
        expected = item["sha256"]
        if dest.exists() and sha256_file(dest) == expected:
            print(f"present {item['name']}")
            continue
        if args.from_bundle:
            bundle = item["bundle"]
            if not bundle.is_file():
                print(f"MISSING bundle file for {item['name']}: {bundle}", file=sys.stderr)
                failures += 1
                continue
            data = bundle.read_bytes()
            if sha256_bytes(data) != expected:
                print(f"BUNDLE HASH FAIL {item['name']}", file=sys.stderr)
                failures += 1
                continue
            install_bytes(dest, data, expected)
            continue
        if not args.download:
            print(f"MISSING {item['name']}", file=sys.stderr)
            failures += 1
            continue
        try:
            data = download(item["url"])
        except Exception as exc:  # noqa: BLE001
            print(f"DOWNLOAD FAIL {item['name']}: {exc}", file=sys.stderr)
            failures += 1
            continue
        stored = sha256_bytes(data)
        if stored == expected:
            install_bytes(dest, data, expected)
            continue
        content_expected = item.get("content_sha256")
        if content_expected and sha256_bytes(maybe_decompress(data)) == content_expected:
            print(
                f"CONTENT MATCH {item['name']}: uncompressed ATT&CK 19.1 matches the "
                "snapshot content, but stored bytes differ from the gzip pin. "
                "Use reviewer_inputs/ to reproduce frozen stored-byte hashes."
            )
            # Install the redistributed gzip snapshot so frozen hashes remain reproducible.
            bundle = item["bundle"]
            if bundle.is_file() and sha256_file(bundle) == expected:
                install_bytes(dest, bundle.read_bytes(), expected)
            else:
                print(
                    f"NOT INSTALLED {item['name']}: gzip snapshot pin unavailable",
                    file=sys.stderr,
                )
                failures += 1
            continue
        print(
            f"HASH MISMATCH {item['name']}: downloaded {stored}, expected {expected}. "
            "Live source has drifted. Use reviewer_inputs/.",
            file=sys.stderr,
        )
        failures += 1
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
