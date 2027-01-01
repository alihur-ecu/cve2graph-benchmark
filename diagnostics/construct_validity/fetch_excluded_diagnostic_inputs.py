#!/usr/bin/env python3
"""Verify or retrieve diagnostic inputs not redistributed in this repository.

CIRCL is not downloaded here: the official current publication is parquet,
while the frozen diagnostic pin is a local JSONL export.

CVE2ATT-CK files may be downloaded from the pinned GitHub commit. A file is
installed only after its SHA-256 matches. This script does not grant a
licence to redistribute those files.
"""

from __future__ import annotations

import argparse
import hashlib
import ssl
import sys
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
INPUTS = HERE / "inputs"
CVE2_DIR = INPUTS / "CVE2ATT-CK"
COMMIT = "417e4c6f7071bc8542d03e6bc0b1a6a71f10c42f"
BASE = f"https://raw.githubusercontent.com/readerbench/CVE2ATT-CK/{COMMIT}"

CIRCL = {
    "path": INPUTS / "circl_vulnerability_attack_techniques.jsonl",
    "sha256": "6c8055021b4bd858e5c26ed8e1600465863d733874aa4e084035643f080800f9",
}

CVE2ATTCK = (
    ("X_train.csv", "f0440ec950f30fde53ce5b9839b7070699b0edf2eb07997d3c9c5bdace7e23c2"),
    ("y_train.csv", "e5275ec5c26b983c83b2d56c1d75d4d496c1a0f17fc6f7fc0d02d396a2cce767"),
    ("X_test.csv", "b21a7ef6be4c5255698ba818ac84d5cbdf268c3b92d20d3185f85df28793a3ed"),
    ("y_test.csv", "596b19369a649271c4473ac27ef38fa5301c221694a5e81d2d5e98a39c44b925"),
)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def download(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "cve2graph-compliant-fetch"})
    context = ssl.create_default_context()
    with urllib.request.urlopen(request, context=context, timeout=120) as response:
        return response.read()


def verify_local() -> int:
    failures = 0
    circl = CIRCL["path"]
    if circl.is_file() and sha256_file(circl) == CIRCL["sha256"]:
        print(f"OK {circl.relative_to(HERE)}")
    else:
        print(f"MISSING_OR_MISMATCH {circl.relative_to(HERE)}", file=sys.stderr)
        failures += 1
    for name, expected in CVE2ATTCK:
        path = CVE2_DIR / name
        if path.is_file() and sha256_file(path) == expected:
            print(f"OK {path.relative_to(HERE)}")
        else:
            print(f"MISSING_OR_MISMATCH {path.relative_to(HERE)}", file=sys.stderr)
            failures += 1
    return 1 if failures else 0


def download_cve2attck() -> int:
    failures = 0
    CVE2_DIR.mkdir(parents=True, exist_ok=True)
    for name, expected in CVE2ATTCK:
        dest = CVE2_DIR / name
        url = f"{BASE}/{name}"
        if dest.is_file() and sha256_file(dest) == expected:
            print(f"present {dest.relative_to(HERE)}")
            continue
        try:
            data = download(url)
        except Exception as exc:  # noqa: BLE001
            print(f"DOWNLOAD FAIL {name}: {exc}", file=sys.stderr)
            failures += 1
            continue
        actual = sha256_bytes(data)
        if actual != expected:
            print(
                f"HASH MISMATCH {name}: downloaded {actual}, expected {expected}",
                file=sys.stderr,
            )
            failures += 1
            continue
        dest.write_bytes(data)
        print(f"installed {dest.relative_to(HERE)}")
    return 1 if failures else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify-local", action="store_true")
    parser.add_argument("--download-cve2attck", action="store_true")
    args = parser.parse_args()
    if not args.verify_local and not args.download_cve2attck:
        parser.error("Specify --verify-local and/or --download-cve2attck")
    status = 0
    if args.verify_local:
        status |= verify_local()
    if args.download_cve2attck:
        status |= download_cve2attck()
    return status


if __name__ == "__main__":
    raise SystemExit(main())
