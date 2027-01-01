#!/usr/bin/env python3
"""Install hashed diagnostic inputs into the paths expected by the frozen scripts.

This helper does not rescore the diagnostic, rewrite frozen artifacts, or
rebuild the historical NVD graph. It copies files from reviewer_inputs/ after
checking SHA-256 values.
"""

from __future__ import annotations

import argparse
import hashlib
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BUNDLE = HERE / "reviewer_inputs"

COPIES = (
    (
        BUNDLE / "snapshot_2026-05-23" / "cwec_latest.xml.zip",
        ROOT / "data" / "snapshot_2026-05-23" / "cwec_latest.xml.zip",
        "3976f599e5e5200219a3108bb896d06e2a88fbb293369e1883cb423a5e9d7d50",
    ),
    (
        BUNDLE / "snapshot_2026-05-23" / "capec_latest.xml.zip",
        ROOT / "data" / "snapshot_2026-05-23" / "capec_latest.xml.zip",
        "8094b71c29a475fe3bae438ee56c3f7c7b0a9619a48929d38d344c14a8890c62",
    ),
    (
        BUNDLE / "snapshot_2026-05-23" / "enterprise-attack.json",
        ROOT / "data" / "snapshot_2026-05-23" / "enterprise-attack.json",
        "49528ba4cb96e9f3c228f44db4fb49fd83fee11d275ff97b7c113cb47aaeba4a",
    ),
    (
        BUNDLE / "snapshot_2026-05-23" / "known_exploited_vulnerabilities.json",
        ROOT / "data" / "snapshot_2026-05-23" / "known_exploited_vulnerabilities.json",
        "67b895521e08553c59c1bc3e5aa7bd5a0cbd8130e75179984e4f7c67dfc4449c",
    ),
    (
        BUNDLE / "snapshot_2026-05-23" / "manifest.json",
        ROOT / "data" / "snapshot_2026-05-23" / "manifest.json",
        "d4254f14a1a891052522bed6041ba3eff375a04a817ff567055bd10739f49e1a",
    ),
    (
        BUNDLE / "snapshot_2026-05-23" / "nvd" / "nvdcve-2.0-2023.json.gz",
        ROOT / "data" / "snapshot_2026-05-23" / "nvd" / "nvdcve-2.0-2023.json.gz",
        "a6cc906dda292d6c88f681386d11aad1b5cd1e7e6c85ba6e8901e2ffa1cbf707",
    ),
    (
        BUNDLE / "snapshot_2026-05-23" / "nvd" / "nvdcve-2.0-2024.json.gz",
        ROOT / "data" / "snapshot_2026-05-23" / "nvd" / "nvdcve-2.0-2024.json.gz",
        "e1676474a81b4a83339c80d077031ef16afc64e2bf2689d3f8ec12dbf24c0c67",
    ),
    (
        BUNDLE / "snapshot_2026-05-23" / "nvd" / "nvdcve-2.0-2025.json.gz",
        ROOT / "data" / "snapshot_2026-05-23" / "nvd" / "nvdcve-2.0-2025.json.gz",
        "373d3d2ce747a217defe922f25cc3f041bda5844722e0eeed1d96d4949bae028",
    ),
    (
        BUNDLE / "snapshot_2026-05-23" / "nvd" / "nvdcve-2.0-2026.json.gz",
        ROOT / "data" / "snapshot_2026-05-23" / "nvd" / "nvdcve-2.0-2026.json.gz",
        "24c0c6878a574fa77b2c3cfd0075f14be447aa0952abf739d0c591b353383b8f",
    ),
    (
        BUNDLE / "mobile-attack.json",
        ROOT / "data" / "mobile-attack.json",
        "416d79bcbba75979be40baf3c663cfde72385191f2f0cc32aff711dd38423314",
    ),
    (
        BUNDLE / "ics-attack.json",
        ROOT / "data" / "ics-attack.json",
        "3722c803c22e2df643938064df9c82e8dbf7a655ce7d6990a02a3d93e6282f47",
    ),
    (
        BUNDLE / "proxy_phase26" / "cve_attack_proxy_chain_per_cve.csv",
        ROOT / "outputs" / "proxy_phase26" / "cve_attack_proxy_chain_per_cve.csv",
        "726f5e9943e3e08071158a0bc5a947cb1a0c45d291bcd9bdbaa6398a5425ef76",
    ),
    (
        BUNDLE / "proxy_phase26" / "cve_attack_proxy_chain_top10.csv",
        ROOT / "outputs" / "proxy_phase26" / "cve_attack_proxy_chain_top10.csv",
        "b442d0ed8a1d61b0ba0935395746d3c753ac53911fc28d5e5a1c83c5ccb88d2c",
    ),
)

REQUIRED_EXISTING = (
    (
        ROOT / "experiments" / "splits" / "cve_cwe_splits.json",
        "a1e04943d876817b3d8b224d5cfdcd3d3870c23cfba1a078c4f3a979695061b9",
    ),
    (
        HERE / "inputs" / "ctid_kev_attack_16.1.json",
        "b57b3d382809d9159fdda6701d21f0e67a2d655444d89301caab2c39ad54bdc7",
    ),
    (
        HERE / "inputs" / "circl_vulnerability_attack_techniques.jsonl",
        "6c8055021b4bd858e5c26ed8e1600465863d733874aa4e084035643f080800f9",
    ),
    (
        HERE / "inputs" / "ctid_attack_to_cve.csv",
        "b1daf3ed8918838e55f0f424f67fdb343882622c06d7c1c67e8a92624b19eea9",
    ),
)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def install(src: Path, dest: Path, expected: str, dry_run: bool) -> str:
    if not src.is_file():
        raise FileNotFoundError(f"Missing reviewer input: {src}")
    actual = sha256_file(src)
    if actual != expected:
        raise ValueError(f"Hash mismatch for {src}: {actual} != {expected}")
    if dest.exists():
        current = sha256_file(dest)
        if current == expected:
            return f"present {dest.relative_to(ROOT)}"
        raise FileExistsError(
            f"Refusing to overwrite {dest} (hash {current}, expected {expected})"
        )
    if dry_run:
        return f"would copy {src.relative_to(HERE)} -> {dest.relative_to(ROOT)}"
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dest)
    copied = sha256_file(dest)
    if copied != expected:
        raise ValueError(f"Copy hash mismatch for {dest}")
    return f"copied {dest.relative_to(ROOT)}"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    for path, expected in REQUIRED_EXISTING:
        if not path.is_file():
            print(f"MISSING {path}", file=sys.stderr)
            return 2
        actual = sha256_file(path)
        if actual != expected:
            print(f"HASH FAIL {path}: {actual} != {expected}", file=sys.stderr)
            return 2
        print(f"ok {path.relative_to(ROOT)}")

    for src, dest, expected in COPIES:
        print(install(src, dest, expected, args.dry_run))
    print("Diagnostic inputs are ready. Frozen artifacts were not modified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
