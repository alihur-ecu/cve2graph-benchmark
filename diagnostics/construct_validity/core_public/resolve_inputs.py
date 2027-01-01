#!/usr/bin/env python3
"""Resolve hashed inputs redistributed in the public repository.

This helper does not open CIRCL or CVE2ATT-CK files. It prefers
reviewer_inputs/ copies, then the historical repository paths used by the
frozen scripts, and it refuses a file whose SHA-256 does not match the pin.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
DIAG = HERE.parent
ROOT = DIAG.parents[1]
BUNDLE = DIAG / "reviewer_inputs"

PINS = {
    "cwe_zip": "3976f599e5e5200219a3108bb896d06e2a88fbb293369e1883cb423a5e9d7d50",
    "capec_zip": "8094b71c29a475fe3bae438ee56c3f7c7b0a9619a48929d38d344c14a8890c62",
    "enterprise_attack": "49528ba4cb96e9f3c228f44db4fb49fd83fee11d275ff97b7c113cb47aaeba4a",
    "kev": "67b895521e08553c59c1bc3e5aa7bd5a0cbd8130e75179984e4f7c67dfc4449c",
    "manifest": "d4254f14a1a891052522bed6041ba3eff375a04a817ff567055bd10739f49e1a",
    "nvd_2023": "a6cc906dda292d6c88f681386d11aad1b5cd1e7e6c85ba6e8901e2ffa1cbf707",
    "nvd_2024": "e1676474a81b4a83339c80d077031ef16afc64e2bf2689d3f8ec12dbf24c0c67",
    "nvd_2025": "373d3d2ce747a217defe922f25cc3f041bda5844722e0eeed1d96d4949bae028",
    "nvd_2026": "24c0c6878a574fa77b2c3cfd0075f14be447aa0952abf739d0c591b353383b8f",
    "mobile_attack": "416d79bcbba75979be40baf3c663cfde72385191f2f0cc32aff711dd38423314",
    "ics_attack": "3722c803c22e2df643938064df9c82e8dbf7a655ce7d6990a02a3d93e6282f47",
    "phase26_per_cve": "726f5e9943e3e08071158a0bc5a947cb1a0c45d291bcd9bdbaa6398a5425ef76",
    "phase26_top10": "b442d0ed8a1d61b0ba0935395746d3c753ac53911fc28d5e5a1c83c5ccb88d2c",
    "locked_splits": "a1e04943d876817b3d8b224d5cfdcd3d3870c23cfba1a078c4f3a979695061b9",
    "ctid_kev": "b57b3d382809d9159fdda6701d21f0e67a2d655444d89301caab2c39ad54bdc7",
    "ctid_original_csv": "b1daf3ed8918838e55f0f424f67fdb343882622c06d7c1c67e8a92624b19eea9",
}

FROZEN_HASHES = {
    "run_diagnostic.py": "854215f8d9a868cd7823e8fad7cd9e7073b29c70f27127284773ae9891c81765",
    "analyze_patterns.py": "4f04490c18796c8a90416473004af2ef3396f1cae419fe718f4cfff6d8b2b42b",
    "artifacts/diagnostic_report.json": "f7adefc07dddcc2cf975466902ed07d22d1831c755317d0664af0f1ce3cb40b5",
    "artifacts/hash_manifest.json": "dff81c8519af192dcc88f70e2a92fcd6a1bd94c07c033e3b0ad724925007b223",
}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def first_matching(candidates: list[Path], expected: str, label: str) -> Path:
    missing: list[str] = []
    mismatches: list[str] = []
    for path in candidates:
        if not path.is_file():
            missing.append(str(path))
            continue
        actual = sha256_file(path)
        if actual == expected:
            return path
        mismatches.append(f"{path} ({actual})")
    details = []
    if mismatches:
        details.append("hash mismatch: " + "; ".join(mismatches))
    if missing:
        details.append("missing: " + "; ".join(missing))
    raise FileNotFoundError(f"No permitted {label} matched pin {expected}. " + " | ".join(details))


def resolve_core_inputs() -> dict[str, Path]:
    snap = ROOT / "data" / "snapshot_2026-05-23"
    bundle_snap = BUNDLE / "snapshot_2026-05-23"
    resolved = {
        "cwe_zip": first_matching(
            [bundle_snap / "cwec_latest.xml.zip", snap / "cwec_latest.xml.zip"],
            PINS["cwe_zip"],
            "CWE zip",
        ),
        "capec_zip": first_matching(
            [bundle_snap / "capec_latest.xml.zip", snap / "capec_latest.xml.zip"],
            PINS["capec_zip"],
            "CAPEC zip",
        ),
        "enterprise_attack": first_matching(
            [bundle_snap / "enterprise-attack.json", snap / "enterprise-attack.json"],
            PINS["enterprise_attack"],
            "enterprise ATT&CK",
        ),
        "kev": first_matching(
            [
                bundle_snap / "known_exploited_vulnerabilities.json",
                snap / "known_exploited_vulnerabilities.json",
            ],
            PINS["kev"],
            "CISA KEV JSON",
        ),
        "manifest": first_matching(
            [bundle_snap / "manifest.json", snap / "manifest.json"],
            PINS["manifest"],
            "snapshot manifest",
        ),
        "nvd_2023": first_matching(
            [bundle_snap / "nvd" / "nvdcve-2.0-2023.json.gz", snap / "nvd" / "nvdcve-2.0-2023.json.gz"],
            PINS["nvd_2023"],
            "NVD 2023",
        ),
        "nvd_2024": first_matching(
            [bundle_snap / "nvd" / "nvdcve-2.0-2024.json.gz", snap / "nvd" / "nvdcve-2.0-2024.json.gz"],
            PINS["nvd_2024"],
            "NVD 2024",
        ),
        "nvd_2025": first_matching(
            [bundle_snap / "nvd" / "nvdcve-2.0-2025.json.gz", snap / "nvd" / "nvdcve-2.0-2025.json.gz"],
            PINS["nvd_2025"],
            "NVD 2025",
        ),
        "nvd_2026": first_matching(
            [bundle_snap / "nvd" / "nvdcve-2.0-2026.json.gz", snap / "nvd" / "nvdcve-2.0-2026.json.gz"],
            PINS["nvd_2026"],
            "NVD 2026",
        ),
        "mobile_attack": first_matching(
            [BUNDLE / "mobile-attack.json", ROOT / "data" / "mobile-attack.json"],
            PINS["mobile_attack"],
            "mobile ATT&CK",
        ),
        "ics_attack": first_matching(
            [BUNDLE / "ics-attack.json", ROOT / "data" / "ics-attack.json"],
            PINS["ics_attack"],
            "ICS ATT&CK",
        ),
        "phase26_per_cve": first_matching(
            [
                BUNDLE / "proxy_phase26" / "cve_attack_proxy_chain_per_cve.csv",
                ROOT / "outputs" / "proxy_phase26" / "cve_attack_proxy_chain_per_cve.csv",
            ],
            PINS["phase26_per_cve"],
            "Phase 26 per-CVE CSV",
        ),
        "phase26_top10": first_matching(
            [
                BUNDLE / "proxy_phase26" / "cve_attack_proxy_chain_top10.csv",
                ROOT / "outputs" / "proxy_phase26" / "cve_attack_proxy_chain_top10.csv",
            ],
            PINS["phase26_top10"],
            "Phase 26 top-10 CSV",
        ),
        "locked_splits": first_matching(
            [ROOT / "experiments" / "splits" / "cve_cwe_splits.json"],
            PINS["locked_splits"],
            "locked Task 2 split",
        ),
        "ctid_kev": first_matching(
            [DIAG / "inputs" / "ctid_kev_attack_16.1.json"],
            PINS["ctid_kev"],
            "CTID KEV mappings",
        ),
        "ctid_original_csv": first_matching(
            [DIAG / "inputs" / "ctid_attack_to_cve.csv"],
            PINS["ctid_original_csv"],
            "CTID attack_to_cve CSV",
        ),
    }
    return resolved


def assert_frozen_originals_unchanged() -> dict[str, str]:
    observed: dict[str, str] = {}
    for relative, expected in FROZEN_HASHES.items():
        path = DIAG / relative
        actual = sha256_file(path)
        observed[relative] = actual
        if actual != expected:
            raise RuntimeError(f"Frozen original changed: {relative} {actual} != {expected}")
    return observed
