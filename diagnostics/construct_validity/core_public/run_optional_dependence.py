#!/usr/bin/env python3
"""Optional CIRCL and CVE2ATT-CK dependence checks.

These checks are not required for the core CTID headlines. If the pinned
files are absent, this script records that fact and exits successfully.
If the files are present, it writes optional outputs under
core_public/artifacts/optional/. Frozen artifacts are not modified.
"""

from __future__ import annotations

import json
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
DIAG = HERE.parent
if str(DIAG) not in sys.path:
    sys.path.insert(0, str(DIAG))
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import run_diagnostic as rd
from resolve_inputs import assert_frozen_originals_unchanged, resolve_core_inputs, sha256_file

ARTIFACTS = HERE / "artifacts"
OPTIONAL = ARTIFACTS / "optional"
INPUTS = DIAG / "inputs"
CIRCL = INPUTS / "circl_vulnerability_attack_techniques.jsonl"
CVE2_DIR = INPUTS / "CVE2ATT-CK"
CVE2_FILES = ("X_train.csv", "y_train.csv", "X_test.csv", "y_test.csv")
CIRCL_PIN = "6c8055021b4bd858e5c26ed8e1600465863d733874aa4e084035643f080800f9"
CVE2_PINS = {
    "X_train.csv": "f0440ec950f30fde53ce5b9839b7070699b0edf2eb07997d3c9c5bdace7e23c2",
    "y_train.csv": "e5275ec5c26b983c83b2d56c1d75d4d496c1a0f17fc6f7fc0d02d396a2cce767",
    "X_test.csv": "b21a7ef6be4c5255698ba818ac84d5cbdf268c3b92d20d3185f85df28793a3ed",
    "y_test.csv": "596b19369a649271c4473ac27ef38fa5301c221694a5e81d2d5e98a39c44b925",
}


def circl_available() -> tuple[bool, str]:
    if not CIRCL.is_file():
        return False, "CIRCL JSONL is absent"
    actual = sha256_file(CIRCL)
    if actual != CIRCL_PIN:
        return False, f"CIRCL JSONL hash mismatch: {actual}"
    return True, "present"


def cve2attck_available() -> tuple[bool, str]:
    missing = [name for name in CVE2_FILES if not (CVE2_DIR / name).is_file()]
    if missing:
        return False, "CVE2ATT-CK files absent: " + ", ".join(missing)
    mismatches = []
    for name, expected in CVE2_PINS.items():
        actual = sha256_file(CVE2_DIR / name)
        if actual != expected:
            mismatches.append(f"{name} {actual}")
    if mismatches:
        return False, "CVE2ATT-CK hash mismatch: " + "; ".join(mismatches)
    return True, "present"


def load_circl() -> dict[str, dict[str, Any]]:
    circl: dict[str, dict[str, Any]] = {}
    with CIRCL.open(encoding="utf-8") as handle:
        for line in handle:
            record = json.loads(line)
            circl[record["id"]] = record
    return circl


def load_public_cve2attck() -> list[dict[str, Any]]:
    import csv

    rows: list[dict[str, Any]] = []
    for split in ("train", "test"):
        with (CVE2_DIR / f"X_{split}.csv").open(newline="", encoding="utf-8") as handle:
            x_rows = list(csv.reader(handle))
        if x_rows and [cell.strip().lower() for cell in x_rows[0][:2]] == ["name", "text"]:
            x_rows = x_rows[1:]
        with (CVE2_DIR / f"y_{split}.csv").open(newline="", encoding="utf-8") as handle:
            y_rows = list(csv.reader(handle))
        labels = y_rows[0]
        for x_row, y_row in zip(x_rows, y_rows[1:]):
            active = [label for label, value in zip(labels, y_row) if value.strip() == "1"]
            rows.append({"split": split, "cve_id": x_row[0].strip(), "label_names": active})
    return rows


def pairwise_dependence(left: dict[str, set[str]], right: dict[str, set[str]]) -> dict[str, Any]:
    shared = sorted(set(left) & set(right))
    jacs = []
    exact = 0
    any_overlap = 0
    for cve_id in shared:
        a = left[cve_id]
        b = right[cve_id]
        if not a or not b:
            continue
        jacs.append(rd.jaccard(a, b))
        exact += int(a == b)
        any_overlap += int(bool(a & b))
    n = len(jacs)
    return {
        "shared_cves": len(shared),
        "scored_cves": n,
        "any_overlap": rd.wilson_interval(any_overlap, n) if n else None,
        "exact_match": rd.wilson_interval(exact, n) if n else None,
        "jaccard": rd.bootstrap_mean_interval(jacs) if n else None,
    }


def main() -> None:
    assert_frozen_originals_unchanged()
    OPTIONAL.mkdir(parents=True, exist_ok=True)
    circl_ok, circl_status = circl_available()
    cve2_ok, cve2_status = cve2attck_available()
    payload: dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "pathway": "optional_dependence",
        "required_for_core_headlines": False,
        "circl": {"available": circl_ok, "status": circl_status},
        "cve2attck": {"available": cve2_ok, "status": cve2_status},
        "note": (
            "These comparisons measure source dependence. They are not independent "
            "replications of CTID and they do not change the core headlines."
        ),
    }

    if not circl_ok and not cve2_ok:
        payload["status"] = "skipped"
        rd.write_json(OPTIONAL / "dependence.json", payload)
        print(json.dumps(payload, indent=2))
        return

    inputs = resolve_core_inputs()
    enterprise = rd.parse_attack_bundle(inputs["enterprise_attack"])
    live_enterprise = set(enterprise["live"])
    successors = enterprise["successors"]
    ctid, _ = rd.parse_ctid_kev(inputs["ctid_kev"])
    old_ctid = rd.parse_ctid_csv(inputs["ctid_original_csv"])
    per_cve_path = ARTIFACTS / "primary_per_cve.json"
    per_cve = json.loads(per_cve_path.read_text(encoding="utf-8")) if per_cve_path.is_file() else []

    if circl_ok:
        circl = load_circl()
        circl_vs_ctid = []
        for cve_id, labels in ctid.items():
            if cve_id not in circl:
                continue
            circl_set = set(circl[cve_id].get("techniques") or [])
            aligned = rd.align_label_set(set(labels["union"]), successors, live_enterprise)["aligned"]
            circl_vs_ctid.append(
                {
                    "cve_id": cve_id,
                    "jaccard_native": rd.jaccard(circl_set, set(labels["union"])),
                    "jaccard_aligned": rd.jaccard(circl_set, aligned),
                    "exact_aligned": circl_set == aligned,
                }
            )
        circl_tech = {cve_id: set(record.get("techniques") or []) for cve_id, record in circl.items()}
        payload["circl_vs_ctid_kev_native"] = {
            "n": len(circl_vs_ctid),
            "mean_jaccard_native": round(
                sum(row["jaccard_native"] for row in circl_vs_ctid) / len(circl_vs_ctid), 6
            )
            if circl_vs_ctid
            else None,
            "mean_jaccard_aligned": round(
                sum(row["jaccard_aligned"] for row in circl_vs_ctid) / len(circl_vs_ctid), 6
            )
            if circl_vs_ctid
            else None,
            "exact_aligned": rd.wilson_interval(
                sum(1 for row in circl_vs_ctid if row["exact_aligned"]), len(circl_vs_ctid)
            )
            if circl_vs_ctid
            else None,
        }
        payload["circl_vs_original_ctid_csv"] = pairwise_dependence(circl_tech, old_ctid)

        if per_cve:
            circl_cwe_agree = 0
            circl_complete = 0
            circl_union_overlap = 0
            capec_root = rd.extract_xml(inputs["capec_zip"], ".xml")
            cwe_root = rd.extract_xml(inputs["cwe_zip"], ".xml")
            _, cwe_to_capec_cwe = rd.parse_cwe(cwe_root)
            cwe_to_capec_capec, capec_gold, _ = rd.parse_capec(capec_root)
            cwe_to_capec: dict[str, set[str]] = defaultdict(set)
            for source in (cwe_to_capec_cwe, cwe_to_capec_capec):
                for cwe_id, capecs in source.items():
                    cwe_to_capec[cwe_id].update(capecs)
            for row in per_cve:
                record = circl[row["cve_id"]]
                circl_cwes = set()
                for item in record.get("cwes") or []:
                    match = rd.CWE_RE.search(str(item))
                    if match:
                        circl_cwes.add(f"CWE-{int(match.group(1))}")
                if circl_cwes == set(row["snapshot_cwes"]):
                    circl_cwe_agree += 1
                _, path = rd.path_sets(circl_cwes, cwe_to_capec, capec_gold, live_enterprise)
                if path:
                    circl_complete += 1
                    if path & set(row["labels"]["union"]["aligned"]):
                        circl_union_overlap += 1
            payload["circl_sensitivity"] = {
                "circl_cwe_agree_snapshot_nvd": rd.wilson_interval(circl_cwe_agree, len(per_cve)),
                "paths_from_circl_cwe_complete": rd.wilson_interval(circl_complete, len(per_cve)),
                "unconditional_union_overlap": rd.wilson_interval(circl_union_overlap, len(per_cve)),
            }

    if cve2_ok:
        public_rows = load_public_cve2attck()
        live_bundle = rd.load_json_maybe_gzip(inputs["enterprise_attack"])
        enterprise_names = defaultdict(set)
        for obj in live_bundle.get("objects", []):
            if obj.get("type") != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
                continue
            technique_id = None
            for ref in obj.get("external_references", []):
                if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                    technique_id = rd.normalize_attack_id(ref["external_id"])
                    break
            if technique_id:
                enterprise_names[(obj.get("name") or "").strip().lower()].add(technique_id)
        public_by_cve: dict[str, set[str]] = defaultdict(set)
        for row in public_rows:
            for name in row["label_names"]:
                public_by_cve[row["cve_id"]].update(enterprise_names.get(name.strip().lower(), set()))
        payload["cve2attck_enterprise_vs_original_ctid"] = pairwise_dependence(public_by_cve, old_ctid)
        if circl_ok:
            payload["cve2attck_enterprise_vs_circl"] = pairwise_dependence(public_by_cve, circl_tech)

    payload["status"] = "ran"
    rd.write_json(OPTIONAL / "dependence.json", payload)
    assert_frozen_originals_unchanged()
    print(json.dumps({"status": payload["status"], "circl": circl_status, "cve2attck": cve2_status}, indent=2))


if __name__ == "__main__":
    main()
