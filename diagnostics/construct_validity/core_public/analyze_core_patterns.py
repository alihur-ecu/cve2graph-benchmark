#!/usr/bin/env python3
"""Core pattern analysis that does not require CIRCL or CVE2ATT-CK.

This script reads core_public artifacts only. CIRCL sensitivity remains an
optional add-on in run_optional_dependence.py. Frozen artifacts are not
modified.
"""

from __future__ import annotations

import csv
import json
import sys
from collections import Counter, defaultdict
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
from resolve_inputs import assert_frozen_originals_unchanged, resolve_core_inputs

ARTIFACTS = HERE / "artifacts"
FROZEN_ARTIFACTS = DIAG / "artifacts"
CWE_RE = rd.CWE_RE


def write_json(path: Path, payload: Any) -> None:
    if FROZEN_ARTIFACTS.resolve() in path.resolve().parents or path.resolve() == FROZEN_ARTIFACTS.resolve():
        raise RuntimeError(f"Refusing to write frozen artifacts: {path}")
    rd.write_json(path, payload)


def write_csv(path: Path, rows: list[dict[str, Any]], fieldnames: list[str]) -> None:
    if FROZEN_ARTIFACTS.resolve() in path.resolve().parents or path.resolve() == FROZEN_ARTIFACTS.resolve():
        raise RuntimeError(f"Refusing to write frozen artifacts: {path}")
    rd.write_csv(path, rows, fieldnames)


def load_nvd_records(paths: list[Path]) -> dict[str, dict[str, Any]]:
    records: dict[str, dict[str, Any]] = {}
    for path in paths:
        data = rd.load_json_maybe_gzip(path)
        for item in data.get("vulnerabilities", []):
            record = item.get("cve", {})
            cve_id = record.get("id")
            if cve_id:
                records[cve_id] = record
    return records


def nvd_weakness_values(record: dict[str, Any]) -> list[str]:
    values: list[str] = []
    for weakness_entry in record.get("weaknesses", []):
        for description in weakness_entry.get("description", []):
            value = (description.get("value") or "").strip()
            if value:
                values.append(value)
    return values


def parent_set(ids: set[str]) -> set[str]:
    return {item.split(".", 1)[0] for item in ids}


def agreement_counts(rows: list[dict[str, Any]], mapping_type: str, rule: str) -> dict[str, Any]:
    scored = []
    for row in rows:
        native = set(row["labels"][mapping_type]["native"])
        if mapping_type != "union" and not native:
            continue
        label_info = {
            "native": native,
            "aligned": set(row["labels"][mapping_type]["aligned"]),
        }
        pred, gold = rd.match_sets(set(row["path_enterprise"]), label_info, rule)
        scored.append(rd.set_scores(pred, gold))
    return rd.summarise_agreement(scored) if scored else {"n": 0}


def main() -> None:
    assert_frozen_originals_unchanged()
    gate = json.loads((ARTIFACTS / "reconstruction_gate.json").read_text(encoding="utf-8"))
    if not gate.get("passed"):
        raise SystemExit("Reconstruction gate did not pass; core pattern analysis is blocked.")

    report = json.loads((ARTIFACTS / "diagnostic_report.json").read_text(encoding="utf-8"))
    per_cve = json.loads((ARTIFACTS / "primary_per_cve.json").read_text(encoding="utf-8"))
    generated_at = datetime.now(timezone.utc).isoformat()
    inputs = resolve_core_inputs()

    cwe_root = rd.extract_xml(inputs["cwe_zip"], ".xml")
    capec_root = rd.extract_xml(inputs["capec_zip"], ".xml")
    _, cwe_to_capec_cwe = rd.parse_cwe(cwe_root)
    cwe_to_capec_capec, capec_gold, capec_gold_ids = rd.parse_capec(capec_root)
    cwe_to_capec: dict[str, set[str]] = defaultdict(set)
    for source in (cwe_to_capec_cwe, cwe_to_capec_capec):
        for cwe_id, capecs in source.items():
            cwe_to_capec[cwe_id].update(capecs)

    enterprise = rd.parse_attack_bundle(inputs["enterprise_attack"])
    live_enterprise = set(enterprise["live"])
    nvd_records = load_nvd_records(
        [inputs["nvd_2023"], inputs["nvd_2024"], inputs["nvd_2025"], inputs["nvd_2026"]]
    )
    kev = rd.load_json_maybe_gzip(inputs["kev"])
    kev_ids = {item["cveID"] for item in kev.get("vulnerabilities", []) if item.get("cveID")}

    missing_accounting = []
    for row in report["populations"]["excluded_missing_snapshot_cwe"]:
        cve_id = row["cve_id"]
        record = nvd_records.get(cve_id, {})
        missing_accounting.append(
            {
                "cve_id": cve_id,
                "in_snapshot_nvd": cve_id in nvd_records,
                "nvd_vuln_status": record.get("vulnStatus"),
                "nvd_weakness_values": nvd_weakness_values(record),
                "numeric_snapshot_cwe": [],
                "in_locked_eligible": row["in_locked_eligible"],
                "ctid_union": row["ctid_union"],
                "reason": (
                    "Present in snapshot NVD, but the only weakness value is NVD-CWE-noinfo. "
                    "No numeric CWE is available for path reconstruction."
                ),
            }
        )

    no_capec = [row for row in per_cve if not row["capecs"]]
    capec_no_path = [row for row in per_cve if row["capecs"] and not row["complete_path"]]
    complete = [row for row in per_cve if row["complete_path"]]
    attrition_reasons = Counter()
    for row in capec_no_path:
        mapped: set[str] = set()
        for capec_id in row["capecs"]:
            mapped.update(capec_gold.get(capec_id, set()))
        if not mapped:
            attrition_reasons["capec_without_attack_taxonomy_mapping"] += 1
        elif not (mapped & live_enterprise):
            attrition_reasons["mapped_only_to_nonlive_enterprise_ids"] += 1
        else:
            attrition_reasons["other"] += 1

    revoked_gold_ids = sorted(capec_gold_ids - live_enterprise)
    cves_with_revoked_mapping = 0
    for row in per_cve:
        mapped = set()
        for capec_id in row["capecs"]:
            mapped.update(capec_gold.get(capec_id, set()))
        if mapped & set(revoked_gold_ids):
            cves_with_revoked_mapping += 1

    cwe_rows = []
    cwe_stats: dict[str, dict[str, int]] = defaultdict(lambda: {"n": 0, "reach_capec": 0, "complete_path": 0})
    for row in per_cve:
        for cwe_id in row["snapshot_cwes"]:
            cwe_stats[cwe_id]["n"] += 1
            cwe_stats[cwe_id]["reach_capec"] += int(bool(row["capecs"]))
            cwe_stats[cwe_id]["complete_path"] += int(row["complete_path"])
    for cwe_id, stats in sorted(cwe_stats.items(), key=lambda item: (-item[1]["n"], item[0])):
        cwe_rows.append(
            {
                "cwe_id": cwe_id,
                "n_primary_cves": stats["n"],
                "reach_capec": stats["reach_capec"],
                "complete_path": stats["complete_path"],
                "complete_path_rate": rd.wilson_interval(stats["complete_path"], stats["n"]),
            }
        )

    parent_only = []
    for row in complete:
        path = set(row["path_enterprise"])
        labels = set(row["labels"]["union"]["aligned"])
        exact = path & labels
        parent = parent_set(path) & parent_set(labels)
        if parent and not exact:
            parent_only.append(
                {
                    "cve_id": row["cve_id"],
                    "parent_overlap": sorted(parent),
                    "path": sorted(path),
                    "ctid_union_aligned": sorted(labels),
                    "exploitation_parent_overlap": sorted(
                        parent_set(path) & parent_set(set(row["labels"]["exploitation_technique"]["aligned"]))
                    ),
                }
            )

    alignment_changed = []
    for row in complete:
        native = set(row["labels"]["union"]["native"])
        aligned = set(row["labels"]["union"]["aligned"])
        if native != aligned:
            path = set(row["path_enterprise"])
            alignment_changed.append(
                {
                    "cve_id": row["cve_id"],
                    "native_union": sorted(native),
                    "aligned_union": sorted(aligned),
                    "native_overlap": sorted(path & native),
                    "aligned_overlap": sorted(path & aligned),
                }
            )

    agreements = []
    for row in complete:
        path = set(row["path_enterprise"])
        union_overlap = path & set(row["labels"]["union"]["aligned"])
        if not union_overlap:
            continue
        agreements.append(
            {
                "cve_id": row["cve_id"],
                "cwes": row["snapshot_cwes"],
                "path": sorted(path),
                "overlap_union": sorted(union_overlap),
                "overlap_exploitation": sorted(path & set(row["labels"]["exploitation_technique"]["aligned"])),
                "overlap_primary_impact": sorted(path & set(row["labels"]["primary_impact"]["aligned"])),
                "overlap_secondary_impact": sorted(path & set(row["labels"]["secondary_impact"]["aligned"])),
            }
        )

    secondary = [row for row in per_cve if row["in_locked_eligible"]]
    test_rows = [row for row in secondary if row["locked_split"] == "test"]
    secondary_complete = [row for row in secondary if row["complete_path"]]
    test_complete = [row for row in test_rows if row["complete_path"]]

    def population_block(rows: list[dict[str, Any]], complete_rows: list[dict[str, Any]]) -> dict[str, Any]:
        return {
            "n": len(rows),
            "complete_path": rd.wilson_interval(len(complete_rows), len(rows)),
            "unconditional_union_aligned_exact": agreement_counts(rows, "union", "version_aligned_exact"),
            "conditional_union_aligned_exact": agreement_counts(complete_rows, "union", "version_aligned_exact"),
            "conditional_union_aligned_parent": agreement_counts(complete_rows, "union", "version_aligned_parent"),
            "conditional_exploitation_aligned_exact": agreement_counts(
                complete_rows, "exploitation_technique", "version_aligned_exact"
            ),
            "conditional_primary_aligned_exact": agreement_counts(
                complete_rows, "primary_impact", "version_aligned_exact"
            ),
            "conditional_secondary_aligned_exact": agreement_counts(
                complete_rows, "secondary_impact", "version_aligned_exact"
            ),
        }

    inventory_rows = list(csv.DictReader((ARTIFACTS / "inventory_gaps.csv").open(encoding="utf-8")))
    inventory_summary = {}
    for mapping_type in (*rd.MAPPING_TYPES, "union"):
        subset = [row for row in inventory_rows if row["mapping_type"] == mapping_type]
        absent = [row for row in subset if row["in_capec_gold_inventory"] == "False"]
        inventory_summary[mapping_type] = {
            "n_techniques": len(subset),
            "absent_from_capec_gold": len(absent),
            "present_in_capec_gold": len(subset) - len(absent),
            "absent_rate": rd.wilson_interval(len(absent), len(subset)),
            "top_absent": [
                {
                    "technique_id": row["technique_id"],
                    "n_primary_cves": int(row["n_primary_cves"]),
                    "n_primary_cves_reaching_technique_in_path": int(row["n_primary_cves_reaching_technique_in_path"]),
                }
                for row in absent[:12]
            ],
        }

    path_techniques = Counter(tid for row in complete for tid in row["path_enterprise"])
    ctid_union_ids = {tid for row in per_cve for tid in row["labels"]["union"]["aligned"]}

    payload = {
        "generated_at": generated_at,
        "pathway": "core_public",
        "study_status": "core pattern analysis without CIRCL or CVE2ATT-CK",
        "gate_passed": True,
        "circl_required": False,
        "cve2attck_required": False,
        "source_catalogs": {
            "cwe_version": cwe_root.attrib.get("Version"),
            "cwe_date": cwe_root.attrib.get("Date"),
            "capec_version": capec_root.attrib.get("Version"),
            "capec_date": capec_root.attrib.get("Date"),
            "capec_name": capec_root.attrib.get("Name"),
            "enterprise_attack_version": enterprise["collection_version"],
            "kev_catalog_version": kev.get("catalogVersion"),
            "kev_count": kev.get("count"),
            "kev_2023_plus": sum(1 for cve_id in kev_ids if (rd.year_of(cve_id) or 0) >= 2023),
            "ctid_kev_in_snapshot_kev": 419,
            "kev_2023_plus_without_ctid": sum(
                1 for cve_id in kev_ids if (rd.year_of(cve_id) or 0) >= 2023
            )
            - 204,
        },
        "missing_cwe_accounting": missing_accounting,
        "coverage_attrition_primary": {
            "n": 201,
            "no_capec_bridge": rd.wilson_interval(len(no_capec), 201),
            "capec_without_live_enterprise_path": rd.wilson_interval(len(capec_no_path), 201),
            "complete_enterprise_path": rd.wilson_interval(len(complete), 201),
            "capec_no_path_reasons": dict(attrition_reasons),
            "top_cwes_without_capec": Counter(cwe for row in no_capec for cwe in row["snapshot_cwes"]).most_common(8),
        },
        "capec_attack_inventory": {
            "capec_gold_ids": len(capec_gold_ids),
            "capec_gold_ids_live_enterprise": len(capec_gold_ids & live_enterprise),
            "capec_gold_ids_not_live_enterprise": revoked_gold_ids,
            "primary_cves_with_revoked_or_nonlive_capec_mapping": cves_with_revoked_mapping,
            "t1190_in_capec_xml": False,
        },
        "cwe_class_coverage": cwe_rows,
        "parent_only_union_hits": parent_only,
        "alignment_changed_complete_path_cves": alignment_changed,
        "complete_path_agreements_by_mapping_type": agreements,
        "secondary_locked_eligible": population_block(secondary, secondary_complete),
        "secondary_locked_test": population_block(test_rows, test_complete),
        "locked_cwe_agreement_on_eligible_overlap": {
            "n": len(secondary),
            "agree": sum(1 for row in secondary if row["cwe_source_agree_if_locked"] is True),
            "disagree": [
                row["cve_id"] for row in secondary if row["cwe_source_agree_if_locked"] is False
            ],
        },
        "circl_sensitivity": {
            "status": "optional_not_run",
            "note": (
                "CIRCL CWE and technique checks are optional. They are not required for "
                "the core headlines. Run run_optional_dependence.py if the pinned CIRCL "
                "JSONL is supplied."
            ),
        },
        "inventory_summary": inventory_summary,
        "path_technique_profile": {
            "distinct_path_techniques_on_complete_paths": len(path_techniques),
            "path_techniques_also_in_primary_ctid_union": sorted(set(path_techniques) & ctid_union_ids),
            "top_path_techniques": path_techniques.most_common(15),
            "complete_path_exploitation_label_counts": Counter(
                tid for row in complete for tid in row["labels"]["exploitation_technique"]["aligned"]
            ).most_common(12),
            "complete_paths_with_t1190_exploitation_label": sum(
                1 for row in complete if "T1190" in row["labels"]["exploitation_technique"]["native"]
            ),
        },
        "prediction_scope": {
            "phase27_rankings_archived": False,
            "phase27_reconstruction_attempted": False,
            "reason": (
                "Phase 27 ranking reconstruction in the archived experiment scripts loads Neo4j. "
                "Saved Phase 26 top-10 lists remain the only prediction case series."
            ),
        },
    }

    write_json(ARTIFACTS / "pattern_analysis.json", payload)
    write_json(ARTIFACTS / "missing_cwe_accounting.json", missing_accounting)
    write_csv(
        ARTIFACTS / "cwe_class_coverage.csv",
        [
            {
                "cwe_id": row["cwe_id"],
                "n_primary_cves": row["n_primary_cves"],
                "reach_capec": row["reach_capec"],
                "complete_path": row["complete_path"],
                "complete_path_rate": row["complete_path_rate"]["rate"],
                "wilson_low": row["complete_path_rate"]["low"],
                "wilson_high": row["complete_path_rate"]["high"],
            }
            for row in cwe_rows
        ],
        [
            "cwe_id",
            "n_primary_cves",
            "reach_capec",
            "complete_path",
            "complete_path_rate",
            "wilson_low",
            "wilson_high",
        ],
    )
    write_json(
        ARTIFACTS / "hash_manifest.json",
        {
            "run_core_diagnostic.py": rd.sha256_file(HERE / "run_core_diagnostic.py"),
            "analyze_core_patterns.py": rd.sha256_file(HERE / "analyze_core_patterns.py"),
            "resolve_inputs.py": rd.sha256_file(HERE / "resolve_inputs.py"),
            "reconstruction_gate.json": rd.sha256_file(ARTIFACTS / "reconstruction_gate.json"),
            "diagnostic_report.json": rd.sha256_file(ARTIFACTS / "diagnostic_report.json"),
            "primary_per_cve.json": rd.sha256_file(ARTIFACTS / "primary_per_cve.json"),
            "pattern_analysis.json": rd.sha256_file(ARTIFACTS / "pattern_analysis.json"),
            "frozen_run_diagnostic.py": rd.sha256_file(DIAG / "run_diagnostic.py"),
            "frozen_analyze_patterns.py": rd.sha256_file(DIAG / "analyze_patterns.py"),
            "frozen_diagnostic_report.json": rd.sha256_file(FROZEN_ARTIFACTS / "diagnostic_report.json"),
        },
    )
    assert_frozen_originals_unchanged()
    print(
        json.dumps(
            {
                "missing_cwe": [row["cve_id"] for row in missing_accounting],
                "no_capec": len(no_capec),
                "capec_no_path": len(capec_no_path),
                "parent_only": [row["cve_id"] for row in parent_only],
                "secondary_complete": len(secondary_complete),
                "circl_required": False,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
