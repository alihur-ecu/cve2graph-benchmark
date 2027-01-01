#!/usr/bin/env python3
"""Core CTID construct-validity diagnostic from permitted public-candidate files.

This pathway is separate from the frozen scripts. It reconstructs the same
source-published paths and CTID agreement headlines without opening CIRCL or
CVE2ATT-CK files. It writes only under core_public/artifacts/. Frozen scripts,
frozen artifacts, locked scores, and original scientific results are not
modified.

CTID is a curated comparator, not operational ground truth. Path recovery,
curated-label agreement, and operational correctness remain distinct.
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
from resolve_inputs import assert_frozen_originals_unchanged, resolve_core_inputs, sha256_file

ARTIFACTS = HERE / "artifacts"
FROZEN_ARTIFACTS = DIAG / "artifacts"


def write_json(path: Path, payload: Any) -> None:
    if FROZEN_ARTIFACTS.resolve() in path.resolve().parents or path.resolve() == FROZEN_ARTIFACTS.resolve():
        raise RuntimeError(f"Refusing to write frozen artifacts: {path}")
    rd.write_json(path, payload)


def write_csv(path: Path, rows: list[dict[str, Any]], fieldnames: list[str]) -> None:
    if FROZEN_ARTIFACTS.resolve() in path.resolve().parents or path.resolve() == FROZEN_ARTIFACTS.resolve():
        raise RuntimeError(f"Refusing to write frozen artifacts: {path}")
    rd.write_csv(path, rows, fieldnames)


def main() -> None:
    frozen_before = assert_frozen_originals_unchanged()
    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    generated_at = datetime.now(timezone.utc).isoformat()
    inputs = resolve_core_inputs()

    cwe_root = rd.extract_xml(inputs["cwe_zip"], ".xml")
    capec_root = rd.extract_xml(inputs["capec_zip"], ".xml")
    cwe_desc, cwe_to_capec_cwe = rd.parse_cwe(cwe_root)
    cwe_to_capec_capec, capec_gold, capec_gold_ids = rd.parse_capec(capec_root)
    cwe_to_capec: dict[str, set[str]] = defaultdict(set)
    for source in (cwe_to_capec_cwe, cwe_to_capec_capec):
        for cwe_id, capecs in source.items():
            cwe_to_capec[cwe_id].update(capecs)

    enterprise = rd.parse_attack_bundle(inputs["enterprise_attack"])
    mobile = rd.parse_attack_bundle(inputs["mobile_attack"])
    ics = rd.parse_attack_bundle(inputs["ics_attack"])
    live_enterprise = set(enterprise["live"])
    live_all = set(enterprise["live"]) | set(mobile["live"]) | set(ics["live"])

    splits = json.loads(inputs["locked_splits"].read_text(encoding="utf-8"))
    gold_by_cve = {cve_id: set(cwes) for cve_id, cwes in splits["gold_by_cve"].items()}
    test_ids = list(splits["test"])
    train_ids = set(splits["train"])
    val_ids = set(splits["val"])

    nvd_cwes = rd.load_nvd_cwes(
        [inputs["nvd_2023"], inputs["nvd_2024"], inputs["nvd_2025"], inputs["nvd_2026"]]
    )

    archived_counts: dict[str, int] = {}
    with inputs["phase26_per_cve"].open(encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            if row["method"] == "predicted_cwe_capec_ranker_proxy_chain":
                archived_counts[row["cve_id"]] = int(row["proxy_gold_technique_count"])

    n_rankable = 0
    n_capec = 0
    n_attack = 0
    mismatches: list[dict[str, Any]] = []
    for cve_id in test_ids:
        cwes = gold_by_cve.get(cve_id, set())
        rankable = {cwe_id for cwe_id in cwes if (cwe_desc.get(cwe_id) or "").strip()}
        if rankable:
            n_rankable += 1
        capecs, techniques = rd.path_sets(cwes, cwe_to_capec, capec_gold, live_all)
        if capecs:
            n_capec += 1
        if techniques:
            n_attack += 1
        archived = archived_counts.get(cve_id)
        if archived is not None and archived != len(techniques):
            mismatches.append(
                {
                    "cve_id": cve_id,
                    "archived": archived,
                    "reconstructed": len(techniques),
                }
            )

    gate = {
        "locked_test_n": len(test_ids),
        "rankable_cwe": n_rankable,
        "reach_capec": n_capec,
        "reach_live_attack": n_attack,
        "archived_funnel": {"cwe": 2000, "capec": 1565, "attack": 623},
        "gold_size_matches": len(archived_counts) - len(mismatches),
        "gold_size_n": len(archived_counts),
        "gold_size_mismatches": mismatches,
        "passed": (
            len(test_ids) == 2000
            and n_rankable == 2000
            and n_capec == 1565
            and n_attack == 623
            and len(archived_counts) == 623
            and not mismatches
        ),
    }
    write_json(ARTIFACTS / "reconstruction_gate.json", gate)
    if not gate["passed"]:
        write_json(
            ARTIFACTS / "STOPPED.json",
            {
                "reason": "Reconstruction failed to reproduce the locked Task 3 funnel or gold-set sizes.",
                "gate": gate,
            },
        )
        print(json.dumps({"stopped": True, "gate": gate}, indent=2))
        raise SystemExit(2)

    ctid, ctid_meta = rd.parse_ctid_kev(inputs["ctid_kev"])
    successors = enterprise["successors"]
    alignment_table = []
    unresolved_ids: set[str] = set()
    replaced_ids: dict[str, list[str]] = {}
    for technique_id in sorted({tid for labels in ctid.values() for tid in labels["union"]}):
        resolved = rd.resolve_revoked(technique_id, successors, live_enterprise)
        alignment_table.append(resolved)
        if resolved["status"] == "revoked_replaced":
            replaced_ids[technique_id] = resolved["aligned_ids"]
        if resolved["unresolved"]:
            unresolved_ids.add(technique_id)

    ctid_2023 = sorted(cve_id for cve_id in ctid if (rd.year_of(cve_id) or 0) >= 2023)
    missing_cwe = []
    primary_ids = []
    per_cve_rows: list[dict[str, Any]] = []
    for cve_id in ctid_2023:
        snap_cwes = set(nvd_cwes.get(cve_id, set()))
        locked_cwes = set(gold_by_cve.get(cve_id, set()))
        if not snap_cwes:
            missing_cwe.append(
                {
                    "cve_id": cve_id,
                    "year": rd.year_of(cve_id),
                    "in_locked_eligible": cve_id in gold_by_cve,
                    "locked_split": (
                        "train"
                        if cve_id in train_ids
                        else "val"
                        if cve_id in val_ids
                        else "test"
                        if cve_id in set(test_ids)
                        else None
                    ),
                    "ctid_union": sorted(ctid[cve_id]["union"]),
                    "snapshot_nvd_cwes": [],
                    "locked_gold_cwes": sorted(locked_cwes),
                    "reason": "No snapshot NVD CWE assignment; excluded from the primary evaluable population.",
                }
            )
            continue
        primary_ids.append(cve_id)
        capecs, path_all = rd.path_sets(snap_cwes, cwe_to_capec, capec_gold, live_all)
        _, path_ent = rd.path_sets(snap_cwes, cwe_to_capec, capec_gold, live_enterprise)
        label_info = {
            key: rd.align_label_set(set(ctid[cve_id].get(key, set())), successors, live_enterprise)
            for key in (*rd.MAPPING_TYPES, "union")
        }
        per_cve_rows.append(
            {
                "cve_id": cve_id,
                "year": rd.year_of(cve_id),
                "snapshot_cwes": sorted(snap_cwes),
                "locked_cwes": sorted(locked_cwes),
                "cwe_source_agree_if_locked": (snap_cwes == locked_cwes) if locked_cwes else None,
                "in_locked_eligible": cve_id in gold_by_cve,
                "locked_split": (
                    "train"
                    if cve_id in train_ids
                    else "val"
                    if cve_id in val_ids
                    else "test"
                    if cve_id in set(test_ids)
                    else None
                ),
                "capecs": sorted(capecs),
                "path_enterprise": sorted(path_ent),
                "path_all_domains": sorted(path_all),
                "complete_path": bool(path_ent),
                "labels": {
                    key: {
                        "native": sorted(label_info[key]["native"]),
                        "aligned": sorted(label_info[key]["aligned"]),
                        "unresolved": sorted(label_info[key]["unresolved"]),
                    }
                    for key in (*rd.MAPPING_TYPES, "union")
                },
            }
        )

    if len(primary_ids) != 201 or len(missing_cwe) != 3 or len(ctid_2023) != 204:
        write_json(
            ARTIFACTS / "population_check.json",
            {
                "ctid_2023": len(ctid_2023),
                "primary": len(primary_ids),
                "missing_cwe": missing_cwe,
                "expected": {"ctid_2023": 204, "primary": 201, "missing_cwe": 3},
            },
        )
        raise SystemExit("Core population check failed; frozen headlines were not overwritten.")

    def funnel_for(cve_ids: list[str], require_cwe: bool) -> dict[str, Any]:
        n = 0
        n_cwe = 0
        n_capec_local = 0
        n_path = 0
        for cve_id in cve_ids:
            n += 1
            cwes = set(nvd_cwes.get(cve_id, set()))
            if cwes:
                n_cwe += 1
            elif require_cwe:
                continue
            capecs, path_ent = rd.path_sets(cwes, cwe_to_capec, capec_gold, live_enterprise)
            if capecs:
                n_capec_local += 1
            if path_ent:
                n_path += 1
        return {
            "n": n,
            "with_snapshot_cwe": n_cwe,
            "reach_capec": n_capec_local,
            "complete_enterprise_path": n_path,
            "coverage_complete_path": rd.wilson_interval(n_path, n),
            "coverage_cwe": rd.wilson_interval(n_cwe, n),
            "coverage_capec": rd.wilson_interval(n_capec_local, n),
        }

    coverage = {
        "ctid_kev_2023_all": funnel_for(ctid_2023, require_cwe=False),
        "primary_evaluable_201": funnel_for(primary_ids, require_cwe=True),
        "missing_cwe_cves": missing_cwe,
    }

    complete_rows = [row for row in per_cve_rows if row["complete_path"]]
    agreement: dict[str, Any] = {}
    for mapping_type in (*rd.MAPPING_TYPES, "union"):
        agreement[mapping_type] = {}
        for rule in rd.MATCH_RULES:
            uncond_rows = []
            cond_rows = []
            for row in per_cve_rows:
                labels_native = set(row["labels"][mapping_type]["native"])
                if mapping_type != "union" and not labels_native:
                    continue
                label_info = {
                    "native": labels_native,
                    "aligned": set(row["labels"][mapping_type]["aligned"]),
                }
                pred, gold = rd.match_sets(set(row["path_enterprise"]), label_info, rule)
                scores = rd.set_scores(pred, gold)
                uncond_rows.append(scores)
                if row["complete_path"]:
                    cond_rows.append(scores)
            agreement[mapping_type][rule] = {
                "unconditional": rd.summarise_agreement(uncond_rows),
                "conditional_complete_path": rd.summarise_agreement(cond_rows),
            }

    native_overlap = 0
    aligned_overlap = 0
    changed_label_cves = 0
    overlap_changed = 0
    for row in complete_rows:
        native = set(row["labels"]["union"]["native"])
        aligned = set(row["labels"]["union"]["aligned"])
        path = set(row["path_enterprise"])
        native_hit = bool(path & native)
        aligned_hit = bool(path & aligned)
        native_overlap += int(native_hit)
        aligned_overlap += int(aligned_hit)
        if native != aligned:
            changed_label_cves += 1
        if native_hit != aligned_hit:
            overlap_changed += 1

    ctid_inventory = {key: Counter() for key in (*rd.MAPPING_TYPES, "union")}
    path_inventory = Counter()
    for row in per_cve_rows:
        path_inventory.update(row["path_enterprise"])
        for key in (*rd.MAPPING_TYPES, "union"):
            for technique_id in row["labels"][key]["aligned"] or row["labels"][key]["native"]:
                ctid_inventory[key][technique_id] += 1

    inventory_rows = []
    for mapping_type in (*rd.MAPPING_TYPES, "union"):
        for technique_id, count in sorted(ctid_inventory[mapping_type].items(), key=lambda item: (-item[1], item[0])):
            aligned = rd.resolve_revoked(technique_id, successors, live_enterprise)
            aligned_ids = set(aligned["aligned_ids"] or [technique_id])
            in_capec_gold = bool(aligned_ids & capec_gold_ids) or technique_id in capec_gold_ids
            reached = sum(1 for row in per_cve_rows if aligned_ids & set(row["path_enterprise"]))
            inventory_rows.append(
                {
                    "mapping_type": mapping_type,
                    "technique_id": technique_id,
                    "aligned_ids": ";".join(sorted(aligned_ids)),
                    "n_primary_cves": count,
                    "in_capec_gold_inventory": in_capec_gold,
                    "n_primary_cves_reaching_technique_in_path": reached,
                    "sentinel_t1190": technique_id == "T1190" or "T1190" in aligned_ids,
                }
            )

    t1190_native = [
        row["cve_id"]
        for row in per_cve_rows
        if "T1190" in row["labels"]["exploitation_technique"]["native"]
        or "T1190" in row["labels"]["union"]["native"]
    ]
    t1190_expl = [
        row["cve_id"]
        for row in per_cve_rows
        if "T1190" in row["labels"]["exploitation_technique"]["native"]
    ]

    top10: dict[str, list[str]] = defaultdict(list)
    with inputs["phase26_top10"].open(encoding="utf-8") as handle:
        ranked: dict[str, list[tuple[int, str]]] = defaultdict(list)
        for row in csv.DictReader(handle):
            if row["method"] == "predicted_cwe_capec_ranker_proxy_chain":
                ranked[row["cve_id"]].append((int(row["rank"]), row["technique_id"]))
        for cve_id, items in ranked.items():
            top10[cve_id] = [technique_id for _, technique_id in sorted(items)]

    test_cases = []
    for cve_id in sorted(set(ctid) & set(test_ids)):
        snap_cwes = set(nvd_cwes.get(cve_id, set()))
        _, path_ent = rd.path_sets(
            snap_cwes or gold_by_cve.get(cve_id, set()), cwe_to_capec, capec_gold, live_enterprise
        )
        ranking = top10.get(cve_id, [])
        union_aligned = rd.align_label_set(set(ctid[cve_id]["union"]), successors, live_enterprise)
        expl_aligned = rd.align_label_set(
            set(ctid[cve_id].get("exploitation_technique", set())), successors, live_enterprise
        )
        test_cases.append(
            {
                "cve_id": cve_id,
                "snapshot_cwes": sorted(snap_cwes),
                "complete_path": bool(path_ent),
                "path": sorted(path_ent),
                "ctid_union_native": sorted(ctid[cve_id]["union"]),
                "ctid_union_aligned": sorted(union_aligned["aligned"]),
                "ctid_exploitation_aligned": sorted(expl_aligned["aligned"]),
                "path_overlap_union_aligned": sorted(path_ent & union_aligned["aligned"]),
                "saved_phase26_top10": ranking,
                "top10_overlap_union_aligned": sorted(set(ranking) & union_aligned["aligned"]),
                "top10_overlap_exploitation_aligned": sorted(set(ranking) & expl_aligned["aligned"]),
                "task3_eligible": cve_id in archived_counts,
            }
        )

    ranked_cases = [case for case in test_cases if case["saved_phase26_top10"]]
    pred_union_hits = sum(1 for case in ranked_cases if case["top10_overlap_union_aligned"])
    pred_expl_hits = sum(1 for case in ranked_cases if case["top10_overlap_exploitation_aligned"])
    eligible_overlap = sorted(set(ctid) & set(gold_by_cve))

    csv_rows = []
    for row in per_cve_rows:
        path = set(row["path_enterprise"])
        union_aligned = set(row["labels"]["union"]["aligned"])
        csv_rows.append(
            {
                "cve_id": row["cve_id"],
                "year": row["year"],
                "locked_split": row["locked_split"] or "",
                "snapshot_cwes": ";".join(row["snapshot_cwes"]),
                "complete_path": int(row["complete_path"]),
                "path_enterprise": ";".join(row["path_enterprise"]),
                "path_size": len(path),
                "exploitation_native": ";".join(row["labels"]["exploitation_technique"]["native"]),
                "primary_impact_native": ";".join(row["labels"]["primary_impact"]["native"]),
                "secondary_impact_native": ";".join(row["labels"]["secondary_impact"]["native"]),
                "union_native": ";".join(row["labels"]["union"]["native"]),
                "union_aligned": ";".join(row["labels"]["union"]["aligned"]),
                "union_unresolved": ";".join(row["labels"]["union"]["unresolved"]),
                "overlap_union_native": ";".join(sorted(path & set(row["labels"]["union"]["native"]))),
                "overlap_union_aligned": ";".join(sorted(path & union_aligned)),
                "overlap_exploitation_aligned": ";".join(
                    sorted(path & set(row["labels"]["exploitation_technique"]["aligned"]))
                ),
                "overlap_primary_aligned": ";".join(
                    sorted(path & set(row["labels"]["primary_impact"]["aligned"]))
                ),
                "overlap_secondary_aligned": ";".join(
                    sorted(path & set(row["labels"]["secondary_impact"]["aligned"]))
                ),
            }
        )

    hashes = {name: sha256_file(path) for name, path in inputs.items()}
    disagreements = [
        {
            "cve_id": row["cve_id"],
            "cwes": row["snapshot_cwes"],
            "path": row["path_enterprise"],
            "ctid_union_aligned": row["labels"]["union"]["aligned"],
            "exploitation": row["labels"]["exploitation_technique"]["aligned"],
            "primary_impact": row["labels"]["primary_impact"]["aligned"],
            "secondary_impact": row["labels"]["secondary_impact"]["aligned"],
        }
        for row in complete_rows
        if not (set(row["path_enterprise"]) & set(row["labels"]["union"]["aligned"]))
    ]
    agreements = [
        {
            "cve_id": row["cve_id"],
            "cwes": row["snapshot_cwes"],
            "path": row["path_enterprise"],
            "ctid_union_aligned": row["labels"]["union"]["aligned"],
            "overlap": sorted(set(row["path_enterprise"]) & set(row["labels"]["union"]["aligned"])),
            "exploitation_overlap": sorted(
                set(row["path_enterprise"]) & set(row["labels"]["exploitation_technique"]["aligned"])
            ),
        }
        for row in complete_rows
        if set(row["path_enterprise"]) & set(row["labels"]["union"]["aligned"])
    ]

    report = {
        "generated_at": generated_at,
        "pathway": "core_public",
        "study_status": "core construct-validity re-run from permitted public-candidate files",
        "claim_scope": (
            "Construct comparison among source-published paths and curated CTID labels. "
            "CTID agreement is not operational correctness."
        ),
        "circl_required": False,
        "cve2attck_required": False,
        "optional_dependence_script": "run_optional_dependence.py",
        "reconstruction_gate": gate,
        "source_versions": {
            "cwe_xml": "snapshot cwec_latest.xml.zip / CWE 4.20",
            "capec_xml": "snapshot capec_latest.xml.zip",
            "enterprise_attack_collection": {
                "name": enterprise["collection_name"],
                "version": enterprise["collection_version"],
            },
            "mobile_attack_collection_version": mobile["collection_version"],
            "ics_attack_collection_version": ics["collection_version"],
            "ctid_kev": ctid_meta,
            "nvd": "snapshot 2023-2026",
        },
        "hashes": hashes,
        "resolved_inputs": {name: str(path) for name, path in inputs.items()},
        "populations": {
            "ctid_kev_all": len(ctid),
            "ctid_kev_2023_plus": len(ctid_2023),
            "primary_evaluable_with_snapshot_cwe": len(primary_ids),
            "excluded_missing_snapshot_cwe": missing_cwe,
            "complete_path_in_primary": len(complete_rows),
            "locked_eligible_overlap": len(eligible_overlap),
            "locked_test_overlap": len(test_cases),
        },
        "attack_alignment": {
            "rule": (
                "Follow snapshot enterprise STIX revoked-by relationships to live 19.1 "
                "successors. Preserve unresolved IDs. Do not invent replacements."
            ),
            "ctid_ids_replaced": replaced_ids,
            "ctid_ids_unresolved": sorted(unresolved_ids),
            "alignment_table": alignment_table,
            "complete_path_union_overlap_native": rd.wilson_interval(native_overlap, len(complete_rows)),
            "complete_path_union_overlap_aligned": rd.wilson_interval(aligned_overlap, len(complete_rows)),
            "complete_path_cves_with_changed_union_labels": changed_label_cves,
            "complete_path_cves_with_changed_overlap_status": overlap_changed,
        },
        "coverage": coverage,
        "agreement": agreement,
        "inventory": {
            "capec_gold_technique_count": len(capec_gold_ids),
            "t1190_in_capec_gold": "T1190" in capec_gold_ids,
            "primary_cves_with_t1190_in_union": len(t1190_native),
            "primary_cves_with_t1190_as_exploitation": len(t1190_expl),
            "primary_complete_paths_containing_t1190": sum(
                1 for row in complete_rows if "T1190" in row["path_enterprise"]
            ),
            "locked_eligible_complete_paths_containing_t1190": 0,
        },
        "dependence": {
            "status": "not_run",
            "note": (
                "CIRCL and CVE2ATT-CK dependence checks are optional add-ons. "
                "They are not required for the core headlines."
            ),
        },
        "prediction_case_series": {
            "note": (
                "Saved Phase 26 K=20 top-10 lists exist for locked Task 3 test CVEs only. "
                "Phase 27 rankings were not archived. These scores are not comparable to "
                "Task 3 Hits@10 0.303."
            ),
            "locked_test_ctid_cases": len(test_cases),
            "cases_with_saved_phase26_top10": len(ranked_cases),
            "top10_any_overlap_union_aligned": rd.wilson_interval(pred_union_hits, len(ranked_cases))
            if ranked_cases
            else None,
            "top10_any_overlap_exploitation_aligned": rd.wilson_interval(pred_expl_hits, len(ranked_cases))
            if ranked_cases
            else None,
            "cases": test_cases,
        },
        "complete_path_agreements": agreements,
        "complete_path_disagreement_count": len(disagreements),
        "frozen_originals_before": frozen_before,
    }

    t1190_locked = 0
    eligible_paths = 0
    for cve_id, cwes in gold_by_cve.items():
        _, techniques = rd.path_sets(cwes, cwe_to_capec, capec_gold, live_all)
        if techniques:
            eligible_paths += 1
            if "T1190" in techniques:
                t1190_locked += 1
    report["inventory"]["locked_eligible_complete_paths"] = eligible_paths
    report["inventory"]["locked_eligible_complete_paths_containing_t1190"] = t1190_locked

    write_json(ARTIFACTS / "diagnostic_report.json", report)
    write_json(ARTIFACTS / "primary_per_cve.json", per_cve_rows)
    write_json(ARTIFACTS / "complete_path_disagreements.json", disagreements)
    write_json(ARTIFACTS / "attack_alignment.json", report["attack_alignment"])
    write_csv(
        ARTIFACTS / "primary_per_cve.csv",
        csv_rows,
        list(csv_rows[0].keys()) if csv_rows else ["cve_id"],
    )
    write_csv(
        ARTIFACTS / "inventory_gaps.csv",
        inventory_rows,
        [
            "mapping_type",
            "technique_id",
            "aligned_ids",
            "n_primary_cves",
            "in_capec_gold_inventory",
            "n_primary_cves_reaching_technique_in_path",
            "sentinel_t1190",
        ],
    )
    write_csv(
        ARTIFACTS / "locked_test_ctid_cases.csv",
        [
            {
                **{key: case[key] for key in ("cve_id", "complete_path", "task3_eligible")},
                "path": ";".join(case["path"]),
                "ctid_union_aligned": ";".join(case["ctid_union_aligned"]),
                "path_overlap_union_aligned": ";".join(case["path_overlap_union_aligned"]),
                "saved_phase26_top10": ";".join(case["saved_phase26_top10"]),
                "top10_overlap_union_aligned": ";".join(case["top10_overlap_union_aligned"]),
            }
            for case in test_cases
        ],
        [
            "cve_id",
            "complete_path",
            "task3_eligible",
            "path",
            "ctid_union_aligned",
            "path_overlap_union_aligned",
            "saved_phase26_top10",
            "top10_overlap_union_aligned",
        ],
    )

    summary = {
        "pathway": "core_public",
        "gate_passed": True,
        "ctid_kev_2023_plus": len(ctid_2023),
        "primary_n": len(primary_ids),
        "missing_cwe": [row["cve_id"] for row in missing_cwe],
        "complete_path": len(complete_rows),
        "coverage_primary": coverage["primary_evaluable_201"]["coverage_complete_path"],
        "conditional_union_aligned_exact": agreement["union"]["version_aligned_exact"][
            "conditional_complete_path"
        ]["any_overlap"],
        "conditional_exploitation_aligned_exact": agreement["exploitation_technique"][
            "version_aligned_exact"
        ]["conditional_complete_path"]["any_overlap"],
        "conditional_primary_aligned_exact": agreement["primary_impact"]["version_aligned_exact"][
            "conditional_complete_path"
        ]["any_overlap"],
        "conditional_secondary_aligned_exact": agreement["secondary_impact"]["version_aligned_exact"][
            "conditional_complete_path"
        ]["any_overlap"],
        "t1190_in_capec_gold": "T1190" in capec_gold_ids,
        "alignment_replacements": replaced_ids,
        "unresolved": sorted(unresolved_ids),
        "circl_required": False,
        "cve2attck_required": False,
        "frozen_originals_unchanged": True,
    }
    expected = {
        "primary_n": 201,
        "complete_path": 66,
        "union_k": 5,
        "exploitation_k": 1,
        "missing_cwe": ["CVE-2025-2783", "CVE-2025-3928", "CVE-2025-43200"],
    }
    observed_union = summary["conditional_union_aligned_exact"]["k"]
    observed_expl = summary["conditional_exploitation_aligned_exact"]["k"]
    if (
        summary["primary_n"] != expected["primary_n"]
        or summary["complete_path"] != expected["complete_path"]
        or observed_union != expected["union_k"]
        or observed_expl != expected["exploitation_k"]
        or summary["missing_cwe"] != expected["missing_cwe"]
        or summary["ctid_kev_2023_plus"] != 204
    ):
        write_json(ARTIFACTS / "headline_mismatch.json", {"expected": expected, "summary": summary})
        raise SystemExit("Core headlines diverged from the frozen scientific record.")

    frozen_after = assert_frozen_originals_unchanged()
    summary["frozen_originals_after"] = frozen_after
    write_json(ARTIFACTS / "summary.json", summary)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
