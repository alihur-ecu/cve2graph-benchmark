#!/usr/bin/env python3
"""Construct-validity diagnostic: source-published paths versus CTID KEV labels.

This script is a pre-specified follow-up diagnostic informed by earlier
exploratory findings. It does not modify locked benchmark artifacts, retrain
models, or treat CTID agreement as operational correctness.
"""

from __future__ import annotations

import csv
import gzip
import hashlib
import json
import math
import random
import re
import zipfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parents[2]
SNAP = ROOT / "data" / "snapshot_2026-05-23"
HERE = Path(__file__).resolve().parent
INPUTS = HERE / "inputs"
ARTIFACTS = HERE / "artifacts"

CWE_RE = re.compile(r"CWE[-_ ]?(\d+)", re.IGNORECASE)
CAPEC_RE = re.compile(r"CAPEC[-_ ]?(\d+)", re.IGNORECASE)
ATTACK_RE = re.compile(r"T?(\d{4}(?:\.\d{3})?)", re.IGNORECASE)

BOOTSTRAP_N = 2000
BOOTSTRAP_SEED = 42
WILSON_Z = 1.959963984540054
MAPPING_TYPES = ("exploitation_technique", "primary_impact", "secondary_impact")
MATCH_RULES = ("native_exact", "version_aligned_exact", "version_aligned_parent")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_json_maybe_gzip(path: Path) -> Any:
    raw = path.read_bytes()
    if raw[:2] == b"\x1f\x8b":
        raw = gzip.decompress(raw)
    return json.loads(raw.decode("utf-8"))


def local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def iter_elements(root: ElementTree.Element, name: str) -> Iterable[ElementTree.Element]:
    for element in root.iter():
        if local_name(element.tag) == name:
            yield element


def child_text(element: ElementTree.Element, name: str) -> str:
    for child in element:
        if local_name(child.tag) == name:
            return " ".join(part.strip() for part in child.itertext() if part.strip())
    return ""


def normalize_cwe_id(value: str) -> str | None:
    cleaned = str(value or "").strip()
    match = CWE_RE.search(cleaned)
    if not match and cleaned.isdigit():
        return f"CWE-{int(cleaned)}"
    if not match:
        return None
    return f"CWE-{int(match.group(1))}"


def normalize_capec_id(value: str) -> str | None:
    cleaned = str(value or "").strip()
    match = CAPEC_RE.search(cleaned)
    if not match and cleaned.isdigit():
        return f"CAPEC-{int(cleaned)}"
    if not match:
        return None
    return f"CAPEC-{int(match.group(1))}"


def normalize_attack_id(value: str) -> str | None:
    cleaned = str(value or "").strip().upper()
    match = ATTACK_RE.fullmatch(cleaned)
    if not match:
        return None
    return f"T{match.group(1)}"


def parent_id(technique_id: str) -> str:
    return technique_id.split(".", 1)[0]


def is_attack_taxonomy_name(value: str) -> bool:
    normalized = re.sub(r"[^A-Z0-9]", "", str(value or "").upper())
    return normalized in {"ATTACK", "ATTCK", "MITREATTACK", "MITREATTCK"}


def year_of(cve_id: str) -> int | None:
    match = re.match(r"CVE-(\d{4})-", cve_id)
    return int(match.group(1)) if match else None


def wilson_interval(successes: int, n: int, z: float = WILSON_Z) -> dict[str, Any]:
    if n <= 0:
        return {"n": 0, "k": successes, "rate": None, "low": None, "high": None}
    phat = successes / n
    denom = 1.0 + (z * z) / n
    centre = (phat + (z * z) / (2.0 * n)) / denom
    half = (z * math.sqrt((phat * (1.0 - phat) / n) + (z * z) / (4.0 * n * n))) / denom
    return {
        "n": n,
        "k": successes,
        "rate": round(phat, 6),
        "low": round(max(0.0, centre - half), 6),
        "high": round(min(1.0, centre + half), 6),
        "method": "wilson_95",
    }


def bootstrap_mean_interval(values: list[float], n_boot: int = BOOTSTRAP_N, seed: int = BOOTSTRAP_SEED) -> dict[str, Any]:
    if not values:
        return {"n": 0, "mean": None, "low": None, "high": None, "method": "cve_bootstrap_percentile_95"}
    rng = random.Random(seed)
    n = len(values)
    means = []
    for _ in range(n_boot):
        sample = [values[rng.randrange(n)] for _ in range(n)]
        means.append(sum(sample) / n)
    means.sort()
    low_idx = int(0.025 * n_boot)
    high_idx = min(n_boot - 1, int(0.975 * n_boot))
    return {
        "n": n,
        "mean": round(sum(values) / n, 6),
        "low": round(means[low_idx], 6),
        "high": round(means[high_idx], 6),
        "method": "cve_bootstrap_percentile_95",
        "n_boot": n_boot,
        "seed": seed,
    }


def extract_xml(zip_path: Path, member_suffix: str) -> ElementTree.Element:
    with zipfile.ZipFile(zip_path) as archive:
        names = [name for name in archive.namelist() if name.endswith(member_suffix) or name.endswith(".xml")]
        if not names:
            raise FileNotFoundError(f"No XML member in {zip_path}")
        with archive.open(names[0]) as handle:
            return ElementTree.parse(handle).getroot()


def parse_cwe(root: ElementTree.Element) -> tuple[dict[str, str], dict[str, set[str]]]:
    descriptions: dict[str, str] = {}
    cwe_to_capec: dict[str, set[str]] = defaultdict(set)
    for weakness in iter_elements(root, "Weakness"):
        weakness_id = normalize_cwe_id(weakness.attrib.get("ID", ""))
        if not weakness_id:
            continue
        descriptions[weakness_id] = child_text(weakness, "Description")
        for related in iter_elements(weakness, "Related_Attack_Pattern"):
            capec_id = normalize_capec_id(related.attrib.get("CAPEC_ID", ""))
            if capec_id:
                cwe_to_capec[weakness_id].add(capec_id)
    return descriptions, cwe_to_capec


def parse_capec(root: ElementTree.Element) -> tuple[dict[str, set[str]], dict[str, set[str]], set[str]]:
    cwe_to_capec: dict[str, set[str]] = defaultdict(set)
    capec_gold: dict[str, set[str]] = defaultdict(set)
    gold_ids: set[str] = set()
    for pattern in iter_elements(root, "Attack_Pattern"):
        pattern_id = normalize_capec_id(pattern.attrib.get("ID", ""))
        if not pattern_id:
            continue
        for related in iter_elements(pattern, "Related_Weakness"):
            weakness_id = normalize_cwe_id(related.attrib.get("CWE_ID", ""))
            if weakness_id:
                cwe_to_capec[weakness_id].add(pattern_id)
        for mapping in iter_elements(pattern, "Taxonomy_Mapping"):
            if not is_attack_taxonomy_name(mapping.attrib.get("Taxonomy_Name", "")):
                continue
            technique_id = normalize_attack_id(child_text(mapping, "Entry_ID"))
            if technique_id:
                capec_gold[pattern_id].add(technique_id)
                gold_ids.add(technique_id)
    return cwe_to_capec, capec_gold, gold_ids


def parse_attack_bundle(path: Path) -> dict[str, Any]:
    bundle = load_json_maybe_gzip(path)
    live: dict[str, str] = {}
    revoked: set[str] = set()
    deprecated: set[str] = set()
    ref_to_id: dict[str, str] = {}
    collection_version = None
    collection_name = None
    for obj in bundle.get("objects", []):
        if obj.get("type") == "x-mitre-collection":
            collection_version = obj.get("x_mitre_version")
            collection_name = obj.get("name")
        if obj.get("type") != "attack-pattern":
            continue
        technique_id = None
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                technique_id = normalize_attack_id(ref["external_id"])
                break
        if not technique_id:
            continue
        ref_to_id[obj["id"]] = technique_id
        if obj.get("revoked"):
            revoked.add(technique_id)
        elif obj.get("x_mitre_deprecated"):
            deprecated.add(technique_id)
        else:
            live[technique_id] = obj.get("name") or ""
    successors: dict[str, set[str]] = defaultdict(set)
    for obj in bundle.get("objects", []):
        if obj.get("type") != "relationship" or obj.get("relationship_type") != "revoked-by":
            continue
        source = ref_to_id.get(obj.get("source_ref", ""))
        target = ref_to_id.get(obj.get("target_ref", ""))
        if source and target:
            successors[source].add(target)
    return {
        "live": live,
        "revoked": revoked,
        "deprecated": deprecated,
        "successors": {key: sorted(values) for key, values in successors.items()},
        "collection_name": collection_name,
        "collection_version": collection_version,
    }


def resolve_revoked(technique_id: str, successors: dict[str, list[str]], live: set[str]) -> dict[str, Any]:
    if technique_id in live:
        return {
            "native_id": technique_id,
            "aligned_ids": [technique_id],
            "status": "live",
            "unresolved": False,
        }
    seen: set[str] = set()
    frontier = [technique_id]
    reached_live: set[str] = set()
    while frontier:
        current = frontier.pop()
        if current in seen:
            continue
        seen.add(current)
        for successor in successors.get(current, []):
            if successor in live:
                reached_live.add(successor)
            elif successor not in seen:
                frontier.append(successor)
    if reached_live:
        return {
            "native_id": technique_id,
            "aligned_ids": sorted(reached_live),
            "status": "revoked_replaced",
            "unresolved": False,
        }
    return {
        "native_id": technique_id,
        "aligned_ids": [],
        "status": "unresolved",
        "unresolved": True,
    }


def align_label_set(
    labels: set[str],
    successors: dict[str, list[str]],
    live: set[str],
) -> dict[str, Any]:
    aligned: set[str] = set()
    unresolved: set[str] = set()
    replacements: list[dict[str, Any]] = []
    for technique_id in sorted(labels):
        resolved = resolve_revoked(technique_id, successors, live)
        replacements.append(resolved)
        if resolved["unresolved"]:
            unresolved.add(technique_id)
        else:
            aligned.update(resolved["aligned_ids"])
    return {
        "native": set(labels),
        "aligned": aligned,
        "unresolved": unresolved,
        "replacements": replacements,
    }


def path_sets(
    cwe_ids: set[str],
    cwe_to_capec: dict[str, set[str]],
    capec_gold: dict[str, set[str]],
    allowed: set[str] | None,
) -> tuple[set[str], set[str]]:
    capecs: set[str] = set()
    techniques: set[str] = set()
    for cwe_id in cwe_ids:
        for capec_id in cwe_to_capec.get(cwe_id, ()):
            capecs.add(capec_id)
            for technique_id in capec_gold.get(capec_id, ()):
                if allowed is None or technique_id in allowed:
                    techniques.add(technique_id)
    return capecs, techniques


def load_nvd_cwes(paths: list[Path]) -> dict[str, set[str]]:
    cwes: dict[str, set[str]] = defaultdict(set)
    for path in paths:
        data = load_json_maybe_gzip(path)
        for item in data.get("vulnerabilities", []):
            record = item.get("cve", {})
            cve_id = record.get("id")
            if not cve_id:
                continue
            for weakness_entry in record.get("weaknesses", []):
                for description in weakness_entry.get("description", []):
                    cwe_id = normalize_cwe_id(description.get("value", ""))
                    if cwe_id:
                        cwes[cve_id].add(cwe_id)
    return cwes


def parse_ctid_kev(path: Path) -> tuple[dict[str, dict[str, set[str]]], dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    by_cve: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    type_counts: Counter[str] = Counter()
    comments = 0
    for obj in data.get("mapping_objects", []):
        cve_id = obj.get("capability_id")
        technique_id = normalize_attack_id(obj.get("attack_object_id") or "")
        mapping_type = obj.get("mapping_type") or "unknown"
        type_counts[mapping_type] += 1
        if obj.get("comments"):
            comments += 1
        if cve_id and technique_id:
            by_cve[cve_id][mapping_type].add(technique_id)
            by_cve[cve_id]["union"].add(technique_id)
    meta = {
        "attack_version": data.get("metadata", {}).get("attack_version"),
        "mapping_framework_version": data.get("metadata", {}).get("mapping_framework_version"),
        "creation_date": data.get("metadata", {}).get("creation_date"),
        "last_update": data.get("metadata", {}).get("last_update"),
        "n_objects": len(data.get("mapping_objects", [])),
        "n_cves": len(by_cve),
        "mapping_type_counts": dict(type_counts),
        "objects_with_comments": comments,
    }
    return by_cve, meta


def set_scores(pred: set[str], gold: set[str]) -> dict[str, float]:
    inter = pred & gold
    union = pred | gold
    return {
        "any_overlap": 1.0 if inter else 0.0,
        "exact": 1.0 if pred == gold and bool(gold) else 0.0,
        "jaccard": (len(inter) / len(union)) if union else 1.0,
        "precision": (len(inter) / len(pred)) if pred else 0.0,
        "recall": (len(inter) / len(gold)) if gold else 0.0,
        "pred_size": float(len(pred)),
        "gold_size": float(len(gold)),
        "inter_size": float(len(inter)),
    }


def match_sets(path_ids: set[str], label_info: dict[str, Any], rule: str) -> tuple[set[str], set[str]]:
    if rule == "native_exact":
        return set(path_ids), set(label_info["native"])
    if rule == "version_aligned_exact":
        return set(path_ids), set(label_info["aligned"])
    if rule == "version_aligned_parent":
        return {parent_id(item) for item in path_ids}, {parent_id(item) for item in label_info["aligned"]}
    raise ValueError(rule)


def summarise_agreement(rows: list[dict[str, float]]) -> dict[str, Any]:
    n = len(rows)
    any_k = int(sum(row["any_overlap"] for row in rows))
    exact_k = int(sum(row["exact"] for row in rows))
    return {
        "n": n,
        "any_overlap": wilson_interval(any_k, n),
        "exact_match": wilson_interval(exact_k, n),
        "jaccard": bootstrap_mean_interval([row["jaccard"] for row in rows]),
        "precision": bootstrap_mean_interval([row["precision"] for row in rows]),
        "recall": bootstrap_mean_interval([row["recall"] for row in rows]),
        "mean_pred_size": round(sum(row["pred_size"] for row in rows) / n, 6) if n else None,
        "mean_gold_size": round(sum(row["gold_size"] for row in rows) / n, 6) if n else None,
        "mean_inter_size": round(sum(row["inter_size"] for row in rows) / n, 6) if n else None,
    }


def write_json(path: Path, payload: Any) -> None:
    path.write_text(json.dumps(payload, indent=2, sort_keys=False) + "\n", encoding="utf-8")


def write_csv(path: Path, rows: list[dict[str, Any]], fieldnames: list[str]) -> None:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow({key: row.get(key) for key in fieldnames})


def load_public_cve2attck() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    base = INPUTS / "CVE2ATT-CK"
    for split in ("train", "test"):
        with (base / f"X_{split}.csv").open(newline="", encoding="utf-8") as handle:
            x_rows = list(csv.reader(handle))
        if x_rows and [cell.strip().lower() for cell in x_rows[0][:2]] == ["name", "text"]:
            x_rows = x_rows[1:]
        with (base / f"y_{split}.csv").open(newline="", encoding="utf-8") as handle:
            y_rows = list(csv.reader(handle))
        labels = y_rows[0]
        for x_row, y_row in zip(x_rows, y_rows[1:]):
            active = [label for label, value in zip(labels, y_row) if value.strip() == "1"]
            rows.append({"split": split, "cve_id": x_row[0].strip(), "label_names": active})
    return rows


def parse_ctid_csv(path: Path) -> dict[str, set[str]]:
    by_cve: dict[str, set[str]] = defaultdict(set)
    with path.open(newline="", encoding="utf-8-sig") as handle:
        for row in csv.DictReader(handle):
            cve_id = (row.get("CVE ID") or "").strip()
            if not cve_id:
                continue
            for field in ("Primary Impact", "Secondary Impact", "Exploitation Technique", "Uncategorized"):
                for part in re.split(r"[;,]", row.get(field) or ""):
                    technique_id = normalize_attack_id(part)
                    if technique_id:
                        by_cve[cve_id].add(technique_id)
    return by_cve


def jaccard(a: set[str], b: set[str]) -> float:
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def main() -> None:
    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    generated_at = datetime.now(timezone.utc).isoformat()

    cwe_root = extract_xml(SNAP / "cwec_latest.xml.zip", ".xml")
    capec_root = extract_xml(SNAP / "capec_latest.xml.zip", ".xml")
    cwe_desc, cwe_to_capec_cwe = parse_cwe(cwe_root)
    cwe_to_capec_capec, capec_gold, capec_gold_ids = parse_capec(capec_root)
    cwe_to_capec: dict[str, set[str]] = defaultdict(set)
    for source in (cwe_to_capec_cwe, cwe_to_capec_capec):
        for cwe_id, capecs in source.items():
            cwe_to_capec[cwe_id].update(capecs)

    enterprise = parse_attack_bundle(SNAP / "enterprise-attack.json")
    mobile = parse_attack_bundle(ROOT / "data" / "mobile-attack.json")
    ics = parse_attack_bundle(ROOT / "data" / "ics-attack.json")
    live_enterprise = set(enterprise["live"])
    live_all = set(enterprise["live"]) | set(mobile["live"]) | set(ics["live"])

    splits = json.loads((ROOT / "experiments" / "splits" / "cve_cwe_splits.json").read_text(encoding="utf-8"))
    gold_by_cve = {cve_id: set(cwes) for cve_id, cwes in splits["gold_by_cve"].items()}
    test_ids = list(splits["test"])
    train_ids = set(splits["train"])
    val_ids = set(splits["val"])

    nvd_cwes = load_nvd_cwes(
        [
            SNAP / "nvd" / "nvdcve-2.0-2023.json.gz",
            SNAP / "nvd" / "nvdcve-2.0-2024.json.gz",
            SNAP / "nvd" / "nvdcve-2.0-2025.json.gz",
            SNAP / "nvd" / "nvdcve-2.0-2026.json.gz",
        ]
    )

    archived_counts: dict[str, int] = {}
    with (ROOT / "outputs" / "proxy_phase26" / "cve_attack_proxy_chain_per_cve.csv").open(encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            if row["method"] == "predicted_cwe_capec_ranker_proxy_chain":
                archived_counts[row["cve_id"]] = int(row["proxy_gold_technique_count"])

    n_rankable = 0
    n_capec = 0
    n_attack = 0
    recon_gold: dict[str, set[str]] = {}
    mismatches: list[dict[str, Any]] = []
    for cve_id in test_ids:
        cwes = gold_by_cve.get(cve_id, set())
        rankable = {cwe_id for cwe_id in cwes if (cwe_desc.get(cwe_id) or "").strip()}
        if rankable:
            n_rankable += 1
        capecs, techniques = path_sets(cwes, cwe_to_capec, capec_gold, live_all)
        if capecs:
            n_capec += 1
        if techniques:
            n_attack += 1
            recon_gold[cve_id] = techniques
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

    ctid, ctid_meta = parse_ctid_kev(INPUTS / "ctid_kev_attack_16.1.json")
    successors = enterprise["successors"]
    alignment_table = []
    unresolved_ids: set[str] = set()
    replaced_ids: dict[str, list[str]] = {}
    for technique_id in sorted({tid for labels in ctid.values() for tid in labels["union"]}):
        resolved = resolve_revoked(technique_id, successors, live_enterprise)
        alignment_table.append(resolved)
        if resolved["status"] == "revoked_replaced":
            replaced_ids[technique_id] = resolved["aligned_ids"]
        if resolved["unresolved"]:
            unresolved_ids.add(technique_id)

    ctid_2023 = sorted(cve_id for cve_id in ctid if (year_of(cve_id) or 0) >= 2023)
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
                    "year": year_of(cve_id),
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
        capecs, path_all = path_sets(snap_cwes, cwe_to_capec, capec_gold, live_all)
        _, path_ent = path_sets(snap_cwes, cwe_to_capec, capec_gold, live_enterprise)
        label_info = {
            key: align_label_set(set(ctid[cve_id].get(key, set())), successors, live_enterprise)
            for key in (*MAPPING_TYPES, "union")
        }
        per_cve_rows.append(
            {
                "cve_id": cve_id,
                "year": year_of(cve_id),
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
                    for key in (*MAPPING_TYPES, "union")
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

    # Coverage funnel on 204 and 201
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
            capecs, path_ent = path_sets(cwes, cwe_to_capec, capec_gold, live_enterprise)
            if capecs:
                n_capec_local += 1
            if path_ent:
                n_path += 1
        return {
            "n": n,
            "with_snapshot_cwe": n_cwe,
            "reach_capec": n_capec_local,
            "complete_enterprise_path": n_path,
            "coverage_complete_path": wilson_interval(n_path, n),
            "coverage_cwe": wilson_interval(n_cwe, n),
            "coverage_capec": wilson_interval(n_capec_local, n),
        }

    coverage = {
        "ctid_kev_2023_all": funnel_for(ctid_2023, require_cwe=False),
        "primary_evaluable_201": funnel_for(primary_ids, require_cwe=True),
        "missing_cwe_cves": missing_cwe,
    }

    complete_rows = [row for row in per_cve_rows if row["complete_path"]]
    agreement: dict[str, Any] = {}
    for mapping_type in (*MAPPING_TYPES, "union"):
        agreement[mapping_type] = {}
        for rule in MATCH_RULES:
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
                pred, gold = match_sets(set(row["path_enterprise"]), label_info, rule)
                scores = set_scores(pred, gold)
                uncond_rows.append(scores)
                if row["complete_path"]:
                    cond_rows.append(scores)
            agreement[mapping_type][rule] = {
                "unconditional": summarise_agreement(uncond_rows),
                "conditional_complete_path": summarise_agreement(cond_rows),
            }

    # Version-alignment effect: CVEs whose union labels change
    alignment_effect_rows = []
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
        alignment_effect_rows.append(
            {
                "cve_id": row["cve_id"],
                "native_union": sorted(native),
                "aligned_union": sorted(aligned),
                "unresolved": row["labels"]["union"]["unresolved"],
                "path": sorted(path),
                "native_overlap": native_hit,
                "aligned_overlap": aligned_hit,
            }
        )

    # Inventory gaps
    ctid_inventory = {key: Counter() for key in (*MAPPING_TYPES, "union")}
    ctid_inventory_cves = {key: defaultdict(set) for key in (*MAPPING_TYPES, "union")}
    path_inventory = Counter()
    for row in per_cve_rows:
        path_inventory.update(row["path_enterprise"])
        for key in (*MAPPING_TYPES, "union"):
            for technique_id in row["labels"][key]["aligned"] or row["labels"][key]["native"]:
                ctid_inventory[key][technique_id] += 1
                ctid_inventory_cves[key][technique_id].add(row["cve_id"])

    inventory_rows = []
    for mapping_type in (*MAPPING_TYPES, "union"):
        for technique_id, count in sorted(ctid_inventory[mapping_type].items(), key=lambda item: (-item[1], item[0])):
            aligned = resolve_revoked(technique_id, successors, live_enterprise)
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

    # Dependence checks
    circl = {}
    with (INPUTS / "circl_vulnerability_attack_techniques.jsonl").open(encoding="utf-8") as handle:
        for line in handle:
            record = json.loads(line)
            circl[record["id"]] = record
    circl_vs_ctid = []
    for cve_id, labels in ctid.items():
        if cve_id not in circl:
            continue
        circl_set = set(circl[cve_id].get("techniques") or [])
        aligned = align_label_set(set(labels["union"]), successors, live_enterprise)["aligned"]
        circl_vs_ctid.append(
            {
                "cve_id": cve_id,
                "jaccard_native": jaccard(circl_set, set(labels["union"])),
                "jaccard_aligned": jaccard(circl_set, aligned),
                "exact_aligned": circl_set == aligned,
            }
        )

    old_ctid = parse_ctid_csv(INPUTS / "ctid_attack_to_cve.csv")
    public_rows = load_public_cve2attck()
    enterprise_names = defaultdict(set)
    live_bundle = load_json_maybe_gzip(SNAP / "enterprise-attack.json")
    for obj in live_bundle.get("objects", []):
        if obj.get("type") != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        technique_id = None
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                technique_id = normalize_attack_id(ref["external_id"])
                break
        if technique_id:
            enterprise_names[(obj.get("name") or "").strip().lower()].add(technique_id)
    public_by_cve: dict[str, set[str]] = defaultdict(set)
    for row in public_rows:
        for name in row["label_names"]:
            public_by_cve[row["cve_id"]].update(enterprise_names.get(name.strip().lower(), set()))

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
            jacs.append(jaccard(a, b))
            exact += int(a == b)
            any_overlap += int(bool(a & b))
        n = len(jacs)
        return {
            "shared_cves": len(shared),
            "scored_cves": n,
            "any_overlap": wilson_interval(any_overlap, n) if n else None,
            "exact_match": wilson_interval(exact, n) if n else None,
            "jaccard": bootstrap_mean_interval(jacs) if n else None,
        }

    circl_tech = {cve_id: set(record.get("techniques") or []) for cve_id, record in circl.items()}
    dependence = {
        "circl_vs_ctid_kev_native": {
            "n": len(circl_vs_ctid),
            "mean_jaccard_native": round(sum(row["jaccard_native"] for row in circl_vs_ctid) / len(circl_vs_ctid), 6)
            if circl_vs_ctid
            else None,
            "mean_jaccard_aligned": round(sum(row["jaccard_aligned"] for row in circl_vs_ctid) / len(circl_vs_ctid), 6)
            if circl_vs_ctid
            else None,
            "exact_aligned": wilson_interval(sum(1 for row in circl_vs_ctid if row["exact_aligned"]), len(circl_vs_ctid))
            if circl_vs_ctid
            else None,
        },
        "circl_vs_original_ctid_csv": pairwise_dependence(circl_tech, old_ctid),
        "cve2attck_enterprise_vs_original_ctid": pairwise_dependence(public_by_cve, old_ctid),
        "cve2attck_enterprise_vs_circl": pairwise_dependence(public_by_cve, circl_tech),
        "note": "These comparisons measure source dependence. They are not independent replications of CTID.",
    }

    # Path vs CIRCL derived on primary population
    derived_rows = []
    for row in per_cve_rows:
        record = circl.get(row["cve_id"])
        if not record:
            continue
        derived = set(record.get("techniques_derived") or [])
        path = set(row["path_enterprise"])
        derived_rows.append(set_scores(path, derived) if derived else set_scores(path, set()))
    derived_comparison = summarise_agreement(derived_rows) if derived_rows else {"n": 0}

    # Prediction case series: saved Phase 26 top-10 on locked test CTID CVEs
    top10: dict[str, list[str]] = defaultdict(list)
    with (ROOT / "outputs" / "proxy_phase26" / "cve_attack_proxy_chain_top10.csv").open(encoding="utf-8") as handle:
        ranked: dict[str, list[tuple[int, str]]] = defaultdict(list)
        for row in csv.DictReader(handle):
            if row["method"] == "predicted_cwe_capec_ranker_proxy_chain":
                ranked[row["cve_id"]].append((int(row["rank"]), row["technique_id"]))
        for cve_id, items in ranked.items():
            top10[cve_id] = [technique_id for _, technique_id in sorted(items)]

    test_cases = []
    for cve_id in sorted(set(ctid) & set(test_ids)):
        snap_cwes = set(nvd_cwes.get(cve_id, set()))
        _, path_ent = path_sets(snap_cwes or gold_by_cve.get(cve_id, set()), cwe_to_capec, capec_gold, live_enterprise)
        ranking = top10.get(cve_id, [])
        union_aligned = align_label_set(set(ctid[cve_id]["union"]), successors, live_enterprise)
        expl_aligned = align_label_set(set(ctid[cve_id].get("exploitation_technique", set())), successors, live_enterprise)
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

    # Hits among Task 3 eligible test cases with saved rankings
    ranked_cases = [case for case in test_cases if case["saved_phase26_top10"]]
    pred_union_hits = sum(1 for case in ranked_cases if case["top10_overlap_union_aligned"])
    pred_expl_hits = sum(1 for case in ranked_cases if case["top10_overlap_exploitation_aligned"])

    # Secondary locked-eligible overlap
    eligible_overlap = sorted(set(ctid) & set(gold_by_cve))

    # Per-CVE CSV for primary population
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
                "overlap_primary_aligned": ";".join(sorted(path & set(row["labels"]["primary_impact"]["aligned"]))),
                "overlap_secondary_aligned": ";".join(
                    sorted(path & set(row["labels"]["secondary_impact"]["aligned"]))
                ),
            }
        )

    hashes = {
        "snapshot_cwe_zip": sha256_file(SNAP / "cwec_latest.xml.zip"),
        "snapshot_capec_zip": sha256_file(SNAP / "capec_latest.xml.zip"),
        "snapshot_enterprise_attack": sha256_file(SNAP / "enterprise-attack.json"),
        "snapshot_nvd_2023": sha256_file(SNAP / "nvd" / "nvdcve-2.0-2023.json.gz"),
        "snapshot_nvd_2024": sha256_file(SNAP / "nvd" / "nvdcve-2.0-2024.json.gz"),
        "snapshot_nvd_2025": sha256_file(SNAP / "nvd" / "nvdcve-2.0-2025.json.gz"),
        "snapshot_nvd_2026": sha256_file(SNAP / "nvd" / "nvdcve-2.0-2026.json.gz"),
        "locked_splits": sha256_file(ROOT / "experiments" / "splits" / "cve_cwe_splits.json"),
        "phase26_gold_counts": sha256_file(ROOT / "outputs" / "proxy_phase26" / "cve_attack_proxy_chain_per_cve.csv"),
        "phase26_top10": sha256_file(ROOT / "outputs" / "proxy_phase26" / "cve_attack_proxy_chain_top10.csv"),
        "ctid_kev": sha256_file(INPUTS / "ctid_kev_attack_16.1.json"),
        "circl": sha256_file(INPUTS / "circl_vulnerability_attack_techniques.jsonl"),
        "ctid_original_csv": sha256_file(INPUTS / "ctid_attack_to_cve.csv"),
        "mobile_attack": sha256_file(ROOT / "data" / "mobile-attack.json"),
        "ics_attack": sha256_file(ROOT / "data" / "ics-attack.json"),
    }

    # Disagreement examples: complete path, no aligned union overlap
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
        "study_status": "pre-specified follow-up diagnostic informed by earlier exploratory findings",
        "claim_scope": "Construct comparison among source-published paths and curated CTID labels. CTID agreement is not operational correctness.",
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
            "circl_attack_version_declared": "19.1",
            "cve2attck_commit": "417e4c6f7071bc8542d03e6bc0b1a6a71f10c42f",
        },
        "hashes": hashes,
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
            "rule": "Follow snapshot enterprise STIX revoked-by relationships to live 19.1 successors. Preserve unresolved IDs. Do not invent replacements.",
            "ctid_ids_replaced": replaced_ids,
            "ctid_ids_unresolved": sorted(unresolved_ids),
            "alignment_table": alignment_table,
            "complete_path_union_overlap_native": wilson_interval(native_overlap, len(complete_rows)),
            "complete_path_union_overlap_aligned": wilson_interval(aligned_overlap, len(complete_rows)),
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
        "dependence": dependence,
        "path_vs_circl_derived_primary": derived_comparison,
        "prediction_case_series": {
            "note": "Saved Phase 26 K=20 top-10 lists exist for locked Task 3 test CVEs only. Phase 27 rankings were not archived. These scores are not comparable to Task 3 Hits@10 0.303.",
            "locked_test_ctid_cases": len(test_cases),
            "cases_with_saved_phase26_top10": len(ranked_cases),
            "top10_any_overlap_union_aligned": wilson_interval(pred_union_hits, len(ranked_cases))
            if ranked_cases
            else None,
            "top10_any_overlap_exploitation_aligned": wilson_interval(pred_expl_hits, len(ranked_cases))
            if ranked_cases
            else None,
            "cases": test_cases,
        },
        "complete_path_agreements": agreements,
        "complete_path_disagreement_count": len(disagreements),
    }

    # Recheck T1190 on locked eligible complete paths for the inventory claim
    t1190_locked = 0
    eligible_paths = 0
    for cve_id, cwes in gold_by_cve.items():
        _, techniques = path_sets(cwes, cwe_to_capec, capec_gold, live_all)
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
        "gate_passed": True,
        "primary_n": len(primary_ids),
        "missing_cwe": [row["cve_id"] for row in missing_cwe],
        "complete_path": len(complete_rows),
        "coverage_primary": coverage["primary_evaluable_201"]["coverage_complete_path"],
        "conditional_union_aligned_exact": agreement["union"]["version_aligned_exact"]["conditional_complete_path"][
            "any_overlap"
        ],
        "conditional_exploitation_aligned_exact": agreement["exploitation_technique"]["version_aligned_exact"][
            "conditional_complete_path"
        ]["any_overlap"],
        "conditional_primary_aligned_exact": agreement["primary_impact"]["version_aligned_exact"][
            "conditional_complete_path"
        ]["any_overlap"],
        "conditional_secondary_aligned_exact": agreement["secondary_impact"]["version_aligned_exact"][
            "conditional_complete_path"
        ]["any_overlap"],
        "t1190_in_capec_gold": "T1190" in capec_gold_ids,
        "alignment_replacements": replaced_ids,
        "unresolved": sorted(unresolved_ids),
    }
    write_json(ARTIFACTS / "summary.json", summary)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
