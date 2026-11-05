#!/usr/bin/env python3
"""Evaluate a transparent CVE->ATT&CK chain on the public CVE2ATT-CK dataset.

The script expects a local checkout of readerbench/CVE2ATT-CK, but does not
download or commit third-party data. It maps the dataset's technique-name labels
to local ATT&CK technique IDs and evaluates graph-chain rankings against those
external labels.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from neo4j import GraphDatabase

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from cvekg.config import Settings, load_env_file
from run_cve_attack_chain_benchmark import (
    DEFAULT_CAPEC_METHOD,
    KS,
    load_graph_sources,
    rank_from_scores,
    score_gold_cwe_capec_ranker_chain,
)
from run_threat_actor_benchmark import write_csv, write_json

DEFAULT_OUTPUT_DIR = PROJECT_ROOT / "outputs"

CVE_CWE_QUERY = """
MATCH (v:Vulnerability)-[:HAS_WEAKNESS]->(w:Weakness)
WHERE v.id IN $cve_ids
RETURN v.id AS cve_id, w.id AS cwe_id
"""

TECHNIQUE_NAME_QUERY = """
MATCH (t:AttackPattern)
WHERE t.id STARTS WITH 'T' AND coalesce(t.source, 'MITRE_ATTACK') = 'MITRE_ATTACK'
RETURN t.id AS technique_id, t.name AS technique_name
"""


def normalize_name(value: str) -> str:
    return " ".join(value.replace("&amp;", "&").lower().split())


def load_public_split(dataset_dir: Path, split: str) -> list[dict[str, Any]]:
    x_path = dataset_dir / f"X_{split}.csv"
    y_path = dataset_dir / f"y_{split}.csv"
    if not x_path.exists() or not y_path.exists():
        raise FileNotFoundError(f"Expected {x_path} and {y_path}")

    with x_path.open(newline="", encoding="utf-8") as handle:
        x_rows = list(csv.reader(handle))
    if x_rows and [cell.strip().lower() for cell in x_rows[0][:2]] == ["name", "text"]:
        x_rows = x_rows[1:]
    with y_path.open(newline="", encoding="utf-8") as handle:
        y_rows = list(csv.reader(handle))
    if not y_rows:
        raise ValueError(f"Empty label file: {y_path}")
    label_names = y_rows[0]
    label_rows = y_rows[1:]
    if len(x_rows) != len(label_rows):
        raise ValueError(f"Row mismatch for split {split}: {len(x_rows)} X rows, {len(label_rows)} y rows")

    rows: list[dict[str, Any]] = []
    for x_row, y_row in zip(x_rows, label_rows):
        cve_id = x_row[0].strip()
        description = x_row[1].strip() if len(x_row) > 1 else ""
        labels = [label for label, value in zip(label_names, y_row) if value.strip() == "1"]
        rows.append(
            {
                "split": split,
                "cve_id": cve_id,
                "description": description,
                "label_names": labels,
            }
        )
    return rows


def load_public_dataset(dataset_dir: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for split in ["train", "test"]:
        rows.extend(load_public_split(dataset_dir, split))
    return rows


def load_technique_name_map(settings: Settings) -> dict[str, set[str]]:
    driver = GraphDatabase.driver(settings.neo4j_uri, auth=(settings.neo4j_user, settings.neo4j_password))
    try:
        with driver.session() as session:
            by_name: dict[str, set[str]] = defaultdict(set)
            for row in session.run(TECHNIQUE_NAME_QUERY):
                by_name[normalize_name(row["technique_name"])].add(row["technique_id"])
    finally:
        driver.close()
    return dict(by_name)


def load_cve_cwes(settings: Settings, cve_ids: list[str]) -> dict[str, set[str]]:
    driver = GraphDatabase.driver(settings.neo4j_uri, auth=(settings.neo4j_user, settings.neo4j_password))
    try:
        cwe_by_cve: dict[str, set[str]] = defaultdict(set)
        with driver.session() as session:
            for start in range(0, len(cve_ids), 500):
                batch = cve_ids[start : start + 500]
                for row in session.run(CVE_CWE_QUERY, cve_ids=batch):
                    cwe_by_cve[row["cve_id"]].add(row["cwe_id"])
    finally:
        driver.close()
    return dict(cwe_by_cve)


def attach_mapped_labels(rows: list[dict[str, Any]], technique_ids_by_name: dict[str, set[str]]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    unmapped_label_counts: dict[str, int] = defaultdict(int)
    mapped_rows: list[dict[str, Any]] = []
    for row in rows:
        mapped_ids: set[str] = set()
        for label_name in row["label_names"]:
            ids = technique_ids_by_name.get(normalize_name(label_name), set())
            if ids:
                mapped_ids.update(ids)
            else:
                unmapped_label_counts[label_name] += 1
        mapped_row = dict(row)
        mapped_row["gold_technique_ids"] = sorted(mapped_ids)
        mapped_rows.append(mapped_row)
    mapping_summary = {
        "unique_label_names": len({label for row in rows for label in row["label_names"]}),
        "mapped_label_names": len(
            {
                label
                for row in rows
                for label in row["label_names"]
                if normalize_name(label) in technique_ids_by_name
            }
        ),
        "unmapped_label_names": sorted(unmapped_label_counts),
        "unmapped_label_counts": dict(sorted(unmapped_label_counts.items())),
    }
    return mapped_rows, mapping_summary


def score_nvd_cwe_gold_attack_oracle(
    cwe_ids: set[str],
    cwe_to_gold_attack: dict[str, set[str]],
) -> list[tuple[str, float]]:
    score_by_technique: dict[str, float] = defaultdict(float)
    for cwe_id in cwe_ids:
        for technique_id in cwe_to_gold_attack.get(cwe_id, set()):
            score_by_technique[technique_id] += 1.0
    return rank_from_scores(score_by_technique)


def evaluate_public_rows(
    method: str,
    rows: list[dict[str, Any]],
    ranked_by_cve: dict[str, list[tuple[str, float]]],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    per_cve: list[dict[str, Any]] = []
    for row in rows:
        gold = set(row["gold_technique_ids"])
        if not gold:
            continue
        ranking = ranked_by_cve.get(row["cve_id"], [])
        first_rank = None
        for index, (technique_id, _score) in enumerate(ranking, start=1):
            if technique_id in gold:
                first_rank = index
                break
        reciprocal_rank = 1.0 / first_rank if first_rank else 0.0
        per_row = {
            "method": method,
            "split": row["split"],
            "cve_id": row["cve_id"],
            "gold_technique_count": len(gold),
            "candidate_count": len(ranking),
            "first_relevant_rank": first_rank,
            "reciprocal_rank": reciprocal_rank,
        }
        for k in KS:
            per_row[f"hits_at_{k}"] = 1.0 if first_rank and first_rank <= k else 0.0
        per_cve.append(per_row)

    summary: dict[str, Any] = {
        "method": method,
        "n_evaluated_cves": len(per_cve),
        "mrr": round(sum(row["reciprocal_rank"] for row in per_cve) / len(per_cve), 6) if per_cve else 0.0,
        "avg_candidate_count": round(sum(row["candidate_count"] for row in per_cve) / len(per_cve), 3) if per_cve else 0.0,
    }
    for k in KS:
        summary[f"hits_at_{k}"] = round(sum(row[f"hits_at_{k}"] for row in per_cve) / len(per_cve), 6) if per_cve else 0.0
    return summary, per_cve


def run(args: argparse.Namespace) -> None:
    load_env_file()
    settings = Settings.from_env()
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    dataset_dir = Path(args.dataset_dir)

    public_rows = load_public_dataset(dataset_dir)
    technique_ids_by_name = load_technique_name_map(settings)
    public_rows, mapping_summary = attach_mapped_labels(public_rows, technique_ids_by_name)
    cve_ids = sorted({row["cve_id"] for row in public_rows})
    cwe_by_cve = load_cve_cwes(settings, cve_ids)
    cwe_to_capec, cwe_to_gold_attack, capec_to_candidates = load_graph_sources(settings, args.capec_method)

    evaluable_rows = [
        row
        for row in public_rows
        if row["gold_technique_ids"] and cwe_by_cve.get(row["cve_id"])
    ]

    capec_ranker_by_cve: dict[str, list[tuple[str, float]]] = {}
    gold_attack_oracle_by_cve: dict[str, list[tuple[str, float]]] = {}
    for row in evaluable_rows:
        cwe_ids_for_cve = cwe_by_cve[row["cve_id"]]
        capec_ranker_by_cve[row["cve_id"]] = score_gold_cwe_capec_ranker_chain(
            cwe_ids_for_cve,
            cwe_to_capec,
            capec_to_candidates,
            capec_limit=args.capec_top_k,
        )
        gold_attack_oracle_by_cve[row["cve_id"]] = score_nvd_cwe_gold_attack_oracle(
            cwe_ids_for_cve,
            cwe_to_gold_attack,
        )

    summaries: list[dict[str, Any]] = []
    per_cve_rows: list[dict[str, Any]] = []
    for method, rankings in [
        ("nvd_cwe_capec_ranker_public_labels", capec_ranker_by_cve),
        ("nvd_cwe_gold_attack_oracle_public_labels", gold_attack_oracle_by_cve),
    ]:
        summary, per_rows = evaluate_public_rows(method, evaluable_rows, rankings)
        summaries.append(summary)
        per_cve_rows.extend(per_rows)

    split_counts: dict[str, int] = defaultdict(int)
    for row in public_rows:
        split_counts[row["split"]] += 1
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "task": "public_cve2attck_dataset_chain_comparison",
        "dataset": {
            "source": "readerbench/CVE2ATT-CK",
            "local_path": str(dataset_dir),
            "files": ["X_train.csv", "y_train.csv", "X_test.csv", "y_test.csv"],
            "license_note": "No license file was visible in the GitHub repository page at audit time; do not commit redistributed copies without review.",
        },
        "scope": {
            "rows_total": len(public_rows),
            "split_counts": dict(sorted(split_counts.items())),
            "unique_cves": len(cve_ids),
            "cves_with_local_cwe": len(cwe_by_cve),
            "rows_with_mapped_attack_label_and_local_cwe": len(evaluable_rows),
            "capec_candidate_method": args.capec_method,
            "capec_top_k": args.capec_top_k,
        },
        "label_mapping": mapping_summary,
        "summary": summaries,
        "per_cve": per_cve_rows,
    }

    json_path = output_dir / "public_cve2attck_chain_comparison.json"
    csv_path = output_dir / "public_cve2attck_chain_comparison_per_cve.csv"
    summary_path = output_dir / "public_cve2attck_chain_comparison_summary.csv"
    write_json(json_path, report)
    write_csv(csv_path, per_cve_rows)
    write_csv(summary_path, summaries)
    print(f"Wrote {json_path}")
    print(f"Wrote {csv_path}")
    print(f"Wrote {summary_path}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Evaluate CVE2Graph chain on readerbench/CVE2ATT-CK labels.")
    parser.add_argument("--dataset-dir", required=True, help="Local checkout of readerbench/CVE2ATT-CK")
    parser.add_argument("--output-dir", default=str(DEFAULT_OUTPUT_DIR))
    parser.add_argument("--capec-method", default=DEFAULT_CAPEC_METHOD)
    parser.add_argument("--capec-top-k", type=int, default=10)
    return parser.parse_args()


if __name__ == "__main__":
    run(parse_args())