#!/usr/bin/env python3
"""Create deterministic train/val/test splits for the CVE-to-CWE prediction benchmark.

Queries 2023 CVEs with HAS_WEAKNESS edges from Neo4j. Applies a stratified
60/20/20 split by gold-CWE count bucket (mirrors create_eval_splits.py for
the CAPEC-to-ATT&CK task).

Usage:
    python experiments/create_cve_cwe_splits.py [--force]
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from collections import defaultdict
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from cvekg.config import Settings, load_env_file
from neo4j import GraphDatabase

SEED = 42
TRAIN_RATIO = 0.60
VAL_RATIO = 0.20
TEST_RATIO = 0.20

# CWE must appear in at least MIN_FREQ CVEs to count as a resolvable gold target
# for val/test. CVEs whose every gold CWE is rarer than this go to train-only,
# ensuring val/test have CWEs that a future supervised method could have learned.
MIN_CWE_FREQ = 3

SPLITS_DIR = PROJECT_ROOT / "experiments" / "splits"
OUTPUT_FILE = SPLITS_DIR / "cve_cwe_splits.json"

# ── Neo4j queries ────────────────────────────────────────────────────────────

CVE_CWE_QUERY = """
MATCH (v:Vulnerability)-[:HAS_WEAKNESS]->(w:Weakness)
WHERE v.published_date STARTS WITH '2023'
  AND v.description IS NOT NULL
  AND trim(v.description) <> ''
  AND w.description IS NOT NULL
  AND trim(w.description) <> ''
RETURN v.id AS cve_id, collect(DISTINCT w.id) AS cwe_ids
ORDER BY v.id
"""

CWE_QUERY = """
MATCH (w:Weakness)
WHERE w.description IS NOT NULL AND trim(w.description) <> ''
RETURN w.id AS id, w.name AS name
ORDER BY w.id
"""


# ── Helpers ──────────────────────────────────────────────────────────────────

def load_records(settings: Settings) -> tuple[list[dict], set[str]]:
    driver = GraphDatabase.driver(
        settings.neo4j_uri, auth=(settings.neo4j_user, settings.neo4j_password)
    )
    try:
        with driver.session() as sess:
            cve_rows = [dict(r) for r in sess.run(CVE_CWE_QUERY)]
            cwe_rows = [dict(r) for r in sess.run(CWE_QUERY)]
    finally:
        driver.close()
    cwe_ids_with_desc = {r["id"] for r in cwe_rows}
    return cve_rows, cwe_ids_with_desc


def build_gold_map(cve_rows: list[dict], cwe_ids_with_desc: set[str]) -> dict[str, set[str]]:
    """Filter gold labels to CWEs that have descriptions in the graph."""
    result: dict[str, set[str]] = {}
    for row in cve_rows:
        valid_cwes = {c for c in row["cwe_ids"] if c in cwe_ids_with_desc}
        if valid_cwes:
            result[row["cve_id"]] = valid_cwes
    return result


def compute_cwe_frequencies(gold_by_cve: dict[str, set[str]]) -> dict[str, int]:
    freq: dict[str, int] = defaultdict(int)
    for cwes in gold_by_cve.values():
        for c in cwes:
            freq[c] += 1
    return dict(freq)


def stratified_split(
    gold_by_cve: dict[str, set[str]],
    cwe_freq: dict[str, int],
    seed: int = SEED,
) -> dict[str, list[str]]:
    """Split CVE IDs 60/20/20 stratified by gold-CWE count bucket.

    'Evaluable gold CWEs' for a CVE = gold CWEs with freq >= MIN_CWE_FREQ.
    CVEs with zero evaluable gold CWEs go to train-only (their CWEs are too
    rare to be reliably evaluated).
    """
    rng = random.Random(seed)

    train_only: list[str] = []
    bucket_1: list[str] = []   # exactly 1 evaluable gold CWE
    bucket_2: list[str] = []   # exactly 2 evaluable gold CWEs
    bucket_3plus: list[str] = []  # 3+ evaluable gold CWEs

    for cve_id, cwes in gold_by_cve.items():
        evaluable = [c for c in cwes if cwe_freq.get(c, 0) >= MIN_CWE_FREQ]
        n = len(evaluable)
        if n == 0:
            train_only.append(cve_id)
        elif n == 1:
            bucket_1.append(cve_id)
        elif n == 2:
            bucket_2.append(cve_id)
        else:
            bucket_3plus.append(cve_id)

    def split_bucket(ids: list[str]) -> tuple[list[str], list[str], list[str]]:
        ids_shuffled = sorted(ids)
        rng.shuffle(ids_shuffled)
        n = len(ids_shuffled)
        n_train = int(n * TRAIN_RATIO)
        n_val = int(n * VAL_RATIO)
        return (
            ids_shuffled[:n_train],
            ids_shuffled[n_train : n_train + n_val],
            ids_shuffled[n_train + n_val :],
        )

    train: list[str] = list(train_only)
    val: list[str] = []
    test: list[str] = []

    for bucket in [bucket_1, bucket_2, bucket_3plus]:
        t, v, te = split_bucket(bucket)
        train.extend(t)
        val.extend(v)
        test.extend(te)

    return {"train": sorted(train), "val": sorted(val), "test": sorted(test)}


# ── Main ─────────────────────────────────────────────────────────────────────

def run(force: bool = False) -> None:
    if OUTPUT_FILE.exists() and not force:
        print(f"Splits already exist: {OUTPUT_FILE}")
        print("Use --force to regenerate.")
        return

    load_env_file()
    settings = Settings.from_env()

    print("Loading graph records from Neo4j ...")
    cve_rows, cwe_ids_with_desc = load_records(settings)

    gold_by_cve = build_gold_map(cve_rows, cwe_ids_with_desc)
    cwe_freq = compute_cwe_frequencies(gold_by_cve)

    splits = stratified_split(gold_by_cve, cwe_freq)

    n_total = len(gold_by_cve)
    n_train = len(splits["train"])
    n_val = len(splits["val"])
    n_test = len(splits["test"])
    n_cwes = len(cwe_ids_with_desc)

    # Check for zero-shot CWEs in val/test (not seen in train)
    train_cwes: set[str] = set()
    for cve_id in splits["train"]:
        train_cwes.update(gold_by_cve.get(cve_id, set()))
    val_only_cwes = set()
    for cve_id in splits["val"]:
        val_only_cwes.update(gold_by_cve.get(cve_id, set()) - train_cwes)
    test_only_cwes = set()
    for cve_id in splits["test"]:
        test_only_cwes.update(gold_by_cve.get(cve_id, set()) - train_cwes)

    # Bucket distribution
    bucket_dist: dict[str, dict[str, int]] = {
        "train": defaultdict(int),
        "val": defaultdict(int),
        "test": defaultdict(int),
    }
    for split_name, split_ids in splits.items():
        for cve_id in split_ids:
            n = len(gold_by_cve.get(cve_id, set()))
            label = "3+" if n >= 3 else str(n)
            bucket_dist[split_name][label] += 1

    SPLITS_DIR.mkdir(parents=True, exist_ok=True)
    out = {
        "seed": SEED,
        "train_ratio": TRAIN_RATIO,
        "val_ratio": VAL_RATIO,
        "test_ratio": TEST_RATIO,
        "min_cwe_freq": MIN_CWE_FREQ,
        "total_cves": n_total,
        "total_cwes_with_description": n_cwes,
        "val_zero_shot_cwes": sorted(val_only_cwes),
        "test_zero_shot_cwes": sorted(test_only_cwes),
        "train": splits["train"],
        "val": splits["val"],
        "test": splits["test"],
        "gold_by_cve": {k: sorted(v) for k, v in gold_by_cve.items()},
    }
    OUTPUT_FILE.write_text(json.dumps(out, indent=2), encoding="utf-8")

    sep = "=" * 62
    print(f"\n{sep}")
    print("CVE-to-CWE Evaluation Split")
    print(sep)
    print(f"Total 2023 CVEs with labelled CWEs  : {n_total:,}")
    print(f"CWE candidates with descriptions    : {n_cwes}")
    print(f"\nSplit  seed={SEED}  (60/20/20):")
    print(f"  Train : {n_train:,}")
    print(f"  Val   : {n_val:,}")
    print(f"  Test  : {n_test:,}")
    print(f"\nZero-shot CWEs (val/test not in train):")
    print(f"  Val  : {len(val_only_cwes)}")
    print(f"  Test : {len(test_only_cwes)}")
    print(f"\nBucket distribution (gold CWE count per CVE):")
    for label in ["0", "1", "2", "3+"]:
        for split_name in ["train", "val", "test"]:
            cnt = bucket_dist[split_name].get(label, 0)
            if cnt > 0:
                print(f"  {label} gold : {split_name}={cnt:5,}")
    print(f"\nWritten: {OUTPUT_FILE}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Create CVE-to-CWE evaluation splits."
    )
    parser.add_argument(
        "--force", action="store_true", help="Regenerate splits even if file exists."
    )
    args = parser.parse_args()
    run(force=args.force)
