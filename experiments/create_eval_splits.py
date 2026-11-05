"""Create and persist a formal train/validation/test split for the
CAPEC-to-ATT&CK benchmark.

Splits are stratified by number of in-universe gold targets so each partition
has proportional representation of easy (1 target) and harder (2+) CAPECs.

Run once; commit experiments/splits/capec_attack_splits.json so all subsequent
experiments share the identical partition and results are reproducible.

Usage:
  cd experiments && python create_eval_splits.py [--force]

Outputs:
  experiments/splits/capec_attack_splits.json
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from cvekg.config import Settings
from run_capec_attack_benchmark import load_graph_records

TRAIN_RATIO = 0.60
VAL_RATIO = 0.20
TEST_RATIO = 0.20
SEED = 42

SPLITS_DIR = PROJECT_ROOT / "experiments" / "splits"
SPLITS_FILE = SPLITS_DIR / "capec_attack_splits.json"


def stratified_split(
    evaluable_capec_ids: list[str],
    gold_by_capec: dict[str, set[str]],
    candidate_technique_ids: set[str],
    train_ratio: float,
    val_ratio: float,
    seed: int,
) -> tuple[list[str], list[str], list[str]]:
    """Stratify by count of in-universe gold targets (buckets: 1, 2, 3+)."""
    buckets: dict[int, list[str]] = defaultdict(list)
    for capec_id in evaluable_capec_ids:
        n = len(gold_by_capec[capec_id] & candidate_technique_ids)
        buckets[min(n, 3)].append(capec_id)

    rng = random.Random(seed)
    train_ids: list[str] = []
    val_ids: list[str] = []
    test_ids: list[str] = []

    for bucket_key in sorted(buckets.keys()):
        group = sorted(buckets[bucket_key])  # deterministic order before shuffle
        rng.shuffle(group)
        n = len(group)
        n_train = round(n * train_ratio)
        n_val = round(n * val_ratio)
        train_ids.extend(group[:n_train])
        val_ids.extend(group[n_train : n_train + n_val])
        test_ids.extend(group[n_train + n_val :])

    return sorted(train_ids), sorted(val_ids), sorted(test_ids)


def run(force: bool = False) -> None:
    if SPLITS_FILE.exists() and not force:
        print(f"Split file already exists: {SPLITS_FILE}")
        print("Use --force to regenerate.")
        return

    settings = Settings.from_env()
    print("Loading graph records from Neo4j ...")
    capec_records, technique_records, gold_by_capec = load_graph_records(settings)
    candidate_technique_ids = {record["id"] for record in technique_records}

    all_labeled = sorted(gold_by_capec.keys())
    evaluable: list[str] = []
    unresolvable: list[str] = []
    partial: list[str] = []  # evaluable but has some targets outside universe

    for capec_id in all_labeled:
        gold = gold_by_capec[capec_id]
        in_universe = gold & candidate_technique_ids
        if not in_universe:
            unresolvable.append(capec_id)
        else:
            evaluable.append(capec_id)
            if gold - candidate_technique_ids:
                partial.append(capec_id)

    train_ids, val_ids, test_ids = stratified_split(
        evaluable, gold_by_capec, candidate_technique_ids, TRAIN_RATIO, VAL_RATIO, SEED
    )

    # Audit: bucket distribution across splits
    bucket_dist: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for split_name, ids in [("train", train_ids), ("val", val_ids), ("test", test_ids)]:
        for capec_id in ids:
            n = min(len(gold_by_capec[capec_id] & candidate_technique_ids), 3)
            label = "3+" if n == 3 else str(n)
            bucket_dist[label][split_name] += 1

    # All ATT&CK IDs referenced in CAPEC gold labels but absent from candidate universe
    missing_technique_ids = sorted(
        {t for gold in gold_by_capec.values() for t in gold} - candidate_technique_ids
    )

    doc: dict[str, Any] = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "seed": SEED,
        "ratios": {"train": TRAIN_RATIO, "val": VAL_RATIO, "test": TEST_RATIO},
        "universe": {
            "total_capec_with_gold_labels": len(all_labeled),
            "evaluable_count": len(evaluable),
            "unresolvable_count": len(unresolvable),
            "partial_coverage_count": len(partial),
            "total_gold_edges": sum(len(v) for v in gold_by_capec.values()),
            "in_universe_gold_edges": sum(
                len(gold_by_capec[c] & candidate_technique_ids) for c in evaluable
            ),
            "missing_attack_technique_ids": missing_technique_ids,
            "unresolvable_capec_ids": unresolvable,
            "partial_coverage_capec_ids": partial,
        },
        "splits": {"train": train_ids, "val": val_ids, "test": test_ids},
        "split_sizes": {"train": len(train_ids), "val": len(val_ids), "test": len(test_ids)},
        "bucket_distribution": {
            bucket: dict(counts) for bucket, counts in sorted(bucket_dist.items())
        },
    }

    SPLITS_DIR.mkdir(parents=True, exist_ok=True)
    SPLITS_FILE.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    # ── Console report ────────────────────────────────────────────────────────
    print()
    print("=" * 62)
    print("CAPEC-to-ATT&CK Evaluation Split")
    print("=" * 62)
    print(f"Total CAPECs with gold labels   : {len(all_labeled)}")
    print(f"  Evaluable (>=1 in universe)   : {len(evaluable)}")
    print(f"    Partial coverage            : {len(partial)}")
    print(f"  Unresolvable (all outside)    : {len(unresolvable)}")
    if unresolvable:
        print()
        print("  Unresolvable detail:")
        for cid in unresolvable:
            missing = sorted(gold_by_capec[cid] - candidate_technique_ids)
            print(f"    {cid:15s} missing ATT&CK: {missing}")
    print()
    print(f"Split  seed={SEED}  ({int(TRAIN_RATIO*100)}/{int(VAL_RATIO*100)}/{int(TEST_RATIO*100)}):")
    print(f"  Train : {len(train_ids)}")
    print(f"  Val   : {len(val_ids)}")
    print(f"  Test  : {len(test_ids)}")
    print()
    print("Bucket distribution (in-universe gold targets per CAPEC):")
    for bucket in sorted(bucket_dist.keys(), key=lambda x: x.replace("+", "")):
        d = bucket_dist[bucket]
        print(
            f"  {bucket} gold : "
            f"train={d.get('train', 0):3d}  "
            f"val={d.get('val', 0):3d}  "
            f"test={d.get('test', 0):3d}"
        )
    print()
    print(f"Written: {SPLITS_FILE}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Create train/val/test splits for CAPEC-to-ATT&CK benchmark."
    )
    parser.add_argument("--force", action="store_true", help="Overwrite existing split file.")
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    run(force=args.force)
