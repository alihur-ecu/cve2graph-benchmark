#!/usr/bin/env python3
"""Create a ThreatActor train/validation/test split for ensemble tuning.

The existing locked holdout split remains the final test set. This script carves
a validation set out of the original training edges so future popularity/bridge
fusion weights can be tuned without touching the test holdout.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from run_threat_actor_benchmark import edge_rows_to_set, edge_set_to_rows, split_uses_edges

BASE_SPLIT_FILE = PROJECT_ROOT / "experiments" / "splits" / "threat_actor_attack_splits.json"
OUTPUT_SPLIT_FILE = PROJECT_ROOT / "experiments" / "splits" / "threat_actor_attack_val_test_splits.json"
SEED = 43
VALIDATION_RATIO_OF_BASE_TRAIN = 0.125


def group_edges(edges: set[tuple[str, str]]) -> dict[str, list[str]]:
    grouped: dict[str, list[str]] = defaultdict(list)
    for actor_id, technique_id in sorted(edges):
        grouped[actor_id].append(technique_id)
    return {actor_id: sorted(techniques) for actor_id, techniques in sorted(grouped.items())}


def run(args: argparse.Namespace) -> None:
    output_path = Path(args.output)
    if output_path.exists() and not args.force:
        print(f"Split file already exists: {output_path}")
        print("Use --force to regenerate.")
        return

    base_doc = json.loads(Path(args.base_split).read_text(encoding="utf-8"))
    base_train_edges = edge_rows_to_set(base_doc["train_edges"])
    test_edges = edge_rows_to_set(base_doc["holdout_edges"])

    model_train_edges, validation_edges, validation_report = split_uses_edges(
        sorted(base_train_edges),
        holdout_ratio=args.validation_ratio_of_base_train,
        seed=args.seed,
    )
    all_edges = model_train_edges | validation_edges | test_edges
    original_known_edges = int(base_doc["universe"]["known_uses_technique_edges"])
    if len(all_edges) != original_known_edges:
        raise ValueError(
            f"Split edge count mismatch: {len(all_edges)} != {original_known_edges}"
        )

    doc: dict[str, Any] = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "task": "threat_actor_to_attack_technique_validation_test",
        "seed": args.seed,
        "base_split_file": str(args.base_split),
        "split_policy": (
            "Original locked holdout_edges are preserved as final test_edges. "
            "Validation edges are sampled only from original train_edges."
        ),
        "validation_ratio_of_base_train": args.validation_ratio_of_base_train,
        "effective_validation_ratio_of_all_edges": round(len(validation_edges) / len(all_edges), 6),
        "effective_test_ratio_of_all_edges": round(len(test_edges) / len(all_edges), 6),
        "validation_split_report": validation_report,
        "universe": {
            **base_doc["universe"],
            "model_train_edge_count": len(model_train_edges),
            "validation_edge_count": len(validation_edges),
            "test_edge_count": len(test_edges),
            "actors_with_validation": len({actor_id for actor_id, _ in validation_edges}),
            "actors_with_test": len({actor_id for actor_id, _ in test_edges}),
        },
        "candidate_technique_ids": base_doc["candidate_technique_ids"],
        "train_edges": edge_set_to_rows(model_train_edges),
        "validation_edges": edge_set_to_rows(validation_edges),
        "test_edges": edge_set_to_rows(test_edges),
        "train_by_actor": group_edges(model_train_edges),
        "validation_by_actor": group_edges(validation_edges),
        "test_by_actor": group_edges(test_edges),
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    print("ThreatActor validation/test split created")
    print(f"  Train edges      : {len(model_train_edges):,}")
    print(f"  Validation edges : {len(validation_edges):,}")
    print(f"  Test edges       : {len(test_edges):,}")
    print(f"  Written          : {output_path}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Create ThreatActor train/validation/test split.")
    parser.add_argument("--base-split", default=str(BASE_SPLIT_FILE))
    parser.add_argument("--output", default=str(OUTPUT_SPLIT_FILE))
    parser.add_argument("--validation-ratio-of-base-train", type=float, default=VALIDATION_RATIO_OF_BASE_TRAIN)
    parser.add_argument("--seed", type=int, default=SEED)
    parser.add_argument("--force", action="store_true")
    return parser.parse_args()


if __name__ == "__main__":
    run(parse_args())