#!/usr/bin/env python3
"""Create the locked ThreatActor-to-ATT&CK holdout split.

The threat-actor attribution task is unsupervised, so it uses a strict train vs
holdout edge mask rather than a train/val/test source-node split. The split masks
20% of known (:ThreatActor)-[:USES_TECHNIQUE]->(:AttackPattern) edges while
keeping at least one training edge for every actor that contributes a held-out
edge.

Run once and commit experiments/splits/threat_actor_attack_splits.json so the
actor-technique-only control and multipartite topology rerun use identical labels.

Usage:
  python experiments/create_threat_actor_splits.py [--force]
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from cvekg.config import Settings
from run_threat_actor_benchmark import edge_set_to_rows, load_topology, split_uses_edges

SEED = 42
HOLDOUT_RATIO = 0.20
SPLITS_DIR = PROJECT_ROOT / "experiments" / "splits"
SPLITS_FILE = SPLITS_DIR / "threat_actor_attack_splits.json"


def bucket_label(edge_count: int) -> str:
    if edge_count >= 50:
        return "50+"
    if edge_count >= 20:
        return "20-49"
    if edge_count >= 10:
        return "10-19"
    if edge_count >= 5:
        return "5-9"
    if edge_count >= 2:
        return "2-4"
    return "1"


def actor_bucket_distribution(edges: set[tuple[str, str]]) -> dict[str, int]:
    counts = Counter(actor_id for actor_id, _ in edges)
    buckets = Counter(bucket_label(count) for count in counts.values())
    return dict(sorted(buckets.items()))


def holdout_distribution(holdout_edges: set[tuple[str, str]]) -> dict[str, int]:
    counts = Counter(actor_id for actor_id, _ in holdout_edges)
    buckets = Counter(bucket_label(count) for count in counts.values())
    return dict(sorted(buckets.items()))


def run(force: bool = False) -> None:
    if SPLITS_FILE.exists() and not force:
        print(f"Split file already exists: {SPLITS_FILE}")
        print("Use --force to regenerate.")
        return

    settings = Settings.from_env()
    print("Loading threat actor topology from Neo4j ...")
    topology = load_topology(settings)

    technique_ids = sorted(
        str(row["technique_id"])
        for row in topology["techniques"]
        if row.get("technique_id")
    )
    actor_technique_edges = sorted(
        {
            (str(row["actor_id"]), str(row["technique_id"]))
            for row in topology["actor_technique"]
            if row.get("actor_id") and row.get("technique_id")
        }
    )
    if not actor_technique_edges:
        raise RuntimeError("No ThreatActor-USES_TECHNIQUE edges found in graph")

    train_edges, holdout_edges, split_report = split_uses_edges(
        actor_technique_edges,
        holdout_ratio=HOLDOUT_RATIO,
        seed=SEED,
    )

    gold_by_actor: dict[str, list[str]] = defaultdict(list)
    for actor_id, technique_id in actor_technique_edges:
        gold_by_actor[actor_id].append(technique_id)

    train_by_actor: dict[str, list[str]] = defaultdict(list)
    for actor_id, technique_id in sorted(train_edges):
        train_by_actor[actor_id].append(technique_id)

    holdout_by_actor: dict[str, list[str]] = defaultdict(list)
    for actor_id, technique_id in sorted(holdout_edges):
        holdout_by_actor[actor_id].append(technique_id)

    doc: dict[str, Any] = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "task": "threat_actor_to_attack_technique",
        "seed": SEED,
        "holdout_ratio": HOLDOUT_RATIO,
        "requested_holdout_edges": split_report["requested_holdout_edges"],
        "split": {**split_report, "split_source": str(SPLITS_FILE)},
        "universe": {
            "actor_count": len(gold_by_actor),
            "candidate_technique_count": len(technique_ids),
            "known_uses_technique_edges": len(actor_technique_edges),
            "train_edge_count": len(train_edges),
            "holdout_edge_count": len(holdout_edges),
            "actors_with_holdout": len(holdout_by_actor),
            "actor_edge_count_buckets": actor_bucket_distribution(set(actor_technique_edges)),
            "holdout_edge_count_buckets": holdout_distribution(holdout_edges),
        },
        "candidate_technique_ids": technique_ids,
        "train_edges": edge_set_to_rows(train_edges),
        "holdout_edges": edge_set_to_rows(holdout_edges),
        "gold_by_actor": {actor_id: sorted(techniques) for actor_id, techniques in sorted(gold_by_actor.items())},
        "train_by_actor": {actor_id: sorted(techniques) for actor_id, techniques in sorted(train_by_actor.items())},
        "holdout_by_actor": {actor_id: sorted(techniques) for actor_id, techniques in sorted(holdout_by_actor.items())},
    }

    SPLITS_DIR.mkdir(parents=True, exist_ok=True)
    SPLITS_FILE.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    print()
    print("=" * 68)
    print("ThreatActor-to-ATT&CK Holdout Split")
    print("=" * 68)
    print(f"Actors with known techniques : {len(gold_by_actor):,}")
    print(f"Candidate techniques         : {len(technique_ids):,}")
    print(f"Known USES_TECHNIQUE edges   : {len(actor_technique_edges):,}")
    print(f"Train edges                  : {len(train_edges):,}")
    print(f"Holdout edges                : {len(holdout_edges):,}")
    print(f"Actual holdout ratio         : {split_report['actual_holdout_ratio']:.4f}")
    print(f"Actors with holdout          : {len(holdout_by_actor):,}")
    print()
    print(f"Written: {SPLITS_FILE}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Create locked ThreatActor-to-ATT&CK holdout split."
    )
    parser.add_argument("--force", action="store_true", help="Overwrite existing split file.")
    return parser.parse_args()


if __name__ == "__main__":
    run(force=parse_args().force)