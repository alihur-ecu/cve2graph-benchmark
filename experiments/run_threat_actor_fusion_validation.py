#!/usr/bin/env python3
"""Tune ThreatActor popularity/bridge fusion on validation, then test once."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from cvekg.config import Settings
from run_threat_actor_benchmark import (
    attach_confidence_intervals,
    build_popularity_rankings,
    build_score_fusion_rankings,
    build_software_bridge_rankings,
    edge_rows_to_set,
    evaluate_masked_edges,
    group_edges_by_actor,
    load_topology,
    write_csv,
    write_json,
)

DEFAULT_SPLIT_FILE = PROJECT_ROOT / "experiments" / "splits" / "threat_actor_attack_val_test_splits.json"
DEFAULT_OUTPUT_DIR = PROJECT_ROOT / "outputs"
DEFAULT_PREFIX = "threat_actor_fusion_validation"
WEIGHTS = [round(index / 20.0, 2) for index in range(21)]
K = 10


def load_split(path: Path) -> dict[str, set[tuple[str, str]]]:
    doc = json.loads(path.read_text(encoding="utf-8"))
    return {
        "train": edge_rows_to_set(doc["train_edges"]),
        "validation": edge_rows_to_set(doc["validation_edges"]),
        "test": edge_rows_to_set(doc["test_edges"]),
    }


def summarize_rankings(
    method: str,
    rankings: dict[str, list[tuple[str, float]]],
    holdout_edges: set[tuple[str, str]],
    bootstrap_samples: int,
    bootstrap_seed: int,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    holdout_by_actor = group_edges_by_actor(holdout_edges)
    summary, edge_rows, _actor_rows = evaluate_masked_edges(
        rankings_by_actor=rankings,
        holdout_by_actor=holdout_by_actor,
        k=K,
    )
    summary["method"] = method
    attach_confidence_intervals(
        summary,
        edge_rows,
        k=K,
        samples=bootstrap_samples,
        seed=bootstrap_seed,
    )
    return summary, edge_rows


def build_popularity_bridge_rankings(
    topology: dict[str, list[dict[str, Any]]],
    train_edges: set[tuple[str, str]],
    holdout_edges: set[tuple[str, str]],
    all_technique_ids: list[str],
) -> tuple[
    dict[str, list[tuple[str, float]]],
    dict[str, list[tuple[str, float]]],
]:
    train_by_actor = group_edges_by_actor(train_edges)
    holdout_by_actor = group_edges_by_actor(holdout_edges)
    popularity_rankings = build_popularity_rankings(
        holdout_by_actor=holdout_by_actor,
        train_by_actor=train_by_actor,
        all_technique_ids=all_technique_ids,
        train_edges=train_edges,
    )
    bridge_rankings = build_software_bridge_rankings(
        holdout_by_actor=holdout_by_actor,
        train_by_actor=train_by_actor,
        all_technique_ids=all_technique_ids,
        actor_malware_rows=topology["actor_malware"],
        actor_tool_rows=topology["actor_tool"],
        malware_technique_rows=topology["malware_technique"],
        tool_technique_rows=topology["tool_technique"],
    )
    return popularity_rankings, bridge_rankings


def tune_weights(
    topology: dict[str, list[dict[str, Any]]],
    train_edges: set[tuple[str, str]],
    validation_edges: set[tuple[str, str]],
    all_technique_ids: list[str],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    train_by_actor = group_edges_by_actor(train_edges)
    validation_by_actor = group_edges_by_actor(validation_edges)
    popularity_rankings, bridge_rankings = build_popularity_bridge_rankings(
        topology,
        train_edges,
        validation_edges,
        all_technique_ids,
    )

    val_rows: list[dict[str, Any]] = []
    for weight in WEIGHTS:
        fusion_rankings = build_score_fusion_rankings(
            method_a_rankings=popularity_rankings,
            method_b_rankings=bridge_rankings,
            holdout_by_actor=validation_by_actor,
            train_by_actor=train_by_actor,
            all_technique_ids=all_technique_ids,
            method_a_weight=weight,
        )
        summary, _edge_rows, _actor_rows = evaluate_masked_edges(
            rankings_by_actor=fusion_rankings,
            holdout_by_actor=validation_by_actor,
            k=K,
        )
        val_rows.append(
            {
                "method": f"popularity_bridge_fusion_popularity_{int(round(weight * 100))}",
                "popularity_weight": weight,
                "bridge_weight": round(1.0 - weight, 2),
                **summary,
            }
        )
    best = max(val_rows, key=lambda row: (row[f"hits_at_{K}"], row["mrr"], -abs(row["popularity_weight"] - 0.5)))
    return best, val_rows


def evaluate_test(
    topology: dict[str, list[dict[str, Any]]],
    train_edges: set[tuple[str, str]],
    validation_edges: set[tuple[str, str]],
    test_edges: set[tuple[str, str]],
    all_technique_ids: list[str],
    popularity_weight: float,
    bootstrap_samples: int,
    bootstrap_seed: int,
) -> tuple[list[dict[str, Any]], dict[str, list[dict[str, Any]]]]:
    final_train_edges = train_edges | validation_edges
    train_by_actor = group_edges_by_actor(final_train_edges)
    test_by_actor = group_edges_by_actor(test_edges)
    popularity_rankings, bridge_rankings = build_popularity_bridge_rankings(
        topology,
        final_train_edges,
        test_edges,
        all_technique_ids,
    )
    fixed_fusion_rankings = build_score_fusion_rankings(
        method_a_rankings=popularity_rankings,
        method_b_rankings=bridge_rankings,
        holdout_by_actor=test_by_actor,
        train_by_actor=train_by_actor,
        all_technique_ids=all_technique_ids,
        method_a_weight=0.50,
    )
    tuned_fusion_rankings = build_score_fusion_rankings(
        method_a_rankings=popularity_rankings,
        method_b_rankings=bridge_rankings,
        holdout_by_actor=test_by_actor,
        train_by_actor=train_by_actor,
        all_technique_ids=all_technique_ids,
        method_a_weight=popularity_weight,
    )

    methods = {
        "technique_popularity": popularity_rankings,
        "software_bridge_voting": bridge_rankings,
        "popularity_bridge_fusion_50": fixed_fusion_rankings,
        f"validation_tuned_popularity_bridge_fusion_{int(round(popularity_weight * 100))}": tuned_fusion_rankings,
    }
    summaries: list[dict[str, Any]] = []
    edge_rows_by_method: dict[str, list[dict[str, Any]]] = {}
    for method, rankings in methods.items():
        summary, edge_rows = summarize_rankings(
            method,
            rankings,
            test_edges,
            bootstrap_samples=bootstrap_samples,
            bootstrap_seed=bootstrap_seed,
        )
        summaries.append(summary)
        edge_rows_by_method[method] = edge_rows
    return summaries, edge_rows_by_method


def run(args: argparse.Namespace) -> None:
    settings = Settings.from_env()
    topology = load_topology(settings)
    splits = load_split(Path(args.splits_file))
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    all_technique_ids = sorted(
        str(row["technique_id"])
        for row in topology["techniques"]
        if row.get("technique_id")
    )
    best_val, val_rows = tune_weights(
        topology=topology,
        train_edges=splits["train"],
        validation_edges=splits["validation"],
        all_technique_ids=all_technique_ids,
    )
    test_summaries, test_edge_rows_by_method = evaluate_test(
        topology=topology,
        train_edges=splits["train"],
        validation_edges=splits["validation"],
        test_edges=splits["test"],
        all_technique_ids=all_technique_ids,
        popularity_weight=float(best_val["popularity_weight"]),
        bootstrap_samples=args.bootstrap_samples,
        bootstrap_seed=args.bootstrap_seed,
    )

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "task": "threat_actor_popularity_bridge_validation_tuning",
        "scope": {
            "splits_file": str(args.splits_file),
            "k": K,
            "candidate_techniques": len(all_technique_ids),
            "train_edges": len(splits["train"]),
            "validation_edges": len(splits["validation"]),
            "test_edges": len(splits["test"]),
            "weights_tried": WEIGHTS,
            "bootstrap_samples": args.bootstrap_samples,
            "bootstrap_seed": args.bootstrap_seed,
        },
        "best_validation_config": best_val,
        "validation_grid": val_rows,
        "test_summary": test_summaries,
        "test_edge_rows_by_method": test_edge_rows_by_method,
    }

    prefix = args.prefix
    json_path = output_dir / f"{prefix}.json"
    val_csv = output_dir / f"{prefix}_val_grid.csv"
    test_csv = output_dir / f"{prefix}_test_summary.csv"
    write_json(json_path, report)
    write_csv(val_csv, val_rows)
    write_csv(test_csv, test_summaries)

    print("ThreatActor validation tuning complete")
    print(
        f"  Best val popularity weight: {best_val['popularity_weight']:.2f} "
        f"MRR={best_val['mrr']:.6f} Hits@{K}={best_val[f'hits_at_{K}']:.6f}"
    )
    for row in test_summaries:
        print(f"  {row['method']:<48} MRR={row['mrr']:.6f} Hits@{K}={row[f'hits_at_{K}']:.6f}")
    print(f"  Outputs: {json_path}, {val_csv}, {test_csv}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Validation-tune ThreatActor popularity/bridge fusion.")
    parser.add_argument("--splits-file", default=str(DEFAULT_SPLIT_FILE))
    parser.add_argument("--output-dir", default=str(DEFAULT_OUTPUT_DIR))
    parser.add_argument("--prefix", default=DEFAULT_PREFIX)
    parser.add_argument("--bootstrap-samples", type=int, default=1000)
    parser.add_argument("--bootstrap-seed", type=int, default=20260524)
    return parser.parse_args()


if __name__ == "__main__":
    run(parse_args())