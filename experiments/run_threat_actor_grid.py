#!/usr/bin/env python3
"""Run a compact structural-embedding grid for ThreatActor attribution.

The grid reuses the locked ThreatActor-to-ATT&CK split and the same local
extract-and-train helpers as run_threat_actor_benchmark.py. It varies only the
random-walk/SVD embedding parameters so we can test whether the topology signal
is stable rather than a lucky single setting.

Default outputs:
  outputs/threat_actor_topology_grid.json
  outputs/threat_actor_topology_grid.csv
"""

from __future__ import annotations

import argparse
import itertools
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
    DEFAULT_K,
    DEFAULT_SPLITS_FILE,
    build_embedding_rankings,
    build_random_rankings,
    build_structural_embeddings,
    build_topology_graph,
    evaluate_masked_edges,
    group_edges_by_actor,
    load_locked_split,
    load_topology,
    split_uses_edges,
    write_csv,
    write_json,
)

DEFAULT_PREFIX = "threat_actor_topology_grid"


def parse_int_list(value: str) -> list[int]:
    return [int(item.strip()) for item in value.split(",") if item.strip()]


def run(args: argparse.Namespace) -> None:
    settings = Settings.from_env()
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    print("Loading topology from Neo4j ...")
    topology = load_topology(settings)
    all_actor_technique_edges = sorted(
        {
            (str(row["actor_id"]), str(row["technique_id"]))
            for row in topology["actor_technique"]
            if row.get("actor_id") and row.get("technique_id")
        }
    )
    if not all_actor_technique_edges:
        raise RuntimeError("No ThreatActor-USES_TECHNIQUE edges found in graph")

    splits_file = Path(args.splits_file)
    if splits_file.exists():
        train_edges, holdout_edges, split_report = load_locked_split(
            splits_file,
            all_actor_technique_edges,
        )
    else:
        if args.require_splits_file:
            raise FileNotFoundError(f"Required split file not found: {splits_file}")
        train_edges, holdout_edges, split_report = split_uses_edges(
            all_actor_technique_edges,
            holdout_ratio=args.holdout_ratio,
            seed=args.seeds[0],
        )
        split_report["split_source"] = "generated_in_grid_run"

    graph, actor_name_by_id, technique_name_by_id, context_edge_counts = build_topology_graph(
        technique_rows=topology["techniques"],
        actor_rows=topology["actor_technique"],
        actor_tech_train_edges=train_edges,
        actor_malware_rows=topology["actor_malware"],
        actor_tool_rows=topology["actor_tool"],
        malware_technique_rows=topology["malware_technique"],
        tool_technique_rows=topology["tool_technique"],
        include_context_edges=not args.disable_context_edges,
    )

    train_by_actor = group_edges_by_actor(train_edges)
    holdout_by_actor = group_edges_by_actor(holdout_edges)
    all_technique_ids = sorted(
        str(row["technique_id"])
        for row in topology["techniques"]
        if row.get("technique_id")
    )

    print(
        f"Grid graph: {graph.number_of_nodes()} nodes / {graph.number_of_edges()} edges; "
        f"holdout edges={len(holdout_edges)}"
    )

    random_rankings = build_random_rankings(
        holdout_by_actor=holdout_by_actor,
        train_by_actor=train_by_actor,
        all_technique_ids=all_technique_ids,
        seed=args.seeds[0],
    )
    random_summary, _, _ = evaluate_masked_edges(
        rankings_by_actor=random_rankings,
        holdout_by_actor=holdout_by_actor,
        k=args.k,
    )

    rows: list[dict[str, Any]] = [
        {
            "method": "random_candidate_order",
            "embedding_dim": "",
            "walk_length": "",
            "walks_per_node": "",
            "context_window": "",
            "seed": args.seeds[0],
            "mrr": random_summary["mrr"],
            f"hits_at_{args.k}": random_summary[f"hits_at_{args.k}"],
            "masked_edges": random_summary["masked_edges"],
            "actors_evaluated": random_summary["actors_evaluated"],
            "graph_nodes": graph.number_of_nodes(),
            "graph_edges": graph.number_of_edges(),
            "context_edges_enabled": not args.disable_context_edges,
        }
    ]

    combinations = list(
        itertools.product(args.embedding_dims, args.walk_lengths, args.context_windows, args.seeds)
    )
    print(f"Running {len(combinations)} structural configurations ...")
    for index, (embedding_dim, walk_length, context_window, seed) in enumerate(combinations, start=1):
        print(
            f"  [{index:03d}/{len(combinations):03d}] "
            f"dim={embedding_dim} walk={walk_length} window={context_window} seed={seed}"
        )
        embeddings = build_structural_embeddings(
            graph,
            embedding_dim=embedding_dim,
            walk_length=walk_length,
            walks_per_node=args.walks_per_node,
            context_window=context_window,
            seed=seed,
        )
        rankings, _ = build_embedding_rankings(
            embeddings=embeddings,
            holdout_by_actor=holdout_by_actor,
            train_by_actor=train_by_actor,
            all_technique_ids=all_technique_ids,
            actor_name_by_id=actor_name_by_id,
            technique_name_by_id=technique_name_by_id,
            top_k=0,
        )
        summary, _, _ = evaluate_masked_edges(
            rankings_by_actor=rankings,
            holdout_by_actor=holdout_by_actor,
            k=args.k,
        )
        rows.append(
            {
                "method": "random_walk_ppmi_svd",
                "embedding_dim": embedding_dim,
                "walk_length": walk_length,
                "walks_per_node": args.walks_per_node,
                "context_window": context_window,
                "seed": seed,
                "mrr": summary["mrr"],
                f"hits_at_{args.k}": summary[f"hits_at_{args.k}"],
                "masked_edges": summary["masked_edges"],
                "actors_evaluated": summary["actors_evaluated"],
                "graph_nodes": graph.number_of_nodes(),
                "graph_edges": graph.number_of_edges(),
                "context_edges_enabled": not args.disable_context_edges,
            }
        )

    structural_rows = [row for row in rows if row["method"] == "random_walk_ppmi_svd"]
    best = max(structural_rows, key=lambda row: (row[f"hits_at_{args.k}"], row["mrr"]))
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "task": "threat_actor_uses_technique_structural_grid",
        "scope": {
            "splits_file": str(splits_file),
            "split": split_report,
            "embedding_dims": args.embedding_dims,
            "walk_lengths": args.walk_lengths,
            "walks_per_node": args.walks_per_node,
            "context_windows": args.context_windows,
            "seeds": args.seeds,
            "evaluation_k": args.k,
            "context_edges_enabled": not args.disable_context_edges,
        },
        "graph_counts": {
            "nodes": graph.number_of_nodes(),
            "edges": graph.number_of_edges(),
            **context_edge_counts,
            "candidate_techniques": len(all_technique_ids),
        },
        "random_baseline": random_summary,
        "best_config": best,
        "grid": rows,
    }

    prefix = args.prefix or DEFAULT_PREFIX
    json_path = output_dir / f"{prefix}.json"
    csv_path = output_dir / f"{prefix}.csv"
    write_json(json_path, report)
    write_csv(csv_path, rows)

    print()
    print("Threat-actor structural grid complete")
    print(
        f"  Best Hits@{args.k}: {best[f'hits_at_{args.k}']:.6f}  "
        f"MRR={best['mrr']:.6f}  "
        f"dim={best['embedding_dim']} walk={best['walk_length']} "
        f"window={best['context_window']} seed={best['seed']}"
    )
    print(f"  Outputs: {json_path}, {csv_path}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="ThreatActor structural embedding grid.")
    parser.add_argument(
        "--output-dir",
        default=str(PROJECT_ROOT / "outputs"),
        help="Directory to write outputs (default: PROJECT_ROOT/outputs).",
    )
    parser.add_argument(
        "--prefix",
        default=DEFAULT_PREFIX,
        help=f"Output filename prefix (default: {DEFAULT_PREFIX}).",
    )
    parser.add_argument(
        "--splits-file",
        default=str(DEFAULT_SPLITS_FILE),
        help=f"Locked split file (default: {DEFAULT_SPLITS_FILE}).",
    )
    parser.add_argument(
        "--require-splits-file",
        action="store_true",
        help="Fail instead of generating a dynamic split when the split file is missing.",
    )
    parser.add_argument("--holdout-ratio", type=float, default=0.20)
    parser.add_argument("--embedding-dims", type=parse_int_list, default=parse_int_list("32,64,128"))
    parser.add_argument("--walk-lengths", type=parse_int_list, default=parse_int_list("10,20,40"))
    parser.add_argument("--context-windows", type=parse_int_list, default=parse_int_list("3,5,8"))
    parser.add_argument("--seeds", type=parse_int_list, default=parse_int_list("42,43,44"))
    parser.add_argument("--walks-per-node", type=int, default=10)
    parser.add_argument("--k", type=int, default=DEFAULT_K)
    parser.add_argument("--disable-context-edges", action="store_true")
    return parser.parse_args()


if __name__ == "__main__":
    run(parse_args())