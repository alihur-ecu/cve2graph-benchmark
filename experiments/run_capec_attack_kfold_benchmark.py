#!/usr/bin/env python3
"""Stratified 5-fold cross-validation for CAPEC-to-ATT&CK ranking.

Loads CAPEC records, technique records, and gold edges from Neo4j. Each fold tunes fusion weights on one validation partition and scores a disjoint test partition. Writes outputs/capec_attack_kfold_benchmark.json and outputs/capec_attack_kfold_benchmark.csv, and copies the locked-split scores from outputs/rigorous_benchmark_test_results.json when that file exists.
"""

from __future__ import annotations

import argparse
import csv
import json
import random
import statistics
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

try:
    import numpy as np
    from sentence_transformers import SentenceTransformer
except ImportError as exc:  # pragma: no cover
    raise SystemExit(
        "K-fold benchmark requires optional ML dependencies.\n"
        "Install with: pip install -r requirements-ml.txt"
    ) from exc

from cvekg.config import Settings
from run_capec_attack_benchmark import (
    Bm25Model,
    TextModel,
    entity_text,
    evaluate_method,
    load_graph_records,
    tokenize,
)
from run_embedding_benchmark import record_text
from run_fusion_benchmark import build_rankings as build_fusion_rankings
from run_fusion_benchmark import method_name as fusion_method_name
from run_hierarchy_rerank_benchmark import rerank_by_family
from run_rigorous_benchmark import (
    EMBEDDING_WEIGHTS,
    FAMILY_WEIGHTS,
    LEXICAL_SOURCE,
    TEXT_PROFILE,
    evaluable_gold,
)

KFOLDS = 5
SEED = 42


def stratified_kfold(
    evaluable_capec_ids: list[str],
    gold_by_capec: dict[str, set[str]],
    candidate_technique_ids: set[str],
    k: int,
    seed: int,
) -> list[list[str]]:
    buckets: dict[int, list[str]] = defaultdict(list)
    for capec_id in evaluable_capec_ids:
        n = len(gold_by_capec[capec_id] & candidate_technique_ids)
        buckets[min(n, 3)].append(capec_id)

    rng = random.Random(seed)
    folds: list[list[str]] = [[] for _ in range(k)]
    for bucket_key in sorted(buckets.keys()):
        group = sorted(buckets[bucket_key])
        rng.shuffle(group)
        for index, capec_id in enumerate(group):
            folds[index % k].append(capec_id)
    return [sorted(fold) for fold in folds]


def gold_subset(
    ev_gold: dict[str, set[str]],
    capec_ids: set[str],
) -> dict[str, set[str]]:
    return {cid: targets for cid, targets in ev_gold.items() if cid in capec_ids}


def best_config_on_val(
    capec_records: list[dict],
    technique_records: list[dict],
    embedding_scores: np.ndarray,
    token_counts: dict[str, list[str]],
    text_model: TextModel,
    bm25_model: Bm25Model,
    val_gold: dict[str, set[str]],
    candidate_technique_ids: set[str],
    ks: list[int],
) -> tuple[dict[str, Any], dict[str, list[dict[str, Any]]]]:
    val_grid: list[dict[str, Any]] = []
    for embedding_weight in EMBEDDING_WEIGHTS:
        fusion_name = fusion_method_name(TEXT_PROFILE, LEXICAL_SOURCE, embedding_weight)
        base_rankings = build_fusion_rankings(
            fusion_name,
            LEXICAL_SOURCE,
            embedding_weight,
            capec_records,
            technique_records,
            embedding_scores,
            token_counts,
            text_model,
            bm25_model,
        )
        for family_weight in FAMILY_WEIGHTS:
            weight_pct = int(round(family_weight * 100))
            if family_weight > 0:
                method = f"hierarchy_{fusion_name}_family_{weight_pct}"
                rankings = rerank_by_family(method, base_rankings, family_weight)
            else:
                method = fusion_name
                rankings = base_rankings
            summary, _ = evaluate_method(
                method, rankings, val_gold, candidate_technique_ids, ks
            )
            summary["embedding_weight"] = embedding_weight
            summary["family_weight"] = family_weight
            val_grid.append(summary)

    best_val = max(val_grid, key=lambda s: (s.get("hits_at_10", 0.0), s.get("mrr", 0.0)))
    best_embedding_weight = float(best_val["embedding_weight"])
    best_family_weight = float(best_val["family_weight"])
    best_fusion_name = fusion_method_name(TEXT_PROFILE, LEXICAL_SOURCE, best_embedding_weight)
    best_fam_pct = int(round(best_family_weight * 100))
    best_method = (
        f"hierarchy_{best_fusion_name}_family_{best_fam_pct}"
        if best_family_weight > 0
        else best_fusion_name
    )
    base_rankings = build_fusion_rankings(
        best_fusion_name,
        LEXICAL_SOURCE,
        best_embedding_weight,
        capec_records,
        technique_records,
        embedding_scores,
        token_counts,
        text_model,
        bm25_model,
    )
    if best_family_weight > 0:
        best_rankings = rerank_by_family(best_method, base_rankings, best_family_weight)
    else:
        best_rankings = base_rankings
    return best_val, best_rankings


def run(args: argparse.Namespace) -> None:
    settings = Settings.from_env()
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    generated_at = datetime.now(timezone.utc).isoformat()

    print("Loading graph records ...")
    capec_records, technique_records, gold_by_capec = load_graph_records(settings)
    candidate_technique_ids = {record["id"] for record in technique_records}
    ev_gold = evaluable_gold(gold_by_capec, candidate_technique_ids)
    evaluable_ids = sorted(ev_gold.keys())
    folds = stratified_kfold(evaluable_ids, gold_by_capec, candidate_technique_ids, KFOLDS, SEED)

    print(f"Evaluable CAPECs: {len(evaluable_ids)}  |  {KFOLDS}-fold sizes: {[len(f) for f in folds]}")

    all_records = capec_records + technique_records
    token_counts = {record["id"]: tokenize(entity_text(record)) for record in all_records}
    text_model = TextModel(token_counts)
    bm25_model = Bm25Model(token_counts, candidate_technique_ids)

    print(f"Encoding texts with {args.model_name} ...")
    encoder = SentenceTransformer(args.model_name, device=args.device)
    capec_embeddings = encoder.encode(
        [record_text(r, TEXT_PROFILE) for r in capec_records],
        batch_size=args.batch_size,
        convert_to_numpy=True,
        normalize_embeddings=True,
        show_progress_bar=args.show_progress,
    )
    technique_embeddings = encoder.encode(
        [record_text(r, TEXT_PROFILE) for r in technique_records],
        batch_size=args.batch_size,
        convert_to_numpy=True,
        normalize_embeddings=True,
        show_progress_bar=args.show_progress,
    )
    embedding_scores = capec_embeddings @ technique_embeddings.T

    fold_results: list[dict[str, Any]] = []
    for fold_idx in range(KFOLDS):
        test_ids = set(folds[fold_idx])
        val_ids = set(folds[(fold_idx + 1) % KFOLDS])
        val_gold = gold_subset(ev_gold, val_ids)
        test_gold = gold_subset(ev_gold, test_ids)

        print(f"\nFold {fold_idx + 1}/{KFOLDS}: val={len(val_gold)} test={len(test_gold)}")
        best_val, best_rankings = best_config_on_val(
            capec_records,
            technique_records,
            embedding_scores,
            token_counts,
            text_model,
            bm25_model,
            val_gold,
            candidate_technique_ids,
            args.ks,
        )
        best_method = best_val["method"]
        test_summary, _ = evaluate_method(
            best_method, best_rankings, test_gold, candidate_technique_ids, args.ks
        )
        fold_results.append(
            {
                "fold": fold_idx + 1,
                "val_size": len(val_gold),
                "test_size": len(test_gold),
                "best_method": best_method,
                "best_embedding_weight": best_val["embedding_weight"],
                "best_family_weight": best_val["family_weight"],
                "val_hits_at_10": best_val.get("hits_at_10", 0.0),
                "val_mrr": best_val["mrr"],
                "test_hits_at_10": test_summary.get("hits_at_10", 0.0),
                "test_mrr": test_summary["mrr"],
            }
        )
        print(
            f"  val Hits@10={best_val.get('hits_at_10', 0.0):.4f}  "
            f"test Hits@10={test_summary.get('hits_at_10', 0.0):.4f}  "
            f"test MRR={test_summary['mrr']:.4f}"
        )

    test_hits = [r["test_hits_at_10"] for r in fold_results]
    test_mrr = [r["test_mrr"] for r in fold_results]
    aggregate = {
        "test_hits_at_10_mean": round(statistics.mean(test_hits), 6),
        "test_hits_at_10_std": round(statistics.pstdev(test_hits), 6),
        "test_mrr_mean": round(statistics.mean(test_mrr), 6),
        "test_mrr_std": round(statistics.pstdev(test_mrr), 6),
    }

    locked_path = output_dir / "rigorous_benchmark_test_results.json"
    locked_hits10 = None
    locked_mrr = None
    if locked_path.exists():
        locked = json.loads(locked_path.read_text(encoding="utf-8"))
        locked_hits10 = locked.get("test_summary", {}).get("hits_at_10")
        locked_mrr = locked.get("test_summary", {}).get("mrr")

    report = {
        "generated_at": generated_at,
        "task": "capec_to_attack_kfold_cv",
        "k_folds": KFOLDS,
        "seed": SEED,
        "evaluable_capec_count": len(evaluable_ids),
        "fold_sizes": [len(f) for f in folds],
        "fold_results": fold_results,
        "aggregate": aggregate,
        "locked_split_reference": {
            "file": str(locked_path),
            "test_hits_at_10": locked_hits10,
            "test_mrr": locked_mrr,
        },
        "paper_note": (
            f"5-fold CV mean Hits@10={aggregate['test_hits_at_10_mean']:.3f} "
            f"(±{aggregate['test_hits_at_10_std']:.3f}) vs locked split "
            f"Hits@10={locked_hits10:.3f} on n=35."
            if locked_hits10 is not None
            else ""
        ),
    }

    json_path = output_dir / "capec_attack_kfold_benchmark.json"
    csv_path = output_dir / "capec_attack_kfold_benchmark.csv"
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(fold_results[0].keys()))
        writer.writeheader()
        writer.writerows(fold_results)

    print("\n── 5-fold aggregate ─────────────────────────")
    print(f"  Test Hits@10: {aggregate['test_hits_at_10_mean']:.4f} ± {aggregate['test_hits_at_10_std']:.4f}")
    print(f"  Test MRR    : {aggregate['test_mrr_mean']:.4f} ± {aggregate['test_mrr_std']:.4f}")
    if locked_hits10 is not None:
        print(f"  Locked split: Hits@10={locked_hits10:.4f}  MRR={locked_mrr:.4f}")
    print(f"\nWrote {json_path}  |  {csv_path}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", default=str(PROJECT_ROOT / "outputs"))
    parser.add_argument("--model-name", default="sentence-transformers/all-MiniLM-L6-v2")
    parser.add_argument("--device", default="cpu")
    parser.add_argument("--batch-size", type=int, default=64)
    parser.add_argument("--ks", type=int, nargs="+", default=[1, 3, 5, 10])
    parser.add_argument("--show-progress", action="store_true")
    return parser.parse_args()


if __name__ == "__main__":
    run(parse_args())
