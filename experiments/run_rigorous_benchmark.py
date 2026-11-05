"""Formal CAPEC-to-ATT&CK benchmark with strict val/test isolation.

Resolves two academic evaluation vulnerabilities:

  1. Candidate-universe pruning: CAPECs whose gold ATT&CK targets are entirely
     outside the loaded STIX universe are excluded from all metric denominators.
     CAPECs with partial coverage are evaluated against their in-universe targets
     only.  The result is a mathematically fair denominator.

  2. Hyperparameter isolation: fusion weight (embedding vs. lexical) and
     hierarchy family weight are tuned exclusively on the validation split.
     Final metrics are computed once on the held-out test split and never
     revisited for weight adjustment.

Prerequisites:
  pip install -r requirements-ml.txt
  cd experiments && python create_eval_splits.py

Outputs:
  outputs/rigorous_benchmark_val_grid.json
  outputs/rigorous_benchmark_val_grid.csv
  outputs/rigorous_benchmark_test_results.json
"""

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

try:
    import numpy as np
    from sentence_transformers import SentenceTransformer
except ImportError as exc:  # pragma: no cover
    raise SystemExit(
        "Rigorous benchmark requires optional ML dependencies.\n"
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
    write_csv,
    write_json,
)
from run_embedding_benchmark import record_text
from run_fusion_benchmark import build_rankings as build_fusion_rankings
from run_fusion_benchmark import method_name as fusion_method_name
from run_hierarchy_rerank_benchmark import rerank_by_family

# ── Hyperparameter grid (tuned on val, never on test) ─────────────────────────
EMBEDDING_WEIGHTS = [0.50, 0.60, 0.70, 0.75, 0.80, 0.85, 0.90]
FAMILY_WEIGHTS = [0.00, 0.05, 0.10, 0.15, 0.20, 0.30]
# Fixed from ablation study: name_description and hybrid_lexical are best
TEXT_PROFILE = "name_description"
LEXICAL_SOURCE = "hybrid_lexical"

SPLITS_FILE = PROJECT_ROOT / "experiments" / "splits" / "capec_attack_splits.json"


def load_splits() -> dict[str, Any]:
    if not SPLITS_FILE.exists():
        raise FileNotFoundError(
            f"Split file not found: {SPLITS_FILE}\n"
            "Run:  cd experiments && python create_eval_splits.py"
        )
    return json.loads(SPLITS_FILE.read_text(encoding="utf-8"))


def evaluable_gold(
    gold_by_capec: dict[str, set[str]],
    candidate_technique_ids: set[str],
) -> dict[str, set[str]]:
    """Return gold_by_capec restricted to CAPECs with at least one in-universe target."""
    return {
        capec_id: targets
        for capec_id, targets in gold_by_capec.items()
        if targets & candidate_technique_ids
    }


def run(args: argparse.Namespace) -> None:
    split_doc = load_splits()
    val_set = set(split_doc["splits"]["val"])
    test_set = set(split_doc["splits"]["test"])

    settings = Settings.from_env()
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    generated_at = datetime.now(timezone.utc).isoformat()

    # ── Load data ─────────────────────────────────────────────────────────────
    print("Loading graph records ...")
    capec_records, technique_records, gold_by_capec = load_graph_records(settings)
    candidate_technique_ids = {record["id"] for record in technique_records}

    # Objective 1: build universe-pruned gold sets
    ev_gold = evaluable_gold(gold_by_capec, candidate_technique_ids)
    val_gold = {cid: targets for cid, targets in ev_gold.items() if cid in val_set}
    test_gold = {cid: targets for cid, targets in ev_gold.items() if cid in test_set}

    n_unresolvable = len(gold_by_capec) - len(ev_gold)
    print(f"  CAPECs with gold labels     : {len(gold_by_capec)}")
    print(f"  Unresolvable (excluded)     : {n_unresolvable}")
    print(f"  Evaluable                   : {len(ev_gold)}")
    print(f"  Val gold CAPECs             : {len(val_gold)}")
    print(f"  Test gold CAPECs            : {len(test_gold)}")

    # ── Build models from ALL text — no label leakage ─────────────────────────
    all_records = capec_records + technique_records
    token_counts = {record["id"]: tokenize(entity_text(record)) for record in all_records}
    text_model = TextModel(token_counts)
    bm25_model = Bm25Model(token_counts, candidate_technique_ids)

    print(
        f"\nEncoding {len(capec_records)} CAPECs and "
        f"{len(technique_records)} techniques with '{args.model_name}' ..."
    )
    encoder = SentenceTransformer(args.model_name, device=args.device)
    capec_texts = [record_text(record, TEXT_PROFILE) for record in capec_records]
    technique_texts = [record_text(record, TEXT_PROFILE) for record in technique_records]
    capec_embeddings = encoder.encode(
        capec_texts,
        batch_size=args.batch_size,
        convert_to_numpy=True,
        normalize_embeddings=True,
        show_progress_bar=args.show_progress,
    )
    technique_embeddings = encoder.encode(
        technique_texts,
        batch_size=args.batch_size,
        convert_to_numpy=True,
        normalize_embeddings=True,
        show_progress_bar=args.show_progress,
    )
    embedding_scores: np.ndarray = capec_embeddings @ technique_embeddings.T

    # ── Validation grid search ────────────────────────────────────────────────
    n_configs = len(EMBEDDING_WEIGHTS) * len(FAMILY_WEIGHTS)
    print(
        f"\nVal grid: {len(EMBEDDING_WEIGHTS)} embedding weights "
        f"x {len(FAMILY_WEIGHTS)} family weights = {n_configs} configs"
    )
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

            val_summary, _ = evaluate_method(
                method, rankings, val_gold, candidate_technique_ids, args.ks
            )
            val_summary["embedding_weight"] = embedding_weight
            val_summary["family_weight"] = family_weight
            val_summary["text_profile"] = TEXT_PROFILE
            val_summary["lexical_source"] = LEXICAL_SOURCE
            val_grid.append(val_summary)

            e_pct = int(round(embedding_weight * 100))
            hits10 = val_summary.get("hits_at_10", 0.0)
            mrr = val_summary["mrr"]
            print(f"  emb={e_pct:3d}% fam={weight_pct:2d}% | val MRR={mrr:.4f}  Hits@10={hits10:.4f}")

    # ── Select best val config ────────────────────────────────────────────────
    best_val = max(val_grid, key=lambda s: (s.get("hits_at_10", 0.0), s.get("mrr", 0.0)))
    best_embedding_weight: float = best_val["embedding_weight"]
    best_family_weight: float = best_val["family_weight"]
    best_fusion_name = fusion_method_name(TEXT_PROFILE, LEXICAL_SOURCE, best_embedding_weight)
    best_fam_pct = int(round(best_family_weight * 100))
    best_method = (
        f"hierarchy_{best_fusion_name}_family_{best_fam_pct}"
        if best_family_weight > 0
        else best_fusion_name
    )

    print(f"\nBest val config: embedding={best_embedding_weight}  family={best_family_weight}")
    print(f"  Method         : {best_method}")
    print(
        f"  Val  Hits@10   : {best_val.get('hits_at_10', 0.0):.4f}  "
        f"MRR : {best_val['mrr']:.4f}"
    )

    # ── Test evaluation (one shot, held-out) ──────────────────────────────────
    print("\nEvaluating best config on held-out test split ...")
    best_fusion_rankings = build_fusion_rankings(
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
        best_rankings = rerank_by_family(best_method, best_fusion_rankings, best_family_weight)
    else:
        best_rankings = best_fusion_rankings

    test_summary, test_per_capec = evaluate_method(
        best_method, best_rankings, test_gold, candidate_technique_ids, args.ks
    )
    test_summary["embedding_weight"] = best_embedding_weight
    test_summary["family_weight"] = best_family_weight

    print(
        f"  Test Hits@10   : {test_summary.get('hits_at_10', 0.0):.4f}  "
        f"MRR : {test_summary['mrr']:.4f}"
    )
    print(
        f"  Val -> Test gap: "
        f"Hits@10 {best_val.get('hits_at_10', 0.0) - test_summary.get('hits_at_10', 0.0):+.4f}  "
        f"MRR {best_val['mrr'] - test_summary['mrr']:+.4f}"
    )

    # ── Capture top-50 per test CAPEC for failure analysis ────────────────────
    test_top50: list[dict[str, Any]] = []
    for capec_id in sorted(test_gold.keys()):
        for candidate in best_rankings.get(capec_id, [])[:50]:
            test_top50.append(
                {
                    "capec_id": capec_id,
                    "rank": candidate["rank"],
                    "technique_id": candidate["technique_id"],
                    "technique_name": candidate["technique_name"],
                    "score": round(float(candidate["score"]), 8),
                    "is_gold": candidate["technique_id"] in test_gold.get(capec_id, set()),
                }
            )

    # ── Write outputs ─────────────────────────────────────────────────────────
    val_report: dict[str, Any] = {
        "generated_at": generated_at,
        "scope": {
            "text_profile": TEXT_PROFILE,
            "lexical_source": LEXICAL_SOURCE,
            "model_name": args.model_name,
            "device": args.device,
            "total_gold_capec_count": len(gold_by_capec),
            "evaluable_gold_capec_count": len(ev_gold),
            "unresolvable_capec_count": n_unresolvable,
            "val_capec_count": len(val_gold),
            "candidate_attack_technique_count": len(candidate_technique_ids),
            "embedding_weights_tried": EMBEDDING_WEIGHTS,
            "family_weights_tried": FAMILY_WEIGHTS,
            "ks": args.ks,
        },
        "val_grid": val_grid,
        "best_val_config": {
            "method": best_method,
            "embedding_weight": best_embedding_weight,
            "family_weight": best_family_weight,
            "val_metrics": best_val,
        },
    }

    test_report: dict[str, Any] = {
        "generated_at": generated_at,
        "scope": {
            "text_profile": TEXT_PROFILE,
            "lexical_source": LEXICAL_SOURCE,
            "model_name": args.model_name,
            "test_capec_count": len(test_gold),
            "candidate_attack_technique_count": len(candidate_technique_ids),
            "evaluable_gold_capec_count": len(ev_gold),
            "unresolvable_capec_count": n_unresolvable,
            "ks": args.ks,
        },
        "best_config": {
            "method": best_method,
            "embedding_weight": best_embedding_weight,
            "family_weight": best_family_weight,
        },
        "val_metrics": best_val,
        "test_summary": test_summary,
        "test_per_capec": test_per_capec,
        "test_top50_rankings": test_top50,
    }

    val_json = output_dir / "rigorous_benchmark_val_grid.json"
    val_csv = output_dir / "rigorous_benchmark_val_grid.csv"
    test_json = output_dir / "rigorous_benchmark_test_results.json"
    write_json(val_json, val_report)
    write_csv(val_csv, val_grid)
    write_json(test_json, test_report)

    print(f"\nWrote {val_json}")
    print(f"Wrote {val_csv}")
    print(f"Wrote {test_json}")


def parse_ks(value: str) -> list[int]:
    return sorted({int(item.strip()) for item in value.split(",") if item.strip()})


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Formal CAPEC-to-ATT&CK benchmark with val/test isolation."
    )
    parser.add_argument(
        "--output-dir",
        default=str(PROJECT_ROOT / "outputs"),
        help="Directory for output files (default: <project_root>/outputs)",
    )
    parser.add_argument("--model-name", default="sentence-transformers/all-MiniLM-L6-v2")
    parser.add_argument("--device", default="cpu")
    parser.add_argument("--batch-size", type=int, default=64)
    parser.add_argument("--show-progress", action="store_true")
    parser.add_argument(
        "--ks",
        type=parse_ks,
        default=[1, 3, 5, 10],
        metavar="K1,K2,...",
        help="Comma-separated list of K values for Hits@K (default: 1,3,5,10)",
    )
    return parser.parse_args()


if __name__ == "__main__":
    run(parse_args())
