#!/usr/bin/env python3
"""Export Phase 26 CWE rankings on the locked validation split.

Used by Phase 27 to select bridge-width K without touching the test split.
Loads the published Hugging Face model; Neo4j is not required.
"""

from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from experiments.device_utils import resolve_device
from experiments.run_cve_cwe_benchmark import (
    BATCH_SIZE,
    EMBEDDING_MODEL,
    KS,
    TfidfModel,
    build_rankings,
    cve_text,
    cwe_text,
    evaluate,
    tokenize,
    write_json,
)
from experiments.run_cve_cwe_crossencoder import make_ce_input
from experiments.train_cve_cwe_crossencoder import load_all_data

try:
    from sentence_transformers import CrossEncoder, SentenceTransformer
except ImportError as exc:  # pragma: no cover
    raise SystemExit(
        "Requires sentence-transformers. Install with: pip install sentence-transformers"
    ) from exc

DEFAULT_MODEL = "alihur-ecu/cve-cwe-crossencoder"
OUTPUT_PATH = PROJECT_ROOT / "outputs" / "cve_cwe_phase26_val_results.json"
FUSION_EMB_WEIGHT = 0.55
FUSION_K = 200
CE_WEIGHT = 0.5
PREDICT_BATCH = 64


def rerank_batched(
    cve_records: list[dict[str, Any]],
    cwe_records: list[dict[str, Any]],
    fusion_rankings: dict[str, list[dict[str, Any]]],
    cross_encoder: CrossEncoder,
    candidate_k: int,
    ce_weight: float,
) -> dict[str, list[dict[str, Any]]]:
    """Batched CE rerank — one predict() call per chunk of CVEs."""
    cwe_by_id = {r["id"]: r for r in cwe_records}
    cve_by_id = {r["id"]: r for r in cve_records}
    reranked: dict[str, list[dict[str, Any]]] = {}
    cve_ids = sorted(fusion_rankings)

    for chunk_start in range(0, len(cve_ids), 8):
        chunk_ids = cve_ids[chunk_start : chunk_start + 8]
        pairs: list[tuple[str, str]] = []
        meta: list[tuple[str, list[dict[str, Any]], int]] = []

        for cve_id in chunk_ids:
            ranked_list = fusion_rankings[cve_id]
            top_k = ranked_list[:candidate_k]
            valid_top_k = [item for item in top_k if item["cwe_id"] in cwe_by_id]
            if not valid_top_k:
                reranked[cve_id] = [{**item, "rank": i + 1} for i, item in enumerate(ranked_list)]
                continue
            cve_desc = cve_text(cve_by_id.get(cve_id, {}))
            start = len(pairs)
            for item in valid_top_k:
                pairs.append(make_ce_input(cve_desc, cwe_by_id[item["cwe_id"]]))
            meta.append((cve_id, valid_top_k, start))

        if pairs:
            ce_raw = cross_encoder.predict(pairs, batch_size=PREDICT_BATCH, show_progress_bar=False)
            if not isinstance(ce_raw, np.ndarray):
                ce_raw = np.array(ce_raw, dtype=np.float32)

        for cve_id, valid_top_k, start in meta:
            ranked_list = fusion_rankings[cve_id]
            end = start + len(valid_top_k)
            scores = ce_raw[start:end]
            ce_min, ce_max = float(scores.min()), float(scores.max())
            ce_norm = (scores - ce_min) / (ce_max - ce_min) if ce_max > ce_min else np.zeros_like(scores)
            fusion_scores = np.array([item["score"] for item in valid_top_k], dtype=np.float32)
            fs_min, fs_max = fusion_scores.min(), fusion_scores.max()
            fusion_norm = (
                (fusion_scores - fs_min) / (fs_max - fs_min)
                if fs_max > fs_min
                else np.zeros_like(fusion_scores)
            )
            combined = ce_weight * ce_norm + (1.0 - ce_weight) * fusion_norm
            sorted_indices = np.argsort(-combined)
            reranked_top_k = [
                {
                    "cwe_id": valid_top_k[idx]["cwe_id"],
                    "cwe_name": valid_top_k[idx].get("cwe_name", ""),
                    "score": float(combined[idx]),
                    "rank": rank,
                }
                for rank, idx in enumerate(sorted_indices, start=1)
            ]
            top_k_ids = {item["cwe_id"] for item in valid_top_k}
            remainder = [item for item in ranked_list if item["cwe_id"] not in top_k_ids]
            for i, item in enumerate(remainder, start=len(reranked_top_k) + 1):
                remainder[i - len(reranked_top_k) - 1] = {**item, "rank": i}
            reranked[cve_id] = reranked_top_k + remainder

        done = min(chunk_start + 8, len(cve_ids))
        print(f"  CE rerank progress: {done}/{len(cve_ids)} CVEs", flush=True)

    return reranked


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Phase 26 val-split CWE ranking export")
    parser.add_argument("--data-dir", default=str(PROJECT_ROOT / "experiments" / "data"))
    parser.add_argument("--model", default=DEFAULT_MODEL)
    parser.add_argument("--output", default=str(OUTPUT_PATH))
    parser.add_argument("--device", default=None)
    parser.add_argument("--encode-batch-size", type=int, default=128)
    args = parser.parse_args(argv)

    data_dir = Path(args.data_dir)
    device = resolve_device(args.device)
    generated_at = datetime.now(timezone.utc).isoformat()

    cve_desc, cwe_by_id, train_ids, val_ids, test_ids, gold_by_cve = load_all_data(data_dir)
    cwe_records_list = list(cwe_by_id.values())

    all_cve_records = [
        {"id": cid, "description": cve_desc[cid]}
        for cid in (train_ids + val_ids + test_ids)
        if cid in cve_desc and cve_desc[cid].strip()
    ]
    val_id_set = set(val_ids)
    val_records = [r for r in all_cve_records if r["id"] in val_id_set]

    all_records_text: dict[str, list[str]] = {}
    for r in all_cve_records:
        all_records_text[r["id"]] = tokenize(cve_text(r))
    for r in cwe_records_list:
        all_records_text[r["id"]] = tokenize(cwe_text(r))
    tfidf = TfidfModel(all_records_text)

    bi_encoder = SentenceTransformer(EMBEDDING_MODEL, device=device)
    all_cve_embs = bi_encoder.encode(
        [cve_text(r) for r in all_cve_records],
        batch_size=args.encode_batch_size,
        show_progress_bar=True,
        normalize_embeddings=True,
        convert_to_numpy=True,
    )
    cwe_embs = bi_encoder.encode(
        [cwe_text(r) for r in cwe_records_list],
        batch_size=args.encode_batch_size,
        show_progress_bar=True,
        normalize_embeddings=True,
        convert_to_numpy=True,
    )
    cve_index = {r["id"]: i for i, r in enumerate(all_cve_records)}
    emb_scores = np.dot(all_cve_embs, cwe_embs.T)
    candidate_ids = {r["id"] for r in cwe_records_list}

    val_fusion = build_rankings(
        val_records, cwe_records_list, tfidf, emb_scores, cve_index, FUSION_EMB_WEIGHT
    )
    val_gold = {
        cid: set(gold_by_cve.get(cid, []))
        for cid in val_ids
        if cid in val_fusion
    }

    cross_encoder = CrossEncoder(args.model, num_labels=1, device=device)
    val_reranked = rerank_batched(
        val_records, cwe_records_list, val_fusion, cross_encoder, FUSION_K, CE_WEIGHT
    )
    metrics, per_cve = evaluate(val_reranked, val_gold, candidate_ids, KS)

    top20: list[dict[str, Any]] = []
    for cve_id, ranked_list in sorted(val_reranked.items()):
        for item in ranked_list[:20]:
            top20.append(
                {
                    "cve_id": cve_id,
                    "cwe_id": item["cwe_id"],
                    "rank": item["rank"],
                    "score": round(float(item["score"]), 8),
                }
            )

    per_cve_rows = [
        {
            "cve_id": row["cve_id"],
            "gold_cwes": sorted(val_gold.get(row["cve_id"], [])),
            "first_gold_rank": row.get("first_gold_rank"),
            "rr": row.get("rr", 0.0),
        }
        for row in per_cve
    ]

    doc = {
        "generated_at": generated_at,
        "phase": "26",
        "split": "val",
        "finetuned_model": args.model,
        "fusion_emb_weight": FUSION_EMB_WEIGHT,
        "ce_weight": CE_WEIGHT,
        "candidate_k": FUSION_K,
        "val_metrics": metrics,
        "test_per_cve": per_cve_rows,
        "test_top20_rankings": top20,
    }
    out = Path(args.output)
    write_json(out, doc)
    print(f"Wrote {out}")
    print(f"Val Hits@10={metrics['hits_at_10']:.4f}  MRR={metrics['mrr']:.4f}")


if __name__ == "__main__":
    main()
