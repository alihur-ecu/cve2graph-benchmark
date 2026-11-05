#!/usr/bin/env python3
"""Phase 25 — CVE-to-CWE Cross-Encoder Reranking benchmark.

Motivation
----------
Phases 22–24 show the bi-encoder + TF-IDF fusion baseline is ceiling-bounded at
Hits@10 ≈ 0.5550 by a *framing mismatch*: CVE descriptions use incident language
("buffer overflow in libpng allows attackers...") while CWE entries use
weakness-type language ("software writes past the end of a buffer").

A bi-encoder represents each text independently and computes similarity from
their separate embeddings — it cannot attend jointly across the two texts, so it
cannot learn the incident→weakness mapping without fine-tuning.

A *cross-encoder* receives both texts concatenated in a single forward pass,
allowing full cross-attention between them. This is substantially more expressive
and has been shown to outperform bi-encoders on asymmetric retrieval tasks even
in zero-shot settings.

Approach
--------
Two-stage pipeline:
  1. Retrieve top-K candidates with the locked fusion ranker (bi-encoder + TF-IDF,
     emb_weight=0.55 — Phase 24 best val config).
  2. Rerank those K candidates with a cross-encoder.

This is efficient: the cross-encoder only scores K pairs per query rather than
all 969 CWEs.

Hyperparameter sweep (val split):
  - candidate_k  ∈ [20, 50, 100, 200]  — retrieve top-K before reranking
  - ce_weight    ∈ [0.0, 0.2, 0.4, 0.6, 0.8, 1.0]  — interpolation with fusion
      final_score = ce_weight * ce_score + (1 - ce_weight) * fusion_score

  ce_weight=0.0 is the locked fusion baseline (control arm).
  ce_weight=1.0 is pure cross-encoder on top-K candidates.

Cross-encoder model: cross-encoder/ms-marco-MiniLM-L-6-v2
  A 6-layer MiniLM trained on MS MARCO passage reranking. Despite being trained
  on web-search passages, it has strong zero-shot cross-domain reranking
  capability and has been widely validated in information retrieval literature.

Input format:  "[CVE description] [SEP] [CWE name: CWE description]"

Prerequisites
-------------
pip install sentence-transformers  (already in requirements-ml.txt)
python experiments/create_cve_cwe_splits.py

Outputs
-------
outputs/cve_cwe_crossencoder_val_grid.json
outputs/cve_cwe_crossencoder_val_grid.csv
outputs/cve_cwe_crossencoder_test_results.json
"""

from __future__ import annotations

import argparse
import csv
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
    from sentence_transformers import CrossEncoder, SentenceTransformer
except ImportError as exc:  # pragma: no cover
    raise SystemExit(
        "Phase 25 requires sentence-transformers.\n"
        "Install with: pip install sentence-transformers"
    ) from exc

from cvekg.config import Settings, load_env_file
from neo4j import GraphDatabase

# Re-use shared utilities from the base benchmark
from experiments.run_cve_cwe_benchmark import (
    BATCH_SIZE,
    CWE_QUERY,
    EMBEDDING_MODEL,
    KS,
    SPLITS_FILE,
    TfidfModel,
    build_rankings,
    cve_text,
    cwe_text,
    evaluate,
    tokenize,
    write_csv,
    write_json,
)

# ── Phase 25 constants ────────────────────────────────────────────────────────

# Locked fusion weight from Phase 24 best val config
FUSION_EMB_WEIGHT = 0.55

# Cross-encoder model (zero-shot reranker)
CROSS_ENCODER_MODEL = "cross-encoder/ms-marco-MiniLM-L-6-v2"

# Hyperparameter grid
CANDIDATE_KS = [20, 50, 100, 200]
CE_WEIGHTS = [0.0, 0.2, 0.4, 0.6, 0.8, 1.0]

OUTPUT_DIR = PROJECT_ROOT / "outputs"

# ── Data loading ──────────────────────────────────────────────────────────────

CVE_QUERY_P25 = """
MATCH (v:Vulnerability)
WHERE v.id IN $cve_ids
  AND v.description IS NOT NULL
  AND trim(v.description) <> ''
RETURN v.id AS id,
       coalesce(v.description, '') AS description
"""


def load_data(
    settings: Settings, all_cve_ids: list[str],
    data_dir: Path | None = None,
) -> tuple[list[dict], list[dict]]:
    """Load CVE and CWE records.

    If *data_dir* is given and contains cve_records.json / cwe_records.json
    (produced by experiments/export_benchmark_data.py), load from those files
    instead of querying Neo4j.  Useful for Colab where Neo4j is not available.
    """
    if data_dir is not None:
        cve_path = Path(data_dir) / "cve_records.json"
        cwe_path = Path(data_dir) / "cwe_records.json"
        if cve_path.exists() and cwe_path.exists():
            with open(cve_path) as f:
                all_cves: list[dict] = json.load(f)
            with open(cwe_path) as f:
                cwe_records: list[dict] = json.load(f)
            id_set = set(all_cve_ids)
            cve_records = [r for r in all_cves if r["id"] in id_set]
            return cve_records, cwe_records
        raise FileNotFoundError(
            f"--data-dir {data_dir} must contain cve_records.json and cwe_records.json.\n"
            "Run: python experiments/export_benchmark_data.py"
        )

    driver = GraphDatabase.driver(
        settings.neo4j_uri, auth=(settings.neo4j_user, settings.neo4j_password)
    )
    try:
        with driver.session() as sess:
            cve_records_neo: list[dict] = []
            batch_size = 500
            for i in range(0, len(all_cve_ids), batch_size):
                batch = all_cve_ids[i : i + batch_size]
                rows = sess.run(CVE_QUERY_P25, cve_ids=batch).data()
                cve_records_neo.extend([dict(r) for r in rows])
            cwe_records_neo = [dict(r) for r in sess.run(CWE_QUERY)]
    finally:
        driver.close()
    return cve_records_neo, cwe_records_neo


# ── Cross-encoder helpers ─────────────────────────────────────────────────────

def make_ce_input(cve_desc: str, cwe_rec: dict[str, Any]) -> tuple[str, str]:
    """Format a CVE+CWE pair as a (query, document) tuple for cross-encoder input.

    Returns a 2-tuple so that CrossEncoder.predict receives a list[tuple[str, str]],
    which the sentence-transformers collate function handles correctly.
    """
    return (cve_desc.strip(), cwe_text(cwe_rec).strip())


def rerank_with_crossencoder(
    cve_records: list[dict[str, Any]],
    cwe_records: list[dict[str, Any]],
    fusion_rankings: dict[str, list[dict[str, Any]]],
    cross_encoder: CrossEncoder,
    candidate_k: int,
    ce_weight: float,
) -> dict[str, list[dict[str, Any]]]:
    """Two-stage reranking: take top-K from fusion, rerank with cross-encoder.

    final_score = ce_weight * ce_score_norm + (1 - ce_weight) * fusion_score_norm
    """
    cwe_by_id = {r["id"]: r for r in cwe_records}
    cve_by_id = {r["id"]: r for r in cve_records}
    reranked: dict[str, list[dict[str, Any]]] = {}

    for cve_id, ranked_list in fusion_rankings.items():
        # Take top-K candidates from fusion ranker
        top_k = ranked_list[:candidate_k]

        cve_desc = cve_text(cve_by_id.get(cve_id, {}))

        if ce_weight == 0.0:
            # Pure fusion — no cross-encoder needed
            reranked[cve_id] = [
                {**item, "rank": i + 1}
                for i, item in enumerate(ranked_list)
            ]
            continue

        # Build cross-encoder input pairs for top-K only
        pairs = [
            make_ce_input(cve_desc, cwe_by_id[item["cwe_id"]])
            for item in top_k
            if item["cwe_id"] in cwe_by_id
        ]
        valid_top_k = [
            item for item in top_k if item["cwe_id"] in cwe_by_id
        ]

        if not pairs:
            reranked[cve_id] = [
                {**item, "rank": i + 1}
                for i, item in enumerate(ranked_list)
            ]
            continue

        # Cross-encoder scores (logit, not probability)
        ce_raw = cross_encoder.predict(pairs, show_progress_bar=False)

        # Normalise CE scores to [0, 1] within this query's top-K
        ce_min, ce_max = float(ce_raw.min()), float(ce_raw.max())
        if ce_max > ce_min:
            ce_norm = (ce_raw - ce_min) / (ce_max - ce_min)
        else:
            ce_norm = np.zeros_like(ce_raw)

        # Normalise fusion scores to [0, 1] within this query's top-K
        fusion_scores = np.array([item["score"] for item in valid_top_k], dtype=np.float32)
        fs_min, fs_max = fusion_scores.min(), fusion_scores.max()
        if fs_max > fs_min:
            fusion_norm = (fusion_scores - fs_min) / (fs_max - fs_min)
        else:
            fusion_norm = np.zeros_like(fusion_scores)

        # Interpolate
        combined = ce_weight * ce_norm + (1.0 - ce_weight) * fusion_norm

        # Build reranked top-K
        sorted_indices = np.argsort(-combined)
        reranked_top_k = []
        for rank, idx in enumerate(sorted_indices, start=1):
            item = valid_top_k[idx]
            reranked_top_k.append(
                {
                    "cwe_id": item["cwe_id"],
                    "cwe_name": item["cwe_name"],
                    "score": float(combined[idx]),
                    "rank": rank,
                }
            )

        # Append remainder (candidates outside top-K) with original fusion ranks
        top_k_ids = {item["cwe_id"] for item in valid_top_k}
        remainder = [item for item in ranked_list if item["cwe_id"] not in top_k_ids]
        for i, item in enumerate(remainder, start=len(reranked_top_k) + 1):
            remainder[i - len(reranked_top_k) - 1] = {**item, "rank": i}

        reranked[cve_id] = reranked_top_k + remainder

    return reranked


# ── Main ──────────────────────────────────────────────────────────────────────

def run(args: argparse.Namespace) -> None:
    if not SPLITS_FILE.exists():
        raise FileNotFoundError(
            f"Split file not found: {SPLITS_FILE}\n"
            "Run:  python experiments/create_cve_cwe_splits.py"
        )

    load_env_file()
    settings = Settings.from_env()
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    generated_at = datetime.now(timezone.utc).isoformat()

    # ── Splits ────────────────────────────────────────────────────────────────
    print("Loading splits ...")
    split_doc = json.loads(SPLITS_FILE.read_text(encoding="utf-8"))
    val_set = set(split_doc["val"])
    test_set = set(split_doc["test"])
    gold_by_cve_all: dict[str, set[str]] = {
        k: set(v) for k, v in split_doc["gold_by_cve"].items()
    }
    all_cve_ids = split_doc["train"] + split_doc["val"] + split_doc["test"]
    val_gold = {cid: gold_by_cve_all[cid] for cid in val_set if cid in gold_by_cve_all}
    test_gold = {cid: gold_by_cve_all[cid] for cid in test_set if cid in gold_by_cve_all}

    # ── Load records ──────────────────────────────────────────────────────────
    data_dir = getattr(args, "data_dir", None)
    source = f"JSON files in {data_dir}" if data_dir else "Neo4j"
    print(f"Loading CVE and CWE records from {source} ...")
    cve_records, cwe_records = load_data(settings, all_cve_ids, data_dir=data_dir)
    cve_by_id = {r["id"]: r for r in cve_records}
    candidate_cwe_ids = {r["id"] for r in cwe_records}
    print(f"  CVE records loaded  : {len(cve_records):,}")
    print(f"  CWE candidates      : {len(cwe_records):,}")

    val_gold = {
        cid: cwes & candidate_cwe_ids
        for cid, cwes in val_gold.items()
        if cwes & candidate_cwe_ids
    }
    test_gold = {
        cid: cwes & candidate_cwe_ids
        for cid, cwes in test_gold.items()
        if cwes & candidate_cwe_ids
    }
    print(f"  Val CVEs (eval)     : {len(val_gold):,}")
    print(f"  Test CVEs (eval)    : {len(test_gold):,}")

    # ── Build TF-IDF vocab ────────────────────────────────────────────────────
    all_records_text: dict[str, list[str]] = {}
    for r in cve_records:
        all_records_text[r["id"]] = tokenize(cve_text(r))
    for r in cwe_records:
        all_records_text[r["id"]] = tokenize(cwe_text(r))
    tfidf = TfidfModel(all_records_text)

    # ── Encode bi-encoder embeddings ──────────────────────────────────────────
    print(f"\nEncoding {len(cwe_records):,} CWEs with '{EMBEDDING_MODEL}' ...")
    bi_encoder = SentenceTransformer(EMBEDDING_MODEL)

    all_cve_ids_present = [r["id"] for r in cve_records]
    cve_index = {cid: i for i, cid in enumerate(all_cve_ids_present)}
    cve_texts_list = [cve_text(r) for r in cve_records]
    cwe_texts_list = [cwe_text(r) for r in cwe_records]

    cve_embs = bi_encoder.encode(
        cve_texts_list, batch_size=BATCH_SIZE, show_progress_bar=False,
        normalize_embeddings=True,
    )
    cwe_embs = bi_encoder.encode(
        cwe_texts_list, batch_size=BATCH_SIZE, show_progress_bar=False,
        normalize_embeddings=True,
    )
    emb_scores = np.dot(cve_embs, cwe_embs.T)  # (n_cves, n_cwes)

    # ── Build locked fusion rankings (base, emb=0.55) ─────────────────────────
    print(f"Building fusion rankings (emb_weight={FUSION_EMB_WEIGHT}) ...")
    val_cve_records = [r for r in cve_records if r["id"] in val_gold]
    test_cve_records = [r for r in cve_records if r["id"] in test_gold]

    val_fusion_rankings = build_rankings(
        val_cve_records, cwe_records, tfidf, emb_scores, cve_index, FUSION_EMB_WEIGHT
    )
    test_fusion_rankings = build_rankings(
        test_cve_records, cwe_records, tfidf, emb_scores, cve_index, FUSION_EMB_WEIGHT
    )

    # Baseline: pure fusion (no cross-encoder) — sanity check
    base_val, _ = evaluate(val_fusion_rankings, val_gold, candidate_cwe_ids, KS)
    print(f"  Fusion baseline val  : Hits@10={base_val['hits_at_10']:.4f}  MRR={base_val['mrr']:.4f}")

    # ── Load cross-encoder ────────────────────────────────────────────────────
    print(f"\nLoading cross-encoder '{CROSS_ENCODER_MODEL}' ...")
    cross_encoder = CrossEncoder(CROSS_ENCODER_MODEL, max_length=512)

    # ── Val grid sweep (or skip if best config supplied via args) ─────────────
    skip_grid = (
        getattr(args, "best_k", None) is not None
        and getattr(args, "best_ce_weight", None) is not None
    )

    val_grid_rows: list[dict[str, Any]] = []
    best_config: dict[str, Any] = {}

    if skip_grid:
        best_config = {
            "candidate_k": args.best_k,
            "ce_weight": args.best_ce_weight,
            "val_hits_at_10": float("nan"),
            "val_mrr": float("nan"),
        }
        print(f"\nSkipping val grid — using supplied best config: k={args.best_k}, ce_w={args.best_ce_weight}")
    else:
        print(f"\nVal grid: candidate_k ∈ {CANDIDATE_KS}, ce_weight ∈ {CE_WEIGHTS}")
        best_val_hits = -1.0
        for candidate_k in CANDIDATE_KS:
            for ce_weight in CE_WEIGHTS:
                reranked = rerank_with_crossencoder(
                    val_cve_records, cwe_records, val_fusion_rankings,
                    cross_encoder, candidate_k, ce_weight,
                )
                metrics, _ = evaluate(reranked, val_gold, candidate_cwe_ids, KS)
                h10 = metrics["hits_at_10"]
                mrr = metrics["mrr"]
                print(f"  k={candidate_k:3d}  ce_w={ce_weight:.1f}  Hits@10={h10:.4f}  MRR={mrr:.4f}")
                row = {
                    "candidate_k": candidate_k,
                    "ce_weight": ce_weight,
                    "val_hits_at_10": h10,
                    "val_mrr": mrr,
                }
                val_grid_rows.append(row)
                if h10 > best_val_hits:
                    best_val_hits = h10
                    best_config = {"candidate_k": candidate_k, "ce_weight": ce_weight,
                                   "val_hits_at_10": h10, "val_mrr": mrr}

    print(f"\n── Best val config ──")
    print(f"  candidate_k : {best_config['candidate_k']}")
    print(f"  ce_weight   : {best_config['ce_weight']}")

    # ── Test evaluation (one shot) ────────────────────────────────────────────
    print(f"\nEvaluating best config on held-out test split ...")
    test_reranked = rerank_with_crossencoder(
        test_cve_records, cwe_records, test_fusion_rankings,
        cross_encoder, best_config["candidate_k"], best_config["ce_weight"],
    )
    test_metrics, test_per_cve = evaluate(
        test_reranked, test_gold, candidate_cwe_ids, KS
    )

    LOCKED_TEST_HITS = 0.5550
    LOCKED_TEST_MRR = 0.3633
    delta_hits = test_metrics["hits_at_10"] - LOCKED_TEST_HITS
    delta_mrr = test_metrics["mrr"] - LOCKED_TEST_MRR

    print(f"  Test Hits@10 : {test_metrics['hits_at_10']:.4f}  MRR : {test_metrics['mrr']:.4f}")
    print(f"  vs locked test base  : ΔHits@10={delta_hits:+.4f}  ΔMRR={delta_mrr:+.4f}")

    # ── Write outputs ─────────────────────────────────────────────────────────
    val_grid_doc = {
        "generated_at": generated_at,
        "fusion_emb_weight": FUSION_EMB_WEIGHT,
        "cross_encoder_model": CROSS_ENCODER_MODEL,
        "candidate_ks": CANDIDATE_KS,
        "ce_weights": CE_WEIGHTS,
        "grid": val_grid_rows,
        "best_config": best_config,
    }
    # Build top-20 rankings per CVE in the format expected by run_cve_attack_chain_benchmark.py
    test_top20_rankings: list[dict[str, Any]] = []
    for cve_id, ranked_list in sorted(test_reranked.items()):
        for item in ranked_list[:20]:
            test_top20_rankings.append({
                "cve_id": cve_id,
                "cwe_id": item["cwe_id"],
                "rank": item["rank"],
                "score": round(float(item["score"]), 8),
            })

    test_doc = {
        "generated_at": generated_at,
        "fusion_emb_weight": FUSION_EMB_WEIGHT,
        "cross_encoder_model": CROSS_ENCODER_MODEL,
        "best_config": best_config,
        "locked_test_base": {"hits_at_10": LOCKED_TEST_HITS, "mrr": LOCKED_TEST_MRR},
        "test_metrics": test_metrics,
        "delta_hits_at_10": round(delta_hits, 6),
        "delta_mrr": round(delta_mrr, 6),
        "per_cve": test_per_cve,
        # Aliases used by run_cve_attack_chain_benchmark.py
        "test_per_cve": test_per_cve,
        "test_top20_rankings": test_top20_rankings,
    }

    write_json(output_dir / "cve_cwe_crossencoder_val_grid.json", val_grid_doc)
    write_csv(output_dir / "cve_cwe_crossencoder_val_grid.csv", val_grid_rows)
    write_json(output_dir / "cve_cwe_crossencoder_test_results.json", test_doc)


def main() -> None:
    parser = argparse.ArgumentParser(description="Phase 25: CVE-to-CWE cross-encoder reranking")
    parser.add_argument(
        "--output-dir",
        default=str(OUTPUT_DIR),
        help="Directory for output files (default: outputs/)",
    )
    parser.add_argument(
        "--best-k",
        type=int,
        default=None,
        help="Skip val grid and use this candidate_k directly (must pair with --best-ce-weight).",
    )
    parser.add_argument(
        "--best-ce-weight",
        type=float,
        default=None,
        help="Skip val grid and use this ce_weight directly (must pair with --best-k).",
    )
    parser.add_argument(
        "--data-dir",
        default=None,
        help="Load CVE/CWE records from JSON files in this directory instead of Neo4j.",
    )
    run(parser.parse_args())


if __name__ == "__main__":
    main()
