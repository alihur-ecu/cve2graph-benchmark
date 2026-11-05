#!/usr/bin/env python3
"""Rigorous CVE-to-CWE link-prediction benchmark.

Mirrors the CAPEC-to-ATT&CK rigorous pipeline, extending the methodology
to the [:HAS_WEAKNESS] edge prediction task.

Task:
    Given a CVE description, rank the full CWE candidate space loaded from the
    current graph snapshot (typically hundreds of CWE nodes with descriptions)
  by relevance and measure Hits@K and MRR against the NVD-provided
  HAS_WEAKNESS gold labels.

Pipeline:
  1. Load train/val/test splits (experiments/splits/cve_cwe_splits.json)
  2. Load CVE records (description) + CWE records (name + description)
  3. Build TF-IDF vocabulary on all CVE + CWE text
  4. Encode MiniLM-L6-v2 embeddings for all CVEs and CWEs
  5. Val grid: 7 embedding weights → select best by Hits@10
  6. Evaluate best config once on test split (no re-tuning)
  7. Write outputs/cve_cwe_benchmark_*.json/csv

Key asymmetry vs CAPEC-ATT&CK:
  Source text is very short (~50-word NVD sentence) while target CWE
    descriptions are multi-paragraph technical taxonomy entries. The relative
    strength of lexical vs semantic signal is empirical and selected on the
    validation split, not assumed in advance.

Prerequisites:
    pip install -r requirements-ml.txt
    python experiments/create_cve_cwe_splits.py

Outputs:
    outputs/cve_cwe_benchmark_val_grid.json
    outputs/cve_cwe_benchmark_val_grid.csv
    outputs/cve_cwe_benchmark_test_results.json
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import re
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
        "CVE-CWE benchmark requires optional ML dependencies.\n"
        "Install with: pip install -r requirements-ml.txt"
    ) from exc

from cvekg.config import Settings, load_env_file
from neo4j import GraphDatabase

# ── Constants ─────────────────────────────────────────────────────────────────

EMBEDDING_MODEL = "sentence-transformers/all-MiniLM-L6-v2"
EMBEDDING_WEIGHTS = [0.50, 0.60, 0.70, 0.75, 0.80, 0.85, 0.90]
KS = [1, 3, 5, 10]
BATCH_SIZE = 64

SPLITS_FILE = PROJECT_ROOT / "experiments" / "splits" / "cve_cwe_splits.json"

# ── Neo4j queries ─────────────────────────────────────────────────────────────

CVE_QUERY = """
MATCH (v:Vulnerability)
WHERE v.id IN $cve_ids
  AND v.description IS NOT NULL
  AND trim(v.description) <> ''
RETURN v.id AS id,
       coalesce(v.description, '') AS description
"""

CWE_QUERY = """
MATCH (w:Weakness)
WHERE w.description IS NOT NULL AND trim(w.description) <> ''
RETURN w.id AS id,
       coalesce(w.name, '') AS name,
       coalesce(w.description, '') AS description
ORDER BY w.id
"""


# ── Text helpers ─────────────────────────────────────────────────────────────

def cve_text(record: dict[str, Any]) -> str:
    """CVE source text: description only (one NVD sentence)."""
    return record.get("description", "").strip()


def cwe_text(record: dict[str, Any]) -> str:
    """CWE target text: name + description (full taxonomy entry)."""
    parts = [record.get("name", ""), record.get("description", "")]
    return " ".join(p for p in parts if p)


# ── TF-IDF model ─────────────────────────────────────────────────────────────

_TOKEN_RE = re.compile(r"[a-z0-9]+")


def tokenize(text: str) -> list[str]:
    return _TOKEN_RE.findall(text.lower())


class TfidfModel:
    """Sparse TF-IDF cosine similarity between a query and a set of documents."""

    def __init__(self, doc_tokens: dict[str, list[str]]) -> None:
        """Build IDF from the combined vocabulary of all documents."""
        n_docs = len(doc_tokens)
        df: dict[str, int] = defaultdict(int)
        for tokens in doc_tokens.values():
            for tok in set(tokens):
                df[tok] += 1
        self.idf: dict[str, float] = {
            tok: math.log((n_docs + 1) / (cnt + 1)) + 1.0
            for tok, cnt in df.items()
        }
        self.doc_tokens = doc_tokens

    def _tfidf_vector(self, tokens: list[str]) -> dict[str, float]:
        tf: dict[str, float] = defaultdict(float)
        for tok in tokens:
            tf[tok] += 1.0
        vec: dict[str, float] = {}
        for tok, count in tf.items():
            if tok in self.idf:
                vec[tok] = (1.0 + math.log(count)) * self.idf[tok]
        norm = math.sqrt(sum(v * v for v in vec.values())) or 1.0
        return {tok: v / norm for tok, v in vec.items()}

    def score(self, query_id: str, target_id: str) -> float:
        q_vec = self._tfidf_vector(self.doc_tokens.get(query_id, []))
        t_vec = self._tfidf_vector(self.doc_tokens.get(target_id, []))
        return sum(q_vec[tok] * t_vec.get(tok, 0.0) for tok in q_vec)


# ── Evaluation ────────────────────────────────────────────────────────────────

def evaluate(
    rankings: dict[str, list[dict[str, Any]]],
    gold_by_cve: dict[str, set[str]],
    candidate_cwe_ids: set[str],
    ks: list[int],
) -> dict[str, Any]:
    """Compute Hits@K and MRR across all provided CVEs.

    gold_by_cve: {cve_id -> set of gold CWE IDs}
    rankings: {cve_id -> [{cwe_id, cwe_name, score, rank}, ...]}
    Returns aggregate summary metrics.
    """
    reciprocal_ranks: list[float] = []
    hits_at_k: dict[int, int] = {k: 0 for k in ks}
    n_evaluated = 0

    per_cve: list[dict[str, Any]] = []

    for cve_id, gold_cwes in gold_by_cve.items():
        in_universe_gold = gold_cwes & candidate_cwe_ids
        if not in_universe_gold:
            continue
        ranked = rankings.get(cve_id, [])
        first_gold_rank: int | None = None
        for item in ranked:
            if item["cwe_id"] in in_universe_gold:
                first_gold_rank = item["rank"]
                break

        rr = 1.0 / first_gold_rank if first_gold_rank else 0.0
        reciprocal_ranks.append(rr)
        for k in ks:
            if first_gold_rank is not None and first_gold_rank <= k:
                hits_at_k[k] += 1
        n_evaluated += 1

        per_cve.append(
            {
                "cve_id": cve_id,
                "gold_cwes": sorted(in_universe_gold),
                "first_gold_rank": first_gold_rank,
                "rr": round(rr, 6),
            }
        )

    mrr = sum(reciprocal_ranks) / len(reciprocal_ranks) if reciprocal_ranks else 0.0
    summary: dict[str, Any] = {"mrr": round(mrr, 6), "n_evaluated": n_evaluated}
    for k in ks:
        summary[f"hits_at_{k}"] = round(hits_at_k[k] / n_evaluated, 6) if n_evaluated else 0.0

    return summary, per_cve


def build_rankings(
    cve_records: list[dict[str, Any]],
    cwe_records: list[dict[str, Any]],
    tfidf: TfidfModel,
    emb_scores: np.ndarray,  # shape (n_cves, n_cwes)
    cve_index: dict[str, int],
    embedding_weight: float,
) -> dict[str, list[dict[str, Any]]]:
    """Build fusion rankings for each CVE."""
    tfidf_weight = 1.0 - embedding_weight
    rankings: dict[str, list[dict[str, Any]]] = {}
    cwe_ids = [r["id"] for r in cwe_records]

    # Pre-compute TF-IDF scores for all CVEs (batch for efficiency)
    tfidf_scores_cache: dict[str, np.ndarray] = {}

    for cve_rec in cve_records:
        cve_id = cve_rec["id"]
        cve_idx = cve_index[cve_id]

        # TF-IDF scores
        if cve_id not in tfidf_scores_cache:
            tfidf_row = np.array(
                [tfidf.score(cve_id, cwe_id) for cwe_id in cwe_ids], dtype=np.float32
            )
            # Normalize to [0,1]
            max_val = tfidf_row.max()
            if max_val > 0:
                tfidf_row = tfidf_row / max_val
            tfidf_scores_cache[cve_id] = tfidf_row

        tfidf_row = tfidf_scores_cache[cve_id]
        emb_row = emb_scores[cve_idx]  # already normalized

        # Normalize embedding scores to [0,1]
        emb_min, emb_max = emb_row.min(), emb_row.max()
        if emb_max > emb_min:
            emb_row_norm = (emb_row - emb_min) / (emb_max - emb_min)
        else:
            emb_row_norm = emb_row

        fusion = embedding_weight * emb_row_norm + tfidf_weight * tfidf_row

        sorted_indices = np.argsort(-fusion)
        ranked: list[dict[str, Any]] = []
        for rank, idx in enumerate(sorted_indices, start=1):
            ranked.append(
                {
                    "cwe_id": cwe_ids[idx],
                    "cwe_name": cwe_records[idx].get("name", ""),
                    "score": float(fusion[idx]),
                    "rank": rank,
                }
            )
        rankings[cve_id] = ranked

    return rankings


# ── I/O helpers ───────────────────────────────────────────────────────────────

def write_json(path: Path, data: Any) -> None:
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    print(f"Wrote {path}")


def write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    if not rows:
        return
    fieldnames = list(rows[0].keys())
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    print(f"Wrote {path}")


# ── Data loading ──────────────────────────────────────────────────────────────

def load_data(
    settings: Settings,
    all_cve_ids: list[str],
) -> tuple[list[dict], list[dict]]:
    driver = GraphDatabase.driver(
        settings.neo4j_uri, auth=(settings.neo4j_user, settings.neo4j_password)
    )
    try:
        with driver.session() as sess:
            # Load in batches (Neo4j IN clause limit)
            cve_records: list[dict] = []
            batch_size = 500
            for i in range(0, len(all_cve_ids), batch_size):
                batch = all_cve_ids[i : i + batch_size]
                rows = sess.run(CVE_QUERY, cve_ids=batch).data()
                cve_records.extend([dict(r) for r in rows])
            cwe_records = [dict(r) for r in sess.run(CWE_QUERY)]
    finally:
        driver.close()
    return cve_records, cwe_records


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

    # ── Load splits ───────────────────────────────────────────────────────────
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

    print(f"  Total CVEs in splits   : {len(all_cve_ids):,}")
    print(f"  Val CVEs               : {len(val_gold):,}")
    print(f"  Test CVEs              : {len(test_gold):,}")

    # ── Load graph records ────────────────────────────────────────────────────
    print("Loading CVE and CWE records from Neo4j ...")
    cve_records, cwe_records = load_data(settings, all_cve_ids)
    cve_by_id = {r["id"]: r for r in cve_records}
    candidate_cwe_ids = {r["id"] for r in cwe_records}

    # Filter val/test gold to in-universe CWEs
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

    print(f"  CVE records loaded     : {len(cve_records):,}")
    print(f"  CWE candidates         : {len(cwe_records)}")
    print(f"  Val CVEs (evaluable)   : {len(val_gold):,}")
    print(f"  Test CVEs (evaluable)  : {len(test_gold):,}")

    # ── Build TF-IDF vocabulary ───────────────────────────────────────────────
    print("\nBuilding TF-IDF model on all CVE + CWE text ...")
    token_doc: dict[str, list[str]] = {}
    for rec in cve_records:
        token_doc[rec["id"]] = tokenize(cve_text(rec))
    for rec in cwe_records:
        token_doc[rec["id"]] = tokenize(cwe_text(rec))
    tfidf = TfidfModel(token_doc)

    # ── Encode embeddings ─────────────────────────────────────────────────────
    print(
        f"\nEncoding {len(cve_records):,} CVEs and {len(cwe_records)} CWEs "
        f"with '{args.model_name}' ..."
    )
    encoder = SentenceTransformer(args.model_name, device=args.device)

    # Index CVE records by ID to map to embedding rows
    cve_index = {rec["id"]: i for i, rec in enumerate(cve_records)}

    cve_texts = [cve_text(r) for r in cve_records]
    cwe_texts = [cwe_text(r) for r in cwe_records]

    cve_embeddings = encoder.encode(
        cve_texts,
        batch_size=args.batch_size,
        convert_to_numpy=True,
        normalize_embeddings=True,
        show_progress_bar=args.show_progress,
    )
    cwe_embeddings = encoder.encode(
        cwe_texts,
        batch_size=args.batch_size,
        convert_to_numpy=True,
        normalize_embeddings=True,
        show_progress_bar=args.show_progress,
    )

    # similarity matrix: (n_cves, n_cwes) — each row already normalized
    emb_scores: np.ndarray = cve_embeddings @ cwe_embeddings.T

    # ── Val grid ──────────────────────────────────────────────────────────────
    print(f"\nVal grid: {len(EMBEDDING_WEIGHTS)} embedding weights")
    val_grid: list[dict[str, Any]] = []

    for emb_w in EMBEDDING_WEIGHTS:
        method = f"fusion_cve_cwe_embedding_{int(round(emb_w * 100))}"
        rankings = build_rankings(
            [cve_by_id[cid] for cid in val_gold],
            cwe_records,
            tfidf,
            emb_scores,
            cve_index,
            emb_w,
        )
        summary, _ = evaluate(rankings, val_gold, candidate_cwe_ids, KS)
        summary["method"] = method
        summary["embedding_weight"] = emb_w
        val_grid.append(summary)

        hits10 = summary.get("hits_at_10", 0.0)
        mrr = summary["mrr"]
        print(f"  emb={int(round(emb_w*100)):3d}% | val MRR={mrr:.4f}  Hits@10={hits10:.4f}")

    # ── Select best val config ────────────────────────────────────────────────
    best_val = max(val_grid, key=lambda s: (s.get("hits_at_10", 0.0), s["mrr"]))
    best_emb_w: float = best_val["embedding_weight"]
    best_method = best_val["method"]

    print(f"\nBest val config: embedding_weight={best_emb_w}")
    print(f"  Method    : {best_method}")
    print(
        f"  Val Hits@10 : {best_val.get('hits_at_10', 0.0):.4f}  "
        f"MRR : {best_val['mrr']:.4f}"
    )

    # ── Test evaluation (one shot) ────────────────────────────────────────────
    print("\nEvaluating best config on held-out test split ...")
    test_rankings = build_rankings(
        [cve_by_id[cid] for cid in test_gold],
        cwe_records,
        tfidf,
        emb_scores,
        cve_index,
        best_emb_w,
    )
    test_summary, test_per_cve = evaluate(
        test_rankings, test_gold, candidate_cwe_ids, KS
    )
    test_summary["method"] = best_method
    test_summary["embedding_weight"] = best_emb_w

    print(
        f"  Test Hits@10 : {test_summary.get('hits_at_10', 0.0):.4f}  "
        f"MRR : {test_summary['mrr']:.4f}"
    )
    val_h10 = best_val.get("hits_at_10", 0.0)
    test_h10 = test_summary.get("hits_at_10", 0.0)
    print(
        f"  Val -> Test gap: "
        f"Hits@10 {test_h10 - val_h10:+.4f}  "
        f"MRR {test_summary['mrr'] - best_val['mrr']:+.4f}"
    )

    # Also run a pure-TF-IDF and pure-embedding baseline for comparison
    print("\nBaseline comparisons on test split ...")
    for label, emb_w in [("TF-IDF only (emb=0%)", 0.00), ("Embedding only (emb=100%)", 1.00)]:
        bl_rankings = build_rankings(
            [cve_by_id[cid] for cid in test_gold],
            cwe_records,
            tfidf,
            emb_scores,
            cve_index,
            emb_w,
        )
        bl_summary, _ = evaluate(bl_rankings, test_gold, candidate_cwe_ids, KS)
        print(
            f"  {label:<32} Hits@10={bl_summary.get('hits_at_10', 0.0):.4f}  "
            f"MRR={bl_summary['mrr']:.4f}"
        )

    # Capture top-20 per test CVE for failure analysis
    test_top20: list[dict[str, Any]] = []
    for cve_id in sorted(test_gold.keys()):
        for item in test_rankings.get(cve_id, [])[:20]:
            test_top20.append(
                {
                    "cve_id": cve_id,
                    "rank": item["rank"],
                    "cwe_id": item["cwe_id"],
                    "cwe_name": item["cwe_name"],
                    "score": round(item["score"], 8),
                    "is_gold": item["cwe_id"] in test_gold.get(cve_id, set()),
                }
            )

    # ── Write outputs ─────────────────────────────────────────────────────────
    scope = {
        "model_name": args.model_name,
        "device": args.device,
        "total_cve_count": len(cve_records),
        "val_cve_count": len(val_gold),
        "test_cve_count": len(test_gold),
        "candidate_cwe_count": len(cwe_records),
        "embedding_weights_tried": EMBEDDING_WEIGHTS,
        "ks": KS,
        "splits_file": str(SPLITS_FILE),
    }

    val_report: dict[str, Any] = {
        "generated_at": generated_at,
        "task": "cve_to_cwe",
        "scope": scope,
        "val_grid": val_grid,
        "best_val_config": {
            "method": best_method,
            "embedding_weight": best_emb_w,
            "val_metrics": best_val,
        },
    }

    test_report: dict[str, Any] = {
        "generated_at": generated_at,
        "task": "cve_to_cwe",
        "scope": {**scope, "best_embedding_weight": best_emb_w},
        "val_metrics": best_val,
        "test_summary": test_summary,
        "test_per_cve": test_per_cve,
        "test_top20_rankings": test_top20,
    }

    val_json = output_dir / "cve_cwe_benchmark_val_grid.json"
    val_csv = output_dir / "cve_cwe_benchmark_val_grid.csv"
    test_json = output_dir / "cve_cwe_benchmark_test_results.json"

    write_json(val_json, val_report)
    write_csv(val_csv, val_grid)
    write_json(test_json, test_report)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Rigorous CVE-to-CWE benchmark.")
    parser.add_argument(
        "--output-dir",
        default=str(PROJECT_ROOT / "outputs"),
        help="Directory to write results (default: PROJECT_ROOT/outputs).",
    )
    parser.add_argument(
        "--model-name",
        default=EMBEDDING_MODEL,
        help=f"SentenceTransformer model name (default: {EMBEDDING_MODEL}).",
    )
    parser.add_argument(
        "--device",
        default="cpu",
        help="Torch device: cpu or cuda (default: cpu).",
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        default=BATCH_SIZE,
        help=f"Embedding batch size (default: {BATCH_SIZE}).",
    )
    parser.add_argument(
        "--show-progress",
        action="store_true",
        help="Show tqdm progress bars during encoding.",
    )
    return parser.parse_args()


if __name__ == "__main__":
    run(parse_args())
