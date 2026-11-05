#!/usr/bin/env python3
"""CWE-hierarchy-aware reranking on top of CVE-to-CWE fusion rankings.

Mirrors the ATT&CK-family reranking experiment (run_hierarchy_rerank_benchmark.py)
for the CVE-to-CWE task.  After computing base TF-IDF + embedding fusion scores,
a small family-weight blends each CWE's score with the maximum score of any other
CWE sharing the same immediate parent (via CHILD_OF).

Motivation:
    If the model ranks CWE-90 (LDAP Injection) highly but the gold label is
    CWE-89 (SQL Injection), both share parent CWE-943.  A family-weight boost
    propagates signal from the near-miss sibling to the true label, which should
    improve Hits@K for injection-class and other hierarchical ambiguities.

Pipeline:
    1. Load CWE CHILD_OF hierarchy from Neo4j → build parent-family index
    2. Reload the locked splits, CVE records, and CWE records (same as base benchmark)
    3. Encode MiniLM-L6-v2 embeddings for all CVEs + CWEs
    4. Build base fusion rankings at the best locked embedding weight (0.5)
    5. Val grid: sweep family_weight in [0.05, 0.10, 0.20, 0.30, 0.40, 0.50]
       — select best config by Hits@10 on val split
    6. Evaluate best config once on held-out test split
    7. Write outputs/cve_cwe_hierarchy_rerank_*.json/csv

Outputs:
    outputs/cve_cwe_hierarchy_rerank_val_grid.json
    outputs/cve_cwe_hierarchy_rerank_val_grid.csv
    outputs/cve_cwe_hierarchy_rerank_test_results.json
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

try:
    import numpy as np
    from sentence_transformers import SentenceTransformer
except ImportError as exc:  # pragma: no cover
    raise SystemExit(
        "CWE hierarchy rerank benchmark requires optional ML dependencies.\n"
        "Install with: pip install -r requirements-ml.txt"
    ) from exc

from cvekg.config import Settings, load_env_file
from neo4j import GraphDatabase

# Reuse the base benchmark's shared utilities
from run_cve_cwe_benchmark import (
    BATCH_SIZE,
    EMBEDDING_MODEL,
    KS,
    SPLITS_FILE,
    TfidfModel,
    build_rankings,
    cve_text,
    cwe_text,
    evaluate,
    load_data,
    tokenize,
    write_csv,
    write_json,
)

# ── Constants ──────────────────────────────────────────────────────────────────

# Best embedding weight from the base benchmark (locked on val split)
BASE_EMBEDDING_WEIGHT: float = 0.50

FAMILY_WEIGHTS: list[float] = [0.05, 0.10, 0.20, 0.30, 0.40, 0.50]

CWE_HIERARCHY_QUERY = """
MATCH (child:Weakness)-[:CHILD_OF]->(parent:Weakness)
RETURN child.id AS child_id, parent.id AS parent_id
"""

# ── Hierarchy helpers ──────────────────────────────────────────────────────────


def load_cwe_hierarchy(settings: Settings) -> dict[str, list[str]]:
    """Return mapping child_cwe_id -> [parent_cwe_id, ...] from the graph."""
    driver = GraphDatabase.driver(
        settings.neo4j_uri, auth=(settings.neo4j_user, settings.neo4j_password)
    )
    parent_map: dict[str, list[str]] = defaultdict(list)
    try:
        with driver.session() as sess:
            rows = sess.run(CWE_HIERARCHY_QUERY).data()
        for row in rows:
            parent_map[row["child_id"]].append(row["parent_id"])
    finally:
        driver.close()
    return dict(parent_map)


def cwe_family_id(cwe_id: str, parent_map: dict[str, list[str]]) -> str:
    """Return the family identifier for a CWE.

    A CWE's family is its first (numerically smallest) direct parent.
    CWEs without parents are their own family (no sibling boost possible).
    """
    parents = parent_map.get(cwe_id)
    if not parents:
        return cwe_id
    # Stable sort: use the lexicographically first parent
    return sorted(parents)[0]


def rerank_by_cwe_hierarchy(
    base_rankings: dict[str, list[dict[str, Any]]],
    parent_map: dict[str, list[str]],
    family_weight: float,
) -> dict[str, list[dict[str, Any]]]:
    """Apply family-score boosting to base fusion rankings.

    For each CVE:
      1. Compute family_max_score[family] = max base score across all CWEs
         sharing that family (same immediate parent).
      2. new_score = (1 - family_weight) * base_score
                   + family_weight * family_max_score[family]
      3. Re-sort descending by new_score; break ties by CWE ID.

    CWEs with no parent are their own family, so they receive
    family_max_score = base_score (no change).
    """
    base_weight = 1.0 - family_weight
    reranked: dict[str, list[dict[str, Any]]] = {}

    for cve_id, base_rows in base_rankings.items():
        # Step 1: compute per-family max base scores
        family_max: dict[str, float] = {}
        for row in base_rows:
            fid = cwe_family_id(row["cwe_id"], parent_map)
            score = float(row["score"])
            if fid not in family_max or score > family_max[fid]:
                family_max[fid] = score

        # Step 2: blend
        new_rows: list[dict[str, Any]] = []
        for row in base_rows:
            fid = cwe_family_id(row["cwe_id"], parent_map)
            new_score = base_weight * float(row["score"]) + family_weight * family_max[fid]
            new_rows.append(
                {
                    "cwe_id": row["cwe_id"],
                    "cwe_name": row.get("cwe_name", ""),
                    "score": new_score,
                    "family_id": fid,
                }
            )

        # Step 3: re-sort, assign ranks
        new_rows.sort(key=lambda r: (-r["score"], r["cwe_id"]))
        for rank, row in enumerate(new_rows, start=1):
            row["rank"] = rank
        reranked[cve_id] = new_rows

    return reranked


# ── Main ───────────────────────────────────────────────────────────────────────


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

    # ── Load splits ────────────────────────────────────────────────────────────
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

    # ── Load CWE hierarchy ─────────────────────────────────────────────────────
    print("Loading CWE CHILD_OF hierarchy from Neo4j ...")
    parent_map = load_cwe_hierarchy(settings)
    cwe_with_parents = sum(1 for v in parent_map.values() if v)
    total_edges = sum(len(v) for v in parent_map.values())
    print(f"  CWEs with at least one parent : {cwe_with_parents}")
    print(f"  Total CHILD_OF edges          : {total_edges}")

    # ── Load CVE and CWE records ───────────────────────────────────────────────
    print("Loading CVE and CWE records from Neo4j ...")
    cve_records, cwe_records = load_data(settings, all_cve_ids)
    cve_by_id = {r["id"]: r for r in cve_records}
    candidate_cwe_ids = {r["id"] for r in cwe_records}

    # Count how many candidate CWEs are in the hierarchy vs leaf-only
    in_hierarchy = sum(1 for w in candidate_cwe_ids if w in parent_map)
    print(f"  Candidate CWEs                : {len(cwe_records)}")
    print(f"  Candidate CWEs with parents   : {in_hierarchy}")

    # Filter gold to in-universe CWEs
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

    print(f"  Val CVEs (evaluable)          : {len(val_gold):,}")
    print(f"  Test CVEs (evaluable)         : {len(test_gold):,}")

    # ── Build TF-IDF ───────────────────────────────────────────────────────────
    print("\nBuilding TF-IDF model ...")
    token_doc: dict[str, list[str]] = {}
    for rec in cve_records:
        token_doc[rec["id"]] = tokenize(cve_text(rec))
    for rec in cwe_records:
        token_doc[rec["id"]] = tokenize(cwe_text(rec))
    tfidf = TfidfModel(token_doc)

    # ── Encode embeddings ──────────────────────────────────────────────────────
    print(
        f"\nEncoding {len(cve_records):,} CVEs and {len(cwe_records)} CWEs "
        f"with '{args.model_name}' ..."
    )
    encoder = SentenceTransformer(args.model_name, device=args.device)
    cve_index = {rec["id"]: i for i, rec in enumerate(cve_records)}

    cve_embeddings = encoder.encode(
        [cve_text(r) for r in cve_records],
        batch_size=args.batch_size,
        convert_to_numpy=True,
        normalize_embeddings=True,
        show_progress_bar=args.show_progress,
    )
    cwe_embeddings = encoder.encode(
        [cwe_text(r) for r in cwe_records],
        batch_size=args.batch_size,
        convert_to_numpy=True,
        normalize_embeddings=True,
        show_progress_bar=args.show_progress,
    )
    emb_scores: np.ndarray = cve_embeddings @ cwe_embeddings.T

    # ── Build base fusion rankings at locked weight ────────────────────────────
    print(f"\nBuilding base fusion rankings (emb={int(BASE_EMBEDDING_WEIGHT*100)}%, locked) ...")

    def _base_rankings(cve_ids: set[str]) -> dict[str, list[dict[str, Any]]]:
        return build_rankings(
            [cve_by_id[cid] for cid in cve_ids],
            cwe_records,
            tfidf,
            emb_scores,
            cve_index,
            BASE_EMBEDDING_WEIGHT,
        )

    val_base = _base_rankings(set(val_gold.keys()))
    test_base = _base_rankings(set(test_gold.keys()))

    # Confirm base scores match locked benchmark
    base_val_summary, _ = evaluate(val_base, val_gold, candidate_cwe_ids, KS)
    base_test_summary, _ = evaluate(test_base, test_gold, candidate_cwe_ids, KS)
    print(
        f"  Base val  : Hits@10={base_val_summary.get('hits_at_10', 0):.4f}  "
        f"MRR={base_val_summary['mrr']:.4f}"
    )
    print(
        f"  Base test : Hits@10={base_test_summary.get('hits_at_10', 0):.4f}  "
        f"MRR={base_test_summary['mrr']:.4f}"
    )

    # ── Val grid over family weights ───────────────────────────────────────────
    print(f"\nVal grid: {len(args.family_weights)} family weights")
    val_grid: list[dict[str, Any]] = []

    for fw in args.family_weights:
        method = f"cwe_hierarchy_rerank_family_{int(round(fw * 100))}"
        reranked_val = rerank_by_cwe_hierarchy(val_base, parent_map, fw)
        summary, _ = evaluate(reranked_val, val_gold, candidate_cwe_ids, KS)
        summary["method"] = method
        summary["family_weight"] = fw
        summary["base_embedding_weight"] = BASE_EMBEDDING_WEIGHT
        val_grid.append(summary)
        delta_h10 = summary.get("hits_at_10", 0.0) - base_val_summary.get("hits_at_10", 0.0)
        delta_mrr = summary["mrr"] - base_val_summary["mrr"]
        print(
            f"  family={int(round(fw*100)):3d}% | val Hits@10={summary.get('hits_at_10',0):.4f}"
            f"  MRR={summary['mrr']:.4f}  ΔHits@10={delta_h10:+.4f}  ΔMRR={delta_mrr:+.4f}"
        )

    # ── Select best val config ─────────────────────────────────────────────────
    best_val = max(val_grid, key=lambda s: (s.get("hits_at_10", 0.0), s["mrr"]))
    best_fw: float = best_val["family_weight"]
    best_method = best_val["method"]

    print(f"\nBest val config: family_weight={best_fw}")
    print(f"  Method      : {best_method}")
    print(
        f"  Val Hits@10 : {best_val.get('hits_at_10', 0.0):.4f}  "
        f"MRR : {best_val['mrr']:.4f}"
    )

    # ── Test evaluation (one shot) ─────────────────────────────────────────────
    print("\nEvaluating best config on held-out test split ...")
    reranked_test = rerank_by_cwe_hierarchy(test_base, parent_map, best_fw)
    test_summary, test_per_cve = evaluate(reranked_test, test_gold, candidate_cwe_ids, KS)
    test_summary["method"] = best_method
    test_summary["family_weight"] = best_fw

    delta_h10 = test_summary.get("hits_at_10", 0.0) - base_test_summary.get("hits_at_10", 0.0)
    delta_mrr = test_summary["mrr"] - base_test_summary["mrr"]
    print(
        f"  Test Hits@10 : {test_summary.get('hits_at_10', 0.0):.4f}  "
        f"MRR : {test_summary['mrr']:.4f}"
    )
    print(f"  vs base test : ΔHits@10={delta_h10:+.4f}  ΔMRR={delta_mrr:+.4f}")

    # ── Write outputs ──────────────────────────────────────────────────────────
    scope = {
        "model_name": args.model_name,
        "device": args.device,
        "base_embedding_weight": BASE_EMBEDDING_WEIGHT,
        "family_weights_tried": args.family_weights,
        "cwe_hierarchy_edges": total_edges,
        "candidate_cwe_count": len(cwe_records),
        "candidate_cwes_with_parents": in_hierarchy,
        "val_cve_count": len(val_gold),
        "test_cve_count": len(test_gold),
        "ks": KS,
        "splits_file": str(SPLITS_FILE),
    }

    val_report: dict[str, Any] = {
        "generated_at": generated_at,
        "task": "cve_to_cwe_hierarchy_rerank",
        "scope": scope,
        "base_val_metrics": base_val_summary,
        "base_test_metrics": base_test_summary,
        "val_grid": val_grid,
        "best_val_config": {
            "method": best_method,
            "family_weight": best_fw,
            "val_metrics": best_val,
        },
    }

    test_report: dict[str, Any] = {
        "generated_at": generated_at,
        "task": "cve_to_cwe_hierarchy_rerank",
        "scope": {**scope, "best_family_weight": best_fw},
        "base_val_metrics": base_val_summary,
        "base_test_metrics": base_test_summary,
        "val_metrics": best_val,
        "test_summary": test_summary,
        "test_delta": {
            "hits_at_1": round(
                test_summary.get("hits_at_1", 0) - base_test_summary.get("hits_at_1", 0), 6
            ),
            "hits_at_3": round(
                test_summary.get("hits_at_3", 0) - base_test_summary.get("hits_at_3", 0), 6
            ),
            "hits_at_5": round(
                test_summary.get("hits_at_5", 0) - base_test_summary.get("hits_at_5", 0), 6
            ),
            "hits_at_10": round(delta_h10, 6),
            "mrr": round(delta_mrr, 6),
        },
        "test_per_cve": test_per_cve,
    }

    val_json = output_dir / "cve_cwe_hierarchy_rerank_val_grid.json"
    val_csv = output_dir / "cve_cwe_hierarchy_rerank_val_grid.csv"
    test_json = output_dir / "cve_cwe_hierarchy_rerank_test_results.json"

    write_json(val_json, val_report)
    write_csv(val_csv, val_grid)
    write_json(test_json, test_report)


def parse_weights(value: str) -> list[float]:
    weights: list[float] = []
    for item in value.split(","):
        item = item.strip()
        if not item:
            continue
        w = float(item)
        if not 0.0 <= w <= 1.0:
            raise argparse.ArgumentTypeError("weights must be between 0 and 1")
        weights.append(w)
    return sorted(set(weights))


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="CWE-hierarchy reranking on top of CVE-to-CWE fusion rankings."
    )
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
        "--family-weights",
        type=parse_weights,
        default=FAMILY_WEIGHTS,
        help="Comma-separated family weight values to sweep on val (default: 0.05,0.10,0.20,0.30,0.40,0.50).",
    )
    parser.add_argument(
        "--show-progress",
        action="store_true",
        help="Show tqdm progress bars during encoding.",
    )
    return parser.parse_args()


if __name__ == "__main__":
    run(parse_args())
