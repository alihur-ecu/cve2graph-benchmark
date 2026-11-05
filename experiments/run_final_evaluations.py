"""Final CAPEC-to-ATT&CK query-level ablation on the locked test split.

This script keeps the Neo4j graph static and fully enriched.  It demonstrates
incremental improvement by changing only the candidate-generation query:

1. Text-only fusion baseline: rank every loaded MITRE ATT&CK technique.
2. Oracle tactic-constrained fusion: use the gold target's tactic as an oracle
   topology constraint, then rank only techniques in that tactic.

The second condition is an upper-bound ablation.  It proves that the enriched
topology contains useful pruning signal, but it is not a deployable inference
method unless the tactic can be predicted without gold labels.

Outputs:
  outputs/final_evaluations.json
  outputs/final_evaluations_summary.csv
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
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
        "Final evaluations require optional ML dependencies.\n"
        "Install with: pip install -r requirements-ml.txt"
    ) from exc

from neo4j import GraphDatabase

from cvekg.config import Settings
from run_capec_attack_benchmark import (
    Bm25Model,
    TextModel,
    normalize_scores,
    tokenize,
    write_csv,
    write_json,
)
from run_embedding_benchmark import record_text
from run_fusion_benchmark import lexical_scores


SPLITS_FILE = PROJECT_ROOT / "experiments" / "splits" / "capec_attack_splits.json"

TEXT_PROFILE = "name_description"
LEXICAL_SOURCE = "hybrid_lexical"
EMBEDDING_WEIGHT = 0.70

BASELINE_METHOD = "final_text_only_fusion_embedding_70"
TACTIC_METHOD = "final_oracle_tactic_constrained_fusion_embedding_70"


TEST_CAPEC_QUERY = """
MATCH (capec:AttackPattern)
WHERE capec.id IN $capec_ids AND capec.id STARTS WITH 'CAPEC-'
RETURN capec.id AS id,
       coalesce(capec.name, '') AS name,
       coalesce(capec.description, '') AS description
ORDER BY id
"""

BASELINE_ATTACK_CANDIDATE_QUERY = """
MATCH (technique:AttackPattern)
WHERE technique.id STARTS WITH 'T' AND technique.source = 'MITRE_ATTACK'
RETURN technique.id AS id,
       coalesce(technique.name, '') AS name,
    coalesce(technique.description, '') AS description
ORDER BY id
"""

TEST_GOLD_QUERY = """
MATCH (capec:AttackPattern)-[:GOLD_MAPS_TO]->(technique:AttackPattern)
WHERE capec.id IN $capec_ids
  AND technique.id STARTS WITH 'T'
  AND technique.source = 'MITRE_ATTACK'
RETURN capec.id AS capec_id,
       collect(DISTINCT technique.id) AS technique_ids
ORDER BY capec_id
"""

ORACLE_TACTIC_CANDIDATE_QUERY = """
MATCH (capec:AttackPattern)-[:GOLD_MAPS_TO]->(gold:AttackPattern)
WHERE capec.id IN $capec_ids
  AND gold.id STARTS WITH 'T'
  AND gold.source = 'MITRE_ATTACK'
MATCH (gold)-[:BELONGS_TO_TACTIC]->(oracle_tactic:Tactic)
WITH capec.id AS capec_id,
     collect(DISTINCT oracle_tactic.id) AS oracle_tactic_ids,
     collect(DISTINCT oracle_tactic.name) AS oracle_tactic_names
MATCH (candidate:AttackPattern)-[:BELONGS_TO_TACTIC]->(candidate_tactic:Tactic)
WHERE candidate.id STARTS WITH 'T'
  AND candidate.source = 'MITRE_ATTACK'
  AND candidate_tactic.id IN oracle_tactic_ids
RETURN capec_id,
       oracle_tactic_ids,
       oracle_tactic_names,
       collect(DISTINCT candidate.id) AS candidate_ids
ORDER BY capec_id
"""


def load_split_test_ids(path: Path = SPLITS_FILE) -> list[str]:
    if not path.exists():
        raise FileNotFoundError(
            f"Split file not found: {path}\n"
            "Run: cd experiments && python create_eval_splits.py"
        )
    split_doc = json.loads(path.read_text(encoding="utf-8"))
    return list(split_doc["splits"]["test"])


def load_test_graph_records(
    settings: Settings,
    test_capec_ids: list[str],
) -> tuple[
    list[dict[str, Any]],
    list[dict[str, Any]],
    dict[str, set[str]],
    dict[str, set[str]],
    dict[str, dict[str, Any]],
]:
    driver = GraphDatabase.driver(settings.neo4j_uri, auth=(settings.neo4j_user, settings.neo4j_password))
    try:
        with driver.session() as session:
            capec_records = session.run(TEST_CAPEC_QUERY, capec_ids=test_capec_ids).data()
            technique_records = session.run(BASELINE_ATTACK_CANDIDATE_QUERY).data()
            gold_rows = session.run(TEST_GOLD_QUERY, capec_ids=test_capec_ids).data()
            tactic_rows = session.run(ORACLE_TACTIC_CANDIDATE_QUERY, capec_ids=test_capec_ids).data()
    finally:
        driver.close()

    gold_by_capec = {
        row["capec_id"]: set(row["technique_ids"])
        for row in gold_rows
        if row["technique_ids"]
    }
    tactic_candidate_ids_by_capec = {
        row["capec_id"]: set(row["candidate_ids"])
        for row in tactic_rows
    }
    tactic_metadata_by_capec = {
        row["capec_id"]: {
            "oracle_tactic_ids": row["oracle_tactic_ids"],
            "oracle_tactic_names": row["oracle_tactic_names"],
            "oracle_candidate_count": len(row["candidate_ids"]),
        }
        for row in tactic_rows
    }
    return (
        capec_records,
        technique_records,
        gold_by_capec,
        tactic_candidate_ids_by_capec,
        tactic_metadata_by_capec,
    )


def build_filtered_fusion_rankings(
    method: str,
    capec_records: list[dict[str, Any]],
    technique_records: list[dict[str, Any]],
    candidate_ids_by_capec: dict[str, set[str]],
    embedding_scores: np.ndarray,
    token_counts: dict[str, Counter[str]],
    text_model: TextModel,
    bm25_model: Bm25Model,
) -> dict[str, list[dict[str, Any]]]:
    rankings: dict[str, list[dict[str, Any]]] = {}
    technique_index_by_id = {
        technique_record["id"]: technique_index
        for technique_index, technique_record in enumerate(technique_records)
    }
    lexical_weight = 1.0 - EMBEDDING_WEIGHT

    for capec_index, capec_record in enumerate(capec_records):
        capec_id = capec_record["id"]
        candidate_ids = candidate_ids_by_capec.get(capec_id, set())
        candidate_records = [
            technique_record
            for technique_record in technique_records
            if technique_record["id"] in candidate_ids
        ]
        if not candidate_records:
            rankings[capec_id] = []
            continue

        dense_scores = {
            technique_record["id"]: float(
                embedding_scores[capec_index, technique_index_by_id[technique_record["id"]]]
            )
            for technique_record in candidate_records
        }
        lexical = lexical_scores(
            LEXICAL_SOURCE,
            capec_id,
            candidate_records,
            token_counts,
            text_model,
            bm25_model,
        )
        normalized_dense = normalize_scores(dense_scores)
        normalized_lexical = normalize_scores(lexical)

        scored_rows: list[dict[str, Any]] = []
        for technique_record in candidate_records:
            technique_id = technique_record["id"]
            score = (
                EMBEDDING_WEIGHT * normalized_dense[technique_id]
                + lexical_weight * normalized_lexical[technique_id]
            )
            scored_rows.append(
                {
                    "technique_id": technique_id,
                    "technique_name": technique_record["name"],
                    "score": score,
                    "evidence": f"fusion:{method}",
                }
            )
        scored_rows.sort(key=lambda row: (-row["score"], row["technique_id"]))
        for rank, row in enumerate(scored_rows, start=1):
            row["rank"] = rank
        rankings[capec_id] = scored_rows

    return rankings


def evaluate_rankings(
    method: str,
    rankings: dict[str, list[dict[str, Any]]],
    gold_by_capec: dict[str, set[str]],
    candidate_ids_by_capec: dict[str, set[str]],
    ks: list[int],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    rows: list[dict[str, Any]] = []
    totals = {
        "mrr": 0.0,
        "candidate_gold_coverage": 0.0,
        **{f"hits_at_{limit}": 0.0 for limit in ks},
        **{f"precision_at_{limit}": 0.0 for limit in ks},
        **{f"recall_at_{limit}": 0.0 for limit in ks},
    }

    evaluated_capec_ids = sorted(capec_id for capec_id in gold_by_capec if capec_id in rankings)
    candidate_pool_sizes = [len(candidate_ids_by_capec.get(capec_id, set())) for capec_id in evaluated_capec_ids]
    for capec_id in evaluated_capec_ids:
        gold_targets = gold_by_capec[capec_id]
        capec_candidate_ids = candidate_ids_by_capec.get(capec_id, set())
        gold_targets_in_candidate_pool = gold_targets & capec_candidate_ids
        rank_by_technique = {
            row["technique_id"]: row["rank"]
            for row in rankings[capec_id]
        }
        gold_ranks = sorted(
            rank_by_technique[target]
            for target in gold_targets
            if target in rank_by_technique
        )
        reciprocal_rank = 1.0 / gold_ranks[0] if gold_ranks else 0.0
        target_coverage = (
            len(gold_targets_in_candidate_pool) / len(gold_targets)
            if gold_targets
            else 0.0
        )

        row = {
            "method": method,
            "capec_id": capec_id,
            "candidate_pool_size": len(capec_candidate_ids),
            "gold_targets": sorted(gold_targets),
            "gold_targets_in_candidate_pool": sorted(gold_targets_in_candidate_pool),
            "candidate_gold_coverage": target_coverage,
            "first_relevant_rank": gold_ranks[0] if gold_ranks else None,
            "reciprocal_rank": reciprocal_rank,
        }
        totals["mrr"] += reciprocal_rank
        totals["candidate_gold_coverage"] += target_coverage

        for limit in ks:
            top_targets = {candidate["technique_id"] for candidate in rankings[capec_id][:limit]}
            relevant_in_top = len(top_targets & gold_targets)
            row[f"hits_at_{limit}"] = 1.0 if relevant_in_top > 0 else 0.0
            row[f"precision_at_{limit}"] = relevant_in_top / limit
            row[f"recall_at_{limit}"] = relevant_in_top / len(gold_targets) if gold_targets else 0.0
            totals[f"hits_at_{limit}"] += row[f"hits_at_{limit}"]
            totals[f"precision_at_{limit}"] += row[f"precision_at_{limit}"]
            totals[f"recall_at_{limit}"] += row[f"recall_at_{limit}"]

        rows.append(row)

    evaluated_count = len(evaluated_capec_ids) or 1
    candidate_union = set().union(
        *(candidate_ids_by_capec.get(capec_id, set()) for capec_id in evaluated_capec_ids)
    ) if evaluated_capec_ids else set()
    summary = {
        "method": method,
        "evaluated_capecs": len(evaluated_capec_ids),
        "candidate_techniques": len(candidate_union),
        "avg_candidate_pool_size": round(sum(candidate_pool_sizes) / evaluated_count, 3),
        "min_candidate_pool_size": min(candidate_pool_sizes) if candidate_pool_sizes else 0,
        "max_candidate_pool_size": max(candidate_pool_sizes) if candidate_pool_sizes else 0,
        "gold_edges": sum(len(targets) for targets in gold_by_capec.values()),
        "gold_edges_in_candidate_pool": sum(
            len(gold_by_capec[capec_id] & candidate_ids_by_capec.get(capec_id, set()))
            for capec_id in evaluated_capec_ids
        ),
    }
    for metric, total in totals.items():
        summary[metric] = round(total / evaluated_count, 6)
    return summary, rows


def build_top10_rows(
    method: str,
    rankings: dict[str, list[dict[str, Any]]],
    gold_by_capec: dict[str, set[str]],
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for capec_id in sorted(gold_by_capec):
        for candidate in rankings.get(capec_id, [])[:10]:
            rows.append(
                {
                    "method": method,
                    "capec_id": capec_id,
                    "rank": candidate["rank"],
                    "technique_id": candidate["technique_id"],
                    "technique_name": candidate["technique_name"],
                    "score": round(float(candidate["score"]), 8),
                    "is_gold": candidate["technique_id"] in gold_by_capec[capec_id],
                }
            )
    return rows


def run(args: argparse.Namespace) -> None:
    settings = Settings.from_env()
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    generated_at = datetime.now(timezone.utc).isoformat()

    test_capec_ids = load_split_test_ids(Path(args.splits_file))
    print(f"Loaded locked test split: {len(test_capec_ids)} CAPEC IDs")

    (
        capec_records,
        technique_records,
        raw_gold_by_capec,
        tactic_candidate_ids_by_capec,
        tactic_metadata_by_capec,
    ) = load_test_graph_records(settings, test_capec_ids)
    capec_ids_loaded = {record["id"] for record in capec_records}
    all_candidate_ids = {record["id"] for record in technique_records}
    gold_by_capec = {
        capec_id: targets & all_candidate_ids
        for capec_id, targets in raw_gold_by_capec.items()
        if capec_id in capec_ids_loaded and targets & all_candidate_ids
    }
    missing_gold = sorted(set(test_capec_ids) - set(gold_by_capec))
    if missing_gold:
        print(f"WARNING: {len(missing_gold)} test CAPECs have no in-universe gold labels: {missing_gold}")

    print(f"Baseline candidate universe: {len(all_candidate_ids)} ATT&CK techniques")
    print(f"Evaluated test CAPECs     : {len(gold_by_capec)}")

    all_records = capec_records + technique_records
    token_counts = {record["id"]: tokenize(record_text(record, TEXT_PROFILE)) for record in all_records}
    text_model = TextModel(token_counts)
    bm25_model = Bm25Model(token_counts, all_candidate_ids)

    print(
        f"Encoding {len(capec_records)} CAPECs and {len(technique_records)} techniques "
        f"with {args.model_name!r} ..."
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

    baseline_candidate_ids_by_capec = {
        capec_id: set(all_candidate_ids)
        for capec_id in gold_by_capec
    }
    tactic_candidate_ids_by_capec = {
        capec_id: tactic_candidate_ids_by_capec.get(capec_id, set())
        for capec_id in gold_by_capec
    }

    baseline_rankings = build_filtered_fusion_rankings(
        BASELINE_METHOD,
        capec_records,
        technique_records,
        baseline_candidate_ids_by_capec,
        embedding_scores,
        token_counts,
        text_model,
        bm25_model,
    )
    tactic_rankings = build_filtered_fusion_rankings(
        TACTIC_METHOD,
        capec_records,
        technique_records,
        tactic_candidate_ids_by_capec,
        embedding_scores,
        token_counts,
        text_model,
        bm25_model,
    )

    baseline_summary, baseline_per_capec = evaluate_rankings(
        BASELINE_METHOD,
        baseline_rankings,
        gold_by_capec,
        baseline_candidate_ids_by_capec,
        args.ks,
    )
    tactic_summary, tactic_per_capec = evaluate_rankings(
        TACTIC_METHOD,
        tactic_rankings,
        gold_by_capec,
        tactic_candidate_ids_by_capec,
        args.ks,
    )

    summary_rows = [baseline_summary, tactic_summary]
    delta = {
        "method": "delta_tactic_minus_text_only",
        "evaluated_capecs": tactic_summary["evaluated_capecs"],
        "candidate_techniques": tactic_summary["candidate_techniques"] - baseline_summary["candidate_techniques"],
        "avg_candidate_pool_size": round(
            tactic_summary["avg_candidate_pool_size"] - baseline_summary["avg_candidate_pool_size"], 3
        ),
        "mrr": round(tactic_summary["mrr"] - baseline_summary["mrr"], 6),
        "hits_at_10": round(tactic_summary.get("hits_at_10", 0.0) - baseline_summary.get("hits_at_10", 0.0), 6),
    }
    summary_rows.append(delta)

    print("\nFinal query-level ablation")
    for row in summary_rows[:2]:
        print(
            f"  {row['method']:<48} "
            f"Hits@10={row.get('hits_at_10', 0.0):.4f}  "
            f"MRR={row['mrr']:.4f}  "
            f"avg_pool={row['avg_candidate_pool_size']:.1f}"
        )
    print(f"  {'delta':<48} Hits@10={delta['hits_at_10']:+.4f}  MRR={delta['mrr']:+.4f}")

    report = {
        "generated_at": generated_at,
        "strategic_pivot": "static enriched graph; incremental story via query-level ablation",
        "oracle_caveat": (
            "The tactic-constrained condition uses each CAPEC's gold ATT&CK target tactic as an oracle. "
            "Treat it as an upper-bound topology ablation, not a deployable model."
        ),
        "scope": {
            "test_split_file": str(Path(args.splits_file)),
            "locked_test_split_size": len(test_capec_ids),
            "evaluated_test_capecs": len(gold_by_capec),
            "missing_gold_test_capecs": missing_gold,
            "text_profile": TEXT_PROFILE,
            "lexical_source": LEXICAL_SOURCE,
            "embedding_weight": EMBEDDING_WEIGHT,
            "model_name": args.model_name,
            "device": args.device,
            "ks": args.ks,
        },
        "cypher": {
            "baseline_candidate_query": BASELINE_ATTACK_CANDIDATE_QUERY.strip(),
            "test_gold_query": TEST_GOLD_QUERY.strip(),
            "oracle_tactic_candidate_query": ORACLE_TACTIC_CANDIDATE_QUERY.strip(),
        },
        "summary": summary_rows,
        "per_capec": baseline_per_capec + tactic_per_capec,
        "oracle_tactic_metadata_by_capec": tactic_metadata_by_capec,
        "top10_rankings": build_top10_rows(BASELINE_METHOD, baseline_rankings, gold_by_capec)
        + build_top10_rows(TACTIC_METHOD, tactic_rankings, gold_by_capec),
    }

    json_path = output_dir / f"{args.prefix}.json"
    summary_path = output_dir / f"{args.prefix}_summary.csv"
    write_json(json_path, report)
    write_csv(summary_path, summary_rows)
    print(f"\nWrote {json_path}")
    print(f"Wrote {summary_path}")


def parse_ks(value: str) -> list[int]:
    return sorted({int(item.strip()) for item in value.split(",") if item.strip()})


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Final static-graph CAPEC-to-ATT&CK query-level ablation."
    )
    parser.add_argument("--output-dir", default=str(PROJECT_ROOT / "outputs"))
    parser.add_argument("--prefix", default="final_evaluations")
    parser.add_argument("--splits-file", default=str(SPLITS_FILE))
    parser.add_argument("--model-name", default="sentence-transformers/all-MiniLM-L6-v2")
    parser.add_argument("--device", default="cpu")
    parser.add_argument("--batch-size", type=int, default=64)
    parser.add_argument("--show-progress", action="store_true")
    parser.add_argument("--ks", type=parse_ks, default=parse_ks("1,3,5,10"))
    return parser.parse_args()


if __name__ == "__main__":
    run(parse_args())