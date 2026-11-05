#!/usr/bin/env python3
"""Evaluate direct CVE-text -> ATT&CK retrieval on readerbench/CVE2ATT-CK.

This baseline does not require local CVE->CWE graph coverage. It uses the public
dataset's CVE descriptions as queries and ranks local ATT&CK technique text with
transparent lexical and optional semantic retrieval methods.
"""

from __future__ import annotations

import argparse
import json
import math
import random
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from neo4j import GraphDatabase

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from cvekg.config import Settings, load_env_file
from evaluate_public_cve2attack_dataset import (
    attach_mapped_labels,
    load_public_dataset,
    load_technique_name_map,
)
from run_capec_attack_benchmark import (
    Bm25Model,
    entity_text,
    normalize_scores,
    score_keyword_overlap,
    tokenize,
)
from run_cve_attack_chain_benchmark import KS
from run_threat_actor_benchmark import write_csv, write_json

DEFAULT_OUTPUT_DIR = PROJECT_ROOT / "outputs"

ATTACK_QUERY = """
MATCH (technique:AttackPattern)
WHERE technique.id STARTS WITH 'T'
  AND coalesce(technique.source, '') = 'MITRE_ATTACK'
RETURN technique.id AS id,
       coalesce(technique.name, '') AS name,
       coalesce(technique.description, '') AS description,
       coalesce(technique.kill_chain_phase, '') AS kill_chain_phase,
       coalesce(technique.x_mitre_platforms, []) AS platforms
ORDER BY id
"""

LEXICAL_METHODS = ["keyword_overlap", "tfidf", "bm25", "hybrid_lexical"]
DEFAULT_MODEL_NAME = "sentence-transformers/all-MiniLM-L6-v2"
FUSION_SEMANTIC_WEIGHTS = [0.25, 0.50, 0.70, 0.85]


class TfidfScorer:
    def __init__(self, fit_documents: dict[str, Counter[str]], candidate_documents: dict[str, Counter[str]]) -> None:
        document_count = len(fit_documents)
        document_frequency: Counter[str] = Counter()
        for tokens in fit_documents.values():
            document_frequency.update(tokens.keys())
        self.idf = {
            token: math.log((1 + document_count) / (1 + frequency)) + 1.0
            for token, frequency in document_frequency.items()
        }
        self.candidate_vectors = {
            document_id: self.vectorize(tokens)
            for document_id, tokens in candidate_documents.items()
        }
        self.candidate_norms = {
            document_id: math.sqrt(sum(weight * weight for weight in vector.values()))
            for document_id, vector in self.candidate_vectors.items()
        }

    def vectorize(self, tokens: Counter[str]) -> dict[str, float]:
        total = sum(tokens.values()) or 1
        return {
            token: (count / total) * self.idf.get(token, 0.0)
            for token, count in tokens.items()
            if token in self.idf
        }

    def cosine(self, query_tokens: Counter[str], candidate_id: str) -> float:
        query_vector = self.vectorize(query_tokens)
        candidate_vector = self.candidate_vectors[candidate_id]
        query_norm = math.sqrt(sum(weight * weight for weight in query_vector.values()))
        candidate_norm = self.candidate_norms[candidate_id]
        if query_norm == 0.0 or candidate_norm == 0.0:
            return 0.0
        if len(query_vector) > len(candidate_vector):
            query_vector, candidate_vector = candidate_vector, query_vector
        numerator = sum(weight * candidate_vector.get(token, 0.0) for token, weight in query_vector.items())
        return numerator / (query_norm * candidate_norm)


def percentile(sorted_values: list[float], quantile: float) -> float:
    if not sorted_values:
        return 0.0
    position = quantile * (len(sorted_values) - 1)
    lower = int(position)
    upper = min(lower + 1, len(sorted_values) - 1)
    if lower == upper:
        return sorted_values[lower]
    weight = position - lower
    return sorted_values[lower] * (1.0 - weight) + sorted_values[upper] * weight


def bootstrap_mean_ci(values: list[float], samples: int, seed: int) -> dict[str, float]:
    if samples <= 0 or not values:
        return {}
    randomizer = random.Random(seed)
    n_values = len(values)
    means = [
        sum(values[randomizer.randrange(n_values)] for _ in range(n_values)) / n_values
        for _ in range(samples)
    ]
    means.sort()
    return {
        "lower": round(percentile(means, 0.025), 6),
        "upper": round(percentile(means, 0.975), 6),
    }


def load_attack_records(settings: Settings) -> list[dict[str, Any]]:
    driver = GraphDatabase.driver(settings.neo4j_uri, auth=(settings.neo4j_user, settings.neo4j_password))
    try:
        with driver.session() as session:
            return [dict(row) for row in session.run(ATTACK_QUERY)]
    finally:
        driver.close()


def public_row_text(row: dict[str, Any]) -> str:
    return " ".join(item for item in [row.get("cve_id", ""), row.get("description", "")] if item)


def build_rankings(
    public_rows: list[dict[str, Any]],
    candidate_records: list[dict[str, Any]],
    candidate_tokens: dict[str, Counter[str]],
    tfidf_scorer: TfidfScorer,
    bm25_model: Bm25Model,
    semantic_scores_by_cve: dict[str, dict[str, float]] | None = None,
) -> dict[str, dict[str, list[tuple[str, float]]]]:
    candidate_ids = [record["id"] for record in candidate_records]
    semantic_enabled = semantic_scores_by_cve is not None
    methods = list(LEXICAL_METHODS)
    if semantic_enabled:
        methods.append("semantic_minilm")
        methods.extend(
            f"fusion_hybrid_lexical_semantic_{int(round(weight * 100))}"
            for weight in FUSION_SEMANTIC_WEIGHTS
        )
    rankings: dict[str, dict[str, list[tuple[str, float]]]] = {method: {} for method in methods}
    for row in public_rows:
        cve_id = row["cve_id"]
        query_tokens = tokenize(public_row_text(row))
        keyword_scores: dict[str, float] = {}
        tfidf_scores: dict[str, float] = {}
        bm25_scores: dict[str, float] = {}
        for technique_id in candidate_ids:
            keyword_scores[technique_id] = score_keyword_overlap(query_tokens, candidate_tokens[technique_id])
            tfidf_scores[technique_id] = tfidf_scorer.cosine(query_tokens, technique_id)
            bm25_scores[technique_id] = bm25_model.score(query_tokens, technique_id)

        normalized_keyword = normalize_scores(keyword_scores)
        normalized_tfidf = normalize_scores(tfidf_scores)
        normalized_bm25 = normalize_scores(bm25_scores)
        method_scores = {
            "keyword_overlap": keyword_scores,
            "tfidf": tfidf_scores,
            "bm25": bm25_scores,
            "hybrid_lexical": {
                technique_id: (
                    0.30 * normalized_keyword[technique_id]
                    + 0.35 * normalized_tfidf[technique_id]
                    + 0.35 * normalized_bm25[technique_id]
                )
                for technique_id in candidate_ids
            },
        }
        if semantic_enabled:
            semantic_scores = {
                technique_id: semantic_scores_by_cve.get(cve_id, {}).get(technique_id, 0.0)
                for technique_id in candidate_ids
            }
            method_scores["semantic_minilm"] = semantic_scores
            normalized_semantic = normalize_scores(semantic_scores)
            normalized_hybrid_lexical = normalize_scores(method_scores["hybrid_lexical"])
            for semantic_weight in FUSION_SEMANTIC_WEIGHTS:
                lexical_weight = 1.0 - semantic_weight
                method_scores[f"fusion_hybrid_lexical_semantic_{int(round(semantic_weight * 100))}"] = {
                    technique_id: (
                        semantic_weight * normalized_semantic[technique_id]
                        + lexical_weight * normalized_hybrid_lexical[technique_id]
                    )
                    for technique_id in candidate_ids
                }
        for method, scores in method_scores.items():
            rankings[method][cve_id] = sorted(scores.items(), key=lambda item: (-item[1], item[0]))
    return rankings


def build_semantic_scores(
    public_rows: list[dict[str, Any]],
    attack_records: list[dict[str, Any]],
    model_name: str,
    device: str,
    batch_size: int,
    show_progress: bool,
) -> dict[str, dict[str, float]]:
    try:
        from sentence_transformers import SentenceTransformer
    except ImportError as exc:  # pragma: no cover - runtime guard for optional dependency.
        raise SystemExit(
            "Semantic public CVE2ATT-CK baseline requires optional ML dependencies. "
            "Install with: pip install -r requirements-ml.txt, or rerun with --skip-semantic."
        ) from exc

    model = SentenceTransformer(model_name, device=device)
    cve_texts = [public_row_text(row) for row in public_rows]
    technique_texts = [entity_text(record) for record in attack_records]
    cve_embeddings = model.encode(
        cve_texts,
        batch_size=batch_size,
        convert_to_numpy=True,
        normalize_embeddings=True,
        show_progress_bar=show_progress,
    )
    technique_embeddings = model.encode(
        technique_texts,
        batch_size=batch_size,
        convert_to_numpy=True,
        normalize_embeddings=True,
        show_progress_bar=show_progress,
    )
    scores = cve_embeddings @ technique_embeddings.T
    technique_ids = [record["id"] for record in attack_records]
    return {
        row["cve_id"]: {
            technique_id: float(scores[row_index, technique_index])
            for technique_index, technique_id in enumerate(technique_ids)
        }
        for row_index, row in enumerate(public_rows)
    }


def evaluate_rankings(
    method: str,
    universe: str,
    split: str,
    public_rows: list[dict[str, Any]],
    rankings_by_cve: dict[str, list[tuple[str, float]]],
    bootstrap_samples: int,
    seed: int,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    per_cve: list[dict[str, Any]] = []
    for row in public_rows:
        if split != "all" and row["split"] != split:
            continue
        gold = set(row.get("gold_technique_ids", []))
        if not gold:
            continue
        ranking = rankings_by_cve.get(row["cve_id"], [])
        first_rank = None
        for rank, (technique_id, _score) in enumerate(ranking, start=1):
            if technique_id in gold:
                first_rank = rank
                break
        reciprocal_rank = 1.0 / first_rank if first_rank else 0.0
        per_row = {
            "method": method,
            "universe": universe,
            "split": split,
            "cve_id": row["cve_id"],
            "gold_technique_count": len(gold),
            "candidate_count": len(ranking),
            "first_relevant_rank": first_rank,
            "reciprocal_rank": reciprocal_rank,
        }
        for k in KS:
            per_row[f"hits_at_{k}"] = 1.0 if first_rank and first_rank <= k else 0.0
        per_cve.append(per_row)

    summary: dict[str, Any] = {
        "method": method,
        "universe": universe,
        "split": split,
        "n_evaluated_cves": len(per_cve),
        "mrr": round(sum(row["reciprocal_rank"] for row in per_cve) / len(per_cve), 6) if per_cve else 0.0,
        "avg_candidate_count": round(sum(row["candidate_count"] for row in per_cve) / len(per_cve), 3) if per_cve else 0.0,
    }
    mrr_ci = bootstrap_mean_ci(
        [row["reciprocal_rank"] for row in per_cve],
        samples=bootstrap_samples,
        seed=seed,
    )
    summary["mrr_ci_lower"] = mrr_ci.get("lower", "")
    summary["mrr_ci_upper"] = mrr_ci.get("upper", "")
    for k in KS:
        values = [row[f"hits_at_{k}"] for row in per_cve]
        ci = bootstrap_mean_ci(values, samples=bootstrap_samples, seed=seed + k)
        summary[f"hits_at_{k}"] = round(sum(values) / len(values), 6) if values else 0.0
        summary[f"hits_at_{k}_ci_lower"] = ci.get("lower", "")
        summary[f"hits_at_{k}_ci_upper"] = ci.get("upper", "")
    return summary, per_cve


def top_prediction_rows(
    method: str,
    universe: str,
    public_rows: list[dict[str, Any]],
    rankings_by_cve: dict[str, list[tuple[str, float]]],
    technique_name_by_id: dict[str, str],
    limit: int,
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    gold_by_cve = {row["cve_id"]: set(row.get("gold_technique_ids", [])) for row in public_rows}
    split_by_cve = {row["cve_id"]: row["split"] for row in public_rows}
    for cve_id, ranking in sorted(rankings_by_cve.items()):
        for rank, (technique_id, score) in enumerate(ranking[:limit], start=1):
            rows.append(
                {
                    "method": method,
                    "universe": universe,
                    "split": split_by_cve.get(cve_id, ""),
                    "cve_id": cve_id,
                    "rank": rank,
                    "technique_id": technique_id,
                    "technique_name": technique_name_by_id.get(technique_id, ""),
                    "score": round(float(score), 8),
                    "is_gold": technique_id in gold_by_cve.get(cve_id, set()),
                }
            )
    return rows


def run(args: argparse.Namespace) -> None:
    load_env_file()
    settings = Settings.from_env()
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    public_rows = load_public_dataset(Path(args.dataset_dir))
    technique_ids_by_name = load_technique_name_map(settings)
    public_rows, mapping_summary = attach_mapped_labels(public_rows, technique_ids_by_name)
    attack_records = load_attack_records(settings)
    technique_name_by_id = {record["id"]: record["name"] for record in attack_records}
    public_label_technique_ids = sorted(
        {technique_id for row in public_rows for technique_id in row.get("gold_technique_ids", [])}
    )

    cve_tokens = {row["cve_id"]: tokenize(public_row_text(row)) for row in public_rows}
    train_cve_tokens = {
        f"train::{row['cve_id']}::{index}": cve_tokens[row["cve_id"]]
        for index, row in enumerate(public_rows)
        if row["split"] == "train"
    }
    all_candidate_tokens = {record["id"]: tokenize(entity_text(record)) for record in attack_records}
    semantic_scores_by_cve = None
    if not args.skip_semantic:
        semantic_scores_by_cve = build_semantic_scores(
            public_rows=public_rows,
            attack_records=attack_records,
            model_name=args.model_name,
            device=args.device,
            batch_size=args.batch_size,
            show_progress=args.show_progress,
        )

    summaries: list[dict[str, Any]] = []
    per_cve_rows: list[dict[str, Any]] = []
    top_rows: list[dict[str, Any]] = []
    universes = {
        "all_attack_techniques": {record["id"] for record in attack_records},
        "public_label_closed_set": set(public_label_technique_ids),
    }

    for universe_name, candidate_ids in universes.items():
        candidate_records = [record for record in attack_records if record["id"] in candidate_ids]
        candidate_tokens = {record["id"]: all_candidate_tokens[record["id"]] for record in candidate_records}
        fit_documents = {**candidate_tokens, **train_cve_tokens}
        tfidf_scorer = TfidfScorer(fit_documents, candidate_tokens)
        bm25_model = Bm25Model(candidate_tokens, set(candidate_tokens))
        rankings = build_rankings(
            public_rows,
            candidate_records,
            candidate_tokens,
            tfidf_scorer,
            bm25_model,
            semantic_scores_by_cve=semantic_scores_by_cve,
        )
        for method, method_rankings in rankings.items():
            top_rows.extend(
                top_prediction_rows(
                    method,
                    universe_name,
                    public_rows,
                    method_rankings,
                    technique_name_by_id,
                    limit=args.top_k,
                )
            )
            for split in ["train", "test", "all"]:
                summary, rows = evaluate_rankings(
                    method,
                    universe_name,
                    split,
                    public_rows,
                    method_rankings,
                    bootstrap_samples=args.bootstrap_samples,
                    seed=args.bootstrap_seed,
                )
                summaries.append(summary)
                per_cve_rows.extend(rows)

    split_counts = Counter(row["split"] for row in public_rows)
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "task": "public_cve2attck_direct_text_baseline",
        "dataset": {
            "source": "readerbench/CVE2ATT-CK",
            "local_path": str(args.dataset_dir),
            "files": ["X_train.csv", "y_train.csv", "X_test.csv", "y_test.csv"],
            "license_note": "No license file was visible in the GitHub repository page at audit time; do not commit redistributed copies without review.",
        },
        "scope": {
            "rows_total": len(public_rows),
            "split_counts": dict(sorted(split_counts.items())),
            "local_attack_techniques": len(attack_records),
            "public_label_candidate_techniques": len(public_label_technique_ids),
            "methods": sorted({row["method"] for row in summaries}),
            "semantic_enabled": semantic_scores_by_cve is not None,
            "model_name": args.model_name if semantic_scores_by_cve is not None else "",
            "device": args.device if semantic_scores_by_cve is not None else "",
            "semantic_fusion_weights": FUSION_SEMANTIC_WEIGHTS if semantic_scores_by_cve is not None else [],
            "bootstrap_samples": args.bootstrap_samples,
            "bootstrap_seed": args.bootstrap_seed,
            "idf_fit_policy": "ATT&CK candidate documents plus public train CVE descriptions; test descriptions are queries only.",
        },
        "label_mapping": mapping_summary,
        "summary": summaries,
        "per_cve": per_cve_rows,
    }

    json_path = output_dir / "public_cve2attck_text_baseline.json"
    summary_csv = output_dir / "public_cve2attck_text_baseline_summary.csv"
    per_cve_csv = output_dir / "public_cve2attck_text_baseline_per_cve.csv"
    top_csv = output_dir / "public_cve2attck_text_baseline_top_predictions.csv"
    write_json(json_path, report)
    write_csv(summary_csv, summaries)
    write_csv(per_cve_csv, per_cve_rows)
    write_csv(top_csv, top_rows)
    print(f"Wrote {json_path}")
    print(f"Wrote {summary_csv}")
    print(f"Wrote {per_cve_csv}")
    print(f"Wrote {top_csv}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Direct text baseline for readerbench/CVE2ATT-CK.")
    parser.add_argument("--dataset-dir", required=True, help="Local checkout of readerbench/CVE2ATT-CK")
    parser.add_argument("--output-dir", default=str(DEFAULT_OUTPUT_DIR))
    parser.add_argument("--top-k", type=int, default=10)
    parser.add_argument("--bootstrap-samples", type=int, default=1000)
    parser.add_argument("--bootstrap-seed", type=int, default=20260524)
    parser.add_argument("--model-name", default=DEFAULT_MODEL_NAME)
    parser.add_argument("--device", default="cpu")
    parser.add_argument("--batch-size", type=int, default=32)
    parser.add_argument("--show-progress", action="store_true")
    parser.add_argument("--skip-semantic", action="store_true")
    return parser.parse_args()


if __name__ == "__main__":
    run(parse_args())