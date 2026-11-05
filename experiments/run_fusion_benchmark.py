"""Evaluate fused dense and lexical CAPEC-to-ATT&CK ranking against GOLD_MAPS_TO.

This optional experiment requires requirements-ml.txt.

Outputs:
  outputs/capec_attack_fusion_benchmark.json
  outputs/capec_attack_fusion_benchmark_summary.csv
  outputs/capec_attack_fusion_benchmark_candidates.csv
"""

from __future__ import annotations

import argparse
import re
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
except ImportError as exc:  # pragma: no cover - runtime guard for optional dependency.
    raise SystemExit(
        "Fusion benchmark requires optional ML dependencies. "
        "Install with: pip install -r requirements-ml.txt"
    ) from exc

from cvekg.config import Settings
from run_capec_attack_benchmark import (
    Bm25Model,
    TextModel,
    entity_text,
    evaluate_method,
    load_graph_records,
    normalize_scores,
    score_keyword_overlap,
    tokenize,
    top_candidate_rows,
    write_candidate_edges,
    write_csv,
    write_json,
)
from run_embedding_benchmark import record_text


def slug(value: str) -> str:
    return re.sub(r"[^a-zA-Z0-9]+", "_", value).strip("_").lower()


def method_name(text_profile: str, lexical_source: str, embedding_weight: float) -> str:
    weight_percent = int(round(embedding_weight * 100))
    return f"fusion_{slug(text_profile)}_{slug(lexical_source)}_embedding_{weight_percent}"


def lexical_scores(
    lexical_source: str,
    capec_id: str,
    technique_records: list[dict[str, Any]],
    token_counts: dict[str, Counter[str]],
    text_model: TextModel,
    bm25_model: Bm25Model,
) -> dict[str, float]:
    if lexical_source == "keyword_overlap":
        return {
            technique_record["id"]: score_keyword_overlap(
                token_counts[capec_id],
                token_counts[technique_record["id"]],
            )
            for technique_record in technique_records
        }
    if lexical_source == "tfidf":
        return {
            technique_record["id"]: text_model.cosine(capec_id, technique_record["id"])
            for technique_record in technique_records
        }
    if lexical_source == "bm25":
        return {
            technique_record["id"]: bm25_model.score(token_counts[capec_id], technique_record["id"])
            for technique_record in technique_records
        }
    if lexical_source == "hybrid_lexical":
        keyword = lexical_scores("keyword_overlap", capec_id, technique_records, token_counts, text_model, bm25_model)
        tfidf = lexical_scores("tfidf", capec_id, technique_records, token_counts, text_model, bm25_model)
        bm25 = lexical_scores("bm25", capec_id, technique_records, token_counts, text_model, bm25_model)
        normalized_keyword = normalize_scores(keyword)
        normalized_tfidf = normalize_scores(tfidf)
        normalized_bm25 = normalize_scores(bm25)
        return {
            technique_record["id"]: (
                0.50 * normalized_tfidf[technique_record["id"]]
                + 0.35 * normalized_bm25[technique_record["id"]]
                + 0.15 * normalized_keyword[technique_record["id"]]
            )
            for technique_record in technique_records
        }
    raise ValueError(f"Unknown lexical source: {lexical_source}")


def build_rankings(
    method: str,
    lexical_source: str,
    embedding_weight: float,
    capec_records: list[dict[str, Any]],
    technique_records: list[dict[str, Any]],
    embedding_scores: np.ndarray,
    token_counts: dict[str, Counter[str]],
    text_model: TextModel,
    bm25_model: Bm25Model,
) -> dict[str, list[dict[str, Any]]]:
    rankings: dict[str, list[dict[str, Any]]] = {}
    lexical_weight = 1.0 - embedding_weight

    for capec_index, capec_record in enumerate(capec_records):
        capec_id = capec_record["id"]
        dense_scores = {
            technique_record["id"]: float(embedding_scores[capec_index, technique_index])
            for technique_index, technique_record in enumerate(technique_records)
        }
        lexical = lexical_scores(lexical_source, capec_id, technique_records, token_counts, text_model, bm25_model)
        normalized_dense = normalize_scores(dense_scores)
        normalized_lexical = normalize_scores(lexical)

        scored_rows: list[dict[str, Any]] = []
        for technique_record in technique_records:
            technique_id = technique_record["id"]
            score = (
                embedding_weight * normalized_dense[technique_id]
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


def run(args: argparse.Namespace) -> None:
    settings = Settings.from_env()
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    generated_at = datetime.now(timezone.utc).isoformat()

    capec_records, technique_records, gold_by_capec = load_graph_records(settings)
    capec_records_by_id = {record["id"]: record for record in capec_records}
    candidate_technique_ids = {record["id"] for record in technique_records}

    all_records = capec_records + technique_records
    token_counts = {record["id"]: tokenize(entity_text(record)) for record in all_records}
    text_model = TextModel(token_counts)
    bm25_model = Bm25Model(token_counts, candidate_technique_ids)

    capec_texts = [record_text(record, args.text_profile) for record in capec_records]
    technique_texts = [record_text(record, args.text_profile) for record in technique_records]
    model = SentenceTransformer(args.model_name, device=args.device)
    capec_embeddings = model.encode(
        capec_texts,
        batch_size=args.batch_size,
        convert_to_numpy=True,
        normalize_embeddings=True,
        show_progress_bar=args.show_progress,
    )
    technique_embeddings = model.encode(
        technique_texts,
        batch_size=args.batch_size,
        convert_to_numpy=True,
        normalize_embeddings=True,
        show_progress_bar=args.show_progress,
    )
    embedding_scores = capec_embeddings @ technique_embeddings.T

    summaries: list[dict[str, Any]] = []
    per_capec_results: list[dict[str, Any]] = []
    candidate_rows: list[dict[str, Any]] = []
    methods: list[str] = []

    for lexical_source in args.lexical_sources:
        for embedding_weight in args.embedding_weights:
            method = method_name(args.text_profile, lexical_source, embedding_weight)
            methods.append(method)
            rankings = build_rankings(
                method,
                lexical_source,
                embedding_weight,
                capec_records,
                technique_records,
                embedding_scores,
                token_counts,
                text_model,
                bm25_model,
            )
            summary, per_capec_rows = evaluate_method(
                method,
                rankings,
                gold_by_capec,
                candidate_technique_ids,
                args.ks,
            )
            summary["text_profile"] = args.text_profile
            summary["lexical_source"] = lexical_source
            summary["embedding_weight"] = embedding_weight
            summaries.append(summary)
            per_capec_results.extend(per_capec_rows)
            candidate_rows.extend(
                top_candidate_rows(
                    method,
                    capec_records_by_id,
                    rankings,
                    gold_by_capec,
                    args.candidate_top_k,
                    generated_at,
                )
            )

    report = {
        "generated_at": generated_at,
        "scope": {
            "capec_count": len(capec_records),
            "candidate_attack_technique_count": len(technique_records),
            "gold_capec_count": len(gold_by_capec),
            "gold_edge_count": sum(len(targets) for targets in gold_by_capec.values()),
            "candidate_universe": "ATT&CK techniques with source=MITRE_ATTACK",
            "model_name": args.model_name,
            "text_profile": args.text_profile,
            "lexical_sources": args.lexical_sources,
            "embedding_weights": args.embedding_weights,
            "device": args.device,
            "ks": args.ks,
            "candidate_top_k": args.candidate_top_k,
        },
        "summary": summaries,
        "per_capec": per_capec_results,
    }

    json_path = output_dir / f"{args.prefix}.json"
    summary_path = output_dir / f"{args.prefix}_summary.csv"
    candidates_path = output_dir / f"{args.prefix}_candidates.csv"
    write_json(json_path, report)
    write_csv(summary_path, summaries)
    write_csv(candidates_path, candidate_rows)

    print(f"Wrote {json_path}")
    print(f"Wrote {summary_path}")
    print(f"Wrote {candidates_path}")

    if args.write_candidates:
        written = write_candidate_edges(settings, candidate_rows, methods)
        print(f"Wrote CANDIDATE_MAPS_TO relationships: {written}")


def parse_ks(value: str) -> list[int]:
    return sorted({int(item.strip()) for item in value.split(",") if item.strip()})


def parse_weights(value: str) -> list[float]:
    weights: list[float] = []
    for item in value.split(","):
        item = item.strip()
        if not item:
            continue
        weight = float(item)
        if weight < 0.0 or weight > 1.0:
            raise argparse.ArgumentTypeError("weights must be between 0 and 1")
        weights.append(weight)
    return sorted(set(weights))


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Evaluate fused dense and lexical CAPEC-to-ATT&CK ranking.")
    parser.add_argument("--output-dir", default="outputs")
    parser.add_argument("--prefix", default="capec_attack_fusion_benchmark")
    parser.add_argument("--model-name", default="sentence-transformers/all-MiniLM-L6-v2")
    parser.add_argument(
        "--text-profile",
        choices=["name", "description", "name_description", "full"],
        default="name_description",
    )
    parser.add_argument(
        "--lexical-sources",
        nargs="+",
        choices=["keyword_overlap", "tfidf", "bm25", "hybrid_lexical"],
        default=["tfidf", "hybrid_lexical"],
    )
    parser.add_argument("--embedding-weights", type=parse_weights, default=parse_weights("0.50,0.70,0.85"))
    parser.add_argument("--device", default="cpu")
    parser.add_argument("--batch-size", type=int, default=32)
    parser.add_argument("--ks", type=parse_ks, default=parse_ks("1,3,5,10"))
    parser.add_argument("--candidate-top-k", type=int, default=10)
    parser.add_argument("--show-progress", action="store_true")
    parser.add_argument("--write-candidates", action="store_true")
    return parser.parse_args()


if __name__ == "__main__":
    run(parse_args())
