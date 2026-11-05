"""Evaluate ATT&CK-family reranking on top of dense-lexical CAPEC-to-ATT&CK rankings.

This optional experiment requires requirements-ml.txt.

Outputs:
  outputs/capec_attack_hierarchy_rerank_benchmark.json
  outputs/capec_attack_hierarchy_rerank_benchmark_summary.csv
  outputs/capec_attack_hierarchy_rerank_benchmark_candidates.csv
"""

from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

try:
    from sentence_transformers import SentenceTransformer
except ImportError as exc:  # pragma: no cover - runtime guard for optional dependency.
    raise SystemExit(
        "Hierarchy rerank benchmark requires optional ML dependencies. "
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
    top_candidate_rows,
    write_candidate_edges,
    write_csv,
    write_json,
)
from run_embedding_benchmark import record_text
from run_fusion_benchmark import build_rankings as build_fusion_rankings
from run_fusion_benchmark import method_name as fusion_method_name


def attack_family_id(technique_id: str) -> str:
    return technique_id.split(".", 1)[0]


def rerank_by_family(
    method: str,
    base_rankings: dict[str, list[dict[str, Any]]],
    family_weight: float,
) -> dict[str, list[dict[str, Any]]]:
    reranked: dict[str, list[dict[str, Any]]] = {}
    base_weight = 1.0 - family_weight

    for capec_id, base_rows in base_rankings.items():
        family_scores: dict[str, float] = {}
        for row in base_rows:
            family_id = attack_family_id(row["technique_id"])
            family_scores[family_id] = max(family_scores.get(family_id, 0.0), float(row["score"]))

        scored_rows: list[dict[str, Any]] = []
        for row in base_rows:
            family_id = attack_family_id(row["technique_id"])
            score = base_weight * float(row["score"]) + family_weight * family_scores[family_id]
            scored_rows.append(
                {
                    "technique_id": row["technique_id"],
                    "technique_name": row["technique_name"],
                    "score": score,
                    "evidence": f"hierarchy_family_rerank:{method}",
                }
            )
        scored_rows.sort(key=lambda row: (-row["score"], row["technique_id"]))
        for rank, row in enumerate(scored_rows, start=1):
            row["rank"] = rank
        reranked[capec_id] = scored_rows

    return reranked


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

    base_method = fusion_method_name(args.text_profile, args.lexical_source, args.embedding_weight)
    base_rankings = build_fusion_rankings(
        base_method,
        args.lexical_source,
        args.embedding_weight,
        capec_records,
        technique_records,
        embedding_scores,
        token_counts,
        text_model,
        bm25_model,
    )

    summaries: list[dict[str, Any]] = []
    per_capec_results: list[dict[str, Any]] = []
    candidate_rows: list[dict[str, Any]] = []
    methods: list[str] = []

    for family_weight in args.family_weights:
        weight_percent = int(round(family_weight * 100))
        method = f"hierarchy_{base_method}_family_{weight_percent}"
        methods.append(method)
        rankings = rerank_by_family(method, base_rankings, family_weight)
        summary, per_capec_rows = evaluate_method(
            method,
            rankings,
            gold_by_capec,
            candidate_technique_ids,
            args.ks,
        )
        summary["base_method"] = base_method
        summary["family_weight"] = family_weight
        summary["text_profile"] = args.text_profile
        summary["lexical_source"] = args.lexical_source
        summary["embedding_weight"] = args.embedding_weight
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
            "lexical_source": args.lexical_source,
            "embedding_weight": args.embedding_weight,
            "base_method": base_method,
            "family_weights": args.family_weights,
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
    parser = argparse.ArgumentParser(description="Evaluate hierarchy-aware reranking over fusion rankings.")
    parser.add_argument("--output-dir", default="outputs")
    parser.add_argument("--prefix", default="capec_attack_hierarchy_rerank_benchmark")
    parser.add_argument("--model-name", default="sentence-transformers/all-MiniLM-L6-v2")
    parser.add_argument(
        "--text-profile",
        choices=["name", "description", "name_description", "full"],
        default="name_description",
    )
    parser.add_argument(
        "--lexical-source",
        choices=["keyword_overlap", "tfidf", "bm25", "hybrid_lexical"],
        default="hybrid_lexical",
    )
    parser.add_argument("--embedding-weight", type=float, default=0.85)
    parser.add_argument("--family-weights", type=parse_weights, default=parse_weights("0.05,0.10,0.20,0.30"))
    parser.add_argument("--device", default="cpu")
    parser.add_argument("--batch-size", type=int, default=32)
    parser.add_argument("--ks", type=parse_ks, default=parse_ks("1,3,5,10"))
    parser.add_argument("--candidate-top-k", type=int, default=10)
    parser.add_argument("--show-progress", action="store_true")
    parser.add_argument("--write-candidates", action="store_true")
    return parser.parse_args()


if __name__ == "__main__":
    run(parse_args())
