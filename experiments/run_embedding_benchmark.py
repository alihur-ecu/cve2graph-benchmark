"""Evaluate dense embedding CAPEC-to-ATT&CK similarity against GOLD_MAPS_TO.

This optional experiment requires requirements-ml.txt.

Outputs:
  outputs/capec_attack_embedding_benchmark.json
  outputs/capec_attack_embedding_benchmark_summary.csv
  outputs/capec_attack_embedding_benchmark_candidates.csv
"""

from __future__ import annotations

import argparse
import re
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
except ImportError as exc:  # pragma: no cover - runtime guard for optional dependency.
    raise SystemExit(
        "Dense embedding benchmark requires optional ML dependencies. "
        "Install with: pip install -r requirements-ml.txt"
    ) from exc

from cvekg.config import Settings
from run_capec_attack_benchmark import (
    evaluate_method,
    load_graph_records,
    top_candidate_rows,
    write_candidate_edges,
    write_csv,
    write_json,
)


def method_name_for_model(model_name: str) -> str:
    normalized = re.sub(r"[^a-zA-Z0-9]+", "_", model_name).strip("_").lower()
    return f"embedding_{normalized}"


def record_text(record: dict[str, Any], profile: str) -> str:
    name = record.get("name", "")
    description = record.get("description", "")
    kill_chain_phase = record.get("kill_chain_phase", "")
    platforms = record.get("platforms") or []
    platform_text = " ".join(str(platform) for platform in platforms) if isinstance(platforms, list) else str(platforms)

    if profile == "name":
        return name
    if profile == "description":
        return description
    if profile == "name_description":
        return " ".join(item for item in [name, description] if item)
    if profile == "full":
        return " ".join(item for item in [name, description, kill_chain_phase, platform_text] if item)
    raise ValueError(f"Unknown text profile: {profile}")


def build_rankings(
    method: str,
    capec_records: list[dict[str, Any]],
    technique_records: list[dict[str, Any]],
    capec_embeddings: np.ndarray,
    technique_embeddings: np.ndarray,
) -> dict[str, list[dict[str, Any]]]:
    scores = capec_embeddings @ technique_embeddings.T
    rankings: dict[str, list[dict[str, Any]]] = {}
    for capec_index, capec_record in enumerate(capec_records):
        scored_rows: list[dict[str, Any]] = []
        for technique_index, technique_record in enumerate(technique_records):
            scored_rows.append(
                {
                    "technique_id": technique_record["id"],
                    "technique_name": technique_record["name"],
                    "score": float(scores[capec_index, technique_index]),
                    "evidence": f"dense_embedding:{method}",
                }
            )
        scored_rows.sort(key=lambda row: (-row["score"], row["technique_id"]))
        for rank, row in enumerate(scored_rows, start=1):
            row["rank"] = rank
        rankings[capec_record["id"]] = scored_rows
    return rankings


def run(args: argparse.Namespace) -> None:
    settings = Settings.from_env()
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    generated_at = datetime.now(timezone.utc).isoformat()

    capec_records, technique_records, gold_by_capec = load_graph_records(settings)
    capec_records_by_id = {record["id"]: record for record in capec_records}
    candidate_technique_ids = {record["id"] for record in technique_records}
    method = args.method or method_name_for_model(args.model_name)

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

    rankings = build_rankings(method, capec_records, technique_records, capec_embeddings, technique_embeddings)
    summary, per_capec_results = evaluate_method(method, rankings, gold_by_capec, candidate_technique_ids, args.ks)
    candidate_rows = top_candidate_rows(
        method,
        capec_records_by_id,
        rankings,
        gold_by_capec,
        args.candidate_top_k,
        generated_at,
    )

    report = {
        "generated_at": generated_at,
        "scope": {
            "capec_count": len(capec_records),
            "candidate_attack_technique_count": len(technique_records),
            "gold_capec_count": len(gold_by_capec),
            "gold_edge_count": sum(len(targets) for targets in gold_by_capec.values()),
            "candidate_universe": "ATT&CK techniques with source=MITRE_ATTACK",
            "method": method,
            "model_name": args.model_name,
            "text_profile": args.text_profile,
            "device": args.device,
            "ks": args.ks,
            "candidate_top_k": args.candidate_top_k,
        },
        "summary": [summary],
        "per_capec": per_capec_results,
    }

    json_path = output_dir / f"{args.prefix}.json"
    summary_path = output_dir / f"{args.prefix}_summary.csv"
    candidates_path = output_dir / f"{args.prefix}_candidates.csv"
    write_json(json_path, report)
    write_csv(summary_path, [summary])
    write_csv(candidates_path, candidate_rows)

    print(f"Wrote {json_path}")
    print(f"Wrote {summary_path}")
    print(f"Wrote {candidates_path}")

    if args.write_candidates:
        written = write_candidate_edges(settings, candidate_rows, [method])
        print(f"Wrote CANDIDATE_MAPS_TO relationships: {written}")


def parse_ks(value: str) -> list[int]:
    return sorted({int(item.strip()) for item in value.split(",") if item.strip()})


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Evaluate dense embedding CAPEC-to-ATT&CK similarity.")
    parser.add_argument("--output-dir", default="outputs")
    parser.add_argument("--prefix", default="capec_attack_embedding_benchmark")
    parser.add_argument("--model-name", default="sentence-transformers/all-MiniLM-L6-v2")
    parser.add_argument("--method", default="")
    parser.add_argument(
        "--text-profile",
        choices=["name", "description", "name_description", "full"],
        default="full",
    )
    parser.add_argument("--device", default="cpu")
    parser.add_argument("--batch-size", type=int, default=32)
    parser.add_argument("--ks", type=parse_ks, default=parse_ks("1,3,5,10"))
    parser.add_argument("--candidate-top-k", type=int, default=10)
    parser.add_argument("--show-progress", action="store_true")
    parser.add_argument("--write-candidates", action="store_true")
    return parser.parse_args()


if __name__ == "__main__":
    run(parse_args())
