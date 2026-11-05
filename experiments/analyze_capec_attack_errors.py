"""Analyze CAPEC-to-ATT&CK benchmark errors and method differences.

Inputs:
  outputs/capec_attack_benchmark.json
  outputs/capec_attack_benchmark_candidates.csv

Outputs:
  outputs/capec_attack_error_analysis.json
  outputs/capec_attack_error_hard_cases.csv
  outputs/capec_attack_error_false_positives.csv
  outputs/capec_attack_error_top_hits.csv
  outputs/capec_attack_error_tfidf_bm25_comparison.csv
    outputs/capec_attack_error_analysis_hierarchy_relaxed.csv
"""

from __future__ import annotations

import argparse
import csv
import json
import statistics
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def load_csv(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as file_obj:
        return list(csv.DictReader(file_obj))


def parse_bool(value: Any) -> bool:
    return str(value).strip().lower() in {"1", "true", "yes", "y"}


def parse_float(value: Any, default: float = 0.0) -> float:
    try:
        if value is None or value == "":
            return default
        return float(value)
    except (TypeError, ValueError):
        return default


def parse_int(value: Any) -> int | None:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def group_per_capec(report: dict[str, Any]) -> dict[str, dict[str, dict[str, Any]]]:
    grouped: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
    for row in report.get("per_capec", []):
        grouped[row["capec_id"]][row["method"]] = row
    return dict(grouped)


def group_candidates(rows: list[dict[str, str]]) -> dict[str, dict[str, list[dict[str, str]]]]:
    grouped: dict[str, dict[str, list[dict[str, str]]]] = defaultdict(lambda: defaultdict(list))
    for row in rows:
        grouped[row["method"]][row["capec_id"]].append(row)
    for method_rows in grouped.values():
        for candidates in method_rows.values():
            candidates.sort(key=lambda row: parse_int(row.get("rank")) or 999999)
    return {method: dict(capecs) for method, capecs in grouped.items()}


def first_candidate(candidates_by_method: dict[str, dict[str, list[dict[str, str]]]], method: str, capec_id: str) -> dict[str, str]:
    rows = candidates_by_method.get(method, {}).get(capec_id, [])
    return rows[0] if rows else {}


def gold_targets_for(row: dict[str, Any]) -> list[str]:
    return [str(item) for item in row.get("gold_targets", [])]


def gold_targets_in_corpus_for(row: dict[str, Any]) -> list[str]:
    return [str(item) for item in row.get("gold_targets_in_candidate_corpus", [])]


def summarize_methods(grouped: dict[str, dict[str, dict[str, Any]]]) -> list[dict[str, Any]]:
    methods = sorted({method for method_rows in grouped.values() for method in method_rows})
    summaries: list[dict[str, Any]] = []
    for method in methods:
        rows = [method_rows[method] for method_rows in grouped.values() if method in method_rows]
        ranks = [parse_int(row.get("first_relevant_rank")) for row in rows]
        finite_ranks = [rank for rank in ranks if rank is not None]
        top1_hits = sum(1 for row in rows if parse_float(row.get("hits_at_1")) > 0)
        top10_hits = sum(1 for row in rows if parse_float(row.get("hits_at_10")) > 0)
        summaries.append(
            {
                "method": method,
                "evaluated_capecs": len(rows),
                "top1_hit_capecs": top1_hits,
                "top10_hit_capecs": top10_hits,
                "top10_miss_capecs": len(rows) - top10_hits,
                "mean_first_relevant_rank": round(sum(finite_ranks) / len(finite_ranks), 3) if finite_ranks else None,
                "median_first_relevant_rank": statistics.median(finite_ranks) if finite_ranks else None,
                "worst_first_relevant_rank": max(finite_ranks) if finite_ranks else None,
            }
        )
    return summaries


def missing_gold_rows(grouped: dict[str, dict[str, dict[str, Any]]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for capec_id, method_rows in sorted(grouped.items()):
        base_row = next(iter(method_rows.values()))
        missing_targets = sorted(set(gold_targets_for(base_row)) - set(gold_targets_in_corpus_for(base_row)))
        for target in missing_targets:
            rows.append(
                {
                    "capec_id": capec_id,
                    "missing_gold_target": target,
                    "all_gold_targets": gold_targets_for(base_row),
                    "gold_targets_in_candidate_corpus": gold_targets_in_corpus_for(base_row),
                }
            )
    return rows


def hard_case_rows(
    grouped: dict[str, dict[str, dict[str, Any]]],
    candidates_by_method: dict[str, dict[str, list[dict[str, str]]]],
    methods: list[str],
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for capec_id, method_rows in sorted(grouped.items()):
        evaluated_methods = [method for method in methods if method in method_rows]
        if not evaluated_methods:
            continue
        has_top10_hit = any(parse_float(method_rows[method].get("hits_at_10")) > 0 for method in evaluated_methods)
        if has_top10_hit:
            continue
        ranks = {
            method: parse_int(method_rows[method].get("first_relevant_rank"))
            for method in evaluated_methods
        }
        finite_ranks = {method: rank for method, rank in ranks.items() if rank is not None}
        best_method = min(finite_ranks, key=finite_ranks.get) if finite_ranks else ""
        best_rank = finite_ranks.get(best_method)
        row: dict[str, Any] = {
            "capec_id": capec_id,
            "gold_targets": gold_targets_for(method_rows[evaluated_methods[0]]),
            "gold_targets_in_candidate_corpus": gold_targets_in_corpus_for(method_rows[evaluated_methods[0]]),
            "best_method": best_method,
            "best_rank": best_rank,
        }
        for method in evaluated_methods:
            candidate = first_candidate(candidates_by_method, method, capec_id)
            row[f"{method}_first_relevant_rank"] = ranks[method]
            row[f"{method}_top_candidate"] = candidate.get("technique_id", "")
            row[f"{method}_top_candidate_name"] = candidate.get("technique_name", "")
            row[f"{method}_top_score"] = candidate.get("score", "")
            row[f"{method}_top_evidence"] = candidate.get("evidence", "")
        rows.append(row)
    rows.sort(key=lambda row: (row.get("best_rank") is not None, row.get("best_rank") or 999999, row["capec_id"]))
    return rows


def false_positive_rows(
    grouped: dict[str, dict[str, dict[str, Any]]],
    candidates_by_method: dict[str, dict[str, list[dict[str, str]]]],
    methods: list[str],
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for capec_id, method_rows in sorted(grouped.items()):
        for method in methods:
            if method not in method_rows:
                continue
            candidate = first_candidate(candidates_by_method, method, capec_id)
            if not candidate or parse_bool(candidate.get("benchmark_hit")):
                continue
            rows.append(
                {
                    "method": method,
                    "capec_id": capec_id,
                    "capec_name": candidate.get("capec_name", ""),
                    "top_candidate": candidate.get("technique_id", ""),
                    "top_candidate_name": candidate.get("technique_name", ""),
                    "top_score": candidate.get("score", ""),
                    "top_evidence": candidate.get("evidence", ""),
                    "gold_targets": gold_targets_for(method_rows[method]),
                    "first_relevant_rank": method_rows[method].get("first_relevant_rank"),
                }
            )
    rows.sort(key=lambda row: (row["method"], -parse_float(row["top_score"]), row["capec_id"]))
    return rows


def top_hit_rows(rows: list[dict[str, str]]) -> list[dict[str, Any]]:
    hits = [row for row in rows if parse_bool(row.get("benchmark_hit"))]
    hits.sort(key=lambda row: (row["method"], parse_int(row.get("rank")) or 999999, -parse_float(row.get("score"))))
    return hits


def attack_family_id(technique_id: str) -> str:
    return str(technique_id or "").split(".", 1)[0]


def has_family_match(candidate_id: str, gold_targets: list[str]) -> bool:
    candidate_family = attack_family_id(candidate_id)
    return any(candidate_id == target or candidate_family == attack_family_id(target) for target in gold_targets)


def hierarchy_relaxed_rows(
    grouped: dict[str, dict[str, dict[str, Any]]],
    candidates_by_method: dict[str, dict[str, list[dict[str, str]]]],
    methods: list[str],
    top_k: int,
) -> tuple[list[dict[str, Any]], dict[str, dict[str, int]]]:
    rows: list[dict[str, Any]] = []
    summary: dict[str, dict[str, int]] = {
        method: {
            "evaluated_capecs": 0,
            "exact_top1_hits": 0,
            "family_top1_hits": 0,
            "exact_top_k_hits": 0,
            "family_top_k_hits": 0,
            "family_only_top_k_hits": 0,
        }
        for method in methods
    }
    for capec_id, method_rows in sorted(grouped.items()):
        for method in methods:
            if method not in method_rows:
                continue
            gold_targets = gold_targets_for(method_rows[method])
            candidates = candidates_by_method.get(method, {}).get(capec_id, [])[:top_k]
            if not candidates:
                continue
            top_candidate = candidates[0]
            exact_top1 = parse_bool(top_candidate.get("benchmark_hit"))
            family_top1 = has_family_match(top_candidate.get("technique_id", ""), gold_targets)
            exact_hits = [candidate for candidate in candidates if parse_bool(candidate.get("benchmark_hit"))]
            family_hits = [
                candidate
                for candidate in candidates
                if has_family_match(candidate.get("technique_id", ""), gold_targets)
            ]
            exact_top_k = bool(exact_hits)
            family_top_k = bool(family_hits)
            summary[method]["evaluated_capecs"] += 1
            summary[method]["exact_top1_hits"] += int(exact_top1)
            summary[method]["family_top1_hits"] += int(family_top1)
            summary[method]["exact_top_k_hits"] += int(exact_top_k)
            summary[method]["family_top_k_hits"] += int(family_top_k)
            summary[method]["family_only_top_k_hits"] += int(family_top_k and not exact_top_k)
            rows.append(
                {
                    "method": method,
                    "capec_id": capec_id,
                    "gold_targets": gold_targets,
                    "top_k": top_k,
                    "exact_top1_hit": exact_top1,
                    "family_top1_hit": family_top1,
                    "exact_top_k_hit": exact_top_k,
                    "family_top_k_hit": family_top_k,
                    "family_only_top_k_hit": family_top_k and not exact_top_k,
                    "first_exact_hit_rank": parse_int(exact_hits[0].get("rank")) if exact_hits else None,
                    "first_family_hit_rank": parse_int(family_hits[0].get("rank")) if family_hits else None,
                    "first_family_hit_candidate": family_hits[0].get("technique_id", "") if family_hits else "",
                    "first_family_hit_name": family_hits[0].get("technique_name", "") if family_hits else "",
                    "first_family_hit_evidence": family_hits[0].get("evidence", "") if family_hits else "",
                }
            )
    return rows, summary


def comparison_rows(
    grouped: dict[str, dict[str, dict[str, Any]]],
    candidates_by_method: dict[str, dict[str, list[dict[str, str]]]],
    left_method: str,
    right_method: str,
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for capec_id, method_rows in sorted(grouped.items()):
        if left_method not in method_rows or right_method not in method_rows:
            continue
        left_row = method_rows[left_method]
        right_row = method_rows[right_method]
        left_rank = parse_int(left_row.get("first_relevant_rank"))
        right_rank = parse_int(right_row.get("first_relevant_rank"))
        left_hit10 = parse_float(left_row.get("hits_at_10")) > 0
        right_hit10 = parse_float(right_row.get("hits_at_10")) > 0
        if left_hit10 and right_hit10:
            bucket = "both_hit_top10"
        elif left_hit10:
            bucket = f"{left_method}_only_top10"
        elif right_hit10:
            bucket = f"{right_method}_only_top10"
        else:
            bucket = "neither_top10"
        left_candidate = first_candidate(candidates_by_method, left_method, capec_id)
        right_candidate = first_candidate(candidates_by_method, right_method, capec_id)
        rows.append(
            {
                "capec_id": capec_id,
                "bucket": bucket,
                "gold_targets": gold_targets_for(left_row),
                f"{left_method}_first_relevant_rank": left_rank,
                f"{right_method}_first_relevant_rank": right_rank,
                "rank_delta_left_minus_right": rank_delta(left_rank, right_rank),
                f"{left_method}_top_candidate": left_candidate.get("technique_id", ""),
                f"{left_method}_top_candidate_name": left_candidate.get("technique_name", ""),
                f"{left_method}_top_evidence": left_candidate.get("evidence", ""),
                f"{right_method}_top_candidate": right_candidate.get("technique_id", ""),
                f"{right_method}_top_candidate_name": right_candidate.get("technique_name", ""),
                f"{right_method}_top_evidence": right_candidate.get("evidence", ""),
            }
        )
    rows.sort(key=lambda row: (row["bucket"], row["capec_id"]))
    return rows


def rank_delta(left_rank: int | None, right_rank: int | None) -> int | None:
    if left_rank is None or right_rank is None:
        return None
    return left_rank - right_rank


def write_json(path: Path, value: dict[str, Any]) -> None:
    path.write_text(json.dumps(json_safe(value), indent=2, sort_keys=True) + "\n", encoding="utf-8")


def write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    fieldnames: list[str] = []
    for row in rows:
        for key in row:
            if key not in fieldnames:
                fieldnames.append(key)
    with path.open("w", newline="", encoding="utf-8") as file_obj:
        writer = csv.DictWriter(file_obj, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow({key: encode_csv_value(row.get(key)) for key in fieldnames})


def json_safe(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): json_safe(item) for key, item in value.items()}
    if isinstance(value, list):
        return [json_safe(item) for item in value]
    if isinstance(value, set):
        return sorted(json_safe(item) for item in value)
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def encode_csv_value(value: Any) -> str:
    if isinstance(value, (list, dict, set)):
        return json.dumps(json_safe(value), sort_keys=True)
    return "" if value is None else str(value)


def run(args: argparse.Namespace) -> None:
    benchmark_path = Path(args.benchmark_json)
    candidates_path = Path(args.candidates_csv)
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    report = load_json(benchmark_path)
    candidate_rows = load_csv(candidates_path)
    grouped = group_per_capec(report)
    candidates_by_method = group_candidates(candidate_rows)
    available_methods = sorted({method for method_rows in grouped.values() for method in method_rows})
    analysis_methods = [method for method in args.methods if method in available_methods]

    method_summaries = summarize_methods(grouped)
    missing_rows = missing_gold_rows(grouped)
    hard_rows = hard_case_rows(grouped, candidates_by_method, analysis_methods)
    false_rows = false_positive_rows(grouped, candidates_by_method, analysis_methods)
    hit_rows = top_hit_rows(candidate_rows)
    tfidf_bm25_rows = comparison_rows(grouped, candidates_by_method, "tfidf", "bm25")
    relaxed_rows, relaxed_summary = hierarchy_relaxed_rows(
        grouped,
        candidates_by_method,
        analysis_methods,
        args.hierarchy_top_k,
    )

    comparison_counts = dict(sorted((bucket, sum(1 for row in tfidf_bm25_rows if row["bucket"] == bucket)) for bucket in {row["bucket"] for row in tfidf_bm25_rows}))
    analysis = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "inputs": {
            "benchmark_json": str(benchmark_path),
            "candidates_csv": str(candidates_path),
        },
        "benchmark_generated_at": report.get("generated_at"),
        "scope": report.get("scope", {}),
        "available_methods": available_methods,
        "analysis_methods": analysis_methods,
        "method_error_summary": method_summaries,
        "missing_gold_edges_outside_candidate_corpus": len(missing_rows),
        "hard_case_count": len(hard_rows),
        "top1_false_positive_count": len(false_rows),
        "top10_true_positive_candidate_count": len(hit_rows),
        "tfidf_bm25_top10_comparison": comparison_counts,
        "hierarchy_relaxed_top_k": args.hierarchy_top_k,
        "hierarchy_relaxed_summary": relaxed_summary,
    }

    json_path = output_dir / f"{args.prefix}.json"
    hard_path = output_dir / f"{args.prefix}_hard_cases.csv"
    false_path = output_dir / f"{args.prefix}_false_positives.csv"
    hits_path = output_dir / f"{args.prefix}_top_hits.csv"
    comparison_path = output_dir / f"{args.prefix}_tfidf_bm25_comparison.csv"
    missing_path = output_dir / f"{args.prefix}_missing_gold_targets.csv"
    relaxed_path = output_dir / f"{args.prefix}_hierarchy_relaxed.csv"

    write_json(json_path, analysis)
    write_csv(hard_path, hard_rows)
    write_csv(false_path, false_rows)
    write_csv(hits_path, hit_rows)
    write_csv(comparison_path, tfidf_bm25_rows)
    write_csv(missing_path, missing_rows)
    write_csv(relaxed_path, relaxed_rows)

    print(f"Wrote {json_path}")
    print(f"Wrote {hard_path}")
    print(f"Wrote {false_path}")
    print(f"Wrote {hits_path}")
    print(f"Wrote {comparison_path}")
    print(f"Wrote {missing_path}")
    print(f"Wrote {relaxed_path}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Analyze CAPEC-to-ATT&CK benchmark errors.")
    parser.add_argument("--benchmark-json", default="outputs/capec_attack_benchmark.json")
    parser.add_argument("--candidates-csv", default="outputs/capec_attack_benchmark_candidates.csv")
    parser.add_argument("--output-dir", default="outputs")
    parser.add_argument("--prefix", default="capec_attack_error_analysis")
    parser.add_argument("--methods", nargs="+", default=["keyword_overlap", "tfidf", "bm25", "hybrid_lexical"])
    parser.add_argument("--hierarchy-top-k", type=int, default=10)
    return parser.parse_args()


if __name__ == "__main__":
    run(parse_args())
