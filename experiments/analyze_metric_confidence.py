#!/usr/bin/env python3
"""Compute bootstrap confidence intervals for saved final benchmark outputs.

This is a post-processing script: it does not rerun embeddings or mutate Neo4j.
It reads per-example rows from existing output artifacts and writes paper-ready
confidence intervals for CAPEC-to-ATT&CK and CVE-to-CWE metrics.
"""

from __future__ import annotations

import argparse
import csv
import json
import random
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from run_threat_actor_benchmark import write_csv, write_json

DEFAULT_OUTPUT_DIR = PROJECT_ROOT / "outputs"
KS = [1, 3, 5, 10]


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


def bootstrap_mean_ci(
    values: list[float],
    samples: int,
    seed: int,
    confidence_level: float = 0.95,
) -> dict[str, Any]:
    if samples <= 0 or not values:
        return {}
    randomizer = random.Random(seed)
    n_values = len(values)
    means: list[float] = []
    for _ in range(samples):
        means.append(sum(values[randomizer.randrange(n_values)] for _ in range(n_values)) / n_values)
    means.sort()
    alpha = 1.0 - confidence_level
    return {
        "lower": round(percentile(means, alpha / 2.0), 6),
        "upper": round(percentile(means, 1.0 - alpha / 2.0), 6),
    }


def summarize_values(
    task: str,
    method: str,
    rows: list[dict[str, Any]],
    value_getter: Any,
    samples: int,
    seed: int,
) -> dict[str, Any]:
    mrr_values = [float(value_getter(row, "mrr")) for row in rows]
    summary: dict[str, Any] = {
        "task": task,
        "method": method,
        "n_evaluated": len(rows),
        "mrr": round(sum(mrr_values) / len(mrr_values), 6) if mrr_values else 0.0,
    }
    mrr_ci = bootstrap_mean_ci(mrr_values, samples=samples, seed=seed)
    summary["mrr_ci_lower"] = mrr_ci.get("lower", "")
    summary["mrr_ci_upper"] = mrr_ci.get("upper", "")

    for k in KS:
        values = [float(value_getter(row, f"hits_at_{k}")) for row in rows]
        ci = bootstrap_mean_ci(values, samples=samples, seed=seed + k)
        summary[f"hits_at_{k}"] = round(sum(values) / len(values), 6) if values else 0.0
        summary[f"hits_at_{k}_ci_lower"] = ci.get("lower", "")
        summary[f"hits_at_{k}_ci_upper"] = ci.get("upper", "")
    return summary


def capec_value(row: dict[str, Any], metric: str) -> float:
    if metric == "mrr":
        return float(row.get("reciprocal_rank", 0.0))
    return float(row.get(metric, 0.0))


def cve_value(row: dict[str, Any], metric: str) -> float:
    if metric == "mrr":
        return float(row.get("rr", row.get("reciprocal_rank", 0.0)))
    if metric.startswith("hits_at_") and metric in row:
        return float(row[metric])
    limit = int(metric.rsplit("_", 1)[1])
    rank = row.get("first_gold_rank", row.get("first_relevant_rank"))
    return 1.0 if rank is not None and int(rank) <= limit else 0.0


def load_cve_cwe_test_rows(path: Path) -> tuple[str, list[dict[str, Any]]]:
    data = load_json(path)
    method = data.get("test_summary", {}).get("method")
    if not method:
        scope = data.get("scope", {})
        emb = scope.get("best_embedding_weight")
        method = f"fusion_cve_cwe_embedding_{int(emb * 100)}" if emb is not None else "cve_to_cwe"
        if data.get("phase") == "26":
            method = "phase26_crossencoder_finetuned"
        elif data.get("cross_encoder_model"):
            method = "phase25_crossencoder_zeroshot"
    rows = data.get("test_per_cve") or data.get("per_cve") or []
    return method, rows


def phase28_value(row: dict[str, Any], metric: str) -> float:
    if metric == "mrr":
        return float(row.get("mrr", row.get("rr", 0.0)))
    return float(row[metric])


def load_phase28_csv_rows(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open(newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            rows.append(
                {
                    "cve_id": row["cve_id"],
                    "mrr": float(row["mrr"]),
                    "rr": float(row["mrr"]),
                    "hits_at_1": float(row["hits@1"]),
                    "hits_at_3": float(row["hits@3"]),
                    "hits_at_5": float(row["hits@5"]),
                    "hits_at_10": float(row["hits@10"]),
                }
            )
    return rows


def load_phase27_test_headline_rows(
    output_dir: Path,
) -> tuple[str, str, list[dict[str, Any]], Path] | None:
    """Recompute Phase 27 test per-CVE rows at val-selected K for bootstrap CIs."""
    p27_path = output_dir / "phase27_bridge_width_grid.json"
    if not p27_path.exists():
        return None

    from cvekg.config import Settings, load_env_file
    from experiments.run_cve_attack_chain_benchmark import (
        evaluate_rankings,
        load_cve_cwe_artifact,
        load_graph_sources,
        proxy_gold_for_cve,
        score_capec_ranker_chain,
    )
    from experiments.run_cve_cwe_benchmark import SPLITS_FILE
    from experiments.run_phase27_bridge_width import CAPEC_TOP_K

    p27 = load_json(p27_path)
    selected_k = int(p27.get("selected_k", p27.get("best_k", 3)))
    capec_method = p27.get("capec_method", "hierarchy_fusion_name_description_hybrid_lexical_embedding_70_family_30")
    test_path = Path(p27.get("cve_cwe_test_artifact", output_dir / "cve_cwe_phase26_test_results.json"))

    splits = json.loads(SPLITS_FILE.read_text(encoding="utf-8"))
    test_ids = set(splits["test"])

    gold_test, top_test = load_cve_cwe_artifact(test_path)
    load_env_file()
    settings = Settings.from_env()
    cwe_to_capec, cwe_to_gold_attack, capec_to_candidates = load_graph_sources(settings, capec_method)

    proxy_test: dict[str, set[str]] = {}
    for cve_id, gold_cwes in gold_test.items():
        if cve_id not in test_ids:
            continue
        proxy = proxy_gold_for_cve(gold_cwes, cwe_to_gold_attack)
        if proxy:
            proxy_test[cve_id] = proxy

    ranked_by_cve = {
        cve_id: score_capec_ranker_chain(
            top_test.get(cve_id, []),
            cwe_to_capec,
            capec_to_candidates,
            cwe_limit=selected_k,
            capec_limit=CAPEC_TOP_K,
        )
        for cve_id in proxy_test
    }
    _summary, per_cve = evaluate_rankings(
        "predicted_cwe_capec_ranker_proxy_chain", ranked_by_cve, proxy_test
    )
    return (
        "cve_proxy_chain_phase27_test_headline",
        f"phase27_val_selected_k{selected_k}",
        per_cve,
        p27_path,
    )


def load_proxy_chain_rows(path: Path) -> list[tuple[str, list[dict[str, Any]]]]:
    data = load_json(path)
    by_method: dict[str, list[dict[str, Any]]] = {}
    for row in data.get("per_cve", []):
        by_method.setdefault(row["method"], []).append(row)
    return sorted(by_method.items())


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def run(args: argparse.Namespace) -> None:
    output_dir = Path(args.output_dir)
    rows: list[dict[str, Any]] = []
    source_artifacts: dict[str, str] = {}

    rigorous_path = output_dir / "rigorous_benchmark_test_results.json"
    if rigorous_path.exists():
        data = load_json(rigorous_path)
        rows.append(
            summarize_values(
                task="capec_to_attack_rigorous_test",
                method=data["test_summary"].get("method", data["best_config"]["method"]),
                rows=data["test_per_capec"],
                value_getter=capec_value,
                samples=args.samples,
                seed=args.seed,
            )
        )
        source_artifacts["capec_to_attack_rigorous_test"] = str(rigorous_path)

    final_path = output_dir / "final_evaluations.json"
    if final_path.exists():
        data = load_json(final_path)
        by_method: dict[str, list[dict[str, Any]]] = {}
        for row in data.get("per_capec", []):
            by_method.setdefault(row["method"], []).append(row)
        for method, method_rows in sorted(by_method.items()):
            rows.append(
                summarize_values(
                    task="capec_to_attack_final_static_ablation",
                    method=method,
                    rows=method_rows,
                    value_getter=capec_value,
                    samples=args.samples,
                    seed=args.seed,
                )
            )
        source_artifacts["capec_to_attack_final_static_ablation"] = str(final_path)

    cve_path = output_dir / "cve_cwe_benchmark_test_results.json"
    if cve_path.exists():
        method, cve_rows = load_cve_cwe_test_rows(cve_path)
        rows.append(
            summarize_values(
                task="cve_to_cwe_test",
                method=method,
                rows=cve_rows,
                value_getter=cve_value,
                samples=args.samples,
                seed=args.seed,
            )
        )
        source_artifacts["cve_to_cwe_test"] = str(cve_path)

    phase25_path = output_dir / "cve_cwe_crossencoder_test_results.json"
    if phase25_path.exists():
        method, cve_rows = load_cve_cwe_test_rows(phase25_path)
        rows.append(
            summarize_values(
                task="cve_to_cwe_phase25",
                method=method,
                rows=cve_rows,
                value_getter=cve_value,
                samples=args.samples,
                seed=args.seed + 25,
            )
        )
        source_artifacts["cve_to_cwe_phase25"] = str(phase25_path)

    phase26_path = output_dir / "cve_cwe_phase26_test_results.json"
    if phase26_path.exists():
        method, cve_rows = load_cve_cwe_test_rows(phase26_path)
        rows.append(
            summarize_values(
                task="cve_to_cwe_phase26",
                method=method,
                rows=cve_rows,
                value_getter=cve_value,
                samples=args.samples,
                seed=args.seed + 26,
            )
        )
        source_artifacts["cve_to_cwe_phase26"] = str(phase26_path)

    phase28_path = output_dir / "phase28_cysecbert_test_results.json"
    phase28_csv = output_dir / "phase28_cysecbert_test_results.csv"
    if phase28_path.exists() and phase28_csv.exists():
        phase28_rows = load_phase28_csv_rows(phase28_csv)
        rows.append(
            summarize_values(
                task="cve_to_cwe_phase28_cysecbert",
                method="phase28_cysecbert_fusion",
                rows=phase28_rows,
                value_getter=phase28_value,
                samples=args.samples,
                seed=args.seed + 28,
            )
        )
        source_artifacts["cve_to_cwe_phase28_cysecbert"] = str(phase28_csv)

    phase27_rows = load_phase27_test_headline_rows(output_dir)
    if phase27_rows is not None:
        task, method, method_rows, p27_path = phase27_rows
        rows.append(
            summarize_values(
                task=task,
                method=method,
                rows=method_rows,
                value_getter=cve_value,
                samples=args.samples,
                seed=args.seed + 27,
            )
        )
        source_artifacts[task] = str(p27_path)

    proxy_specs = [
        ("cve_proxy_chain_phase24_base", output_dir / "proxy_phase24_base" / "cve_attack_proxy_chain_benchmark.json"),
        ("cve_proxy_chain_phase25", output_dir / "proxy_phase25" / "cve_attack_proxy_chain_benchmark.json"),
        ("cve_proxy_chain_phase26", output_dir / "proxy_phase26" / "cve_attack_proxy_chain_benchmark.json"),
    ]
    for task_prefix, proxy_path in proxy_specs:
        if not proxy_path.exists():
            continue
        for method, method_rows in load_proxy_chain_rows(proxy_path):
            if method != "predicted_cwe_capec_ranker_proxy_chain":
                continue
            rows.append(
                summarize_values(
                    task=task_prefix,
                    method=method,
                    rows=method_rows,
                    value_getter=cve_value,
                    samples=args.samples,
                    seed=args.seed + hash(task_prefix) % 1000,
                )
            )
        source_artifacts[task_prefix] = str(proxy_path)

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "bootstrap": {
            "samples": args.samples,
            "seed": args.seed,
            "confidence_level": 0.95,
            "resample_unit": "source_node",
        },
        "source_artifacts": source_artifacts,
        "rows": rows,
    }

    json_path = output_dir / "paper_metric_confidence.json"
    csv_path = output_dir / "paper_metric_confidence.csv"
    write_json(json_path, report)
    write_csv(csv_path, rows)
    print(f"Wrote {json_path}")
    print(f"Wrote {csv_path}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Bootstrap CIs for saved paper metrics.")
    parser.add_argument("--output-dir", default=str(DEFAULT_OUTPUT_DIR))
    parser.add_argument("--samples", type=int, default=1000)
    parser.add_argument("--seed", type=int, default=20260524)
    return parser.parse_args()


if __name__ == "__main__":
    run(parse_args())