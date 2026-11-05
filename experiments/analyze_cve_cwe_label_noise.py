#!/usr/bin/env python3
"""Analyze sensitivity of CVE-to-CWE evaluation to noisy CWE labels.

The script uses saved CVE-to-CWE test artifacts. Hits@K is exact for K <= 10
because the benchmark stores top-20 rankings. Filtered MRR is reported as a
top-20 lower bound because gold labels removed by a filter may expose a next
valid gold label below rank 20 that is not present in the saved artifact.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from run_threat_actor_benchmark import write_csv, write_json

DEFAULT_OUTPUT_DIR = PROJECT_ROOT / "outputs"
DEFAULT_TEST_RESULTS = DEFAULT_OUTPUT_DIR / "cve_cwe_benchmark_test_results.json"
GENERIC_NVD_CWES = {"NVD-CWE-noinfo", "NVD-CWE-Other"}
BROAD_CATCH_ALL_CWES = {"CWE-20"}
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
) -> dict[str, float]:
    if samples <= 0 or not values:
        return {}
    import random

    randomizer = random.Random(seed)
    n_values = len(values)
    means = [
        sum(values[randomizer.randrange(n_values)] for _ in range(n_values)) / n_values
        for _ in range(samples)
    ]
    means.sort()
    alpha = 1.0 - confidence_level
    return {
        "lower": round(percentile(means, alpha / 2.0), 6),
        "upper": round(percentile(means, 1.0 - alpha / 2.0), 6),
    }


def load_test_artifact(path: Path) -> tuple[list[dict[str, Any]], dict[str, list[dict[str, Any]]]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    top20_by_cve: dict[str, list[dict[str, Any]]] = {}
    for row in data["test_top20_rankings"]:
        top20_by_cve.setdefault(row["cve_id"], []).append(row)
    for rows in top20_by_cve.values():
        rows.sort(key=lambda item: int(item["rank"]))
    return data["test_per_cve"], top20_by_cve


def filtered_first_rank(
    ranked_rows: list[dict[str, Any]],
    gold_cwes: set[str],
) -> int | None:
    for row in ranked_rows:
        if row["cwe_id"] in gold_cwes:
            return int(row["rank"])
    return None


def summarize_filtered_scenario(
    scenario: str,
    excluded_cwes: set[str],
    per_cve: list[dict[str, Any]],
    top20_by_cve: dict[str, list[dict[str, Any]]],
    bootstrap_samples: int,
    seed: int,
) -> dict[str, Any]:
    values_by_metric: dict[str, list[float]] = {"mrr_top20_lower_bound": []}
    for k in KS:
        values_by_metric[f"hits_at_{k}"] = []

    dropped_without_remaining_gold = 0
    original_gold_edges = 0
    remaining_gold_edges = 0
    cves_with_removed_gold = 0

    for row in per_cve:
        original_gold = set(row["gold_cwes"])
        filtered_gold = original_gold - excluded_cwes
        original_gold_edges += len(original_gold)
        remaining_gold_edges += len(filtered_gold)
        if filtered_gold != original_gold:
            cves_with_removed_gold += 1
        if not filtered_gold:
            dropped_without_remaining_gold += 1
            continue
        rank = filtered_first_rank(top20_by_cve.get(row["cve_id"], []), filtered_gold)
        rr = 1.0 / rank if rank is not None else 0.0
        values_by_metric["mrr_top20_lower_bound"].append(rr)
        for k in KS:
            values_by_metric[f"hits_at_{k}"].append(1.0 if rank is not None and rank <= k else 0.0)

    n_evaluated = len(values_by_metric["mrr_top20_lower_bound"])
    summary: dict[str, Any] = {
        "scenario": scenario,
        "excluded_cwes": sorted(excluded_cwes),
        "n_original_cves": len(per_cve),
        "n_evaluated_cves": n_evaluated,
        "dropped_without_remaining_gold": dropped_without_remaining_gold,
        "cves_with_removed_gold": cves_with_removed_gold,
        "original_gold_edges": original_gold_edges,
        "remaining_gold_edges": remaining_gold_edges,
    }
    for metric, values in values_by_metric.items():
        mean_value = sum(values) / len(values) if values else 0.0
        ci = bootstrap_mean_ci(values, samples=bootstrap_samples, seed=seed)
        summary[metric] = round(mean_value, 6)
        summary[f"{metric}_ci_lower"] = ci.get("lower", "")
        summary[f"{metric}_ci_upper"] = ci.get("upper", "")
    return summary


def run(args: argparse.Namespace) -> None:
    output_dir = Path(args.output_dir)
    per_cve, top20_by_cve = load_test_artifact(Path(args.test_results))
    scenarios = [
        ("all_labels", set()),
        ("drop_nvd_generic", GENERIC_NVD_CWES),
        ("drop_broad_cwe20", BROAD_CATCH_ALL_CWES),
        ("drop_nvd_generic_and_broad_cwe20", GENERIC_NVD_CWES | BROAD_CATCH_ALL_CWES),
    ]
    rows = [
        summarize_filtered_scenario(
            scenario=name,
            excluded_cwes=excluded,
            per_cve=per_cve,
            top20_by_cve=top20_by_cve,
            bootstrap_samples=args.bootstrap_samples,
            seed=args.seed + index,
        )
        for index, (name, excluded) in enumerate(scenarios)
    ]

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "task": "cve_to_cwe_label_noise_sensitivity",
        "source_artifact": str(args.test_results),
        "method": "saved_top20_artifact_filtering",
        "caveat": (
            "Hits@K is exact for K<=10 from saved top-20 rankings. "
            "Filtered MRR is a top-20 lower bound, not an exact full-ranking MRR."
        ),
        "bootstrap": {
            "samples": args.bootstrap_samples,
            "seed": args.seed,
            "confidence_level": 0.95,
        },
        "rows": rows,
    }

    json_path = output_dir / "cve_cwe_label_noise_analysis.json"
    csv_path = output_dir / "cve_cwe_label_noise_analysis.csv"
    write_json(json_path, report)
    write_csv(csv_path, rows)
    print(f"Wrote {json_path}")
    print(f"Wrote {csv_path}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="CVE-to-CWE label-noise sensitivity analysis.")
    parser.add_argument("--test-results", default=str(DEFAULT_TEST_RESULTS))
    parser.add_argument("--output-dir", default=str(DEFAULT_OUTPUT_DIR))
    parser.add_argument("--bootstrap-samples", type=int, default=1000)
    parser.add_argument("--seed", type=int, default=20260524)
    return parser.parse_args()


if __name__ == "__main__":
    run(parse_args())