#!/usr/bin/env python3
"""Phase 25 error analysis — examine hard cases from the cross-encoder test results.

Loads outputs/cve_cwe_crossencoder_test_results.json and produces a ranked
breakdown of where the cross-encoder still fails, with representative examples
for each failure tier.

Usage:
    python experiments/analyze_phase25_errors.py
    python experiments/analyze_phase25_errors.py --data-dir experiments/data
    python experiments/analyze_phase25_errors.py --results outputs/cve_cwe_crossencoder_test_results.json
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

DEFAULT_RESULTS = PROJECT_ROOT / "outputs" / "cve_cwe_crossencoder_test_results.json"
DEFAULT_DATA_DIR = PROJECT_ROOT / "experiments" / "data"


# ── Rank-tier buckets ─────────────────────────────────────────────────────────

TIERS = [
    ("hit@1",    lambda r: r is not None and r <= 1),
    ("hit@3",    lambda r: r is not None and 1 < r <= 3),
    ("hit@5",    lambda r: r is not None and 3 < r <= 5),
    ("hit@10",   lambda r: r is not None and 5 < r <= 10),
    ("hit@20",   lambda r: r is not None and 10 < r <= 20),
    ("hit@50",   lambda r: r is not None and 20 < r <= 50),
    ("hit@100",  lambda r: r is not None and 50 < r <= 100),
    ("hit@200",  lambda r: r is not None and 100 < r <= 200),
    ("miss",     lambda r: r is None),
]


def load_cve_descriptions(data_dir: Path) -> dict[str, str]:
    """Load CVE descriptions from exported JSON (optional — enriches examples)."""
    cve_path = data_dir / "cve_records.json"
    if not cve_path.exists():
        return {}
    records = json.loads(cve_path.read_text(encoding="utf-8"))
    return {r["id"]: r.get("description", "") for r in records}


def load_cwe_info(data_dir: Path) -> dict[str, dict]:
    """Load CWE name + description from exported JSON."""
    cwe_path = data_dir / "cwe_records.json"
    if not cwe_path.exists():
        return {}
    records = json.loads(cwe_path.read_text(encoding="utf-8"))
    return {r["id"]: r for r in records}


def rank_distribution(per_cve: list[dict]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for tier_name, pred in TIERS:
        counts[tier_name] = sum(1 for p in per_cve if pred(p["first_gold_rank"]))
    return counts


def hard_cases(per_cve: list[dict], rank_gt: int, limit: int = 20) -> list[dict]:
    """CVEs where first_gold_rank > rank_gt, sorted by rank (worst first)."""
    hard = [p for p in per_cve if p["first_gold_rank"] is None or p["first_gold_rank"] > rank_gt]
    return sorted(hard, key=lambda p: (p["first_gold_rank"] or 9999), reverse=True)[:limit]


def cwe_failure_distribution(per_cve: list[dict], rank_gt: int) -> Counter:
    """Which gold CWEs are most commonly missed (rank > rank_gt)?"""
    hard = [p for p in per_cve if p["first_gold_rank"] is None or p["first_gold_rank"] > rank_gt]
    counter: Counter = Counter()
    for p in hard:
        for cwe in p["gold_cwes"]:
            counter[cwe] += 1
    return counter


def run(args: argparse.Namespace) -> None:
    results_path = Path(args.results)
    if not results_path.exists():
        print(f"Results file not found: {results_path}")
        print("Run the cross-encoder benchmark first:")
        print("  python experiments/run_cve_cwe_crossencoder.py --best-k 200 --best-ce-weight 0.4 --data-dir experiments/data")
        sys.exit(1)

    data = json.loads(results_path.read_text(encoding="utf-8"))
    per_cve: list[dict] = data.get("per_cve", [])
    test_metrics = data.get("test_metrics", {})
    best_config = data.get("best_config", {})

    cve_descs = load_cve_descriptions(Path(args.data_dir))
    cwe_info = load_cwe_info(Path(args.data_dir))

    n = len(per_cve)
    print(f"═══ Phase 25 Error Analysis ═══")
    print(f"Results   : {results_path}")
    print(f"Generated : {data.get('generated_at', 'unknown')}")
    print(f"Best cfg  : k={best_config.get('candidate_k')}, ce_w={best_config.get('ce_weight')}")
    print(f"CVEs eval : {n}")
    print(f"Hits@10   : {test_metrics.get('hits_at_10', '?'):.4f}   MRR: {test_metrics.get('mrr', '?'):.4f}")

    # ── Rank-tier distribution ─────────────────────────────────────────────────
    dist = rank_distribution(per_cve)
    print(f"\n── Rank-tier distribution ──")
    for tier, count in dist.items():
        bar = "█" * (count * 40 // n)
        print(f"  {tier:<10}  {count:5d}  ({count/n:5.1%})  {bar}")

    # ── Hard-case tiers ────────────────────────────────────────────────────────
    print(f"\n── CVEs ranked outside top-10 (hard cases): {dist['hit@20']+dist['hit@50']+dist['hit@100']+dist['hit@200']+dist['miss']} ──")

    for label, rank_floor in [("rank 11–50", 10), ("rank 51–200", 50), ("not retrieved (miss)", 199)]:
        if label == "not retrieved (miss)":
            cases = [p for p in per_cve if p["first_gold_rank"] is None]
        else:
            lo = rank_floor
            hi = 50 if rank_floor == 10 else 200
            cases = [p for p in per_cve if p["first_gold_rank"] is not None and lo < p["first_gold_rank"] <= hi]

        if not cases:
            continue

        print(f"\n  [{label}]  n={len(cases)}")
        for p in sorted(cases, key=lambda x: (x["first_gold_rank"] or 9999), reverse=True)[:5]:
            rank_str = str(p["first_gold_rank"]) if p["first_gold_rank"] else "N/A"
            gold_names = []
            for cwe_id in p["gold_cwes"]:
                info = cwe_info.get(cwe_id, {})
                gold_names.append(f"{cwe_id} ({info.get('name', '?')})")
            desc = cve_descs.get(p["cve_id"], "")
            print(f"    {p['cve_id']}  rank={rank_str}")
            print(f"      Gold: {', '.join(gold_names)}")
            if desc:
                print(f"      CVE : {desc[:160]}{'...' if len(desc) > 160 else ''}")

    # ── Most commonly missed CWEs ──────────────────────────────────────────────
    print(f"\n── CWEs most often ranked outside top-10 ──")
    missed_cwes = cwe_failure_distribution(per_cve, rank_gt=10)
    for cwe_id, count in missed_cwes.most_common(20):
        info = cwe_info.get(cwe_id, {})
        name = info.get("name", "unknown")
        print(f"  {cwe_id:<12}  missed {count:4d}x  — {name}")

    # ── CWE confusion: what is ranked #1 when the gold CWE is missed? ──────────
    # (requires per-CVE top prediction, which we don't have in this output)
    # Would need test_top20_rankings for this — skip for now.

    # ── Description length analysis ────────────────────────────────────────────
    if cve_descs:
        hit_lengths = [len(cve_descs.get(p["cve_id"], "")) for p in per_cve if p["first_gold_rank"] is not None and p["first_gold_rank"] <= 10]
        miss_lengths = [len(cve_descs.get(p["cve_id"], "")) for p in per_cve if p["first_gold_rank"] is None or p["first_gold_rank"] > 10]
        if hit_lengths and miss_lengths:
            print(f"\n── CVE description length: hits@10 vs misses ──")
            print(f"  Hits@10  avg length: {sum(hit_lengths)/len(hit_lengths):6.0f} chars  (n={len(hit_lengths)})")
            print(f"  Missed   avg length: {sum(miss_lengths)/len(miss_lengths):6.0f} chars  (n={len(miss_lengths)})")

    # ── Gold CWE coverage in the candidate set ────────────────────────────────
    evaluated = [p for p in per_cve if p["first_gold_rank"] is not None]
    not_in_candidates = [p for p in per_cve if p["first_gold_rank"] is None]
    print(f"\n── Coverage ──")
    print(f"  Gold CWE found in top-200 candidates : {len(evaluated):5d}  ({len(evaluated)/n:.1%})")
    print(f"  Gold CWE not in top-200 candidates   : {len(not_in_candidates):5d}  ({len(not_in_candidates)/n:.1%})")

    print(f"\nDone.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Phase 25 error analysis")
    parser.add_argument(
        "--results",
        default=str(DEFAULT_RESULTS),
        help="Path to cve_cwe_crossencoder_test_results.json",
    )
    parser.add_argument(
        "--data-dir",
        default=str(DEFAULT_DATA_DIR),
        help="Directory containing cve_records.json and cwe_records.json",
    )
    args = parser.parse_args()
    run(args)


if __name__ == "__main__":
    main()
