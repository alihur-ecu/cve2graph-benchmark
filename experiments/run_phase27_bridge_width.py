#!/usr/bin/env python3
"""Phase 27 — Bridge-width selection for CVE→ATT&CK proxy chain.

Bridge width K is chosen on the locked validation split (proxy-evaluable CVEs
with Phase~26 CWE rankings). The selected K is evaluated once on the held-out
test split; the full test K-grid is retained as a sensitivity curve only.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from cvekg.config import load_env_file, Settings
from experiments.run_cve_attack_chain_benchmark import (
    DEFAULT_CAPEC_METHOD,
    evaluate_rankings,
    load_cve_cwe_artifact,
    load_graph_sources,
    proxy_gold_for_cve,
    score_capec_ranker_chain,
)
from experiments.run_cve_cwe_benchmark import SPLITS_FILE

OUTPUT_DIR = PROJECT_ROOT / "outputs"

PHASE24_PROXY_HITS10 = 0.2729
PHASE25_PROXY_HITS10 = 0.2937
PHASE26_PROXY_HITS10 = 0.2665

CWE_TOP_K_GRID = [1, 2, 3, 5, 10, 20]
CAPEC_TOP_K = 10


def write_json(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
    print(f"  Wrote {path}")


def write_csv(path: Path, rows: list[dict]) -> None:
    if not rows:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    print(f"  Wrote {path}")


def build_proxy_gold(
    gold_cwe_by_cve: dict[str, set[str]],
    cwe_to_gold_attack: dict[str, set[str]],
    cve_ids: set[str] | None = None,
) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for cve_id, gold_cwes in gold_cwe_by_cve.items():
        if cve_ids is not None and cve_id not in cve_ids:
            continue
        proxy = proxy_gold_for_cve(gold_cwes, cwe_to_gold_attack)
        if proxy:
            out[cve_id] = proxy
    return out


def sweep_k(
    k: int,
    top_cwe_by_cve: dict[str, list[dict[str, Any]]],
    proxy_gold_by_cve: dict[str, set[str]],
    cwe_to_capec: dict[str, set[str]],
    capec_to_candidates: dict[str, list[tuple[str, int, float]]],
) -> dict[str, Any]:
    ranked_by_cve = {
        cve_id: score_capec_ranker_chain(
            top_cwe_by_cve.get(cve_id, []),
            cwe_to_capec,
            capec_to_candidates,
            cwe_limit=k,
            capec_limit=CAPEC_TOP_K,
        )
        for cve_id in proxy_gold_by_cve
    }
    summary, _ = evaluate_rankings(
        "predicted_cwe_capec_ranker_proxy_chain", ranked_by_cve, proxy_gold_by_cve
    )
    return {
        "cwe_top_k": k,
        "hits_at_1": summary["hits_at_1"],
        "hits_at_3": summary["hits_at_3"],
        "hits_at_5": summary["hits_at_5"],
        "hits_at_10": summary["hits_at_10"],
        "mrr": summary["mrr"],
        "avg_candidate_count": summary["avg_candidate_count"],
        "n_evaluated": summary["n_evaluated_cves"],
    }


def pick_best_k(grid: list[dict[str, Any]]) -> int:
    """Maximize val Hits@10; tie-break toward smaller K."""
    best = max(grid, key=lambda r: (r["hits_at_10"], -r["cwe_top_k"]))
    return int(best["cwe_top_k"])


def annotate_deltas(row: dict[str, Any]) -> dict[str, Any]:
    h = row["hits_at_10"]
    return {
        **row,
        "delta_hits10_vs_phase26": round(h - PHASE26_PROXY_HITS10, 6),
        "delta_hits10_vs_phase25": round(h - PHASE25_PROXY_HITS10, 6),
        "delta_hits10_vs_phase24": round(h - PHASE24_PROXY_HITS10, 6),
    }


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        description="Phase 27: val-selected bridge-width for CVE→ATT&CK proxy chain"
    )
    parser.add_argument(
        "--cve-cwe-test-results",
        default=str(OUTPUT_DIR / "cve_cwe_phase26_test_results.json"),
    )
    parser.add_argument(
        "--cve-cwe-val-results",
        default=str(OUTPUT_DIR / "cve_cwe_phase26_val_results.json"),
    )
    parser.add_argument("--capec-method", default=DEFAULT_CAPEC_METHOD)
    args = parser.parse_args(argv)

    generated_at = datetime.now(timezone.utc).isoformat()
    test_path = Path(args.cve_cwe_test_results)
    val_path = Path(args.cve_cwe_val_results)

    print("═══ Phase 27: Bridge-Width (val-select, test-evaluate) ═══")
    print(f"Generated       : {generated_at}")
    print(f"Test CWE artifact: {test_path}")
    print(f"Val CWE artifact : {val_path}")

    splits = json.loads(SPLITS_FILE.read_text(encoding="utf-8"))
    val_ids = set(splits["val"])
    test_ids = set(splits["test"])

    gold_test, top_test = load_cve_cwe_artifact(test_path)
    gold_val, top_val = load_cve_cwe_artifact(val_path)

    load_env_file()
    settings = Settings.from_env()
    cwe_to_capec, cwe_to_gold_attack, capec_to_candidates = load_graph_sources(
        settings, args.capec_method
    )

    proxy_val = build_proxy_gold(gold_val, cwe_to_gold_attack, val_ids)
    proxy_test = build_proxy_gold(gold_test, cwe_to_gold_attack, test_ids)
    print(f"  Val proxy CVEs : {len(proxy_val)}")
    print(f"  Test proxy CVEs: {len(proxy_test)}")

    print("\n── Val grid (K selection) ───────────────────────────────────────────")
    val_grid: list[dict[str, Any]] = []
    for k in CWE_TOP_K_GRID:
        row = sweep_k(k, top_val, proxy_val, cwe_to_capec, capec_to_candidates)
        val_grid.append(row)
        print(
            f"  K={k:>2}  Hits@10={row['hits_at_10']:.4f}  "
            f"MRR={row['mrr']:.4f}  n={row['n_evaluated']}"
        )

    selected_k = pick_best_k(val_grid)
    val_best = next(r for r in val_grid if r["cwe_top_k"] == selected_k)
    print(f"\n  Selected K={selected_k} on val (Hits@10={val_best['hits_at_10']:.4f})")

    print("\n── Test grid (sensitivity; headline = selected K only) ─────────────")
    test_grid: list[dict[str, Any]] = []
    for k in CWE_TOP_K_GRID:
        row = annotate_deltas(
            sweep_k(k, top_test, proxy_test, cwe_to_capec, capec_to_candidates)
        )
        test_grid.append(row)
        marker = " ← headline" if k == selected_k else ""
        print(
            f"  K={k:>2}  Hits@10={row['hits_at_10']:.4f}  "
            f"avg_cands={row['avg_candidate_count']:.1f}{marker}"
        )

    test_headline = next(r for r in test_grid if r["cwe_top_k"] == selected_k)

    output = {
        "generated_at": generated_at,
        "phase": "27",
        "protocol": "val_select_test_evaluate",
        "cve_cwe_test_artifact": str(test_path),
        "cve_cwe_val_artifact": str(val_path),
        "capec_method": args.capec_method,
        "capec_top_k": CAPEC_TOP_K,
        "baselines": {
            "phase24_proxy_hits10": PHASE24_PROXY_HITS10,
            "phase25_proxy_hits10": PHASE25_PROXY_HITS10,
            "phase26_proxy_hits10_k20": PHASE26_PROXY_HITS10,
        },
        "val_n_proxy_cves": len(proxy_val),
        "test_n_proxy_cves": len(proxy_test),
        "selected_k": selected_k,
        "val_grid": val_grid,
        "val_best": val_best,
        "test_headline": test_headline,
        "best_k": selected_k,
        "best_result": test_headline,
        "grid": test_grid,
    }

    print("\n── Writing outputs ───────────────────────────────────────────────────")
    write_json(OUTPUT_DIR / "phase27_bridge_width_grid.json", output)
    write_csv(OUTPUT_DIR / "phase27_bridge_width_grid.csv", test_grid)
    print("\n═══ Phase 27 complete ═══")


if __name__ == "__main__":
    main()
