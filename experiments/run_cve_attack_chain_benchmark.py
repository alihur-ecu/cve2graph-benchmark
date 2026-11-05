#!/usr/bin/env python3
"""Proxy end-to-end CVE-to-ATT&CK chain benchmark.

This script evaluates whether a CVE->CWE ranker can be chained through the
static CWE->CAPEC bridge and a saved CAPEC->ATT&CK ranker. The gold ATT&CK
targets are proxy labels derived from the graph path:

    CVE --NVD CWE--> CWE --CAPEC bridge--> CAPEC --gold map--> ATT&CK

Because these are derived labels rather than an external CVE-to-ATT&CK dataset,
the output is explicitly scoped as a proxy chain benchmark. Oracle rows are
included to show which chain stage is the bottleneck.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from neo4j import GraphDatabase

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from cvekg.config import Settings, load_env_file
from run_threat_actor_benchmark import write_csv, write_json

DEFAULT_OUTPUT_DIR = PROJECT_ROOT / "outputs"
DEFAULT_CVE_CWE_RESULTS = DEFAULT_OUTPUT_DIR / "cve_cwe_benchmark_test_results.json"
DEFAULT_CAPEC_METHOD = "hierarchy_fusion_name_description_hybrid_lexical_embedding_70_family_30"
KS = [1, 3, 5, 10]

CWE_CAPEC_QUERY = """
MATCH (w:Weakness)-[:EXPLOITED_BY]->(capec:AttackPattern)
RETURN w.id AS cwe_id, capec.id AS capec_id
"""

CWE_ATTACK_GOLD_QUERY = """
MATCH (w:Weakness)-[:EXPLOITED_BY]->(:AttackPattern)-[:GOLD_MAPS_TO]->(tech:AttackPattern)
WHERE tech.id STARTS WITH 'T' AND coalesce(tech.source, 'MITRE_ATTACK') = 'MITRE_ATTACK'
RETURN w.id AS cwe_id, tech.id AS technique_id
"""

CAPEC_ATTACK_CANDIDATE_QUERY = """
MATCH (capec:AttackPattern)-[r:CANDIDATE_MAPS_TO]->(tech:AttackPattern)
WHERE r.method = $method
  AND tech.id STARTS WITH 'T'
  AND coalesce(tech.source, 'MITRE_ATTACK') = 'MITRE_ATTACK'
RETURN capec.id AS capec_id,
       tech.id AS technique_id,
       coalesce(r.rank, 999999) AS rank,
       coalesce(r.score, 0.0) AS score
"""


def load_cve_cwe_artifact(path: Path) -> tuple[dict[str, set[str]], dict[str, list[dict[str, Any]]]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    gold_by_cve = {
        row["cve_id"]: set(row["gold_cwes"])
        for row in data["test_per_cve"]
    }
    top_cwe_by_cve: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in data["test_top20_rankings"]:
        top_cwe_by_cve[row["cve_id"]].append(row)
    for rows in top_cwe_by_cve.values():
        rows.sort(key=lambda item: int(item["rank"]))
    return gold_by_cve, dict(top_cwe_by_cve)


def load_graph_sources(settings: Settings, capec_method: str) -> tuple[
    dict[str, set[str]],
    dict[str, set[str]],
    dict[str, list[tuple[str, int, float]]],
]:
    driver = GraphDatabase.driver(settings.neo4j_uri, auth=(settings.neo4j_user, settings.neo4j_password))
    try:
        with driver.session() as session:
            cwe_to_capec: dict[str, set[str]] = defaultdict(set)
            for row in session.run(CWE_CAPEC_QUERY):
                cwe_to_capec[row["cwe_id"]].add(row["capec_id"])

            cwe_to_gold_attack: dict[str, set[str]] = defaultdict(set)
            for row in session.run(CWE_ATTACK_GOLD_QUERY):
                cwe_to_gold_attack[row["cwe_id"]].add(row["technique_id"])

            capec_to_candidates: dict[str, list[tuple[str, int, float]]] = defaultdict(list)
            for row in session.run(CAPEC_ATTACK_CANDIDATE_QUERY, method=capec_method):
                capec_to_candidates[row["capec_id"]].append(
                    (row["technique_id"], int(row["rank"]), float(row["score"] or 0.0))
                )
    finally:
        driver.close()

    for rows in capec_to_candidates.values():
        rows.sort(key=lambda item: item[1])
    return dict(cwe_to_capec), dict(cwe_to_gold_attack), dict(capec_to_candidates)


def proxy_gold_for_cve(gold_cwes: set[str], cwe_to_gold_attack: dict[str, set[str]]) -> set[str]:
    gold: set[str] = set()
    for cwe_id in gold_cwes:
        gold.update(cwe_to_gold_attack.get(cwe_id, set()))
    return gold


def rank_from_scores(score_by_technique: dict[str, float]) -> list[tuple[str, float]]:
    return sorted(score_by_technique.items(), key=lambda item: (-item[1], item[0]))


def score_capec_ranker_chain(
    cwe_rows: list[dict[str, Any]],
    cwe_to_capec: dict[str, set[str]],
    capec_to_candidates: dict[str, list[tuple[str, int, float]]],
    cwe_limit: int,
    capec_limit: int,
) -> list[tuple[str, float]]:
    score_by_technique: dict[str, float] = defaultdict(float)
    for cwe_row in cwe_rows[:cwe_limit]:
        cwe_score = float(cwe_row.get("score") or 0.0)
        rank_discount = 1.0 / math.log2(int(cwe_row["rank"]) + 1.0)
        for capec_id in cwe_to_capec.get(cwe_row["cwe_id"], set()):
            for technique_id, capec_rank, capec_score in capec_to_candidates.get(capec_id, [])[:capec_limit]:
                capec_discount = 1.0 / math.log2(capec_rank + 1.0)
                score_by_technique[technique_id] += cwe_score * rank_discount * capec_score * capec_discount
    return rank_from_scores(score_by_technique)


def score_gold_cwe_capec_ranker_chain(
    gold_cwes: set[str],
    cwe_to_capec: dict[str, set[str]],
    capec_to_candidates: dict[str, list[tuple[str, int, float]]],
    capec_limit: int,
) -> list[tuple[str, float]]:
    score_by_technique: dict[str, float] = defaultdict(float)
    for cwe_id in gold_cwes:
        for capec_id in cwe_to_capec.get(cwe_id, set()):
            for technique_id, capec_rank, capec_score in capec_to_candidates.get(capec_id, [])[:capec_limit]:
                capec_discount = 1.0 / math.log2(capec_rank + 1.0)
                score_by_technique[technique_id] += capec_score * capec_discount
    return rank_from_scores(score_by_technique)


def score_predicted_cwe_gold_attack_oracle(
    cwe_rows: list[dict[str, Any]],
    cwe_to_gold_attack: dict[str, set[str]],
    cwe_limit: int,
) -> list[tuple[str, float]]:
    score_by_technique: dict[str, float] = defaultdict(float)
    for cwe_row in cwe_rows[:cwe_limit]:
        cwe_score = float(cwe_row.get("score") or 0.0)
        rank_discount = 1.0 / math.log2(int(cwe_row["rank"]) + 1.0)
        for technique_id in cwe_to_gold_attack.get(cwe_row["cwe_id"], set()):
            score_by_technique[technique_id] += cwe_score * rank_discount
    return rank_from_scores(score_by_technique)


def evaluate_rankings(
    method: str,
    ranked_by_cve: dict[str, list[tuple[str, float]]],
    proxy_gold_by_cve: dict[str, set[str]],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    per_cve: list[dict[str, Any]] = []
    for cve_id, gold in sorted(proxy_gold_by_cve.items()):
        ranking = ranked_by_cve.get(cve_id, [])
        first_rank = None
        for index, (technique_id, _score) in enumerate(ranking, start=1):
            if technique_id in gold:
                first_rank = index
                break
        rr = 1.0 / first_rank if first_rank else 0.0
        row = {
            "method": method,
            "cve_id": cve_id,
            "proxy_gold_technique_count": len(gold),
            "candidate_count": len(ranking),
            "first_relevant_rank": first_rank,
            "reciprocal_rank": rr,
        }
        for k in KS:
            row[f"hits_at_{k}"] = 1.0 if first_rank and first_rank <= k else 0.0
        per_cve.append(row)

    n_evaluated = len(per_cve)
    summary: dict[str, Any] = {
        "method": method,
        "n_evaluated_cves": n_evaluated,
        "mrr": round(sum(row["reciprocal_rank"] for row in per_cve) / n_evaluated, 6) if n_evaluated else 0.0,
        "avg_candidate_count": round(sum(row["candidate_count"] for row in per_cve) / n_evaluated, 3) if n_evaluated else 0.0,
    }
    for k in KS:
        summary[f"hits_at_{k}"] = (
            round(sum(row[f"hits_at_{k}"] for row in per_cve) / n_evaluated, 6)
            if n_evaluated
            else 0.0
        )
    return summary, per_cve


def top_predictions_rows(method: str, ranked_by_cve: dict[str, list[tuple[str, float]]], limit: int = 10) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for cve_id, ranking in sorted(ranked_by_cve.items()):
        for rank, (technique_id, score) in enumerate(ranking[:limit], start=1):
            rows.append(
                {
                    "method": method,
                    "cve_id": cve_id,
                    "rank": rank,
                    "technique_id": technique_id,
                    "score": round(float(score), 8),
                }
            )
    return rows


def run(args: argparse.Namespace) -> None:
    load_env_file()
    settings = Settings.from_env()
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    gold_cwe_by_cve, top_cwe_by_cve = load_cve_cwe_artifact(Path(args.cve_cwe_results))
    cwe_to_capec, cwe_to_gold_attack, capec_to_candidates = load_graph_sources(settings, args.capec_method)

    proxy_gold_by_cve = {
        cve_id: proxy_gold_for_cve(gold_cwes, cwe_to_gold_attack)
        for cve_id, gold_cwes in gold_cwe_by_cve.items()
    }
    proxy_gold_by_cve = {cve_id: gold for cve_id, gold in proxy_gold_by_cve.items() if gold}

    methods: dict[str, dict[str, list[tuple[str, float]]]] = {
        "predicted_cwe_capec_ranker_proxy_chain": {},
        "gold_cwe_oracle_capec_ranker_proxy_chain": {},
        "predicted_cwe_gold_attack_oracle_chain": {},
    }
    for cve_id in proxy_gold_by_cve:
        cwe_rows = top_cwe_by_cve.get(cve_id, [])
        methods["predicted_cwe_capec_ranker_proxy_chain"][cve_id] = score_capec_ranker_chain(
            cwe_rows,
            cwe_to_capec,
            capec_to_candidates,
            cwe_limit=args.cwe_top_k,
            capec_limit=args.capec_top_k,
        )
        methods["gold_cwe_oracle_capec_ranker_proxy_chain"][cve_id] = score_gold_cwe_capec_ranker_chain(
            gold_cwe_by_cve[cve_id],
            cwe_to_capec,
            capec_to_candidates,
            capec_limit=args.capec_top_k,
        )
        methods["predicted_cwe_gold_attack_oracle_chain"][cve_id] = score_predicted_cwe_gold_attack_oracle(
            cwe_rows,
            cwe_to_gold_attack,
            cwe_limit=args.cwe_top_k,
        )

    summaries: list[dict[str, Any]] = []
    all_per_cve: list[dict[str, Any]] = []
    top_rows: list[dict[str, Any]] = []
    for method, ranked_by_cve in methods.items():
        summary, per_cve = evaluate_rankings(method, ranked_by_cve, proxy_gold_by_cve)
        summaries.append(summary)
        all_per_cve.extend(per_cve)
        top_rows.extend(top_predictions_rows(method, ranked_by_cve, limit=10))

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "task": "cve_to_attack_proxy_chain",
        "caveat": (
            "Gold ATT&CK labels are derived from NVD CWE labels plus CWE->CAPEC->ATT&CK "
            "graph paths. This is a proxy chain benchmark, not an external direct CVE-to-ATT&CK dataset comparison."
        ),
        "source_artifacts": {
            "cve_cwe_results": str(args.cve_cwe_results),
            "capec_attack_candidate_method": args.capec_method,
        },
        "scope": {
            "cve_top_k": args.cwe_top_k,
            "capec_top_k": args.capec_top_k,
            "test_cves_with_cwe_gold": len(gold_cwe_by_cve),
            "test_cves_with_proxy_attack_gold": len(proxy_gold_by_cve),
            "cwe_capec_bridge_cwe_count": len(cwe_to_capec),
            "cwe_attack_proxy_cwe_count": len(cwe_to_gold_attack),
            "capec_candidate_count": len(capec_to_candidates),
        },
        "summary": summaries,
        "per_cve": all_per_cve,
    }

    json_path = output_dir / "cve_attack_proxy_chain_benchmark.json"
    per_cve_csv = output_dir / "cve_attack_proxy_chain_per_cve.csv"
    top_csv = output_dir / "cve_attack_proxy_chain_top10.csv"
    write_json(json_path, report)
    write_csv(per_cve_csv, all_per_cve)
    write_csv(top_csv, top_rows)
    print(f"Wrote {json_path}")
    print(f"Wrote {per_cve_csv}")
    print(f"Wrote {top_csv}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Proxy CVE-to-ATT&CK chain benchmark.")
    parser.add_argument("--output-dir", default=str(DEFAULT_OUTPUT_DIR))
    parser.add_argument("--cve-cwe-results", default=str(DEFAULT_CVE_CWE_RESULTS))
    parser.add_argument("--capec-method", default=DEFAULT_CAPEC_METHOD)
    parser.add_argument("--cwe-top-k", type=int, default=20)
    parser.add_argument("--capec-top-k", type=int, default=10)
    return parser.parse_args()


if __name__ == "__main__":
    run(parse_args())