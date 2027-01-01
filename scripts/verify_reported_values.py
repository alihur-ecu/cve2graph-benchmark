#!/usr/bin/env python3
"""Recompute reported scores and intervals from saved outputs.

Standard library only. No database, no model, no new run. The bootstrap is the one
used by experiments/analyze_metric_confidence.py (Tasks 1 to 3) and
experiments/run_threat_actor_benchmark.py (Task 4), with the archived seed.

Checked: every row of Tables 8 to 11 that has saved per-query ranks. These are the
locked-split rows of Table 8, the method rows of Table 9, the K = 20 and oracle rows
of Table 10 and the filtered rows of Table 11. The hierarchy control and the oracles
have no archived interval, so only their scores are checked.
Not checked here: the label-frequency rows and the Task 3 headline at K = 3, which
diagnostics/label_frequency regenerates, and the five-fold rows, TransE and DistMult,
which have a saved summary only.

The archived seed of the K = 20 intervals included hash(name) % 1000, which Python
varies between processes and which was not recorded. CHAIN_OFFSET holds values
reconstructed on 1 January 2027 by trying all 1,000. For each chain, exactly one value
gives the archived Hits@10 and MRR limits, and it also gives the archived Hits@1, 3 and
5 limits. They reproduce the intervals. They are not a record of the original run.
"""
from __future__ import annotations

import csv
import json
import random
import sys
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "outputs"
SEED, SAMPLES = 20260524, 1000
CHAIN_OFFSET = {"phase24_base": 861, "phase25": 825, "phase26": 374}
failures = 0


def load(name):
    return json.loads((OUT / name).read_text(encoding="utf-8"))


def percentile(values, q):
    pos = q * (len(values) - 1)
    low = int(pos)
    high = min(low + 1, len(values) - 1)
    return values[low] * (1 - (pos - low)) + values[high] * (pos - low)


def limits(means):
    means.sort()
    return [round(percentile(means, 0.025), 6), round(percentile(means, 0.975), 6)]


def interval(values, seed):
    rnd, n = random.Random(seed), len(values)
    return limits([sum(values[rnd.randrange(n)] for _ in range(n)) / n for _ in range(SAMPLES)])


def report(label, got, want, tol=1e-6):
    global failures
    good = len(got) == len(want) and all(abs(a - b) <= tol for a, b in zip(got, want))
    failures += not good
    print(f"{'ok  ' if good else 'FAIL'} {label:<58} " + " ".join(f"{v:.3f}" for v in got))


def mean(values):
    return sum(values) / len(values)


saved = {(r["task"], r["method"]): r for r in load("paper_metric_confidence.json")["rows"]}


def queries(label, key, hits, rr, seed):
    row = saved[key]
    report(label + ": Hits@10, MRR", [mean(hits), mean(rr)], [row["hits_at_10"], row["mrr"]])
    report(label + ": intervals", interval(hits, seed + 10) + interval(rr, seed),
           [row[k] for k in ("hits_at_10_ci_lower", "hits_at_10_ci_upper", "mrr_ci_lower", "mrr_ci_upper")])


# Task 1 (Table 8)
rows = load("rigorous_benchmark_test_results.json")["test_per_capec"]
key = next(k for k in saved if k[0] == "capec_to_attack_rigorous_test")
queries("Task 1 hierarchy fusion", key, [r["hits_at_10"] for r in rows], [r["reciprocal_rank"] for r in rows], SEED)
final = load("final_evaluations.json")
for name, method in (("text-only fusion", "final_text_only_fusion_embedding_70"),
                     ("tactic oracle", "final_oracle_tactic_constrained_fusion_embedding_70")):
    rows = [r for r in final["per_capec"] if r["method"] == method]
    assert len(rows) == 35
    queries(f"Task 1 {name}", ("capec_to_attack_final_static_ablation", method),
            [r["hits_at_10"] for r in rows], [r["reciprocal_rank"] for r in rows], SEED)

# Task 2 (Table 9)
for name, task, file, offset in (("bi-encoder fusion", "cve_to_cwe_test", "cve_cwe_benchmark_test_results.json", 0),
                                 ("zero-shot cross-encoder", "cve_to_cwe_phase25", "cve_cwe_crossencoder_test_results.json", 25),
                                 ("fine-tuned cross-encoder", "cve_to_cwe_phase26", "cve_cwe_phase26_test_results.json", 26)):
    data = load(file)
    rows = data.get("test_per_cve") or data["per_cve"]
    ranks = [r.get("first_gold_rank", r.get("first_relevant_rank")) for r in rows]
    hits = [float(r["hits_at_10"]) if "hits_at_10" in r else float(k is not None and int(k) <= 10) for r, k in zip(rows, ranks)]
    queries(f"Task 2 {name}", next(k for k in saved if k[0] == task), hits,
            [float(r.get("rr", r.get("reciprocal_rank", 0.0))) for r in rows], SEED + offset)
with (OUT / "phase28_cysecbert_test_results.csv").open(newline="", encoding="utf-8") as handle:
    rows = list(csv.DictReader(handle))
queries("Task 2 CySecBERT fusion", ("cve_to_cwe_phase28_cysecbert", "phase28_cysecbert_fusion"),
        [float(r["hits@10"]) for r in rows], [float(r["mrr"]) for r in rows], SEED + 28)
control = load("cve_cwe_hierarchy_rerank_test_results.json")
rows = control["test_per_cve"]
report("Task 2 CWE hierarchy control: Hits@10, MRR",
       [mean([float((r["first_gold_rank"] or 99999) <= 10) for r in rows]), mean([r["rr"] for r in rows])],
       [control["test_summary"]["hits_at_10"], control["test_summary"]["mrr"]], tol=2e-6)

# Task 3, K = 20 and oracles (Table 10)
chain = "predicted_cwe_capec_ranker_proxy_chain"
for name, folder in (("bi-encoder", "phase24_base"), ("zero-shot", "phase25"), ("fine-tuned", "phase26")):
    data = load(f"proxy_{folder}/cve_attack_proxy_chain_benchmark.json")
    rows = [r for r in data["per_cve"] if r["method"] == chain]
    queries(f"Task 3 chain, {name}", (f"cve_proxy_chain_{folder}", chain), [float(r["hits_at_10"]) for r in rows],
            [float(r.get("rr", r.get("reciprocal_rank", 0.0))) for r in rows], SEED + CHAIN_OFFSET[folder])
for row in data["summary"]:  # the fine-tuned chain and its two oracles
    rows = [r for r in data["per_cve"] if r["method"] == row["method"]]
    report(f"Task 3 {row['method']}: Hits@10, MRR, candidates",
           [mean([r[k] for r in rows]) for k in ("hits_at_10", "reciprocal_rank", "candidate_count")],
           [row["hits_at_10"], row["mrr"], row["avg_candidate_count"]], tol=6e-4)


# Task 4, filtered (Table 11)
def edges(label, rows, summary):
    pairs = [(float(r.get("reciprocal_rank") or 0), 1.0 if r.get("hit_at_10") else 0.0) for r in rows]
    report(f"Task 4 {label}: Hits@10, MRR", [mean([h for _, h in pairs]), mean([m for m, _ in pairs])],
           [summary["hits_at_10"], summary["mrr"]], tol=2e-6)
    rnd, n = random.Random(SEED), len(pairs)
    hits, rrs = [], []
    for _ in range(SAMPLES):
        pick = [pairs[rnd.randrange(n)] for _ in range(n)]
        rrs.append(sum(m for m, _ in pick) / n)
        hits.append(sum(h for _, h in pick) / n)
    ci = summary["confidence_intervals"]
    report(f"Task 4 {label}: intervals", limits(hits) + limits(rrs),
           [ci[m][k] for m in ("hits_at_10", "mrr") for k in ("lower", "upper")], tol=2e-6)


fusion = load("threat_actor_fusion_validation.json")
for summary in fusion["test_summary"]:
    edges(summary["method"], fusion["test_edge_rows_by_method"][summary["method"]], summary)
control = load("threat_actor_topology_actor_tech_control.json")
edges("random order", control["random_masked_edge_ranks"], control["random_summary"])
edges("PPMI, actor-technique graph", control["masked_edge_ranks"], control["summary"])
multi = load("threat_actor_topology_multipartite.json")
edges("PPMI, with malware and tools", multi["masked_edge_ranks"], multi["summary"])
rank = lambda rows: [(r["actor_id"], r["masked_technique_id"], r["rank"]) for r in rows]
for method in load("threat_actor_fixed_baselines.json")["methods"]:
    same = rank(method["per_query_ranks"]) == rank(fusion["test_edge_rows_by_method"][method["method"]])
    report(f"Task 4 {method['method']}: ranks equal in both files", [float(same)], [1.0])

print(f"\n{failures} failure(s)")
sys.exit(1 if failures else 0)
