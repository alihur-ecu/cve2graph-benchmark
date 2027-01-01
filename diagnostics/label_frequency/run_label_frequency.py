#!/usr/bin/env python3
"""Post hoc label-frequency diagnostic for the locked CVE2Graph tasks.

This script was written after the locked results were known. It does not train a
model, query Neo4j, or modify any locked artifact. It reads the locked splits,
saved rankings and hashed snapshot catalogues, and it reports:

1. label-frequency reference rankings (one fixed list per task, ordered by how
   often each label occurs in the non-test partition);
2. the concentration of Task 3 path-derived label sets;
3. per-query ranks for the validation-selected Task 3 configuration (K=3),
   regenerated from saved Stage A rankings and saved CAPEC candidate ranks;
4. CVE-level and label-set-level bootstrap intervals for Task 3;
5. a check of the eligibility rule behind the locked Task 2 population.

The run stops if the regenerated values differ from the locked ones.
"""
from __future__ import annotations

import csv
import gzip
import json
import math
import random
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ART = Path(__file__).resolve().parent / "artifacts"
OUT = ROOT / "outputs"
SPLITS = ROOT / "experiments" / "splits"
sys.path.insert(0, str(ROOT / "diagnostics" / "construct_validity"))
sys.dont_write_bytecode = True
import run_diagnostic as cv  # noqa: E402

# The public release keeps the hashed catalogues with the curated-comparison diagnostic.
BUNDLE = ROOT / "diagnostics" / "construct_validity" / "reviewer_inputs"
if not cv.SNAP.exists():
    cv.SNAP = BUNDLE / "snapshot_2026-05-23"


def attack_bundle(name: str) -> Path:
    local = ROOT / "data" / name
    return local if local.exists() else BUNDLE / name


LOCKED_SEED = 20260524  # seed of outputs/paper_metric_confidence.json
N_CLUSTER = 10_000
CAPEC_TOP_K = 10


def load(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def percentile(values: list[float], q: float) -> float:
    pos = q * (len(values) - 1)
    lo = int(pos)
    hi = min(lo + 1, len(values) - 1)
    return values[lo] * (1 - (pos - lo)) + values[hi] * (pos - lo)


def bootstrap_mean(values: list[float], seed: int, samples: int) -> list[float]:
    """Same convention as experiments/analyze_metric_confidence.py."""
    rnd, n = random.Random(seed), len(values)
    means = sorted(sum(values[rnd.randrange(n)] for _ in range(n)) / n for _ in range(samples))
    return [round(percentile(means, 0.025), 6), round(percentile(means, 0.975), 6)]


def bootstrap_clusters(groups: list[list[float]], seed: int, samples: int) -> list[float]:
    """Resample whole label sets, then recompute the query-level mean."""
    rnd, n = random.Random(seed), len(groups)
    sums = [(sum(g), len(g)) for g in groups]
    means = []
    for _ in range(samples):
        pick = [sums[rnd.randrange(n)] for _ in range(n)]
        means.append(sum(s for s, _ in pick) / sum(c for _, c in pick))
    means.sort()
    return [round(percentile(means, 0.025), 6), round(percentile(means, 0.975), 6)]


def first_rank(ranking: list[str], gold) -> int | None:
    for index, label in enumerate(ranking, start=1):
        if label in gold:
            return index
    return None


def score(ranks: list[int | None]) -> dict:
    n = len(ranks)
    return {
        "n": n,
        "hits_at_10": round(sum(1 for r in ranks if r and r <= 10) / n, 6),
        "mrr": round(sum(1 / r for r in ranks if r) / n, 6),
    }


def frequency_ranking(label_sets, universe) -> list[str]:
    """Count each label once per item; sort by count, then identifier."""
    counts = Counter(label for labels in label_sets for label in set(labels) if label in universe)
    return sorted(universe, key=lambda label: (-counts[label], label))


def hit(rank: int | None) -> float:
    return 1.0 if rank and rank <= 10 else 0.0


def task2_population(split_ids: set[str], cwe_universe: set[str]) -> dict:
    """Re-derive the 10,083 eligible CVEs from the hashed NVD 2023 feed."""
    with gzip.open(cv.SNAP / "nvd" / "nvdcve-2.0-2023.json.gz") as handle:
        feed = json.load(handle)["vulnerabilities"]
    eligible, primary = set(), 0
    for record in feed:
        cve = record["cve"]
        metrics = cve.get("metrics", {})
        listed = metrics.get("cvssMetricV31", []) + metrics.get("cvssMetricV30", [])
        if not cve["published"].startswith("2023") or not listed or listed[0]["cvssData"]["baseScore"] < 7.0:
            continue
        labels = [(w.get("type"), d["value"]) for w in cve.get("weaknesses", []) for d in w["description"]]
        if any(value in cwe_universe for _, value in labels):
            eligible.add(cve["id"])
            primary += any(kind == "Primary" and value in cwe_universe for kind, value in labels)
    assert eligible == split_ids, (len(eligible), len(split_ids))
    return {
        "rule": "published in 2023; first listed CVSS v3 base score >= 7.0; at least one CWE with a description",
        "eligible_cves": len(eligible),
        "matches_locked_split_exactly": True,
        "with_a_primary_type_cwe_label": primary,
    }


def main() -> None:
    # Catalogue maps, using the reconstruction code of the construct-validity diagnostic.
    descriptions, from_cwe = cv.parse_cwe(cv.extract_xml(cv.SNAP / "cwec_latest.xml.zip", ".xml"))
    from_capec, capec_gold, _ = cv.parse_capec(cv.extract_xml(cv.SNAP / "capec_latest.xml.zip", ".xml"))
    cwe_to_capec: dict[str, set[str]] = defaultdict(set)
    for source in (from_cwe, from_capec):
        for key, values in source.items():
            cwe_to_capec[key] |= values
    live: set[str] = set()
    for path in (cv.SNAP / "enterprise-attack.json", attack_bundle("mobile-attack.json"), attack_bundle("ics-attack.json")):
        live |= set(cv.parse_attack_bundle(path)["live"])
    assert len(live) == 918, len(live)

    split = load(SPLITS / "cve_cwe_splits.json")
    gold_cwes = split["gold_by_cve"]

    def path_labels(ids):
        found = {}
        for cve in ids:
            techniques = cv.path_sets(set(gold_cwes[cve]), cwe_to_capec, capec_gold, live)[1]
            if techniques:
                found[cve] = frozenset(techniques)
        return found

    train, val, test = (path_labels(split[name]) for name in ("train", "val", "test"))
    assert (len(val), len(test)) == (613, 623)
    archived = {
        row["cve_id"]: int(row["proxy_gold_technique_count"])
        for row in csv.DictReader((OUT / "proxy_phase26/cve_attack_proxy_chain_per_cve.csv").open())
        if row["method"] == "predicted_cwe_capec_ranker_proxy_chain"
    }
    assert {c: len(s) for c, s in test.items()} == archived

    # Task 3: regenerate the composed ranking.
    candidates: dict[str, list[tuple[str, int, float]]] = defaultdict(list)
    for row in csv.DictReader((OUT / "capec_attack_hierarchy_rerank_70_30_candidates.csv").open()):
        candidates[row["capec_id"]].append((row["technique_id"], int(row["rank"]), float(row["score"])))
    for rows in candidates.values():
        rows.sort(key=lambda item: item[1])
    stage_a: dict[str, list[dict]] = defaultdict(list)
    for row in load(OUT / "cve_cwe_phase26_test_results.json")["test_top20_rankings"]:
        stage_a[row["cve_id"]].append(row)
    for rows in stage_a.values():
        rows.sort(key=lambda item: item["rank"])

    def compose(cve: str, width: int) -> list[str]:
        total: dict[str, float] = defaultdict(float)
        for row in stage_a[cve][:width]:
            for capec in cwe_to_capec.get(row["cwe_id"], ()):
                for technique, rank, value in candidates.get(capec, [])[:CAPEC_TOP_K]:
                    total[technique] += (
                        row["score"] / math.log2(row["rank"] + 1) * value / math.log2(rank + 1)
                    )
        return [t for t, _ in sorted(total.items(), key=lambda item: (-item[1], item[0]))]

    ids = sorted(test)
    k3_rankings = {cve: compose(cve, 3) for cve in ids}
    k3 = {cve: first_rank(k3_rankings[cve], test[cve]) for cve in ids}
    k20 = {cve: first_rank(compose(cve, 20), test[cve]) for cve in ids}
    locked = load(OUT / "phase27_bridge_width_grid.json")["test_headline"]
    assert score(list(k3.values()))["hits_at_10"] == locked["hits_at_10"]
    assert score(list(k3.values()))["mrr"] == locked["mrr"]
    assert score(list(k20.values()))["hits_at_10"] == 0.266453
    k3_hits = [hit(k3[c]) for c in ids]
    interval = bootstrap_mean(k3_hits, LOCKED_SEED + 27 + 10, 1000)
    assert interval == [0.268018, 0.337079], interval

    def saved_hits(folder: str) -> dict[str, float]:
        rows = csv.DictReader((OUT / folder / "cve_attack_proxy_chain_per_cve.csv").open())
        return {
            r["cve_id"]: float(r["hits_at_10"])
            for r in rows
            if r["method"] == "predicted_cwe_capec_ranker_proxy_chain"
        }

    fusion20, tuned20 = saved_hits("proxy_phase24_base"), saved_hits("proxy_phase26")
    assert {c: hit(k20[c]) for c in ids} == tuned20

    by_set: dict[frozenset, list[str]] = defaultdict(list)
    for cve in ids:
        by_set[test[cve]].append(cve)

    def clustered(values: dict[str, float]) -> list[float]:
        groups = [[values[c] for c in members] for _, members in sorted(by_set.items(), key=lambda kv: kv[1][0])]
        return bootstrap_clusters(groups, LOCKED_SEED, N_CLUSTER)

    def paired(a: dict[str, float], b: dict[str, float]) -> dict:
        diff = {c: a[c] - b[c] for c in ids}
        return {
            "difference": round(sum(diff.values()) / len(ids), 6),
            "cve_level_95": bootstrap_mean([diff[c] for c in ids], LOCKED_SEED, 1000),
            "label_set_level_95": clustered(diff),
        }

    k3_map = {c: hit(k3[c]) for c in ids}

    # Label-frequency references.
    prior3 = frequency_ranking(train.values(), live)
    ref3 = {c: first_rank(prior3, test[c]) for c in ids}
    ref3_map = {c: hit(ref3[c]) for c in ids}
    prior3_val = frequency_ranking(val.values(), live)
    ref3_val = [first_rank(prior3_val, test[c]) for c in ids]

    cwe_universe = {c for c, text in descriptions.items() if (text or "").strip()}
    assert len(cwe_universe) == 969, len(cwe_universe)
    prior2 = frequency_ranking((gold_cwes[c] for c in split["train"]), cwe_universe)
    ref2 = [first_rank(prior2, set(gold_cwes[c])) for c in split["test"]]

    capec_split = load(SPLITS / "capec_attack_splits.json")["splits"]
    capec_ids = lambda part: [x if isinstance(x, str) else x["capec_id"] for x in capec_split[part]]  # noqa: E731
    prior1 = frequency_ranking((capec_gold[p] & live for p in capec_ids("train")), live)
    ref1 = [first_rank(prior1, capec_gold[p] & live) for p in capec_ids("test")]
    popularity = next(
        m for m in load(OUT / "threat_actor_fixed_baselines.json")["methods"] if m["method"] == "technique_popularity"
    )

    # Task 2 gain by label frequency.
    def ranks2(name: str) -> dict[str, int]:
        return {r["cve_id"]: r.get("first_gold_rank") or 10**6 for r in load(OUT / name)["test_per_cve"]}

    systems = {
        "bi_encoder_fusion": ranks2("cve_cwe_benchmark_test_results.json"),
        "zero_shot_cross_encoder": ranks2("cve_cwe_crossencoder_test_results.json"),
        "fine_tuned_cross_encoder": ranks2("cve_cwe_phase26_test_results.json"),
    }
    head = set(prior2[:10])
    groups2 = {
        "gold_includes_top10_training_cwe": [c for c in split["test"] if set(gold_cwes[c]) & head],
        "all_other_test_cves": [c for c in split["test"] if not set(gold_cwes[c]) & head],
    }

    earlier = set(train.values()) | set(val.values())
    sizes = sorted((len(m) for m in by_set.values()), reverse=True)
    cells = Counter((ref3_map[c], k3_map[c]) for c in ids)
    report = {
        "status": "post hoc diagnostic; written after the locked results were known; no locked artifact changed",
        "task2_population_check": task2_population(set(gold_cwes), cwe_universe),
        "label_frequency_reference": {
            "definition": "one fixed list per task: label counts in the training partition, ties by identifier, full candidate universe",
            "task1_training_capecs": score(ref1),
            "task2_training_cves": score(ref2),
            "task3_training_path_labels": score(list(ref3.values())),
            "task3_validation_path_labels_sensitivity": score(ref3_val),
            "task4_locked_popularity_baseline": {k: popularity[k] for k in ("hits_at_10", "mrr")},
        },
        "task3_label_concentration": {
            "training_cves_with_path": len(train),
            "distinct_test_label_sets": len(by_set),
            "ten_commonest_sets_cves": sum(sizes[:10]),
            "ten_commonest_sets_share": round(sum(sizes[:10]) / len(ids), 6),
            "test_cves_whose_label_set_occurs_in_train": sum(1 for c in ids if test[c] in set(train.values())),
            "test_cves_whose_label_set_occurs_in_train_or_val": sum(1 for c in ids if test[c] in earlier),
            "mean_label_set_size": round(sum(len(test[c]) for c in ids) / len(ids), 3),
        },
        "task3_reference_versus_k3": {
            "both_hit": cells[(1.0, 1.0)],
            "reference_only": cells[(1.0, 0.0)],
            "k3_only": cells[(0.0, 1.0)],
            "neither": cells[(0.0, 0.0)],
        },
        "task3_k3_regenerated": {
            **score(list(k3.values())),
            "avg_candidates": round(sum(len(r) for r in k3_rankings.values()) / len(ids), 3),
            "cve_level_95_locked_convention": interval,
            "label_set_level_95": clustered(k3_map),
        },
        "task3_paired_hits_at_10": {
            "fine_tuned_minus_fusion_stage_a_at_k20": paired(tuned20, fusion20),
            "k3_minus_k20_fine_tuned_stage_a": paired(k3_map, tuned20),
        },
        "task2_hits_at_10_by_label_frequency": {
            group: {"n": len(members), **{
                name: round(sum(1 for c in members if ranks[c] <= 10) / len(members), 6)
                for name, ranks in systems.items()
            }}
            for group, members in groups2.items()
        },
        "bootstrap": {"locked_seed": LOCKED_SEED, "label_set_resamples": N_CLUSTER, "label_set_seed": LOCKED_SEED},
    }
    ART.mkdir(parents=True, exist_ok=True)
    (ART / "label_frequency_report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    with (ART / "task3_k3_per_query_ranks_regenerated.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["cve_id", "path_label_count", "candidate_count", "k3_first_relevant_rank", "label_frequency_first_relevant_rank"])
        for cve in ids:
            writer.writerow([cve, len(test[cve]), len(k3_rankings[cve]), k3[cve] or "", ref3[cve] or ""])
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
