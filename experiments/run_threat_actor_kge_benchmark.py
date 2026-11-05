#!/usr/bin/env python3
"""TransE and DistMult baselines for threat-actor to technique ranking.

Reads experiments/splits/threat_actor_attack_splits.json and actor-technique edges from Neo4j. --multipartite adds malware and tool bridge triples; --both runs both settings. Writes outputs/phase29_kge_benchmark.json and outputs/phase29_kge_benchmark_summary.csv.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

try:
    import numpy as np
    import torch
    from pykeen.pipeline import pipeline
    from pykeen.triples import TriplesFactory
except ImportError as exc:
    raise SystemExit(
        "Phase 29 requires: pip install pykeen\n"
        "(torch must already be installed with CUDA or CPU build)"
    ) from exc

from neo4j import GraphDatabase
from cvekg.config import Settings, load_env_file

# ── Constants ──────────────────────────────────────────────────────────────────

SPLITS_FILE = PROJECT_ROOT / "experiments" / "splits" / "threat_actor_attack_splits.json"
OUTPUT_DIR  = PROJECT_ROOT / "outputs"
KS = [1, 3, 5, 10]

# Training config — conservative defaults that work on small graphs
MODELS      = ["TransE", "DistMult"]
NUM_EPOCHS  = 200
BATCH_SIZE  = 256
EMBEDDING_DIM = 128
RANDOM_SEED = 42

# ── Neo4j queries ──────────────────────────────────────────────────────────────

ACTOR_TECHNIQUE_QUERY = """
MATCH (actor:ThreatActor)-[:USES_TECHNIQUE]->(tech:AttackPattern)
WHERE tech.id STARTS WITH 'T'
  AND coalesce(tech.source, '') = 'MITRE_ATTACK'
RETURN coalesce(actor.id, elementId(actor)) AS actor_id,
       tech.id AS technique_id
"""

ACTOR_MALWARE_QUERY = """
MATCH (actor:ThreatActor)-[r]->(mal)
WHERE (mal:Malware OR mal:Tool) AND type(r) IN ['USES', 'USES_MALWARE', 'USES_TOOL', 'USES_SOFTWARE']
RETURN coalesce(actor.id, elementId(actor)) AS actor_id,
       coalesce(mal.id, mal.name, elementId(mal)) AS software_id,
       CASE WHEN mal:Malware THEN 'USES_MALWARE' ELSE 'USES_TOOL' END AS rel_type
"""

MALWARE_TECHNIQUE_QUERY = """
MATCH (mal)-[r]->(tech:AttackPattern)
WHERE (mal:Malware OR mal:Tool) AND type(r) IN ['USES', 'USES_TECHNIQUE', 'IMPLEMENTS_TECHNIQUE']
  AND tech.id STARTS WITH 'T' AND coalesce(tech.source, '') = 'MITRE_ATTACK'
RETURN coalesce(mal.id, mal.name, elementId(mal)) AS software_id,
       tech.id AS technique_id,
       CASE WHEN mal:Malware THEN 'MALWARE_USES' ELSE 'TOOL_USES' END AS rel_type
"""

# ── Helpers ───────────────────────────────────────────────────────────────────

def load_split_edges(path: Path) -> tuple[list[tuple[str,str]], list[tuple[str,str]], list[tuple[str,str]]]:
    """Return (train_at, val_at, test_at) as lists of (actor_id, technique_id)."""
    doc = json.loads(path.read_text())
    train = [(r["actor_id"], r["technique_id"]) for r in doc.get("train_edges", [])]
    holdout = [(r["actor_id"], r["technique_id"]) for r in doc.get("holdout_edges", [])]
    # val split: use the val_test_splits file if present, else take first 33% of holdout
    val_splits_path = path.parent / "threat_actor_attack_val_test_splits.json"
    if val_splits_path.exists():
        vdoc = json.loads(val_splits_path.read_text())
        val = [(r["actor_id"], r["technique_id"]) for r in vdoc.get("val_edges", [])]
        test = [(r["actor_id"], r["technique_id"]) for r in vdoc.get("test_edges", [])]
    else:
        # fall back: treat all holdout as test (no val tuning possible)
        val = []
        test = holdout
    return train, val, test

def load_neo4j_topology(settings: Settings, multipartite: bool) -> list[tuple[str, str, str]]:
    """Return list of (head, relation, tail) string triples from Neo4j."""
    driver = GraphDatabase.driver(settings.neo4j_uri, auth=(settings.neo4j_user, settings.neo4j_password))
    triples: list[tuple[str, str, str]] = []
    try:
        with driver.session() as s:
            for r in s.run(ACTOR_TECHNIQUE_QUERY):
                triples.append((r["actor_id"], "USES_TECHNIQUE", r["technique_id"]))
            if multipartite:
                for r in s.run(ACTOR_MALWARE_QUERY):
                    triples.append((r["actor_id"], r["rel_type"], r["software_id"]))
                for r in s.run(MALWARE_TECHNIQUE_QUERY):
                    triples.append((r["software_id"], r["rel_type"], r["technique_id"]))
    finally:
        driver.close()
    return triples

def edges_to_triples(edges: list[tuple[str, str]], relation: str = "USES_TECHNIQUE") -> list[tuple[str, str, str]]:
    return [(a, relation, t) for a, t in edges]

def bootstrap_ci(values: list[float], n_boot: int = 1000) -> tuple[float, float]:
    rng = np.random.default_rng(42)
    means = np.array([np.mean(rng.choice(values, size=len(values), replace=True)) for _ in range(n_boot)])
    return float(np.percentile(means, 2.5)), float(np.percentile(means, 97.5))

# ── KGE evaluation ────────────────────────────────────────────────────────────

def evaluate_kge_on_holdout(
    model_name: str,
    train_triples: list[tuple[str, str, str]],
    val_triples: list[tuple[str, str, str]],
    test_triples: list[tuple[str, str, str]],
    all_technique_ids: list[str],
) -> dict[str, Any]:
    """Train a KGE model with PyKEEN and evaluate on test_triples."""
    device = "cuda" if torch.cuda.is_available() else "cpu"
    print(f"  [{model_name}] device={device}  train={len(train_triples)}  test={len(test_triples)}")

    # Build combined factory from all triples (entity/relation vocab must be global)
    all_triples = train_triples + val_triples + test_triples
    tf_all = TriplesFactory.from_labeled_triples(
        np.array(all_triples, dtype=str),
        create_inverse_triples=False,
    )

    # Create split factories sharing the same entity/relation vocab
    shared_kwargs = dict(
        entity_to_id=tf_all.entity_to_id,
        relation_to_id=tf_all.relation_to_id,
        create_inverse_triples=False,
    )
    tf_train = TriplesFactory.from_labeled_triples(
        np.array(train_triples, dtype=str), **shared_kwargs
    )
    tf_val = TriplesFactory.from_labeled_triples(
        np.array(val_triples, dtype=str), **shared_kwargs
    ) if val_triples else tf_train
    tf_test = TriplesFactory.from_labeled_triples(
        np.array(test_triples, dtype=str), **shared_kwargs
    )

    result = pipeline(
        training=tf_train,
        validation=tf_val,
        testing=tf_test,
        model=model_name,
        model_kwargs=dict(embedding_dim=EMBEDDING_DIM),
        training_kwargs=dict(num_epochs=NUM_EPOCHS, batch_size=BATCH_SIZE, use_tqdm_batch=False),
        optimizer="Adam",
        optimizer_kwargs=dict(lr=1e-3),
        random_seed=RANDOM_SEED,
        device=device,
    )

    # Extract per-query hits from PyKEEN result
    pykeen_metrics = result.metric_results.to_dict()

    # Also compute our own per-holdout-edge hits for bootstrap CIs
    # (PyKEEN's tail ranking restricted to technique entities)
    model_obj = result.model
    model_obj.eval()

    technique_ids_set = set(all_technique_ids)
    # entity index for each technique
    entity_to_id = tf_all.entity_to_id
    technique_indices = torch.tensor(
        [entity_to_id[t] for t in all_technique_ids if t in entity_to_id],
        dtype=torch.long,
    )

    per_query: list[dict[str, float]] = []
    uses_technique_rid = tf_all.relation_to_id.get("USES_TECHNIQUE", 0)
    with torch.no_grad():
        for actor_id, _, technique_id in test_triples:
            if actor_id not in entity_to_id or technique_id not in entity_to_id:
                continue
            # score_t expects a (batch, 2) hr_batch tensor: [[h_id, r_id]]
            hr_batch = torch.tensor(
                [[entity_to_id[actor_id], uses_technique_rid]], dtype=torch.long
            )
            # Score all technique candidates
            scores = model_obj.score_t(hr_batch).squeeze()  # (num_entities,)
            tech_scores = scores[technique_indices].cpu().numpy()
            ranked_techniques = [all_technique_ids[i] for i in np.argsort(-tech_scores)]
            gold = {technique_id}
            best_rank = None
            for rank_i, tid in enumerate(ranked_techniques, 1):
                if tid in gold:
                    best_rank = rank_i
                    break
            mrr = 1.0 / best_rank if best_rank else 0.0
            per_query.append({
                "mrr": mrr,
                "hits@1":  1.0 if best_rank and best_rank <= 1  else 0.0,
                "hits@3":  1.0 if best_rank and best_rank <= 3  else 0.0,
                "hits@5":  1.0 if best_rank and best_rank <= 5  else 0.0,
                "hits@10": 1.0 if best_rank and best_rank <= 10 else 0.0,
            })

    agg: dict[str, Any] = {}
    for k in ["mrr", "hits@1", "hits@3", "hits@5", "hits@10"]:
        vals = [r[k] for r in per_query]
        mean = float(np.mean(vals)) if vals else 0.0
        lo, hi = bootstrap_ci(vals) if vals else (0.0, 0.0)
        agg[k] = mean
        agg[f"{k}_ci95"] = [lo, hi]

    agg["n_evaluated"] = len(per_query)
    agg["pykeen_summary"] = {k: v for k, v in pykeen_metrics.items() if "hits_at_10" in k or "mean_reciprocal_rank" in k}
    return agg

# ── Main ──────────────────────────────────────────────────────────────────────

def run(args: argparse.Namespace) -> None:
    load_env_file()
    settings = Settings.from_env()
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    print("Loading locked splits from", SPLITS_FILE)
    train_edges, val_edges, test_edges = load_split_edges(SPLITS_FILE)
    print(f"  train={len(train_edges)}  val={len(val_edges)}  test={len(test_edges)}")

    settings_actor_only = not args.multipartite
    run_both = args.both

    results: dict[str, Any] = {
        "phase": 29,
        "description": "KGE baselines (TransE, DistMult) for Task 4",
        "splits_file": str(SPLITS_FILE),
        "n_train": len(train_edges),
        "n_val": len(val_edges),
        "n_test": len(test_edges),
        "models": MODELS,
        "embedding_dim": EMBEDDING_DIM,
        "num_epochs": NUM_EPOCHS,
        "random_seed": RANDOM_SEED,
        "run_at": datetime.now(timezone.utc).isoformat(),
        "settings": {},
    }

    for setting_name, use_multipartite in (
        [("actor_technique_only", False), ("multipartite", True)] if run_both
        else [("multipartite" if args.multipartite else "actor_technique_only", args.multipartite)]
    ):
        print(f"\n=== Setting: {setting_name} ===")
        print("Loading topology from Neo4j…")
        all_triples = load_neo4j_topology(settings, multipartite=use_multipartite)
        print(f"  Total triples (incl. bridge): {len(all_triples)}")

        # Restrict train/test triples to those with actor→technique relation only
        train_triples = edges_to_triples(train_edges)
        val_triples   = edges_to_triples(val_edges)
        test_triples  = edges_to_triples(test_edges)

        if use_multipartite:
            # Include bridge triples in training only
            bridge_triples = [t for t in all_triples if t[1] != "USES_TECHNIQUE"]
            train_triples = train_triples + bridge_triples

        # All technique IDs (candidate universe)
        technique_ids = sorted({tail for _, rel, tail in all_triples if rel == "USES_TECHNIQUE"})
        print(f"  Technique candidate universe: {len(technique_ids)}")

        setting_results: dict[str, Any] = {}
        for model_name in MODELS:
            print(f"\nTraining {model_name}…")
            try:
                agg = evaluate_kge_on_holdout(
                    model_name, train_triples, val_triples, test_triples, technique_ids
                )
                setting_results[model_name] = agg
                print(f"  {model_name} Hits@10={agg['hits@10']:.4f}  MRR={agg['mrr']:.4f}")
            except Exception as exc:
                print(f"  {model_name} FAILED: {exc}")
                setting_results[model_name] = {"error": str(exc)}

        results["settings"][setting_name] = setting_results

    # Write outputs
    json_path = OUTPUT_DIR / "phase29_kge_benchmark.json"
    json_path.write_text(json.dumps(results, indent=2), encoding="utf-8")

    # Summary CSV
    csv_path = OUTPUT_DIR / "phase29_kge_benchmark_summary.csv"
    rows = []
    for setting_name, setting_data in results["settings"].items():
        for model_name, metrics in setting_data.items():
            if "error" in metrics:
                continue
            rows.append({
                "setting": setting_name,
                "model": model_name,
                "hits@1":  metrics.get("hits@1",  ""),
                "hits@3":  metrics.get("hits@3",  ""),
                "hits@5":  metrics.get("hits@5",  ""),
                "hits@10": metrics.get("hits@10", ""),
                "mrr":     metrics.get("mrr",     ""),
                "hits@10_ci_lo": metrics.get("hits@10_ci95", ["",""])[0],
                "hits@10_ci_hi": metrics.get("hits@10_ci95", ["",""])[1],
            })
    if rows:
        with csv_path.open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            w.writeheader()
            w.writerows(rows)

    print("\n── Phase 29 Summary ───────────────────────────────────────")
    for setting_name, setting_data in results["settings"].items():
        print(f"  Setting: {setting_name}")
        for model_name, metrics in setting_data.items():
            if "error" in metrics:
                print(f"    {model_name}: ERROR — {metrics['error']}")
            else:
                ci = metrics.get("hits@10_ci95", ["?","?"])
                print(f"    {model_name}: Hits@10={metrics['hits@10']:.4f}  MRR={metrics['mrr']:.4f}  CI=[{ci[0]:.4f},{ci[1]:.4f}]")
    print(f"\n  Reference (PPMI/SVD multipartite):  Hits@10=0.0891  MRR=0.0416")
    print(f"  Reference (technique popularity):   Hits@10=0.2272  MRR=~0.09")
    print(f"\nOutputs: {json_path}  |  {csv_path}")


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Phase 29 — KGE baselines (TransE, DistMult) for Task 4")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--multipartite", action="store_true",
                   help="Include malware/tool bridge triples in training (mirrors multipartite PPMI setting)")
    g.add_argument("--both", action="store_true",
                   help="Run both actor-only and multipartite settings")
    p.add_argument("--epochs", type=int, default=NUM_EPOCHS)
    p.add_argument("--embedding-dim", type=int, default=EMBEDDING_DIM)
    return p.parse_args()


if __name__ == "__main__":
    run(parse_args())
