#!/usr/bin/env python3
"""Export a stratified sample of CVE-to-ATT&CK proxy paths.

Reads test CVE ids from experiments/splits/cve_cwe_splits.json and proxy paths from Neo4j. Draws up to --n CVEs (default 50, seed --seed) from single-path, multi-path, and fan-out groups. Writes outputs/proxy_label_sample_n<N>.tsv and outputs/proxy_label_sample_n<N>.json.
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

from neo4j import GraphDatabase
from cvekg.config import Settings, load_env_file

SPLITS_FILE = PROJECT_ROOT / "experiments" / "splits" / "cve_cwe_splits.json"
OUTPUT_DIR  = PROJECT_ROOT / "outputs"

# ── Cypher ────────────────────────────────────────────────────────────────────

Q_PROXY_PATHS = """
MATCH (v:Vulnerability)-[:HAS_WEAKNESS]->(w:Weakness)-[:EXPLOITED_BY]->
      (capec:AttackPattern)-[:GOLD_MAPS_TO]->(tech:AttackPattern)
WHERE v.id IN $cve_ids
  AND w.description IS NOT NULL AND trim(w.description) <> ''
  AND tech.id STARTS WITH 'T'
  AND coalesce(tech.source, '') = 'MITRE_ATTACK'
  AND coalesce(tech.revoked, false) = false
RETURN
  v.id                       AS cve_id,
  coalesce(v.description,'') AS cve_description,
  w.id                       AS cwe_id,
  coalesce(w.name,'')        AS cwe_name,
  capec.id                   AS capec_id,
  coalesce(capec.name,'')    AS capec_name,
  tech.id                    AS technique_id,
  coalesce(tech.name,'')     AS technique_name,
  coalesce(tech.description,'') AS technique_description
ORDER BY v.id, w.id, capec.id, tech.id
"""


def run(n: int = 50, seed: int = 42) -> None:
    load_env_file()
    settings = Settings.from_env()
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    splits = json.loads(SPLITS_FILE.read_text())
    test_ids: list[str] = splits["test"]
    print(f"Querying proxy paths for {len(test_ids)} test CVEs…")

    driver = GraphDatabase.driver(settings.neo4j_uri, auth=(settings.neo4j_user, settings.neo4j_password))
    rows: list[dict[str, Any]] = []
    try:
        with driver.session() as s:
            for r in s.run(Q_PROXY_PATHS, cve_ids=test_ids):
                rows.append(dict(r))
    finally:
        driver.close()

    print(f"  {len(rows)} proxy-path rows found (one row per CVE→CWE→CAPEC→ATT&CK path)")

    # ── Stratify ──────────────────────────────────────────────────────────────
    # Group by CVE → count distinct techniques per CVE
    from collections import defaultdict
    cve_paths: dict[str, list[dict]] = defaultdict(list)
    for r in rows:
        cve_paths[r["cve_id"]].append(r)

    single_path   = [cid for cid, paths in cve_paths.items() if len(paths) == 1]
    multi_path    = [cid for cid, paths in cve_paths.items() if 1 < len(paths) <= 5]
    fanout        = [cid for cid, paths in cve_paths.items() if len(paths) > 5]

    print(f"  Single-path CVEs:  {len(single_path)}")
    print(f"  Multi-path CVEs:   {len(multi_path)}")
    print(f"  Fan-out CVEs:      {len(fanout)}")

    rng = random.Random(seed)
    # Sample proportionally (at least n//3 per stratum if available)
    per_stratum = max(n // 3, 1)
    sample_single = rng.sample(single_path,  min(per_stratum, len(single_path)))
    sample_multi  = rng.sample(multi_path,   min(per_stratum, len(multi_path)))
    sample_fanout = rng.sample(fanout,        min(per_stratum, len(fanout)))
    sampled_cves  = set(sample_single + sample_multi + sample_fanout)

    # Top up to exactly n if needed (fill from remaining CVEs at random)
    remaining = list(set(cve_paths.keys()) - sampled_cves)
    rng.shuffle(remaining)
    extra = remaining[: max(0, n - len(sampled_cves))]
    sampled_cves.update(extra)
    sampled_cves = set(list(sampled_cves)[:n])

    # Collect one canonical row per sampled CVE (pick the first path for annotation)
    sampled_rows: list[dict[str, Any]] = []
    for cid in sorted(sampled_cves):
        paths = cve_paths[cid]
        chosen = paths[0]  # the rater annotates the primary (first) path
        chosen["n_paths_for_this_cve"] = len(paths)
        chosen["stratum"] = (
            "single" if len(paths) == 1 else
            "multi"  if len(paths) <= 5 else
            "fanout"
        )
        sampled_rows.append(chosen)

    print(f"\nSelected {len(sampled_rows)} CVEs for annotation (target: {n})")

    # ── TSV for annotators ────────────────────────────────────────────────────
    tsv_cols = [
        "row_id", "cve_id", "cve_description",
        "cwe_id", "cwe_name",
        "capec_id", "capec_name",
        "technique_id", "technique_name",
        # annotation columns (empty — filled by rater)
        "rater_judgment",    # 1=Correct, 0=Incorrect, ?=Unsure
        "rater_notes",
    ]
    tsv_path = OUTPUT_DIR / f"proxy_label_sample_n{n}.tsv"
    with tsv_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=tsv_cols, delimiter="\t", extrasaction="ignore")
        w.writeheader()
        for i, r in enumerate(sampled_rows, 1):
            r["row_id"] = i
            r["rater_judgment"] = ""
            r["rater_notes"] = ""
            w.writerow(r)

    # ── JSON with full metadata ────────────────────────────────────────────────
    json_path = OUTPUT_DIR / f"proxy_label_sample_n{n}.json"
    json_path.write_text(json.dumps({
        "phase": "proxy_label_sample",
        "description": "Proxy label manual validation sample",
        "run_at": datetime.now(timezone.utc).isoformat(),
        "n_sampled": len(sampled_rows),
        "seed": seed,
        "splits_file": str(SPLITS_FILE),
        "stratification": {
            "single_path_cves": len(single_path),
            "multi_path_cves": len(multi_path),
            "fanout_cves": len(fanout),
        },
        "rows": sampled_rows,
        "annotation_instructions": (
            "For each row, read the CVE description and the ATT&CK technique name+description. "
            "Judge whether the technique is a plausible attack vector described by or implied by the CVE. "
            "Mark rater_judgment=1 (correct), 0 (incorrect), or ? (unsure)."
        ),
    }, indent=2, ensure_ascii=False), encoding="utf-8")

    print(f"\nOutputs:")
    print(f"  Annotation TSV: {tsv_path}")
    print(f"  Metadata JSON:  {json_path}")
    print(f"\nAnnotation instructions:")
    print("  Rate each row as 1 (correct proxy label), 0 (incorrect), or ? (unsure).")


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Export a stratified proxy-label sample")
    p.add_argument("--n",    type=int, default=50,  help="Number of CVEs to sample (default 50)")
    p.add_argument("--seed", type=int, default=42,  help="Random seed (default 42)")
    return p.parse_args()


if __name__ == "__main__":
    a = parse_args()
    run(n=a.n, seed=a.seed)
