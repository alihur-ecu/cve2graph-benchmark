#!/usr/bin/env python3
"""Count where locked test CVEs leave the Task 3 proxy chain.

Reads test ids from experiments/splits/cve_cwe_splits.json and queries Neo4j for CVE-to-CWE, CWE-to-CAPEC, and CAPEC-to-ATT&CK hops. Writes outputs/task3_attrition_funnel.json and outputs/task3_attrition_funnel.csv.
"""

from __future__ import annotations

import csv
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from neo4j import GraphDatabase
from cvekg.config import Settings, load_env_file

SPLITS_FILE = PROJECT_ROOT / "experiments" / "splits" / "cve_cwe_splits.json"
OUTPUT_DIR  = PROJECT_ROOT / "outputs"

# ── Cypher ────────────────────────────────────────────────────────────────────

# Step 1: How many test CVEs have ≥1 HAS_WEAKNESS edge to a rankable CWE?
Q_HAS_CWE = """
MATCH (v:Vulnerability)-[:HAS_WEAKNESS]->(w:Weakness)
WHERE v.id IN $cve_ids
  AND w.description IS NOT NULL AND trim(w.description) <> ''
RETURN count(DISTINCT v.id) AS n_with_cwe
"""

# Step 2: Of those, how many reach ≥1 CAPEC via EXPLOITED_BY?
Q_REACHES_CAPEC = """
MATCH (v:Vulnerability)-[:HAS_WEAKNESS]->(w:Weakness)-[:EXPLOITED_BY]->(capec:AttackPattern)
WHERE v.id IN $cve_ids
  AND w.description IS NOT NULL AND trim(w.description) <> ''
RETURN count(DISTINCT v.id) AS n_reaches_capec
"""

# Step 3: Of those, how many reach ≥1 non-revoked ATT&CK technique via GOLD_MAPS_TO?
Q_REACHES_ATTACK = """
MATCH (v:Vulnerability)-[:HAS_WEAKNESS]->(w:Weakness)-[:EXPLOITED_BY]->
      (capec:AttackPattern)-[:GOLD_MAPS_TO]->(tech:AttackPattern)
WHERE v.id IN $cve_ids
  AND w.description IS NOT NULL AND trim(w.description) <> ''
  AND tech.id STARTS WITH 'T'
  AND coalesce(tech.source, '') = 'MITRE_ATTACK'
  AND coalesce(tech.revoked, false) = false
RETURN count(DISTINCT v.id) AS n_reaches_attack
"""

# Detailed breakdown: how many test CVEs have NO CWE at all in NVD?
Q_NO_CWE_AT_ALL = """
MATCH (v:Vulnerability)
WHERE v.id IN $cve_ids
  AND NOT (v)-[:HAS_WEAKNESS]->()
RETURN count(v) AS n_no_cwe
"""

# How many have a CWE but it lacks description (not rankable)?
Q_CWE_NO_DESC = """
MATCH (v:Vulnerability)-[:HAS_WEAKNESS]->(w:Weakness)
WHERE v.id IN $cve_ids
  AND (w.description IS NULL OR trim(w.description) = '')
WITH DISTINCT v.id AS cve_id
WHERE NOT EXISTS {
  MATCH (vv:Vulnerability)-[:HAS_WEAKNESS]->(w2:Weakness)
  WHERE vv.id = cve_id
    AND w2.description IS NOT NULL AND trim(w2.description) <> ''
}
RETURN count(cve_id) AS n_cwe_no_desc
"""

# How many have rankable CWE but no CAPEC bridge?
Q_NO_CAPEC_BRIDGE = """
MATCH (v:Vulnerability)-[:HAS_WEAKNESS]->(w:Weakness)
WHERE v.id IN $cve_ids
  AND w.description IS NOT NULL AND trim(w.description) <> ''
  AND NOT (w)-[:EXPLOITED_BY]->(:AttackPattern)
WITH DISTINCT v.id AS cve_id
// Exclude those that DO reach CAPEC
WHERE NOT EXISTS {
  MATCH (vv:Vulnerability)-[:HAS_WEAKNESS]->(ww:Weakness)-[:EXPLOITED_BY]->(:AttackPattern)
  WHERE vv.id = cve_id AND ww.description IS NOT NULL
}
RETURN count(cve_id) AS n_no_capec_bridge
"""

# How many reach CAPEC but all GOLD_MAPS_TO targets are revoked or absent?
Q_NO_GOLD_ATTACK = """
MATCH (v:Vulnerability)-[:HAS_WEAKNESS]->(w:Weakness)-[:EXPLOITED_BY]->(capec:AttackPattern)
WHERE v.id IN $cve_ids
  AND w.description IS NOT NULL AND trim(w.description) <> ''
WITH DISTINCT v.id AS cve_id
WHERE NOT EXISTS {
  MATCH (vv:Vulnerability)-[:HAS_WEAKNESS]->(ww:Weakness)-[:EXPLOITED_BY]->
        (c2:AttackPattern)-[:GOLD_MAPS_TO]->(t:AttackPattern)
  WHERE vv.id = cve_id
    AND ww.description IS NOT NULL
    AND t.id STARTS WITH 'T'
    AND coalesce(t.source,'') = 'MITRE_ATTACK'
    AND coalesce(t.revoked, false) = false
}
RETURN count(cve_id) AS n_no_gold_attack
"""


def run() -> None:
    load_env_file()
    settings = Settings.from_env()
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    # Load the 2,000 test CVE IDs from the locked split
    splits = json.loads(SPLITS_FILE.read_text())
    test_ids: list[str] = splits["test"]
    n_total = len(test_ids)
    print(f"Analysing Task 3 attrition for {n_total} test CVEs…")

    driver = GraphDatabase.driver(settings.neo4j_uri, auth=(settings.neo4j_user, settings.neo4j_password))
    try:
        with driver.session() as s:
            def q(cypher: str, key: str) -> int:
                row = s.run(cypher, cve_ids=test_ids).single()
                return int(row[key]) if row else 0

            n_with_cwe        = q(Q_HAS_CWE,         "n_with_cwe")
            n_reaches_capec   = q(Q_REACHES_CAPEC,    "n_reaches_capec")
            n_reaches_attack  = q(Q_REACHES_ATTACK,   "n_reaches_attack")
            n_no_cwe          = q(Q_NO_CWE_AT_ALL,    "n_no_cwe")
            n_cwe_no_desc     = q(Q_CWE_NO_DESC,      "n_cwe_no_desc")
    finally:
        driver.close()

    # Derived counts
    n_no_capec   = n_with_cwe - n_reaches_capec
    n_no_gold    = n_reaches_capec - n_reaches_attack
    n_unevaluable = n_total - n_reaches_attack

    print("\n── Task 3 Attrition Funnel ──────────────────────────────")
    print(f"  Total test CVEs:                      {n_total:>5}")
    print(f"  Have ≥1 rankable CWE (HAS_WEAKNESS):  {n_with_cwe:>5}  (−{n_total - n_with_cwe} = no CWE or CWE lacks description)")
    print(f"    └─ No CWE in NVD at all:             {n_no_cwe:>5}")
    print(f"    └─ CWE present but no description:   {n_cwe_no_desc:>5}")
    print(f"  Reach ≥1 CAPEC (EXPLOITED_BY bridge): {n_reaches_capec:>5}  (−{n_no_capec} = CWE exists but no CAPEC XML mapping)")
    print(f"  Reach ≥1 ATT&CK (GOLD_MAPS_TO):       {n_reaches_attack:>5}  (−{n_no_gold} = CAPEC reached but no ATT&CK gold label)")
    print(f"  ──────────────────────────────────────────")
    print(f"  Evaluable for Task 3:                 {n_reaches_attack:>5}")
    print(f"  Unevaluable (any hop fails):          {n_unevaluable:>5}")

    # Bottleneck assessment
    bottlenecks = [
        ("NVD CWE labelling", n_total - n_with_cwe),
        ("CAPEC XML bridge (MITRE maintenance)", n_no_capec),
        ("CAPEC→ATT&CK gold mapping", n_no_gold),
    ]
    dominant = max(bottlenecks, key=lambda x: x[1])
    print(f"\n  Dominant bottleneck: {dominant[0]} (−{dominant[1]} CVEs, {dominant[1]/n_unevaluable*100:.1f}% of attrition)")

    result = {
        "phase": "task3_attrition_funnel",
        "description": "Task 3 attrition funnel breakdown",
        "run_at": datetime.now(timezone.utc).isoformat(),
        "n_test_cves": n_total,
        "funnel": {
            "n_have_rankable_cwe":   n_with_cwe,
            "n_reach_capec_bridge":  n_reaches_capec,
            "n_reach_attack_gold":   n_reaches_attack,
        },
        "attrition": {
            "no_cwe_in_nvd":             n_no_cwe,
            "cwe_present_no_description": n_cwe_no_desc,
            "cwe_present_no_capec_bridge": n_no_capec,
            "capec_reached_no_gold_attack": n_no_gold,
            "total_unevaluable": n_unevaluable,
        },
        "bottleneck_ranking": sorted(bottlenecks, key=lambda x: -x[1]),
        "paper_note": (
            "Add to Table 2 §4.1 footnote §: "
            f"Of the {n_unevaluable} unevaluable Task 3 CVEs, "
            f"{n_total - n_with_cwe} lack a rankable CWE label (NVD bottleneck), "
            f"{n_no_capec} have a CWE but no CAPEC EXPLOITED_BY bridge (MITRE XML maintenance gap), "
            f"and {n_no_gold} reach CAPEC but have no GOLD_MAPS_TO ATT&CK target (CAPEC→ATT&CK coverage gap)."
        ),
    }

    json_path = OUTPUT_DIR / "task3_attrition_funnel.json"
    json_path.write_text(json.dumps(result, indent=2), encoding="utf-8")

    csv_path = OUTPUT_DIR / "task3_attrition_funnel.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["stage", "count", "pct_of_total", "drop_from_prev"])
        prev = n_total
        for label, count, drop in [
            ("Total test CVEs", n_total, 0),
            ("Have rankable CWE (NVD label)", n_with_cwe, n_total - n_with_cwe),
            ("Reach CAPEC bridge (EXPLOITED_BY)", n_reaches_capec, n_no_capec),
            ("Reach ATT&CK gold (GOLD_MAPS_TO)", n_reaches_attack, n_no_gold),
        ]:
            w.writerow([label, count, f"{count/n_total*100:.1f}%", drop])

    print(f"\nOutputs: {json_path}  |  {csv_path}")
    print(f"\nPaper note for §4.1:\n  {result['paper_note']}")


if __name__ == "__main__":
    run()
