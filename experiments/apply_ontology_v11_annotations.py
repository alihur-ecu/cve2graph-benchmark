#!/usr/bin/env python3
"""Apply additive ontology v1.1 annotations to the live Neo4j graph.

This script is intentionally dry-run by default. It prepares the graph for
future GNN/OSINT work without breaking the paper-era schema:

- add sub-labels `:CAPEC` and `:Technique` to existing `:AttackPattern` nodes;
- add typed parallel adversary edges while preserving raw ATT&CK `:USES` edges:
  `(:ThreatActor)-[:USES_SOFTWARE]->(:Malware|:Tool)` and
  `(:Malware|:Tool)-[:IMPLEMENTS_TECHNIQUE]->(:AttackPattern:Technique)`.

Run with `--apply` only when you want to mutate the local Neo4j graph.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from neo4j import GraphDatabase

from cvekg.config import Settings


DRY_RUN_QUERIES = {
    "capec_sublabel_candidates": """
        MATCH (a:AttackPattern)
        WHERE a.id STARTS WITH 'CAPEC-'
        RETURN count(a) AS value
    """,
    "technique_sublabel_candidates": """
        MATCH (a:AttackPattern)
        WHERE a.id STARTS WITH 'T'
          AND coalesce(a.source, '') = 'MITRE_ATTACK'
        RETURN count(a) AS value
    """,
    "uses_software_edge_candidates": """
        MATCH (:ThreatActor)-[r:USES]->(software)
        WHERE software:Malware OR software:Tool
        RETURN count(r) AS value
    """,
    "implements_technique_edge_candidates": """
        MATCH (software)-[r:USES]->(technique:AttackPattern)
        WHERE (software:Malware OR software:Tool)
          AND technique.id STARTS WITH 'T'
          AND coalesce(technique.source, '') = 'MITRE_ATTACK'
        RETURN count(r) AS value
    """,
}


APPLY_QUERIES = {
    "capec_sublabel_nodes": """
        MATCH (a:AttackPattern)
        WHERE a.id STARTS WITH 'CAPEC-'
        SET a:CAPEC
        RETURN count(a) AS value
    """,
    "technique_sublabel_nodes": """
        MATCH (a:AttackPattern)
        WHERE a.id STARTS WITH 'T'
          AND coalesce(a.source, '') = 'MITRE_ATTACK'
        SET a:Technique
        RETURN count(a) AS value
    """,
    "uses_software_edges": """
        MATCH (actor:ThreatActor)-[source_rel:USES]->(software)
        WHERE software:Malware OR software:Tool
        MERGE (actor)-[typed:USES_SOFTWARE]->(software)
        SET typed.confidence_score = source_rel.confidence_score,
            typed.last_observed = source_rel.last_observed,
            typed.source = coalesce(source_rel.source, 'MITRE_ATTACK'),
            typed.derived_from_relationship = type(source_rel)
        RETURN count(typed) AS value
    """,
    "implements_technique_edges": """
        MATCH (software)-[source_rel:USES]->(technique:AttackPattern)
        WHERE (software:Malware OR software:Tool)
          AND technique.id STARTS WITH 'T'
          AND coalesce(technique.source, '') = 'MITRE_ATTACK'
        MERGE (software)-[typed:IMPLEMENTS_TECHNIQUE]->(technique)
        SET typed.confidence_score = source_rel.confidence_score,
            typed.last_observed = source_rel.last_observed,
            typed.source = coalesce(source_rel.source, 'MITRE_ATTACK'),
            typed.derived_from_relationship = type(source_rel)
        RETURN count(typed) AS value
    """,
}


INDEX_QUERIES = [
    "CREATE INDEX capec_id IF NOT EXISTS FOR (n:CAPEC) ON (n.id)",
    "CREATE INDEX technique_id IF NOT EXISTS FOR (n:Technique) ON (n.id)",
]


def run_query(session: Any, name: str, query: str) -> tuple[str, int]:
    row = session.run(query).single()
    return name, int(row["value"] if row else 0)


def run(apply: bool) -> None:
    settings = Settings.from_env()
    queries = APPLY_QUERIES if apply else DRY_RUN_QUERIES
    driver = GraphDatabase.driver(settings.neo4j_uri, auth=(settings.neo4j_user, settings.neo4j_password))
    try:
        with driver.session() as session:
            if apply:
                for query in INDEX_QUERIES:
                    session.run(query).consume()
            rows = [run_query(session, name, query) for name, query in queries.items()]
    finally:
        driver.close()

    mode = "APPLIED" if apply else "DRY RUN"
    print(f"Ontology v1.1 annotations: {mode}")
    for name, value in rows:
        print(f"  {name:<40} {value:,}")
    if not apply:
        print("\nNo graph changes were made. Re-run with --apply to mutate Neo4j.")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Apply additive ontology v1.1 annotations.")
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Mutate Neo4j. Omit for a dry-run count only.",
    )
    return parser.parse_args()


if __name__ == "__main__":
    run(apply=parse_args().apply)