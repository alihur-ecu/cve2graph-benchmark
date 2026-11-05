"""Validation checks for the Neo4j cybersecurity knowledge graph."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from neo4j import GraphDatabase

from .config import Settings


@dataclass(frozen=True)
class ValidationCheck:
    name: str
    severity: str
    value: Any
    details: str


COUNT_NODES_BY_LABEL = """
MATCH (n)
RETURN labels(n)[0] AS label, count(*) AS count
ORDER BY label
"""

COUNT_RELATIONSHIPS_BY_TYPE = """
MATCH ()-[r]->()
RETURN type(r) AS relationship_type, count(*) AS count
ORDER BY relationship_type
"""

CHECKS = [
    (
        "vulnerabilities_loaded",
        "MATCH (v:Vulnerability) RETURN count(v) AS value",
        "FAIL",
        "At least one :Vulnerability should exist. NVD is the core anchor.",
    ),
    (
        "out_of_scope_vulnerabilities",
        """
        MATCH (v:Vulnerability)
          WHERE (coalesce(v.published_date, '') < '2023-01-01'
              OR coalesce(v.cvss_v3_score, 0.0) < 7.0)
             AND NOT v:PublicBenchmarkCVE
             AND NOT v:HistoricalCVE
        RETURN count(v) AS value
        """,
        "WARN",
        "Should be 0 after a clean bounded rebuild, excluding public benchmark overlap and Phase-22 historical CVEs.",
    ),
    (
        "public_benchmark_cves",
        "MATCH (v:PublicBenchmarkCVE) RETURN count(v) AS value",
        "INFO",
        "Public CVE2ATT-CK overlap CVEs loaded outside the main 2023+ graph scope.",
    ),
    (
        "benchmark_dataset_nodes",
        "MATCH (d:BenchmarkDataset) RETURN count(d) AS value",
        "INFO",
        "Benchmark dataset metadata nodes used to scope external evaluation additions.",
    ),
    (
        "historical_cve_nodes",
        "MATCH (v:HistoricalCVE) RETURN count(v) AS value",
        "INFO",
        "Phase-22 historical CVEs (2008-2022, CVSS>=7.0). Non-zero after Phase 22 scale-up.",
    ),
    (
        "vulnerabilities_with_weakness",
        """
        MATCH (v:Vulnerability)-[r]->(:Weakness)
        WHERE type(r) = 'HAS_WEAKNESS'
        RETURN count(DISTINCT v) AS value
        """,
        "WARN",
        "Shows how many vulnerabilities are bridged to CWE weaknesses.",
    ),
    (
        "vulnerabilities_with_software",
        """
        MATCH (v:Vulnerability)-[r]->(:Software)
        WHERE type(r) = 'AFFECTS'
        RETURN count(DISTINCT v) AS value
        """,
        "WARN",
        "Shows how many vulnerabilities have CPE/software mappings.",
    ),
    (
        "epss_enriched_vulnerabilities",
        "MATCH (v:Vulnerability) WHERE v.epss_score IS NOT NULL RETURN count(v) AS value",
        "INFO",
        "Direct enrichment count from EPSS.",
    ),
    (
        "kev_enriched_vulnerabilities",
        "MATCH (v:Vulnerability) WHERE v.in_kev = true RETURN count(v) AS value",
        "INFO",
        "Direct enrichment count from CISA KEV.",
    ),
    (
        "exploitdb_enriched_vulnerabilities",
        "MATCH (v:Vulnerability) WHERE v.has_exploit_db = true RETURN count(v) AS value",
        "INFO",
        "Direct enrichment count from ExploitDB.",
    ),
    (
        "cwe_to_capec_edges",
        """
        MATCH (:Weakness)-[r]->(:AttackPattern)
        WHERE type(r) = 'EXPLOITED_BY'
        RETURN count(r) AS value
        """,
        "INFO",
        "Bridge count from CWE weaknesses to CAPEC attack patterns.",
    ),
    (
        "gold_capec_to_attack_edges",
        """
        MATCH (:AttackPattern)-[r]->(:AttackPattern)
        WHERE type(r) = 'GOLD_MAPS_TO'
        RETURN count(r) AS value
        """,
        "INFO",
        "Official CAPEC-side ATT&CK mapping count for benchmark labels.",
    ),
    (
        "candidate_capec_to_attack_edges",
        """
        MATCH (:AttackPattern)-[r]->(:AttackPattern)
        WHERE type(r) = 'CANDIDATE_MAPS_TO'
        RETURN count(r) AS value
        """,
        "INFO",
        "Algorithm-generated CAPEC-to-ATT&CK candidate mapping count.",
    ),
    (
        "accepted_capec_to_attack_edges",
        """
        MATCH (:AttackPattern)-[r]->(:AttackPattern)
        WHERE type(r) = 'MAPS_TO'
        RETURN count(r) AS value
        """,
        "INFO",
        "Human-accepted or operational CAPEC-to-ATT&CK mapping count.",
    ),
    (
        "threat_actor_technique_edges",
        """
        MATCH (:ThreatActor)-[r]->(:AttackPattern)
        WHERE type(r) = 'USES_TECHNIQUE'
        RETURN count(r) AS value
        """,
        "INFO",
        "Adversary layer count from MITRE ATT&CK intrusion sets to techniques.",
    ),
    (
        "malware_nodes_loaded",
        "MATCH (m:Malware) RETURN count(m) AS value",
        "WARN",
        "ATT&CK malware/software nodes used as adversary topology bridge entities.",
    ),
    (
        "tool_nodes_loaded",
        "MATCH (tool:Tool) RETURN count(tool) AS value",
        "WARN",
        "ATT&CK tool/software nodes used as adversary topology bridge entities.",
    ),
    (
        "threat_actor_software_edges",
        """
        MATCH (:ThreatActor)-[r]->(software)
        WHERE type(r) = 'USES' AND (software:Malware OR software:Tool)
        RETURN count(r) AS value
        """,
        "WARN",
        "ThreatActor→Malware/Tool USES bridge edges from ATT&CK STIX.",
    ),
    (
        "software_technique_edges",
        """
        MATCH (software)-[r]->(:AttackPattern)
        WHERE type(r) = 'USES' AND (software:Malware OR software:Tool)
        RETURN count(r) AS value
        """,
        "WARN",
        "Malware/Tool→Technique USES bridge edges from ATT&CK STIX.",
    ),
    (
        "tactic_nodes_loaded",
        "MATCH (t:Tactic) RETURN count(t) AS value",
        "WARN",
        "ATT&CK tactic nodes (TA0001-TA004x etc.). Requires ATT&CK enrichment pass.",
    ),
    (
        "technique_tactic_edges",
        """
        MATCH (:AttackPattern)-[r]->(:Tactic)
        WHERE type(r) = 'BELONGS_TO_TACTIC'
        RETURN count(r) AS value
        """,
        "WARN",
        "Technique→Tactic edges linking every ATT&CK technique to its kill-chain phase.",
    ),
    (
        "capec_hierarchy_edges",
        """
        MATCH (:AttackPattern)-[r]->(:AttackPattern)
        WHERE type(r) = 'CAPEC_CHILD_OF'
        RETURN count(r) AS value
        """,
        "WARN",
        "CAPEC parent/child hierarchy edges (e.g. Blind SQL Injection ChildOf SQL Injection).",
    ),
    (
        "capec_sublabel_nodes",
        "MATCH (c:CAPEC) RETURN count(c) AS value",
        "INFO",
        "Additive v1.1 sublabel for CAPEC attack pattern nodes.",
    ),
    (
        "technique_sublabel_nodes",
        "MATCH (t:Technique) RETURN count(t) AS value",
        "INFO",
        "Additive v1.1 sublabel for ATT&CK technique nodes.",
    ),
    (
        "typed_uses_software_edges",
        """
        MATCH (:ThreatActor)-[r:USES_SOFTWARE]->(software)
        WHERE software:Malware OR software:Tool
        RETURN count(r) AS value
        """,
        "INFO",
        "Typed v1.1 ThreatActor to Malware/Tool relationship parallel to raw ATT&CK USES edges.",
    ),
    (
        "typed_implements_technique_edges",
        """
        MATCH (software)-[r:IMPLEMENTS_TECHNIQUE]->(:Technique)
        WHERE software:Malware OR software:Tool
        RETURN count(r) AS value
        """,
        "INFO",
        "Typed v1.1 Malware/Tool to Technique relationship parallel to raw ATT&CK USES edges.",
    ),
    (
        "cvss_components_populated",
        """
        MATCH (v:Vulnerability)
        WHERE v.cvss_vector IS NOT NULL AND v.cvss_vector <> ''
        WITH count(v) AS total,
             count(CASE WHEN v.cvss_av IS NOT NULL AND v.cvss_av <> '' THEN 1 END) AS enriched
        RETURN CASE WHEN total = 0 THEN 0 ELSE toInteger(enriched * 100 / total) END AS value
        """,
        "WARN",
        "Percentage of CVEs with CVSS vector that also have parsed component properties (cvss_av etc.).",
    ),
]


def run_validation(settings: Settings | None = None) -> int:
    settings = settings or Settings.from_env()
    driver = GraphDatabase.driver(
        settings.neo4j_uri,
        auth=(settings.neo4j_user, settings.neo4j_password),
    )

    try:
        with driver.session() as session:
            print("Neo4j Graph Validation")
            print("\nNode counts")
            node_counts = session.run(COUNT_NODES_BY_LABEL).data()
            for row in node_counts:
                print(f"  {row['label']:<24} {row['count']}")

            print("\nRelationship counts")
            rel_counts = session.run(COUNT_RELATIONSHIPS_BY_TYPE).data()
            for row in rel_counts:
                print(f"  {row['relationship_type']:<24} {row['count']}")

            print("\nQuality checks")
            failures = 0
            for name, query, severity, details in CHECKS:
                value = session.run(query).single()["value"]
                status = status_for(name, severity, value)
                if status == "FAIL":
                    failures += 1
                print(f"  {status:<5} {name:<36} {value}  {details}")

            return 1 if failures else 0
    finally:
        driver.close()


def status_for(name: str, severity: str, value: Any) -> str:
    if name == "vulnerabilities_loaded" and int(value) == 0:
        return "FAIL"
    if name == "out_of_scope_vulnerabilities":
        return "WARN" if int(value) > 0 else "OK"
    if name == "cvss_components_populated":
        # value is a percentage; warn when below 95%
        return "WARN" if int(value) < 95 else "OK"
    if severity == "WARN" and int(value) == 0:
        return "WARN"
    return "OK"
