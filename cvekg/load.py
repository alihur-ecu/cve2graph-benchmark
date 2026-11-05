"""Batched Neo4j load layer using idempotent MERGE + UNWIND queries."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from neo4j import Driver, GraphDatabase, Session, Transaction

from .config import Settings
from .transform import chunked

CONSTRAINTS = [
    "CREATE CONSTRAINT vulnerability_id IF NOT EXISTS FOR (n:Vulnerability) REQUIRE n.id IS UNIQUE",
    "CREATE CONSTRAINT weakness_id IF NOT EXISTS FOR (n:Weakness) REQUIRE n.id IS UNIQUE",
    "CREATE CONSTRAINT software_cpe_uri IF NOT EXISTS FOR (n:Software) REQUIRE n.cpe_uri IS UNIQUE",
    "CREATE CONSTRAINT attack_pattern_id IF NOT EXISTS FOR (n:AttackPattern) REQUIRE n.id IS UNIQUE",
    "CREATE CONSTRAINT threat_actor_id IF NOT EXISTS FOR (n:ThreatActor) REQUIRE n.id IS UNIQUE",
    "CREATE CONSTRAINT malware_id IF NOT EXISTS FOR (n:Malware) REQUIRE n.id IS UNIQUE",
    "CREATE CONSTRAINT tool_id IF NOT EXISTS FOR (n:Tool) REQUIRE n.id IS UNIQUE",
    "CREATE CONSTRAINT mitigation_id IF NOT EXISTS FOR (n:Mitigation) REQUIRE n.id IS UNIQUE",
    "CREATE CONSTRAINT tactic_id IF NOT EXISTS FOR (n:Tactic) REQUIRE n.id IS UNIQUE",
]

LOAD_VULNERABILITIES = """
UNWIND $rows AS row
MERGE (v:Vulnerability {id: row.id})
ON CREATE SET
  v.in_kev = false,
  v.has_exploit_db = false,
  v.created_from = row.source
SET
  v.description = row.description,
  v.published_date = row.published_date,
  v.last_modified_date = row.last_modified_date,
  v.cvss_v3_score = row.cvss_v3_score,
  v.cvss_vector = row.cvss_vector,
  v.severity = row.severity,
  v.source = row.source,
  v.cvss_av = row.cvss_av,
  v.cvss_ac = row.cvss_ac,
  v.cvss_pr = row.cvss_pr,
  v.cvss_ui = row.cvss_ui,
  v.cvss_scope = row.cvss_scope,
  v.cvss_c = row.cvss_c,
  v.cvss_i = row.cvss_i,
  v.cvss_a = row.cvss_a
"""

LOAD_WEAKNESSES = """
UNWIND $rows AS row
MERGE (w:Weakness {id: row.id})
SET
  w.name = CASE WHEN row.name <> '' THEN row.name ELSE coalesce(w.name, '') END,
  w.description = CASE WHEN row.description <> '' THEN row.description ELSE coalesce(w.description, '') END,
  w.abstraction_level = CASE
    WHEN row.abstraction_level <> '' THEN row.abstraction_level
    ELSE coalesce(w.abstraction_level, '')
  END,
  w.source = coalesce(row.source, w.source)
"""

LOAD_SOFTWARE = """
UNWIND $rows AS row
MERGE (s:Software {cpe_uri: row.cpe_uri})
SET
  s.vendor = row.vendor,
  s.product = row.product,
  s.version = row.version,
  s.target_sw = row.target_sw,
  s.target_hw = row.target_hw
"""

LOAD_MITIGATIONS = """
UNWIND $rows AS row
MERGE (m:Mitigation {id: row.id})
SET
  m.description = row.description,
  m.url = row.url,
  m.type = row.type,
  m.source = row.source
"""

LOAD_ATTACK_PATTERNS = """
UNWIND $rows AS row
MERGE (a:AttackPattern {id: row.id})
SET
  a.name = row.name,
  a.description = row.description,
  a.x_mitre_platforms = coalesce(row.x_mitre_platforms, []),
  a.kill_chain_phase = row.kill_chain_phase,
  a.source = row.source
"""

LOAD_THREAT_ACTORS = """
UNWIND $rows AS row
MERGE (t:ThreatActor {id: row.id})
SET
  t.name = row.name,
  t.aliases = coalesce(row.aliases, []),
  t.motivation = row.motivation,
  t.country_origin = row.country_origin,
  t.source = row.source
"""

LOAD_MALWARE = """
UNWIND $rows AS row
MERGE (m:Malware {id: row.id})
SET
  m.name = row.name,
  m.description = row.description,
  m.aliases = coalesce(row.aliases, []),
  m.malware_types = coalesce(row.malware_types, []),
  m.platforms = coalesce(row.platforms, []),
  m.is_family = coalesce(row.is_family, false),
  m.source = row.source
"""

LOAD_TOOLS = """
UNWIND $rows AS row
MERGE (t:Tool {id: row.id})
SET
  t.name = row.name,
  t.description = row.description,
  t.aliases = coalesce(row.aliases, []),
  t.tool_types = coalesce(row.tool_types, []),
  t.platforms = coalesce(row.platforms, []),
  t.source = row.source
"""

UPDATE_KEV = """
UNWIND $rows AS row
MATCH (v:Vulnerability {id: row.id})
SET
  v.in_kev = true,
  v.kev_vendor_project = row.kev_vendor_project,
  v.kev_product = row.kev_product,
  v.kev_vulnerability_name = row.kev_vulnerability_name,
  v.kev_date_added = row.kev_date_added,
  v.kev_due_date = row.kev_due_date,
  v.known_ransomware_campaign_use = row.known_ransomware_campaign_use
"""

UPDATE_EPSS = """
UNWIND $rows AS row
MATCH (v:Vulnerability {id: row.id})
SET
  v.epss_score = row.epss_score,
  v.epss_percentile = row.epss_percentile
"""

UPDATE_EXPLOITDB = """
UNWIND $rows AS row
MATCH (v:Vulnerability {id: row.id})
SET
  v.has_exploit_db = true,
  v.exploitdb_ids = reduce(
    ids = [],
    item IN coalesce(v.exploitdb_ids, []) + row.exploitdb_ids |
    CASE WHEN item IN ids THEN ids ELSE ids + item END
  ),
  v.exploitdb_urls = reduce(
    urls = [],
    item IN coalesce(v.exploitdb_urls, []) + row.exploitdb_urls |
    CASE WHEN item IN urls THEN urls ELSE urls + item END
  )
WITH v
SET v.exploitdb_count = size(v.exploitdb_ids)
"""

LOAD_HAS_WEAKNESS = """
UNWIND $rows AS row
MATCH (v:Vulnerability {id: row.vulnerability_id})
MERGE (w:Weakness {id: row.weakness_id})
ON CREATE SET w.name = '', w.description = '', w.abstraction_level = '', w.source = 'NVD'
MERGE (v)-[r:HAS_WEAKNESS]->(w)
SET r.is_primary = row.is_primary
"""

LOAD_AFFECTS = """
UNWIND $rows AS row
MATCH (v:Vulnerability {id: row.vulnerability_id})
MATCH (s:Software {cpe_uri: row.cpe_uri})
MERGE (v)-[r:AFFECTS]->(s)
SET
  r.vulnerable_version_start = row.vulnerable_version_start,
  r.vulnerable_version_end = row.vulnerable_version_end
"""

LOAD_REMEDIATES = """
UNWIND $rows AS row
MATCH (m:Mitigation {id: row.mitigation_id})
MATCH (v:Vulnerability {id: row.vulnerability_id})
MERGE (m)-[r:REMEDIATES]->(v)
SET r.requires_reboot = row.requires_reboot
"""

LOAD_CHILD_OF = """
UNWIND $rows AS row
MERGE (child:Weakness {id: row.child_id})
ON CREATE SET child.name = '', child.description = '', child.abstraction_level = '', child.source = 'CWE'
MERGE (parent:Weakness {id: row.parent_id})
ON CREATE SET parent.name = '', parent.description = '', parent.abstraction_level = '', parent.source = 'CWE'
MERGE (child)-[:CHILD_OF]->(parent)
"""

LOAD_EXPLOITED_BY = """
UNWIND $rows AS row
MERGE (w:Weakness {id: row.weakness_id})
ON CREATE SET w.name = '', w.description = '', w.abstraction_level = '', w.source = 'CAPEC'
MATCH (a:AttackPattern {id: row.attack_pattern_id})
MERGE (w)-[r:EXPLOITED_BY]->(a)
SET r.likelihood = row.likelihood
"""

LOAD_TACTICS = """
UNWIND $rows AS row
MERGE (t:Tactic {id: row.id})
SET
  t.name = row.name,
  t.shortname = row.shortname,
  t.source = row.source
"""

LOAD_BELONGS_TO_TACTIC = """
UNWIND $rows AS row
MATCH (a:AttackPattern {id: row.technique_id})
MATCH (t:Tactic {id: row.tactic_id})
MERGE (a)-[:BELONGS_TO_TACTIC]->(t)
"""

LOAD_CAPEC_CHILD_OF = """
UNWIND $rows AS row
MERGE (child:AttackPattern {id: row.child_id})
ON CREATE SET child.name = '', child.description = '', child.x_mitre_platforms = [],
  child.kill_chain_phase = '', child.source = 'CAPEC'
MERGE (parent:AttackPattern {id: row.parent_id})
ON CREATE SET parent.name = '', parent.description = '', parent.x_mitre_platforms = [],
  parent.kill_chain_phase = '', parent.source = 'CAPEC'
MERGE (child)-[:CAPEC_CHILD_OF]->(parent)
"""

LOAD_MAPS_TO = """
UNWIND $rows AS row
MATCH (capec:AttackPattern {id: row.capec_id})
MATCH (attack:AttackPattern {id: row.attack_pattern_id})
MERGE (capec)-[:MAPS_TO]->(attack)
"""

LOAD_GOLD_MAPS_TO = """
UNWIND $rows AS row
MATCH (capec:AttackPattern {id: row.capec_id})
MERGE (attack:AttackPattern {id: row.attack_pattern_id})
ON CREATE SET
  attack.name = coalesce(row.entry_name, ''),
  attack.description = '',
  attack.x_mitre_platforms = [],
  attack.kill_chain_phase = '',
  attack.source = row.source
ON MATCH SET
  attack.name = CASE
    WHEN coalesce(attack.name, '') = '' AND coalesce(row.entry_name, '') <> '' THEN row.entry_name
    ELSE attack.name
  END
MERGE (capec)-[r:GOLD_MAPS_TO]->(attack)
SET
  r.source = row.source,
  r.taxonomy_name = row.taxonomy_name,
  r.entry_id = row.entry_id,
  r.entry_name = row.entry_name
"""

LOAD_USES_TECHNIQUE = """
UNWIND $rows AS row
MATCH (t:ThreatActor {id: row.threat_actor_id})
MATCH (a:AttackPattern {id: row.attack_pattern_id})
MERGE (t)-[r:USES_TECHNIQUE]->(a)
SET
  r.confidence_score = row.confidence_score,
  r.last_observed = row.last_observed
"""

LOAD_THREAT_ACTOR_USES_MALWARE = """
UNWIND $rows AS row
MATCH (t:ThreatActor {id: row.threat_actor_id})
MATCH (m:Malware {id: row.malware_id})
MERGE (t)-[r:USES]->(m)
SET
  r.confidence_score = row.confidence_score,
  r.last_observed = row.last_observed,
  r.source = row.source
"""

LOAD_THREAT_ACTOR_USES_TOOL = """
UNWIND $rows AS row
MATCH (t:ThreatActor {id: row.threat_actor_id})
MATCH (tool:Tool {id: row.tool_id})
MERGE (t)-[r:USES]->(tool)
SET
  r.confidence_score = row.confidence_score,
  r.last_observed = row.last_observed,
  r.source = row.source
"""

LOAD_MALWARE_USES_TECHNIQUE = """
UNWIND $rows AS row
MATCH (m:Malware {id: row.malware_id})
MATCH (a:AttackPattern {id: row.attack_pattern_id})
MERGE (m)-[r:USES]->(a)
SET
  r.confidence_score = row.confidence_score,
  r.last_observed = row.last_observed,
  r.source = row.source
"""

LOAD_TOOL_USES_TECHNIQUE = """
UNWIND $rows AS row
MATCH (tool:Tool {id: row.tool_id})
MATCH (a:AttackPattern {id: row.attack_pattern_id})
MERGE (tool)-[r:USES]->(a)
SET
  r.confidence_score = row.confidence_score,
  r.last_observed = row.last_observed,
  r.source = row.source
"""


class Neo4jLoader:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.driver: Driver = GraphDatabase.driver(
            settings.neo4j_uri,
            auth=(settings.neo4j_user, settings.neo4j_password),
        )

    def close(self) -> None:
        self.driver.close()

    def ensure_constraints(self) -> None:
        with self.driver.session() as session:
            for statement in CONSTRAINTS:
                session.run(statement).consume()

    def load_nvd_core(self, payload: dict[str, list[dict[str, Any]]]) -> dict[str, int]:
        counts = {
            "vulnerabilities": self.execute_batches(LOAD_VULNERABILITIES, payload["vulnerabilities"]),
            "weaknesses": self.execute_batches(LOAD_WEAKNESSES, payload["weaknesses"]),
            "software": self.execute_batches(LOAD_SOFTWARE, payload["softwares"]),
            "mitigations": self.execute_batches(LOAD_MITIGATIONS, payload["mitigations"]),
            "has_weakness": self.execute_batches(
                LOAD_HAS_WEAKNESS,
                payload["vulnerability_weakness_edges"],
            ),
            "affects": self.execute_batches(LOAD_AFFECTS, payload["affects_edges"]),
            "remediates": self.execute_batches(LOAD_REMEDIATES, payload["remediation_edges"]),
        }
        return counts

    def update_kev(self, rows: Iterable[dict[str, Any]]) -> int:
        return self.execute_batches(UPDATE_KEV, rows)

    def update_epss(self, rows: Iterable[dict[str, Any]]) -> int:
        return self.execute_batches(UPDATE_EPSS, rows)

    def update_exploitdb(self, rows: Iterable[dict[str, Any]]) -> int:
        return self.execute_batches(UPDATE_EXPLOITDB, rows)

    def load_cwe(self, payload: dict[str, list[dict[str, Any]]]) -> dict[str, int]:
        return {
            "weaknesses": self.execute_batches(LOAD_WEAKNESSES, payload["weaknesses"]),
            "child_of": self.execute_batches(LOAD_CHILD_OF, payload["weakness_child_edges"]),
            "exploited_by": self.execute_batches(
                LOAD_EXPLOITED_BY, payload.get("weakness_attack_edges", [])
            ),
        }

    def load_capec(self, payload: dict[str, list[dict[str, Any]]]) -> dict[str, int]:
        return {
            "attack_patterns": self.execute_batches(LOAD_ATTACK_PATTERNS, payload["attack_patterns"]),
            "exploited_by": self.execute_batches(LOAD_EXPLOITED_BY, payload["weakness_attack_edges"]),
            "gold_maps_to": self.execute_batches(
                LOAD_GOLD_MAPS_TO,
                payload.get("capec_attack_mappings", []),
            ),
            "capec_child_of": self.execute_batches(
                LOAD_CAPEC_CHILD_OF,
                payload.get("capec_hierarchy_edges", []),
            ),
        }

    def load_attack(self, payload: dict[str, list[dict[str, Any]]]) -> dict[str, int]:
        return {
            "attack_patterns": self.execute_batches(LOAD_ATTACK_PATTERNS, payload["attack_patterns"]),
            "capec_maps_to_attack": self.execute_batches(
                LOAD_MAPS_TO,
                payload["capec_attack_mappings"],
            ),
            "threat_actors": self.execute_batches(LOAD_THREAT_ACTORS, payload["threat_actors"]),
            "malware": self.execute_batches(LOAD_MALWARE, payload.get("malware", [])),
            "tools": self.execute_batches(LOAD_TOOLS, payload.get("tools", [])),
            "uses_technique": self.execute_batches(
                LOAD_USES_TECHNIQUE,
                payload["uses_technique_edges"],
            ),
            "threat_actor_uses_malware": self.execute_batches(
              LOAD_THREAT_ACTOR_USES_MALWARE,
              payload.get("threat_actor_malware_edges", []),
            ),
            "threat_actor_uses_tool": self.execute_batches(
              LOAD_THREAT_ACTOR_USES_TOOL,
              payload.get("threat_actor_tool_edges", []),
            ),
            "malware_uses_technique": self.execute_batches(
              LOAD_MALWARE_USES_TECHNIQUE,
              payload.get("malware_technique_edges", []),
            ),
            "tool_uses_technique": self.execute_batches(
              LOAD_TOOL_USES_TECHNIQUE,
              payload.get("tool_technique_edges", []),
            ),
            "tactics": self.execute_batches(LOAD_TACTICS, payload.get("tactics", [])),
            "belongs_to_tactic": self.execute_batches(
                LOAD_BELONGS_TO_TACTIC, payload.get("belongs_to_tactic_edges", [])
            ),
        }

    def execute_batches(self, statement: str, rows: Iterable[dict[str, Any]]) -> int:
        total = 0
        with self.driver.session() as session:
            for batch in chunked(rows, self.settings.batch_size):
                session.execute_write(_run_batch, statement, batch)
                total += len(batch)
        return total

    def backfill_cvss_components(self) -> int:
        """Parse stored cvss_vector strings and write discrete component properties.

        Idempotent: safe to run on a graph that was loaded before CVSS component
        extraction was added to the NVD transform.  Returns the count of CVEs updated.
        """
        from .transform import parse_cvss_vector

        fetch_q = """
        MATCH (v:Vulnerability)
        WHERE v.cvss_vector IS NOT NULL AND v.cvss_av IS NULL
        RETURN v.id AS id, v.cvss_vector AS vector
        """
        update_q = """
        UNWIND $rows AS row
        MATCH (v:Vulnerability {id: row.id})
        SET
          v.cvss_av    = row.cvss_av,
          v.cvss_ac    = row.cvss_ac,
          v.cvss_pr    = row.cvss_pr,
          v.cvss_ui    = row.cvss_ui,
          v.cvss_scope = row.cvss_scope,
          v.cvss_c     = row.cvss_c,
          v.cvss_i     = row.cvss_i,
          v.cvss_a     = row.cvss_a
        """
        total = 0
        with self.driver.session() as session:
            rows_to_update = []
            for record in session.run(fetch_q):
                parts = parse_cvss_vector(record["vector"] or "")
                rows_to_update.append(
                    {
                        "id": record["id"],
                        "cvss_av": parts.get("AV", ""),
                        "cvss_ac": parts.get("AC", ""),
                        "cvss_pr": parts.get("PR", ""),
                        "cvss_ui": parts.get("UI", ""),
                        "cvss_scope": parts.get("S", ""),
                        "cvss_c": parts.get("C", ""),
                        "cvss_i": parts.get("I", ""),
                        "cvss_a": parts.get("A", ""),
                    }
                )
        for batch in chunked(rows_to_update, self.settings.batch_size):
            with self.driver.session() as session:
                session.execute_write(_run_batch, update_q, batch)
            total += len(batch)
        return total


def _run_batch(tx: Transaction, statement: str, batch: list[dict[str, Any]]) -> None:
    tx.run(statement, rows=batch).consume()
