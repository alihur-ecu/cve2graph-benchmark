"""Transformation logic for CVE, CWE, CAPEC, EPSS, KEV, ExploitDB and ATT&CK."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Iterator
from datetime import datetime, timezone
from typing import Any
from xml.etree import ElementTree

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
CWE_RE = re.compile(r"CWE[-_ ]?(\d+)", re.IGNORECASE)
CAPEC_RE = re.compile(r"CAPEC[-_ ]?(\d+)", re.IGNORECASE)
ATTACK_TECHNIQUE_RE = re.compile(r"T?(\d{4}(?:\.\d{3})?)", re.IGNORECASE)

# Keys present in a CVSS v3 metric vector string
_CVSS_V3_KEYS = frozenset({"AV", "AC", "PR", "UI", "S", "C", "I", "A"})

# ATT&CK kill-chain names across all three matrices
_MITRE_KILL_CHAIN_NAMES = frozenset({
    "mitre-attack",
    "mitre-mobile-attack",
    "mitre-ics-attack",
})


def chunked(items: Iterable[dict[str, Any]], batch_size: int) -> Iterator[list[dict[str, Any]]]:
    batch: list[dict[str, Any]] = []
    for item in items:
        batch.append(item)
        if len(batch) >= batch_size:
            yield batch
            batch = []
    if batch:
        yield batch


def transform_nvd_page(
    items: list[dict[str, Any]],
    min_cvss_v3_score: float,
    published_start: str | None = None,
    published_end: str | None = None,
) -> dict[str, list[dict[str, Any]]]:
    vulnerabilities: list[dict[str, Any]] = []
    weakness_placeholders: dict[str, dict[str, Any]] = {}
    vuln_weakness_edges: list[dict[str, Any]] = []
    softwares: dict[str, dict[str, Any]] = {}
    affects_edges: list[dict[str, Any]] = []
    mitigations: dict[str, dict[str, Any]] = {}
    remediation_edges: list[dict[str, Any]] = []
    start_at = parse_datetime_bound(published_start)
    end_at = parse_datetime_bound(published_end)

    for item in items:
        cve_data = item.get("cve", {})
        cve_id = cve_data.get("id")
        if not cve_id:
            continue

        published_at = parse_datetime_bound(cve_data.get("published", ""))
        if start_at and (published_at is None or published_at < start_at):
            continue
        if end_at and (published_at is None or published_at > end_at):
            continue

        severity, score, vector = extract_cvss_v3(cve_data)
        if score is None or score < min_cvss_v3_score:
            continue

        cvss_parts = parse_cvss_vector(vector)
        vulnerabilities.append(
            {
                "id": cve_id,
                "description": english_description(cve_data.get("descriptions", [])),
                "published_date": cve_data.get("published", ""),
                "last_modified_date": cve_data.get("lastModified", ""),
                "cvss_v3_score": score,
                "cvss_vector": vector,
                "severity": severity,
                "source": "NVD",
                "cvss_av": cvss_parts.get("AV", ""),
                "cvss_ac": cvss_parts.get("AC", ""),
                "cvss_pr": cvss_parts.get("PR", ""),
                "cvss_ui": cvss_parts.get("UI", ""),
                "cvss_scope": cvss_parts.get("S", ""),
                "cvss_c": cvss_parts.get("C", ""),
                "cvss_i": cvss_parts.get("I", ""),
                "cvss_a": cvss_parts.get("A", ""),
            }
        )

        for weakness_entry in cve_data.get("weaknesses", []):
            is_primary = weakness_entry.get("type", "").lower() == "primary"
            for description in weakness_entry.get("description", []):
                cwe_id = normalize_cwe_id(description.get("value", ""))
                if not cwe_id:
                    continue
                weakness_placeholders[cwe_id] = {
                    "id": cwe_id,
                    "name": "",
                    "description": "",
                    "abstraction_level": "",
                    "source": "NVD",
                }
                vuln_weakness_edges.append(
                    {"vulnerability_id": cve_id, "weakness_id": cwe_id, "is_primary": is_primary}
                )

        for cpe_match in iter_vulnerable_cpe_matches(cve_data.get("configurations", [])):
            cpe_uri = cpe_match.get("criteria", "")
            software = parse_cpe23_uri(cpe_uri)
            if not software["cpe_uri"]:
                continue
            softwares[software["cpe_uri"]] = software
            affects_edges.append(
                {
                    "vulnerability_id": cve_id,
                    "cpe_uri": software["cpe_uri"],
                    "vulnerable_version_start": cpe_match.get("versionStartIncluding")
                    or cpe_match.get("versionStartExcluding")
                    or software["version"],
                    "vulnerable_version_end": cpe_match.get("versionEndIncluding")
                    or cpe_match.get("versionEndExcluding")
                    or "",
                }
            )

        for reference in cve_data.get("references", []):
            tags = set(reference.get("tags", []))
            if not tags.intersection({"Patch", "Vendor Advisory", "Mitigation", "Workaround"}):
                continue
            url = reference.get("url", "")
            mitigation_id = f"MIT-{hashlib.sha1(url.encode('utf-8')).hexdigest()[:12]}"
            mitigations[mitigation_id] = {
                "id": mitigation_id,
                "description": f"Reference remediation for {cve_id}",
                "url": url,
                "type": mitigation_type(tags),
                "source": "NVD_REFERENCE",
            }
            remediation_edges.append(
                {
                    "mitigation_id": mitigation_id,
                    "vulnerability_id": cve_id,
                    "requires_reboot": False,
                }
            )

    return {
        "vulnerabilities": vulnerabilities,
        "weaknesses": list(weakness_placeholders.values()),
        "vulnerability_weakness_edges": vuln_weakness_edges,
        "softwares": list(softwares.values()),
        "affects_edges": affects_edges,
        "mitigations": list(mitigations.values()),
        "remediation_edges": remediation_edges,
    }


def parse_datetime_bound(value: str | None) -> datetime | None:
    if not value:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    if len(cleaned) == 10:
        return datetime.fromisoformat(cleaned).replace(tzinfo=timezone.utc)
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    parsed = datetime.fromisoformat(cleaned)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def extract_cvss_v3(cve_data: dict[str, Any]) -> tuple[str, float | None, str]:
    metrics = cve_data.get("metrics", {})
    for metric_key in ("cvssMetricV31", "cvssMetricV30"):
        for metric in metrics.get(metric_key, []):
            cvss_data = metric.get("cvssData", {})
            score = cvss_data.get("baseScore")
            if score is None:
                continue
            return cvss_data.get("baseSeverity", "UNKNOWN"), float(score), cvss_data.get("vectorString", "")
    return "UNKNOWN", None, ""


def english_description(descriptions: list[dict[str, Any]]) -> str:
    return next(
        (entry.get("value", "") for entry in descriptions if entry.get("lang") == "en"),
        "",
    )


def iter_vulnerable_cpe_matches(configurations: list[dict[str, Any]]) -> Iterator[dict[str, Any]]:
    for configuration in configurations:
        for node in configuration.get("nodes", []):
            yield from iter_vulnerable_cpe_matches(node.get("children", []))
            for cpe_match in node.get("cpeMatch", []):
                if cpe_match.get("vulnerable") is True:
                    yield cpe_match


def parse_cpe23_uri(cpe_uri: str) -> dict[str, str]:
    parts = cpe_uri.split(":")

    def get_part(index: int) -> str:
        return parts[index] if len(parts) > index else "*"

    return {
        "cpe_uri": cpe_uri,
        "vendor": get_part(3),
        "product": get_part(4),
        "version": get_part(5),
        "target_sw": get_part(10),
        "target_hw": get_part(11),
    }


def mitigation_type(tags: set[str]) -> str:
    if tags.intersection({"Patch", "Vendor Advisory"}):
        return "Vendor Fix"
    if "Workaround" in tags:
        return "Workaround"
    if "Mitigation" in tags:
        return "Mitigation"
    return "Other"


def normalize_cwe_id(value: str) -> str | None:
    cleaned = str(value or "").strip()
    match = CWE_RE.search(cleaned)
    if not match and cleaned.isdigit():
        return f"CWE-{int(cleaned)}"
    if not match:
        return None
    return f"CWE-{int(match.group(1))}"


def normalize_capec_id(value: str) -> str | None:
    cleaned = str(value or "").strip()
    match = CAPEC_RE.search(cleaned)
    if not match and cleaned.isdigit():
        return f"CAPEC-{int(cleaned)}"
    if not match:
        return None
    return f"CAPEC-{int(match.group(1))}"


def normalize_cve_id(value: str) -> str | None:
    match = CVE_RE.search(value or "")
    if not match:
        return None
    return match.group(0).upper()


def normalize_attack_technique_id(value: str) -> str | None:
    cleaned = str(value or "").strip().upper()
    match = ATTACK_TECHNIQUE_RE.fullmatch(cleaned)
    if not match:
        return None
    return f"T{match.group(1)}"


def transform_kev_records(
    records: Iterable[dict[str, Any]],
    allowed_cve_ids: set[str] | None = None,
) -> Iterator[dict[str, Any]]:
    for record in records:
        cve_id = normalize_cve_id(get_field(record, "cveID", "cve_id", "CVE", "CVE ID"))
        if not cve_id or (allowed_cve_ids is not None and cve_id not in allowed_cve_ids):
            continue
        yield {
            "id": cve_id,
            "in_kev": True,
            "kev_vendor_project": get_field(record, "vendorProject", "vendor_project"),
            "kev_product": get_field(record, "product"),
            "kev_vulnerability_name": get_field(record, "vulnerabilityName", "vulnerability_name"),
            "kev_date_added": get_field(record, "dateAdded", "date_added"),
            "kev_due_date": get_field(record, "dueDate", "due_date"),
            "known_ransomware_campaign_use": get_field(
                record,
                "knownRansomwareCampaignUse",
                "known_ransomware_campaign_use",
            ),
        }


def transform_epss_rows(
    rows: Iterable[dict[str, str]],
    allowed_cve_ids: set[str] | None = None,
) -> Iterator[dict[str, Any]]:
    for row in rows:
        cve_id = normalize_cve_id(get_field(row, "cve", "CVE", "cve_id"))
        if not cve_id or (allowed_cve_ids is not None and cve_id not in allowed_cve_ids):
            continue
        epss_value = parse_float(get_field(row, "epss", "EPSS"))
        if epss_value is None:
            continue
        yield {
            "id": cve_id,
            "epss_score": epss_value,
            "epss_percentile": parse_float(get_field(row, "percentile", "EPSS Percentile")),
        }


def transform_exploitdb_rows(
    rows: Iterable[dict[str, str]],
    allowed_cve_ids: set[str] | None = None,
) -> Iterator[dict[str, Any]]:
    for row in rows:
        searchable_text = " ".join(str(value) for value in row.values())
        exploitdb_id = get_field(row, "id", "ID", "exploit_id")
        exploit_url = get_field(row, "source_url", "url", "file")
        for cve_id in sorted({match.group(0).upper() for match in CVE_RE.finditer(searchable_text)}):
            if allowed_cve_ids is not None and cve_id not in allowed_cve_ids:
                continue
            yield {
                "id": cve_id,
                "has_exploit_db": True,
                "exploitdb_ids": [exploitdb_id] if exploitdb_id else [],
                "exploitdb_urls": [exploit_url] if exploit_url else [],
            }


def transform_cwe_xml(root: ElementTree.Element) -> dict[str, list[dict[str, Any]]]:
    weaknesses: list[dict[str, Any]] = []
    child_edges: list[dict[str, Any]] = []
    weakness_attack_edges: list[dict[str, Any]] = []

    for weakness in iter_elements(root, "Weakness"):
        weakness_id = normalize_cwe_id(weakness.attrib.get("ID", ""))
        if not weakness_id:
            continue
        weaknesses.append(
            {
                "id": weakness_id,
                "name": weakness.attrib.get("Name", ""),
                "description": child_text(weakness, "Description"),
                "abstraction_level": weakness.attrib.get("Abstraction", ""),
                "source": "CWE",
            }
        )
        for related in iter_elements(weakness, "Related_Weakness"):
            if related.attrib.get("Nature") != "ChildOf":
                continue
            parent_id = normalize_cwe_id(related.attrib.get("CWE_ID", ""))
            if parent_id:
                child_edges.append({"child_id": weakness_id, "parent_id": parent_id})

        # CWE XML lists CAPEC patterns that exploit each weakness directly.
        # These complement the CAPEC-side mappings already loaded via CAPEC XML.
        for rap in iter_elements(weakness, "Related_Attack_Pattern"):
            capec_id = normalize_capec_id(rap.attrib.get("CAPEC_ID", ""))
            if capec_id:
                weakness_attack_edges.append(
                    {"weakness_id": weakness_id, "attack_pattern_id": capec_id, "likelihood": 0.5}
                )

    return {
        "weaknesses": weaknesses,
        "weakness_child_edges": child_edges,
        "weakness_attack_edges": weakness_attack_edges,
    }


def transform_cwe_csv(rows: Iterable[dict[str, str]]) -> dict[str, list[dict[str, Any]]]:
    weaknesses: list[dict[str, Any]] = []
    child_edges: list[dict[str, Any]] = []

    for row in rows:
        weakness_id = normalize_cwe_id(get_field(row, "CWE-ID", "CWE ID", "ID", "Weakness ID"))
        if not weakness_id:
            continue
        weaknesses.append(
            {
                "id": weakness_id,
                "name": get_field(row, "Name", "Weakness Name"),
                "description": get_field(row, "Description", "Extended Description"),
                "abstraction_level": get_field(row, "Weakness Abstraction", "Abstraction"),
                "source": "CWE",
            }
        )
        parent_id = normalize_cwe_id(get_field(row, "Parent", "Parent CWE", "Related Weaknesses"))
        if parent_id:
            child_edges.append({"child_id": weakness_id, "parent_id": parent_id})

    return {"weaknesses": weaknesses, "weakness_child_edges": child_edges}


def transform_capec_xml(root: ElementTree.Element) -> dict[str, list[dict[str, Any]]]:
    attack_patterns: list[dict[str, Any]] = []
    weakness_attack_edges: list[dict[str, Any]] = []
    capec_attack_mappings_by_pair: dict[tuple[str, str], dict[str, Any]] = {}
    hierarchy_edges: list[dict[str, Any]] = []

    for pattern in iter_elements(root, "Attack_Pattern"):
        pattern_id = normalize_capec_id(pattern.attrib.get("ID", ""))
        if not pattern_id:
            continue
        attack_patterns.append(
            {
                "id": pattern_id,
                "name": pattern.attrib.get("Name", ""),
                "description": child_text(pattern, "Description"),
                "x_mitre_platforms": [],
                "kill_chain_phase": "",
                "source": "CAPEC",
            }
        )
        for related in iter_elements(pattern, "Related_Weakness"):
            weakness_id = normalize_cwe_id(related.attrib.get("CWE_ID", ""))
            if weakness_id:
                weakness_attack_edges.append(
                    {"weakness_id": weakness_id, "attack_pattern_id": pattern_id, "likelihood": 0.5}
                )

        # CAPEC parent/child hierarchy (e.g. "Blind SQL Injection" ChildOf "SQL Injection")
        for related_ap in iter_elements(pattern, "Related_Attack_Pattern"):
            if related_ap.attrib.get("Nature") != "ChildOf":
                continue
            parent_id = normalize_capec_id(related_ap.attrib.get("CAPEC_ID", ""))
            if parent_id:
                hierarchy_edges.append({"child_id": pattern_id, "parent_id": parent_id})

        for mapping in iter_elements(pattern, "Taxonomy_Mapping"):
            taxonomy_name = mapping.attrib.get("Taxonomy_Name", "")
            if not is_attack_taxonomy_name(taxonomy_name):
                continue
            entry_id = child_text(mapping, "Entry_ID")
            attack_pattern_id = normalize_attack_technique_id(entry_id)
            if not attack_pattern_id:
                continue
            key = (pattern_id, attack_pattern_id)
            if key in capec_attack_mappings_by_pair:
                continue
            capec_attack_mappings_by_pair[key] = {
                "capec_id": pattern_id,
                "attack_pattern_id": attack_pattern_id,
                "entry_id": entry_id.strip(),
                "entry_name": child_text(mapping, "Entry_Name"),
                "taxonomy_name": taxonomy_name,
                "source": "CAPEC_TAXONOMY_MAPPING",
            }

    return {
        "attack_patterns": attack_patterns,
        "weakness_attack_edges": weakness_attack_edges,
        "capec_attack_mappings": list(capec_attack_mappings_by_pair.values()),
        "capec_hierarchy_edges": hierarchy_edges,
    }


def transform_capec_csv(rows: Iterable[dict[str, str]]) -> dict[str, list[dict[str, Any]]]:
    attack_patterns: list[dict[str, Any]] = []
    weakness_attack_edges: list[dict[str, Any]] = []

    for row in rows:
        pattern_id = normalize_capec_id(get_field(row, "ID", "CAPEC ID", "Attack Pattern ID"))
        if not pattern_id:
            continue
        attack_patterns.append(
            {
                "id": pattern_id,
                "name": get_field(row, "Name"),
                "description": get_field(row, "Description"),
                "x_mitre_platforms": [],
                "kill_chain_phase": get_field(row, "Typical Severity"),
                "source": "CAPEC",
            }
        )
        related_text = get_field(row, "Related Weaknesses", "CWE", "CWEs")
        for match in CWE_RE.finditer(related_text):
            weakness_id = f"CWE-{int(match.group(1))}"
            weakness_attack_edges.append(
                {"weakness_id": weakness_id, "attack_pattern_id": pattern_id, "likelihood": 0.5}
            )

    return {
        "attack_patterns": attack_patterns,
        "weakness_attack_edges": weakness_attack_edges,
        "capec_attack_mappings": [],
    }


def is_attack_taxonomy_name(value: str) -> bool:
    normalized = re.sub(r"[^A-Z0-9]", "", str(value or "").upper())
    return normalized in {"ATTACK", "ATTCK", "MITREATTACK", "MITREATTCK"}


def transform_attack_stix(bundle: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    objects = bundle.get("objects", [])
    stix_attack_id_by_ref: dict[str, str] = {}
    threat_actor_id_by_ref: dict[str, str] = {}
    malware_id_by_ref: dict[str, str] = {}
    tool_id_by_ref: dict[str, str] = {}
    attack_patterns: list[dict[str, Any]] = []
    capec_attack_mappings: list[dict[str, Any]] = []
    threat_actors: list[dict[str, Any]] = []
    malware: list[dict[str, Any]] = []
    tools: list[dict[str, Any]] = []
    uses_edges: list[dict[str, Any]] = []
    threat_actor_malware_edges: list[dict[str, Any]] = []
    threat_actor_tool_edges: list[dict[str, Any]] = []
    malware_technique_edges: list[dict[str, Any]] = []
    tool_technique_edges: list[dict[str, Any]] = []
    tactics: list[dict[str, Any]] = []
    belongs_to_tactic_edges: list[dict[str, Any]] = []

    # ── First pass: index tactics and techniques ─────────────────────────────
    tactic_id_by_shortname: dict[str, str] = {}

    for stix_object in objects:
        if stix_object.get("revoked") or stix_object.get("x_mitre_deprecated"):
            continue

        if stix_object.get("type") == "x-mitre-tactic":
            tactic_id = external_id(stix_object, "mitre-attack")
            if not tactic_id:
                continue
            shortname = stix_object.get("x_mitre_shortname", "")
            tactics.append(
                {
                    "id": tactic_id,
                    "name": stix_object.get("name", ""),
                    "shortname": shortname,
                    "source": "MITRE_ATTACK",
                }
            )
            if shortname:
                tactic_id_by_shortname[shortname] = tactic_id

        elif stix_object.get("type") == "attack-pattern":
            attack_id = external_id(stix_object, "mitre-attack")
            if not attack_id:
                continue
            stix_attack_id_by_ref[stix_object["id"]] = attack_id
            attack_patterns.append(
                {
                    "id": attack_id,
                    "name": stix_object.get("name", ""),
                    "description": stix_object.get("description", ""),
                    "x_mitre_platforms": stix_object.get("x_mitre_platforms", []),
                    "kill_chain_phase": first_kill_chain_phase(stix_object),
                    "source": "MITRE_ATTACK",
                }
            )
            for capec_id in external_ids(stix_object, "capec"):
                capec_attack_mappings.append(
                    {"capec_id": capec_id, "attack_pattern_id": attack_id}
                )
            # Build tactic edges from kill_chain_phases
            for phase in stix_object.get("kill_chain_phases", []):
                if phase.get("kill_chain_name") not in _MITRE_KILL_CHAIN_NAMES:
                    continue
                phase_name = phase.get("phase_name", "")
                if phase_name:
                    belongs_to_tactic_edges.append(
                        {"technique_id": attack_id, "tactic_phase": phase_name}
                    )

        elif stix_object.get("type") == "intrusion-set":
            actor_id = external_id(stix_object, "mitre-attack") or stix_object.get("id")
            threat_actor_id_by_ref[stix_object["id"]] = actor_id
            motivations = [stix_object.get("primary_motivation", "")]
            motivations.extend(stix_object.get("secondary_motivations", []))
            threat_actors.append(
                {
                    "id": actor_id,
                    "name": stix_object.get("name", ""),
                    "aliases": stix_object.get("aliases", []),
                    "motivation": ",".join(item for item in motivations if item),
                    "country_origin": "",
                    "source": "MITRE_ATTACK",
                }
            )

        elif stix_object.get("type") == "malware":
            malware_id = external_id(stix_object, "mitre-attack") or stix_object.get("id")
            malware_id_by_ref[stix_object["id"]] = malware_id
            malware.append(
                {
                    "id": malware_id,
                    "name": stix_object.get("name", ""),
                    "description": stix_object.get("description", ""),
                    "aliases": stix_object.get("x_mitre_aliases", []),
                    "malware_types": stix_object.get("malware_types", []),
                    "platforms": stix_object.get("x_mitre_platforms", []),
                    "is_family": bool(stix_object.get("is_family", False)),
                    "source": "MITRE_ATTACK",
                }
            )

        elif stix_object.get("type") == "tool":
            tool_id = external_id(stix_object, "mitre-attack") or stix_object.get("id")
            tool_id_by_ref[stix_object["id"]] = tool_id
            tools.append(
                {
                    "id": tool_id,
                    "name": stix_object.get("name", ""),
                    "description": stix_object.get("description", ""),
                    "aliases": stix_object.get("x_mitre_aliases", []),
                    "tool_types": stix_object.get("tool_types", []),
                    "platforms": stix_object.get("x_mitre_platforms", []),
                    "source": "MITRE_ATTACK",
                }
            )

    # ── Second pass: resolve tactic phase names to tactic IDs ────────────────
    resolved_tactic_edges: list[dict[str, Any]] = []
    for edge in belongs_to_tactic_edges:
        tactic_id = tactic_id_by_shortname.get(edge["tactic_phase"])
        if tactic_id:
            resolved_tactic_edges.append(
                {"technique_id": edge["technique_id"], "tactic_id": tactic_id}
            )

    # ── Third pass: uses edges among actors, software, and techniques ───────
    for stix_object in objects:
        if stix_object.get("type") != "relationship" or stix_object.get("relationship_type") != "uses":
            continue
        source_ref = stix_object.get("source_ref")
        target_ref = stix_object.get("target_ref")
        confidence = stix_object.get("confidence")
        relationship_metadata = {
            "confidence_score": float(confidence) / 100.0 if confidence is not None else None,
            "last_observed": stix_object.get("modified", ""),
            "source": "MITRE_ATTACK",
        }

        actor_id = threat_actor_id_by_ref.get(source_ref)
        attack_id = stix_attack_id_by_ref.get(target_ref)
        if actor_id and attack_id:
            uses_edges.append(
                {
                    "threat_actor_id": actor_id,
                    "attack_pattern_id": attack_id,
                    **relationship_metadata,
                }
            )
            continue

        malware_id = malware_id_by_ref.get(target_ref)
        if actor_id and malware_id:
            threat_actor_malware_edges.append(
                {
                    "threat_actor_id": actor_id,
                    "malware_id": malware_id,
                    **relationship_metadata,
                }
            )
            continue

        tool_id = tool_id_by_ref.get(target_ref)
        if actor_id and tool_id:
            threat_actor_tool_edges.append(
                {
                    "threat_actor_id": actor_id,
                    "tool_id": tool_id,
                    **relationship_metadata,
                }
            )
            continue

        source_malware_id = malware_id_by_ref.get(source_ref)
        if source_malware_id and attack_id:
            malware_technique_edges.append(
                {
                    "malware_id": source_malware_id,
                    "attack_pattern_id": attack_id,
                    **relationship_metadata,
                }
            )
            continue

        source_tool_id = tool_id_by_ref.get(source_ref)
        if source_tool_id and attack_id:
            tool_technique_edges.append(
                {
                    "tool_id": source_tool_id,
                    "attack_pattern_id": attack_id,
                    **relationship_metadata,
                }
            )

    return {
        "attack_patterns": attack_patterns,
        "capec_attack_mappings": capec_attack_mappings,
        "threat_actors": threat_actors,
        "malware": malware,
        "tools": tools,
        "uses_technique_edges": uses_edges,
        "threat_actor_malware_edges": threat_actor_malware_edges,
        "threat_actor_tool_edges": threat_actor_tool_edges,
        "malware_technique_edges": malware_technique_edges,
        "tool_technique_edges": tool_technique_edges,
        "tactics": tactics,
        "belongs_to_tactic_edges": resolved_tactic_edges,
    }


def external_id(stix_object: dict[str, Any], source_name: str) -> str | None:
    ids = external_ids(stix_object, source_name)
    return ids[0] if ids else None


def external_ids(stix_object: dict[str, Any], source_name: str) -> list[str]:
    ids: list[str] = []
    for reference in stix_object.get("external_references", []):
        if reference.get("source_name") != source_name:
            continue
        value = reference.get("external_id")
        if not value:
            continue
        if source_name == "capec":
            capec_id = normalize_capec_id(value)
            if capec_id:
                ids.append(capec_id)
        else:
            ids.append(value)
    return ids


def first_kill_chain_phase(stix_object: dict[str, Any]) -> str:
    phases = stix_object.get("kill_chain_phases", [])
    if not phases:
        return ""
    return phases[0].get("phase_name", "")


def get_field(row: dict[str, Any], *names: str) -> str:
    lower_map = {key.lower(): key for key in row.keys()}
    for name in names:
        if name in row and row[name] is not None:
            return str(row[name]).strip()
        actual_key = lower_map.get(name.lower())
        if actual_key and row.get(actual_key) is not None:
            return str(row[actual_key]).strip()
    return ""


def parse_float(value: str) -> float | None:
    try:
        if value == "":
            return None
        return float(value)
    except ValueError:
        return None


def parse_cvss_vector(vector: str) -> dict[str, str]:
    """Parse a CVSS v3 metric vector string into its component key→value pairs.

    Handles both prefixed (``CVSS:3.1/AV:N/...``) and bare (``AV:N/...``) forms.
    Returns only the eight standard CVSS v3 metric keys
    (AV, AC, PR, UI, S, C, I, A); the version prefix is silently ignored.
    Returns an empty dict for empty or unparseable input.
    """
    if not vector:
        return {}
    result: dict[str, str] = {}
    for segment in vector.split("/"):
        key, _, value = segment.partition(":")
        if key in _CVSS_V3_KEYS and value:
            result[key] = value
    return result


def local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def iter_elements(root: ElementTree.Element, name: str) -> Iterator[ElementTree.Element]:
    for element in root.iter():
        if local_name(element.tag) == name:
            yield element


def child_text(element: ElementTree.Element, name: str) -> str:
    for child in element:
        if local_name(child.tag) == name:
            return " ".join(part.strip() for part in child.itertext() if part.strip())
    return ""
