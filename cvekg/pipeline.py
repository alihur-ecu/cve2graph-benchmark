"""Orchestration for the cybersecurity knowledge graph ETL pipeline."""

from __future__ import annotations

from typing import Any

from .config import Settings
from .extract import (
    NvdClient,
    iter_nvd_feed_pages,
    iter_cisa_kev_records,
    iter_csv_rows,
    load_json_resource,
    load_xml_root,
)
from .load import Neo4jLoader
from .transform import (
    transform_attack_stix,
    transform_capec_csv,
    transform_capec_xml,
    transform_cwe_csv,
    transform_cwe_xml,
    transform_epss_rows,
    transform_exploitdb_rows,
    transform_kev_records,
    transform_nvd_page,
)


def run_pipeline(settings: Settings | None = None) -> None:
    settings = settings or Settings.from_env()
    loader = Neo4jLoader(settings)
    loaded_cve_ids: set[str] = set()

    print_plan(settings)

    try:
        loader.ensure_constraints()
        load_nvd(settings, loader, loaded_cve_ids)

        if settings.enable_direct_enrichment:
            load_direct_enrichments(settings, loader, loaded_cve_ids)
        else:
            print("Skipping direct enrichment feeds (CVEKG_ENABLE_DIRECT_ENRICHMENT=0).")

        if settings.enable_taxonomy_feeds:
            load_taxonomy_feeds(settings, loader)
        else:
            print("Skipping CWE/CAPEC taxonomy feeds (set CVEKG_ENABLE_TAXONOMY_FEEDS=1 to enable).")

        if settings.enable_attack_feed:
            load_attack_feed(settings, loader)
        else:
            print("Skipping MITRE ATT&CK feed (set CVEKG_ENABLE_ATTACK_FEED=1 to enable).")
    finally:
        loader.close()


def print_plan(settings: Settings) -> None:
    print("CVE Knowledge Graph ETL")
    print("- Core anchor: NVD creates :Vulnerability nodes only.")
    print("- Bounds: published >= 2023-01-01, CVSS v3 score >= 7.0 by default.")
    if settings.nvd_source:
        print("- NVD access: local downloaded snapshots via CVEKG_NVD_SOURCE.")
    else:
        print("- NVD access: API date windows, severity prefilter, paging, rate limit and backoff.")
    print(f"- Neo4j writes: MERGE + UNWIND batches of {settings.batch_size} rows.")
    print("- Direct enrichment updates existing vulnerabilities by CVE ID.")


def load_nvd(settings: Settings, loader: Neo4jLoader, loaded_cve_ids: set[str]) -> None:
    print("\n[1/4] Loading bounded NVD core ...")
    page_count = 0
    vulnerability_count = 0

    if settings.nvd_source:
        pages = iter_nvd_feed_pages(
            settings.nvd_source,
            page_size=settings.nvd_results_per_page,
            max_pages=settings.nvd_max_pages,
            timeout_seconds=settings.request_timeout_seconds,
        )
    else:
        pages = NvdClient(settings).iter_cve_pages()

    for page in pages:
        page_count += 1
        payload = transform_nvd_page(
            page,
            settings.min_cvss_v3_score,
            published_start=settings.nvd_pub_start,
            published_end=settings.nvd_pub_end,
        )
        for vulnerability in payload["vulnerabilities"]:
            loaded_cve_ids.add(vulnerability["id"])
        counts = loader.load_nvd_core(payload)
        vulnerability_count += counts["vulnerabilities"]
        print(
            f"  page={page_count} vulnerabilities={counts['vulnerabilities']} "
            f"software={counts['software']} affects={counts['affects']}"
        )

    print(f"  Loaded {vulnerability_count} high/critical NVD vulnerabilities.")


def load_direct_enrichments(
    settings: Settings,
    loader: Neo4jLoader,
    loaded_cve_ids: set[str],
) -> None:
    print("\n[2/4] Updating direct CVE enrichments ...")
    allowed_ids = loaded_cve_ids or None

    if settings.cisa_kev_source:
        kev_rows = transform_kev_records(
            iter_cisa_kev_records(settings.cisa_kev_source, settings.request_timeout_seconds),
            allowed_ids,
        )
        print(f"  CISA KEV updated rows={loader.update_kev(kev_rows)}")

    if settings.epss_source:
        epss_rows = transform_epss_rows(
            iter_csv_rows(settings.epss_source, settings.request_timeout_seconds),
            allowed_ids,
        )
        print(f"  EPSS updated rows={loader.update_epss(epss_rows)}")

    if settings.exploitdb_source:
        exploit_rows = transform_exploitdb_rows(
            iter_csv_rows(settings.exploitdb_source, settings.request_timeout_seconds),
            allowed_ids,
        )
        print(f"  ExploitDB updated rows={loader.update_exploitdb(exploit_rows)}")


def load_taxonomy_feeds(settings: Settings, loader: Neo4jLoader) -> None:
    print("\n[3/4] Loading CWE and CAPEC bridge data ...")

    if settings.cwe_source:
        cwe_payload = transform_cwe_source(settings.cwe_source, settings.request_timeout_seconds)
        cwe_counts = loader.load_cwe(cwe_payload)
        print(
            f"  CWE weaknesses={cwe_counts['weaknesses']} "
            f"child_of={cwe_counts['child_of']}"
        )

    if settings.capec_source:
        capec_payload = transform_capec_source(settings.capec_source, settings.request_timeout_seconds)
        capec_counts = loader.load_capec(capec_payload)
        print(
            f"  CAPEC attack_patterns={capec_counts['attack_patterns']} "
            f"exploited_by={capec_counts['exploited_by']} "
            f"gold_maps={capec_counts['gold_maps_to']}"
        )


def load_attack_feed(settings: Settings, loader: Neo4jLoader) -> None:
    sources = [
        ("enterprise", settings.attack_source),
        ("mobile", settings.attack_mobile_source),
        ("ics", settings.attack_ics_source),
    ]
    active_sources = [(label, src) for label, src in sources if src]
    if not active_sources:
        return
    print("\n[4/4] Loading MITRE ATT&CK adversary data ...")
    for label, source in active_sources:
        bundle = load_json_resource(source, settings.request_timeout_seconds)
        payload = transform_attack_stix(bundle)
        counts = loader.load_attack(payload)
        print(
            f"  [{label}] ATT&CK techniques={counts['attack_patterns']} "
            f"threat_actors={counts['threat_actors']} "
            f"uses={counts['uses_technique']} "
            f"malware={counts['malware']} "
            f"tools={counts['tools']} "
            f"software_uses={counts['threat_actor_uses_malware'] + counts['threat_actor_uses_tool'] + counts['malware_uses_technique'] + counts['tool_uses_technique']} "
            f"capec_maps={counts['capec_maps_to_attack']}"
        )


def transform_cwe_source(source: str, timeout_seconds: int) -> dict[str, list[dict[str, Any]]]:
    lower_source = source.lower()
    if lower_source.endswith((".xml", ".xml.zip", ".zip", ".gz")):
        return transform_cwe_xml(load_xml_root(source, timeout_seconds))
    return transform_cwe_csv(iter_csv_rows(source, timeout_seconds))


def transform_capec_source(source: str, timeout_seconds: int) -> dict[str, list[dict[str, Any]]]:
    lower_source = source.lower()
    if lower_source.endswith((".xml", ".xml.zip", ".zip", ".gz")):
        return transform_capec_xml(load_xml_root(source, timeout_seconds))
    return transform_capec_csv(iter_csv_rows(source, timeout_seconds))
