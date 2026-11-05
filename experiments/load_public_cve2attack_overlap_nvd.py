#!/usr/bin/env python3
"""Load NVD records needed for public CVE2ATT-CK graph-chain evaluation.

The main research graph currently covers 2023 onward. The public
readerbench/CVE2ATT-CK dataset contains older CVEs, so the graph-chain public
audit has zero CVE->CWE overlap until those CVEs are present. This script loads
only the public dataset's CVE IDs from annual NVD 2.0 feeds and annotates them
as benchmark-scoped additions.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from cvekg.config import DEFAULT_NVD_FEED_URL_TEMPLATE, Settings, load_env_file
from cvekg.download import DownloadItem, download_item
from cvekg.extract import iter_nvd_feed_items
from cvekg.load import Neo4jLoader
from cvekg.transform import (
    english_description,
    extract_cvss_v3,
    iter_vulnerable_cpe_matches,
    mitigation_type,
    normalize_cwe_id,
    parse_cpe23_uri,
    parse_cvss_vector,
)
from evaluate_public_cve2attack_dataset import load_public_dataset
from run_threat_actor_benchmark import write_csv, write_json

DEFAULT_NVD_DIR = PROJECT_ROOT / "data" / "public_cve2attck_nvd"
DEFAULT_OUTPUT_DIR = PROJECT_ROOT / "outputs"
DEFAULT_PREFIX = "public_cve2attck_overlap_load"
DATASET_ID = "readerbench/CVE2ATT-CK"


def cve_year(cve_id: str) -> int | None:
    parts = cve_id.split("-")
    if len(parts) < 3:
        return None
    try:
        return int(parts[1])
    except ValueError:
        return None


def public_cve_ids(rows: list[dict[str, Any]]) -> set[str]:
    return {row["cve_id"] for row in rows if row.get("cve_id")}


def target_years(cve_ids: set[str]) -> list[int]:
    return sorted(year for year in {cve_year(cve_id) for cve_id in cve_ids} if year is not None)


def feed_path(nvd_dir: Path, year: int) -> Path:
    return nvd_dir / f"nvdcve-2.0-{year}.json.gz"


def ensure_nvd_feeds(
    years: list[int],
    nvd_dir: Path,
    settings: Settings,
    download_missing: bool,
    force_download: bool,
) -> tuple[list[Path], list[dict[str, Any]]]:
    nvd_dir.mkdir(parents=True, exist_ok=True)
    paths: list[Path] = []
    download_rows: list[dict[str, Any]] = []
    missing: list[Path] = []
    for year in years:
        path = feed_path(nvd_dir, year)
        if path.exists() and not force_download:
            paths.append(path)
            download_rows.append(
                {
                    "year": year,
                    "status": "existing",
                    "path": str(path),
                    "bytes": path.stat().st_size,
                }
            )
            continue
        if not download_missing and not force_download:
            missing.append(path)
            continue
        item = DownloadItem(
            name=f"nvd-{year}",
            url=DEFAULT_NVD_FEED_URL_TEMPLATE.format(year=year),
            path=path,
        )
        result = download_item(item, settings.request_timeout_seconds, force=force_download)
        paths.append(path)
        download_rows.append({"year": year, **result})
    if missing:
        raise FileNotFoundError(
            "Missing required annual NVD feeds: "
            + ", ".join(str(path) for path in missing)
            + ". Re-run with --download-missing."
        )
    return paths, download_rows


def transform_public_overlap_nvd_items(
    items: list[dict[str, Any]],
    target_ids: set[str],
) -> dict[str, list[dict[str, Any]]]:
    vulnerabilities: list[dict[str, Any]] = []
    weakness_placeholders: dict[str, dict[str, Any]] = {}
    vuln_weakness_edges: list[dict[str, Any]] = []
    softwares: dict[str, dict[str, Any]] = {}
    affects_edges: list[dict[str, Any]] = []
    mitigations: dict[str, dict[str, Any]] = {}
    remediation_edges: list[dict[str, Any]] = []

    for item in items:
        cve_data = item.get("cve", {})
        cve_id = cve_data.get("id")
        if cve_id not in target_ids:
            continue

        severity, score, vector = extract_cvss_v3(cve_data)
        cvss_parts = parse_cvss_vector(vector)
        vulnerabilities.append(
            {
                "id": cve_id,
                "description": english_description(cve_data.get("descriptions", [])),
                "published_date": cve_data.get("published", ""),
                "last_modified_date": cve_data.get("lastModified", ""),
                "cvss_v3_score": float(score) if score is not None else 0.0,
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


def scan_nvd_feeds(feed_paths: list[Path], target_ids: set[str], timeout_seconds: int) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    found_items: list[dict[str, Any]] = []
    scan_rows: list[dict[str, Any]] = []
    remaining = set(target_ids)
    for path in sorted(feed_paths):
        seen_in_feed = 0
        matched_in_feed = 0
        for item in iter_nvd_feed_items(str(path), timeout_seconds=timeout_seconds):
            seen_in_feed += 1
            cve_id = item.get("cve", {}).get("id")
            if cve_id in remaining:
                found_items.append(item)
                remaining.remove(cve_id)
                matched_in_feed += 1
        scan_rows.append(
            {
                "feed": str(path),
                "records_seen": seen_in_feed,
                "target_records_matched": matched_in_feed,
                "remaining_targets_after_feed": len(remaining),
            }
        )
    return found_items, scan_rows


def benchmark_membership_rows(public_rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    for row in public_rows:
        key = (row["cve_id"], row["split"])
        current = grouped.setdefault(
            key,
            {
                "cve_id": row["cve_id"],
                "split": row["split"],
                "row_count": 0,
                "external_label_count": 0,
            },
        )
        current["row_count"] += 1
        current["external_label_count"] = max(current["external_label_count"], len(row.get("label_names", [])))
    return sorted(grouped.values(), key=lambda item: (item["cve_id"], item["split"]))


def annotate_benchmark_membership(settings: Settings, public_rows: list[dict[str, Any]]) -> dict[str, int]:
    from neo4j import GraphDatabase

    rows = benchmark_membership_rows(public_rows)
    generated_at = datetime.now(timezone.utc).isoformat()
    driver = GraphDatabase.driver(settings.neo4j_uri, auth=(settings.neo4j_user, settings.neo4j_password))
    try:
        with driver.session() as session:
            session.run(
                "CREATE CONSTRAINT benchmark_dataset_id IF NOT EXISTS FOR (n:BenchmarkDataset) REQUIRE n.id IS UNIQUE"
            ).consume()
            session.run("CREATE INDEX public_benchmark_cve_id IF NOT EXISTS FOR (n:PublicBenchmarkCVE) ON (n.id)").consume()
            session.run(
                """
                MERGE (dataset:BenchmarkDataset {id: $dataset_id})
                SET dataset.name = 'readerbench/CVE2ATT-CK',
                    dataset.source_url = 'https://github.com/readerbench/CVE2ATT-CK',
                    dataset.task = 'CVE-to-ATT&CK multi-label mapping',
                    dataset.annotation_policy = 'Membership metadata only; external gold labels remain in output artifacts.',
                    dataset.updated_at = $generated_at
                """,
                dataset_id=DATASET_ID,
                generated_at=generated_at,
            ).consume()
            session.run(
                """
                UNWIND $rows AS row
                MATCH (v:Vulnerability {id: row.cve_id})
                MATCH (dataset:BenchmarkDataset {id: $dataset_id})
                SET v:PublicBenchmarkCVE,
                    v.public_cve2attck_overlap = true,
                    v.public_cve2attck_loaded_at = $generated_at
                MERGE (v)-[rel:IN_BENCHMARK_SPLIT {split: row.split}]->(dataset)
                SET rel.row_count = row.row_count,
                    rel.external_label_count = row.external_label_count,
                    rel.has_external_attack_label = row.external_label_count > 0,
                    rel.updated_at = $generated_at
                """,
                rows=rows,
                dataset_id=DATASET_ID,
                generated_at=generated_at,
            ).consume()
            counts = session.run(
                """
                MATCH (v:PublicBenchmarkCVE)-[rel:IN_BENCHMARK_SPLIT]->(dataset:BenchmarkDataset {id: $dataset_id})
                RETURN count(DISTINCT v) AS public_benchmark_cves,
                       count(rel) AS benchmark_membership_edges
                """,
                dataset_id=DATASET_ID,
            ).single()
    finally:
        driver.close()
    return {
        "public_benchmark_cves": int(counts["public_benchmark_cves"] if counts else 0),
        "benchmark_membership_edges": int(counts["benchmark_membership_edges"] if counts else 0),
    }


def count_loaded_public_cve_cwes(settings: Settings, target_ids: set[str]) -> dict[str, int]:
    from neo4j import GraphDatabase

    driver = GraphDatabase.driver(settings.neo4j_uri, auth=(settings.neo4j_user, settings.neo4j_password))
    try:
        with driver.session() as session:
            counts = session.run(
                """
                MATCH (v:Vulnerability)
                WHERE v.id IN $cve_ids
                OPTIONAL MATCH (v)-[:HAS_WEAKNESS]->(w:Weakness)
                RETURN count(DISTINCT v) AS public_cves_in_graph,
                       count(DISTINCT CASE WHEN w IS NOT NULL THEN v END) AS public_cves_with_cwe,
                       count(DISTINCT w) AS public_cwe_count
                """,
                cve_ids=sorted(target_ids),
            ).single()
    finally:
        driver.close()
    return {
        "public_cves_in_graph": int(counts["public_cves_in_graph"] if counts else 0),
        "public_cves_with_cwe": int(counts["public_cves_with_cwe"] if counts else 0),
        "public_cwe_count": int(counts["public_cwe_count"] if counts else 0),
    }


def run(args: argparse.Namespace) -> None:
    load_env_file()
    settings = Settings.from_env()
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    public_rows = load_public_dataset(Path(args.dataset_dir))
    target_ids = public_cve_ids(public_rows)
    years = target_years(target_ids)
    feed_paths, download_rows = ensure_nvd_feeds(
        years=years,
        nvd_dir=Path(args.nvd_dir),
        settings=settings,
        download_missing=args.download_missing,
        force_download=args.force_download,
    )
    found_items, scan_rows = scan_nvd_feeds(feed_paths, target_ids, settings.request_timeout_seconds)
    found_ids = {item.get("cve", {}).get("id") for item in found_items}
    payload = transform_public_overlap_nvd_items(found_items, target_ids)

    loader = Neo4jLoader(settings)
    try:
        loader.ensure_constraints()
        counts = loader.load_nvd_core(payload) if not args.dry_run else {
            "vulnerabilities": len(payload["vulnerabilities"]),
            "weaknesses": len(payload["weaknesses"]),
            "software": len(payload["softwares"]),
            "mitigations": len(payload["mitigations"]),
            "has_weakness": len(payload["vulnerability_weakness_edges"]),
            "affects": len(payload["affects_edges"]),
            "remediates": len(payload["remediation_edges"]),
        }
    finally:
        loader.close()

    annotation_counts = {}
    graph_counts = {}
    if not args.dry_run:
        annotation_counts = annotate_benchmark_membership(settings, public_rows)
        graph_counts = count_loaded_public_cve_cwes(settings, target_ids)

    split_counts = Counter(row["split"] for row in public_rows)
    missing_ids = sorted(target_ids - {str(cve_id) for cve_id in found_ids if cve_id})
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "task": "public_cve2attck_overlap_nvd_load",
        "dataset": {
            "source": DATASET_ID,
            "local_path": str(args.dataset_dir),
            "split_counts": dict(sorted(split_counts.items())),
            "unique_public_cves": len(target_ids),
            "target_years": years,
        },
        "scope": {
            "dry_run": args.dry_run,
            "nvd_dir": str(args.nvd_dir),
            "download_missing": args.download_missing,
            "force_download": args.force_download,
            "nvd_feeds": len(feed_paths),
            "nvd_items_matched": len(found_items),
            "missing_public_cves": len(missing_ids),
            "benchmark_annotation_policy": "Create BenchmarkDataset and PublicBenchmarkCVE membership metadata only; do not create gold ATT&CK edges.",
        },
        "downloaded_feeds": download_rows,
        "feed_scan": scan_rows,
        "load_counts": counts,
        "annotation_counts": annotation_counts,
        "graph_counts": graph_counts,
        "missing_public_cve_ids": missing_ids,
    }

    json_path = output_dir / f"{args.prefix}.json"
    summary_csv = output_dir / f"{args.prefix}_summary.csv"
    scan_csv = output_dir / f"{args.prefix}_feed_scan.csv"
    download_csv = output_dir / f"{args.prefix}_downloads.csv"
    write_json(json_path, report)
    write_csv(summary_csv, [{**report["scope"], **counts, **annotation_counts, **graph_counts}])
    write_csv(scan_csv, scan_rows)
    write_csv(download_csv, download_rows)
    print(f"Wrote {json_path}")
    print(f"Wrote {summary_csv}")
    print(f"Wrote {scan_csv}")
    print(f"Wrote {download_csv}")
    print(
        f"Matched {len(found_items):,}/{len(target_ids):,} public CVEs; "
        f"loaded {counts['vulnerabilities']:,} vulnerabilities and {counts['has_weakness']:,} HAS_WEAKNESS edges."
    )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Load NVD overlap records for readerbench/CVE2ATT-CK public graph-chain evaluation.")
    parser.add_argument("--dataset-dir", required=True, help="Local checkout of readerbench/CVE2ATT-CK")
    parser.add_argument("--nvd-dir", default=str(DEFAULT_NVD_DIR), help="Directory containing annual NVD 2.0 .json.gz feeds")
    parser.add_argument("--output-dir", default=str(DEFAULT_OUTPUT_DIR))
    parser.add_argument("--prefix", default=DEFAULT_PREFIX)
    parser.add_argument("--download-missing", action="store_true", help="Download missing annual NVD feeds for the public CVE years")
    parser.add_argument("--force-download", action="store_true", help="Re-download annual NVD feeds even if they exist")
    parser.add_argument("--dry-run", action="store_true", help="Scan and transform, but do not write to Neo4j")
    return parser.parse_args()


if __name__ == "__main__":
    run(parse_args())