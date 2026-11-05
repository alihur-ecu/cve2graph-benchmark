#!/usr/bin/env python3
"""Phase 22 – Historical Graph Scale-Up.

Load all high/critical NVD CVEs from 2008-2022 into the research graph.
These extend the main 2023+ scope with historical data, enabling coverage
analysis and before/after benchmark comparison.

Data source:
    data/public_cve2attck_nvd/nvdcve-2.0-{year}.json.gz  (2008-2022)
    Already downloaded as a side-effect of the public overlap load phase.

Strategy:
    1. Stream each annual feed and apply CVSS >=7.0 filter.
       Fall back to CVSS v2 for records that have no v3 score (pre-2015 era).
    2. Batch-load via Neo4jLoader (idempotent MERGE – safe to re-run).
    3. After loading, annotate every Vulnerability with
       published_date < '2023-01-01' as :HistoricalCVE (additive label).
    4. Save a JSON/CSV run manifest to experiments/outputs/.

Usage:
    venv/bin/python experiments/load_historical_nvd.py
    venv/bin/python experiments/load_historical_nvd.py --dry-run
    venv/bin/python experiments/load_historical_nvd.py --years 2015 2016 2017
    venv/bin/python experiments/load_historical_nvd.py --min-cvss 7.0
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import sys
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from cvekg.config import Settings, load_env_file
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

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-7s  %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger(__name__)

DEFAULT_NVD_DIR = PROJECT_ROOT / "data" / "public_cve2attck_nvd"
DEFAULT_OUTPUT_DIR = PROJECT_ROOT / "experiments" / "outputs"
DEFAULT_PREFIX = "phase22_historical_load"
HISTORICAL_YEARS = list(range(2008, 2023))
TRANSFORM_BATCH_SIZE = 500


# ---------------------------------------------------------------------------
# CVSS helpers
# ---------------------------------------------------------------------------

def extract_cvss_v2(cve_data: dict[str, Any]) -> tuple[str, float | None, str]:
    """Extract CVSS v2 metrics as a fallback for pre-2015 records."""
    for metric in cve_data.get("metrics", {}).get("cvssMetricV2", []):
        cvss_data = metric.get("cvssData", {})
        score = cvss_data.get("baseScore")
        if score is None:
            continue
        raw_severity = metric.get("baseSeverity") or ""
        # NVD v2 baseSeverity field sometimes absent; derive from score
        if not raw_severity:
            if score >= 7.0:
                raw_severity = "HIGH"
            elif score >= 4.0:
                raw_severity = "MEDIUM"
            else:
                raw_severity = "LOW"
        return raw_severity.upper(), float(score), cvss_data.get("vectorString", "")
    return "UNKNOWN", None, ""


def extract_best_cvss(
    cve_data: dict[str, Any],
    min_score: float,
) -> tuple[str, float, str, str]:
    """Return (severity, score, vector, cvss_version) for the first usable metric.

    Tries CVSS v3 first; falls back to CVSS v2.  Returns an empty tuple
    placeholder ``("SKIP", 0.0, "", "")`` when no metric meets ``min_score``.
    """
    sev, score, vec = extract_cvss_v3(cve_data)
    if score is not None and score >= min_score:
        return sev, score, vec, "v3"
    sev2, score2, vec2 = extract_cvss_v2(cve_data)
    if score2 is not None and score2 >= min_score:
        return sev2, score2, vec2, "v2"
    return "SKIP", 0.0, "", ""


# ---------------------------------------------------------------------------
# Batch transform (no target-ID filter – all qualifying CVEs)
# ---------------------------------------------------------------------------

def transform_historical_batch(
    items: list[dict[str, Any]],
    min_score: float,
) -> dict[str, list[dict[str, Any]]]:
    """Transform a batch of raw NVD items into loader-ready payloads."""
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
        if not cve_id:
            continue

        sev, score, vec, cvss_ver = extract_best_cvss(cve_data, min_score)
        if sev == "SKIP":
            continue

        cvss_parts = parse_cvss_vector(vec)
        vulnerabilities.append(
            {
                "id": cve_id,
                "description": english_description(cve_data.get("descriptions", [])),
                "published_date": cve_data.get("published", ""),
                "last_modified_date": cve_data.get("lastModified", ""),
                "cvss_v3_score": score,
                "cvss_vector": vec,
                "severity": sev,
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

        # Weaknesses
        for weakness_entry in cve_data.get("weaknesses", []):
            is_primary = weakness_entry.get("type", "").lower() == "primary"
            for desc in weakness_entry.get("description", []):
                cwe_id = normalize_cwe_id(desc.get("value", ""))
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

        # Software (affected CPEs)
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
                    "vulnerable_version_start": (
                        cpe_match.get("versionStartIncluding")
                        or cpe_match.get("versionStartExcluding")
                        or software["version"]
                    ),
                    "vulnerable_version_end": (
                        cpe_match.get("versionEndIncluding")
                        or cpe_match.get("versionEndExcluding")
                        or ""
                    ),
                }
            )

        # Mitigations from references
        for reference in cve_data.get("references", []):
            tags = set(reference.get("tags", []))
            if not tags.intersection({"Patch", "Vendor Advisory", "Mitigation", "Workaround"}):
                continue
            url = reference.get("url", "")
            mitigation_id = f"MIT-{hashlib.sha1(url.encode('utf-8')).hexdigest()[:12]}"  # noqa: S324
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


# ---------------------------------------------------------------------------
# Label annotation
# ---------------------------------------------------------------------------

ANNOTATE_HISTORICAL_CVE = """
MATCH (v:Vulnerability)
WHERE v.published_date IS NOT NULL
  AND v.published_date < '2023-01-01T00:00:00.000'
  AND NOT v:HistoricalCVE
SET v:HistoricalCVE
RETURN count(v) AS annotated
"""

ANNOTATE_HISTORICAL_CVE_SCOPE = """
MATCH (v:HistoricalCVE)
WHERE v.graph_scope IS NULL
SET v.graph_scope = 'historical'
RETURN count(v) AS annotated
"""


def annotate_historical_label(settings: Settings) -> dict[str, int]:
    from neo4j import GraphDatabase

    driver = GraphDatabase.driver(
        settings.neo4j_uri, auth=(settings.neo4j_user, settings.neo4j_password)
    )
    try:
        with driver.session() as sess:
            sess.run(
                "CREATE INDEX historical_cve_id IF NOT EXISTS FOR (n:HistoricalCVE) ON (n.id)"
            ).consume()
            r1 = sess.run(ANNOTATE_HISTORICAL_CVE).single()
            labeled = int(r1["annotated"]) if r1 else 0
            r2 = sess.run(ANNOTATE_HISTORICAL_CVE_SCOPE).single()
            scoped = int(r2["annotated"]) if r2 else 0
            total_historical = sess.run(
                "MATCH (v:HistoricalCVE) RETURN count(v) AS n"
            ).single()["n"]
    finally:
        driver.close()
    return {"newly_labeled": labeled, "scope_set": scoped, "total_historical": int(total_historical)}


# ---------------------------------------------------------------------------
# Graph snapshot
# ---------------------------------------------------------------------------

def graph_snapshot(settings: Settings) -> dict[str, int]:
    from neo4j import GraphDatabase

    driver = GraphDatabase.driver(
        settings.neo4j_uri, auth=(settings.neo4j_user, settings.neo4j_password)
    )
    try:
        with driver.session() as sess:
            queries = {
                "vulnerability": "MATCH (v:Vulnerability) RETURN count(v) AS n",
                "historical_cve": "MATCH (v:HistoricalCVE) RETURN count(v) AS n",
                "weakness": "MATCH (w:Weakness) RETURN count(w) AS n",
                "software": "MATCH (s:Software) RETURN count(s) AS n",
                "has_weakness": "MATCH ()-[r:HAS_WEAKNESS]->() RETURN count(r) AS n",
                "affects": "MATCH ()-[r:AFFECTS]->() RETURN count(r) AS n",
            }
            return {k: int(sess.run(q).single()["n"]) for k, q in queries.items()}
    finally:
        driver.close()


# ---------------------------------------------------------------------------
# Core runner
# ---------------------------------------------------------------------------

def run(args: argparse.Namespace) -> None:
    load_env_file()
    settings = Settings.from_env()
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    nvd_dir = Path(args.nvd_dir)
    years = args.years if args.years else HISTORICAL_YEARS
    min_score = args.min_cvss

    # Collect feed paths for the requested years
    feed_paths: list[Path] = []
    missing: list[int] = []
    for year in years:
        p = nvd_dir / f"nvdcve-2.0-{year}.json.gz"
        if p.exists():
            feed_paths.append(p)
        else:
            missing.append(year)
    if missing:
        log.error("Missing NVD feeds for years: %s", missing)
        log.error("Expected in: %s", nvd_dir)
        sys.exit(1)

    log.info("Phase 22 – Historical Graph Scale-Up")
    log.info("  Years: %s–%s (%d feeds)", min(years), max(years), len(feed_paths))
    log.info("  Min CVSS score: %.1f (v3 preferred, v2 fallback)", min_score)
    log.info("  Dry-run: %s", args.dry_run)

    # Snapshot before
    if not args.dry_run:
        snapshot_before = graph_snapshot(settings)
        log.info("Graph before: %s", snapshot_before)
    else:
        snapshot_before = {}

    loader = Neo4jLoader(settings)
    loader.ensure_constraints()

    t0 = time.time()
    totals: dict[str, int] = defaultdict(int)
    feed_rows: list[dict[str, Any]] = []

    for feed_path in sorted(feed_paths):
        year = int(feed_path.name.split("-")[-1].split(".")[0])
        log.info("  Feed: %s", feed_path.name)
        feed_seen = feed_loaded = feed_skipped = 0

        batch: list[dict[str, Any]] = []

        def flush_batch(b: list[dict[str, Any]]) -> None:
            nonlocal feed_loaded
            payload = transform_historical_batch(b, min_score)
            if args.dry_run:
                totals["vulnerabilities"] += len(payload["vulnerabilities"])
                totals["weaknesses"] += len(payload["weaknesses"])
                totals["has_weakness"] += len(payload["vulnerability_weakness_edges"])
                totals["affects"] += len(payload["affects_edges"])
                totals["software"] += len(payload["softwares"])
                totals["mitigations"] += len(payload["mitigations"])
                totals["remediates"] += len(payload["remediation_edges"])
                feed_loaded += len(payload["vulnerabilities"])
                return
            counts = loader.load_nvd_core(payload)
            for k, v in counts.items():
                totals[k] += v
            feed_loaded += len(payload["vulnerabilities"])

        for item in iter_nvd_feed_items(str(feed_path), timeout_seconds=settings.request_timeout_seconds):
            feed_seen += 1
            batch.append(item)
            if len(batch) >= TRANSFORM_BATCH_SIZE:
                flush_batch(batch)
                batch = []

        if batch:
            flush_batch(batch)

        feed_skipped = feed_seen - feed_loaded
        log.info(
            "    year=%d  seen=%d  loaded=%d  skipped=%d (below threshold)",
            year, feed_seen, feed_loaded, feed_skipped,
        )
        feed_rows.append(
            {
                "year": year,
                "records_seen": feed_seen,
                "records_loaded": feed_loaded,
                "records_skipped": feed_skipped,
            }
        )

    elapsed = time.time() - t0

    # Annotate :HistoricalCVE labels
    if not args.dry_run:
        log.info("Annotating :HistoricalCVE labels ...")
        annotation = annotate_historical_label(settings)
        snapshot_after = graph_snapshot(settings)
        log.info("Graph after:  %s", snapshot_after)
        log.info("Annotation:   %s", annotation)
    else:
        annotation = {"newly_labeled": 0, "scope_set": 0, "total_historical": 0}
        snapshot_after = {}

    # Build summary
    generated_at = datetime.now(timezone.utc).isoformat()
    summary: dict[str, Any] = {
        "phase": "22_historical_graph_scale_up",
        "generated_at": generated_at,
        "dry_run": args.dry_run,
        "years_loaded": years,
        "min_cvss_score": min_score,
        "elapsed_seconds": round(elapsed, 1),
        "load_totals": dict(totals),
        "annotation": annotation,
        "graph_snapshot_before": snapshot_before,
        "graph_snapshot_after": snapshot_after,
        "feed_detail": feed_rows,
    }

    # Save outputs
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    prefix = args.output_prefix
    json_path = output_dir / f"{prefix}_{ts}.json"
    json_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    log.info("Wrote JSON manifest: %s", json_path)

    # Print headline stats
    total_vuln_loaded = sum(r["records_loaded"] for r in feed_rows)
    log.info("=" * 60)
    log.info("Phase 22 complete in %.1fs", elapsed)
    log.info("  CVEs processed: %d", total_vuln_loaded)
    log.info("  HAS_WEAKNESS edges: %d", totals.get("has_weakness", 0))
    log.info("  AFFECTS edges: %d", totals.get("affects", 0))
    if not args.dry_run:
        log.info("  :HistoricalCVE nodes total: %d", annotation["total_historical"])
        delta_vuln = snapshot_after.get("vulnerability", 0) - snapshot_before.get("vulnerability", 0)
        delta_weak_edges = snapshot_after.get("has_weakness", 0) - snapshot_before.get("has_weakness", 0)
        delta_aff = snapshot_after.get("affects", 0) - snapshot_before.get("affects", 0)
        log.info(
            "  Graph delta: +%d Vulnerability  +%d HAS_WEAKNESS  +%d AFFECTS",
            delta_vuln, delta_weak_edges, delta_aff,
        )
    log.info("=" * 60)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Phase 22: Load historical NVD CVEs (2008-2022) into the research graph."
    )
    parser.add_argument(
        "--nvd-dir",
        default=str(DEFAULT_NVD_DIR),
        help="Directory containing annual NVD 2.0 .json.gz feeds (default: %(default)s)",
    )
    parser.add_argument(
        "--years",
        nargs="+",
        type=int,
        default=None,
        metavar="YEAR",
        help="Specific years to load (default: 2008–2022)",
    )
    parser.add_argument(
        "--min-cvss",
        type=float,
        default=7.0,
        metavar="SCORE",
        help="Minimum CVSS score threshold (v3 preferred, v2 fallback). Default: %(default)s",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Parse and count records without writing to Neo4j",
    )
    parser.add_argument(
        "--output-dir",
        default=str(DEFAULT_OUTPUT_DIR),
        help="Directory for output artifacts (default: %(default)s)",
    )
    parser.add_argument(
        "--output-prefix",
        default=DEFAULT_PREFIX,
        help="Filename prefix for output files (default: %(default)s)",
    )
    return parser.parse_args(argv)


if __name__ == "__main__":
    run(parse_args())
