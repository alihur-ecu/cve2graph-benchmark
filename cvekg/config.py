"""Configuration for the CVE knowledge graph ETL pipeline."""

from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_CISA_KEV_SOURCE = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
DEFAULT_EPSS_SOURCE = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
DEFAULT_EXPLOITDB_SOURCE = (
    "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
)
DEFAULT_CWE_SOURCE = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"
DEFAULT_CAPEC_SOURCE = "https://capec.mitre.org/data/xml/views/1000.xml.zip"
DEFAULT_ATTACK_SOURCE = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    "enterprise-attack/enterprise-attack.json"
)
DEFAULT_ATTACK_MOBILE_SOURCE = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    "mobile-attack/mobile-attack.json"
)
DEFAULT_ATTACK_ICS_SOURCE = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    "ics-attack/ics-attack.json"
)
DEFAULT_ATTACK_LOCAL_SOURCE = "data/enterprise-attack.json"
DEFAULT_ATTACK_LOCAL_MOBILE_SOURCE = "data/mobile-attack.json"
DEFAULT_ATTACK_LOCAL_ICS_SOURCE = "data/ics-attack.json"
DEFAULT_NVD_FEED_URL_TEMPLATE = (
    "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{year}.json.gz"
)



def _require_env(name: str) -> str:
    value = os.getenv(name)
    if value is None or value.strip() == "":
        raise RuntimeError(f"{name} must be set in the environment.")
    return value


def _env_bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "y", "on"}


def _env_int(name: str, default: int) -> int:
    value = os.getenv(name)
    if value is None or value.strip() == "":
        return default
    return int(value)


def _env_float(name: str, default: float) -> float:
    value = os.getenv(name)
    if value is None or value.strip() == "":
        return default
    return float(value)


def _looks_like_local_source(source: str) -> bool:
    parts = [part.strip() for part in source.split(",") if part.strip()]
    if not parts:
        return False
    return all(not part.lower().startswith(("http://", "https://")) for part in parts)


def _utc_now_nvd() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def load_env_file(path: str | Path = ".env") -> None:
    env_path = Path(path)
    if not env_path.exists():
        return

    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


@dataclass(frozen=True)
class Settings:
    neo4j_uri: str
    neo4j_user: str
    neo4j_password: str

    nvd_api_url: str
    nvd_source: str
    nvd_api_key: str | None
    nvd_pub_start: str
    nvd_pub_end: str
    nvd_results_per_page: int
    nvd_window_days: int
    nvd_request_delay_seconds: float
    nvd_max_retries: int
    nvd_timeout_seconds: int
    nvd_max_pages: int
    nvd_cvss_v3_severities: tuple[str, ...]

    min_cvss_v3_score: float
    batch_size: int
    request_timeout_seconds: int

    enable_direct_enrichment: bool
    enable_taxonomy_feeds: bool
    enable_attack_feed: bool

    cisa_kev_source: str
    epss_source: str
    exploitdb_source: str
    cwe_source: str
    capec_source: str
    attack_source: str
    attack_mobile_source: str
    attack_ics_source: str

    @classmethod
    def from_env(cls) -> "Settings":
        load_env_file()
        nvd_api_key = os.getenv("NVD_API_KEY") or None
        nvd_source = os.getenv("CVEKG_NVD_SOURCE", "")
        taxonomy_enabled = _env_bool("CVEKG_ENABLE_TAXONOMY_FEEDS", False)
        attack_enabled = _env_bool("CVEKG_ENABLE_ATTACK_FEED", taxonomy_enabled)
        prefer_local_attack_sources = _env_bool(
            "CVEKG_PREFER_LOCAL_ATTACK_SOURCES",
            bool(nvd_source and _looks_like_local_source(nvd_source)),
        )
        attack_source_default = (
            DEFAULT_ATTACK_LOCAL_SOURCE if prefer_local_attack_sources else DEFAULT_ATTACK_SOURCE
        )
        attack_mobile_source_default = (
            DEFAULT_ATTACK_LOCAL_MOBILE_SOURCE
            if prefer_local_attack_sources
            else DEFAULT_ATTACK_MOBILE_SOURCE
        )
        attack_ics_source_default = (
            DEFAULT_ATTACK_LOCAL_ICS_SOURCE
            if prefer_local_attack_sources
            else DEFAULT_ATTACK_ICS_SOURCE
        )

        return cls(
            neo4j_uri=os.getenv("NEO4J_URI", "bolt://localhost:7687"),
            neo4j_user=os.getenv("NEO4J_USER", "neo4j"),
            neo4j_password=_require_env("NEO4J_PASSWORD"),
            nvd_api_url=os.getenv(
                "NVD_API_URL",
                "https://services.nvd.nist.gov/rest/json/cves/2.0",
            ),
            nvd_source=nvd_source,
            nvd_api_key=nvd_api_key,
            nvd_pub_start=os.getenv("CVEKG_NVD_PUB_START", "2023-01-01T00:00:00.000Z"),
            nvd_pub_end=os.getenv("CVEKG_NVD_PUB_END", _utc_now_nvd()),
            nvd_results_per_page=_env_int("CVEKG_NVD_RESULTS_PER_PAGE", 500),
            nvd_window_days=_env_int("CVEKG_NVD_WINDOW_DAYS", 120),
            nvd_request_delay_seconds=_env_float(
                "CVEKG_NVD_REQUEST_DELAY_SECONDS",
                0.7 if nvd_api_key else 6.2,
            ),
            nvd_max_retries=_env_int("CVEKG_NVD_MAX_RETRIES", 5),
            nvd_timeout_seconds=_env_int("CVEKG_NVD_TIMEOUT_SECONDS", 45),
            nvd_max_pages=_env_int("CVEKG_NVD_MAX_PAGES", 0),
            nvd_cvss_v3_severities=tuple(
                item.strip().upper()
                for item in os.getenv("CVEKG_NVD_CVSS_V3_SEVERITIES", "HIGH,CRITICAL").split(",")
                if item.strip()
            ),
            min_cvss_v3_score=_env_float("CVEKG_MIN_CVSS_V3_SCORE", 7.0),
            batch_size=_env_int("CVEKG_BATCH_SIZE", 1000),
            request_timeout_seconds=_env_int("CVEKG_REQUEST_TIMEOUT_SECONDS", 60),
            enable_direct_enrichment=_env_bool("CVEKG_ENABLE_DIRECT_ENRICHMENT", True),
            enable_taxonomy_feeds=taxonomy_enabled,
            enable_attack_feed=attack_enabled,
            cisa_kev_source=os.getenv("CVEKG_CISA_KEV_SOURCE", DEFAULT_CISA_KEV_SOURCE),
            epss_source=os.getenv("CVEKG_EPSS_SOURCE", DEFAULT_EPSS_SOURCE),
            exploitdb_source=os.getenv("CVEKG_EXPLOITDB_SOURCE", DEFAULT_EXPLOITDB_SOURCE),
            cwe_source=os.getenv(
                "CVEKG_CWE_SOURCE",
                DEFAULT_CWE_SOURCE if taxonomy_enabled else "",
            ),
            capec_source=os.getenv(
                "CVEKG_CAPEC_SOURCE",
                DEFAULT_CAPEC_SOURCE if taxonomy_enabled else "",
            ),
            attack_source=os.getenv(
                "CVEKG_ATTACK_SOURCE",
                attack_source_default if attack_enabled else "",
            ),
            attack_mobile_source=os.getenv(
                "CVEKG_ATTACK_MOBILE_SOURCE",
                attack_mobile_source_default if attack_enabled else "",
            ),
            attack_ics_source=os.getenv(
                "CVEKG_ATTACK_ICS_SOURCE",
                attack_ics_source_default if attack_enabled else "",
            ),
        )
