"""Download feed snapshots for offline-first PoC and research runs."""

from __future__ import annotations

import argparse
import json
import os
import shutil
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import requests

from .config import (
    DEFAULT_ATTACK_SOURCE,
    DEFAULT_ATTACK_MOBILE_SOURCE,
    DEFAULT_ATTACK_ICS_SOURCE,
    DEFAULT_CAPEC_SOURCE,
    DEFAULT_CISA_KEV_SOURCE,
    DEFAULT_CWE_SOURCE,
    DEFAULT_EPSS_SOURCE,
    DEFAULT_EXPLOITDB_SOURCE,
    DEFAULT_NVD_FEED_URL_TEMPLATE,
    Settings,
    load_env_file,
)
from .extract import parse_nvd_datetime


@dataclass(frozen=True)
class DownloadItem:
    name: str
    url: str
    path: Path


def build_download_plan(
    settings: Settings,
    data_dir: Path,
    include_taxonomy: bool = False,
    include_attack: bool = False,
) -> list[DownloadItem]:
    nvd_dir = data_dir / "nvd"
    plan: list[DownloadItem] = []

    for year in nvd_years(settings.nvd_pub_start, settings.nvd_pub_end):
        plan.append(
            DownloadItem(
                name=f"nvd-{year}",
                url=DEFAULT_NVD_FEED_URL_TEMPLATE.format(year=year),
                path=nvd_dir / f"nvdcve-2.0-{year}.json.gz",
            )
        )

    plan.extend(
        [
            DownloadItem("cisa-kev", DEFAULT_CISA_KEV_SOURCE, data_dir / "known_exploited_vulnerabilities.json"),
            DownloadItem("epss", DEFAULT_EPSS_SOURCE, data_dir / "epss_scores-current.csv.gz"),
            DownloadItem("exploitdb", DEFAULT_EXPLOITDB_SOURCE, data_dir / "files_exploits.csv"),
        ]
    )

    if include_taxonomy:
        plan.extend(
            [
                DownloadItem("cwe", DEFAULT_CWE_SOURCE, data_dir / "cwec_latest.xml.zip"),
                DownloadItem("capec", DEFAULT_CAPEC_SOURCE, data_dir / "capec_latest.xml.zip"),
            ]
        )

    if include_attack:
        plan.append(DownloadItem("attack-enterprise", DEFAULT_ATTACK_SOURCE, data_dir / "enterprise-attack.json"))
        plan.append(DownloadItem("attack-mobile", DEFAULT_ATTACK_MOBILE_SOURCE, data_dir / "mobile-attack.json"))
        plan.append(DownloadItem("attack-ics", DEFAULT_ATTACK_ICS_SOURCE, data_dir / "ics-attack.json"))

    return plan


def nvd_years(start_value: str, end_value: str) -> list[int]:
    start_year = parse_nvd_datetime(start_value).year
    end_year = parse_nvd_datetime(end_value).year
    return list(range(start_year, end_year + 1))


def download_item(item: DownloadItem, timeout_seconds: int, force: bool = False) -> dict[str, object]:
    item.path.parent.mkdir(parents=True, exist_ok=True)
    if item.path.exists() and not force:
        return {
            "name": item.name,
            "url": item.url,
            "path": str(item.path),
            "status": "skipped",
            "bytes": item.path.stat().st_size,
        }

    tmp_path = item.path.with_suffix(item.path.suffix + ".part")
    with requests.get(item.url, stream=True, timeout=timeout_seconds) as response:
        response.raise_for_status()
        with tmp_path.open("wb") as file_obj:
            shutil.copyfileobj(response.raw, file_obj)

    tmp_path.replace(item.path)
    return {
        "name": item.name,
        "url": item.url,
        "path": str(item.path),
        "status": "downloaded",
        "bytes": item.path.stat().st_size,
    }


def write_manifest(data_dir: Path, results: list[dict[str, object]]) -> Path:
    manifest_path = data_dir / "manifest.json"
    manifest = {
        "downloaded_at": datetime.now(timezone.utc).isoformat(),
        "items": results,
    }
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest_path


def run_downloads(
    settings: Settings | None = None,
    data_dir: str | Path | None = None,
    include_taxonomy: bool = False,
    include_attack: bool = False,
    force: bool = False,
) -> None:
    settings = settings or Settings.from_env()
    resolved_data_dir = Path(data_dir or os.getenv("CVEKG_DOWNLOAD_DIR", "data"))
    resolved_data_dir.mkdir(parents=True, exist_ok=True)

    plan = build_download_plan(
        settings,
        resolved_data_dir,
        include_taxonomy=include_taxonomy,
        include_attack=include_attack,
    )

    results: list[dict[str, object]] = []
    print(f"Downloading {len(plan)} feed snapshot(s) into {resolved_data_dir} ...")
    for item in plan:
        result = download_item(item, settings.request_timeout_seconds, force=force)
        results.append(result)
        print(f"  {result['status']:<10} {item.name:<12} {result['bytes']} bytes -> {item.path}")

    manifest_path = write_manifest(resolved_data_dir, results)
    print(f"Manifest written to {manifest_path}")
    print("\nUse this in .env for offline NVD loading:")
    print(f"CVEKG_NVD_SOURCE={resolved_data_dir / 'nvd'}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Download CVE2Graph feed snapshots for offline ETL runs.")
    parser.add_argument("--data-dir", default=os.getenv("CVEKG_DOWNLOAD_DIR", "data"))
    parser.add_argument("--with-taxonomy", action="store_true", help="Download CWE and CAPEC snapshots.")
    parser.add_argument("--with-attack", action="store_true", help="Download MITRE ATT&CK STIX snapshot.")
    parser.add_argument("--all", action="store_true", help="Download NVD, direct enrichment, taxonomy, and ATT&CK feeds.")
    parser.add_argument("--force", action="store_true", help="Overwrite existing downloaded files.")
    return parser.parse_args()


def main() -> None:
    load_env_file()
    args = parse_args()
    include_taxonomy = args.with_taxonomy or args.all
    include_attack = args.with_attack or args.all
    run_downloads(
        Settings.from_env(),
        data_dir=args.data_dir,
        include_taxonomy=include_taxonomy,
        include_attack=include_attack,
        force=args.force,
    )


if __name__ == "__main__":
    main()
