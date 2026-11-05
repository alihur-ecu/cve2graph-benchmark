"""Extraction helpers for bounded local-friendly threat-intel ingestion."""

from __future__ import annotations

import csv
import glob
import gzip
import io
import json
import random
import time
import zipfile
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
from xml.etree import ElementTree

import requests
import ijson

from .config import Settings


def is_url(source: str) -> bool:
    parsed = urlparse(source)
    return parsed.scheme in {"http", "https"}


def parse_nvd_datetime(value: str) -> datetime:
    normalized = value.strip()
    if len(normalized) == 10:
        return datetime.fromisoformat(normalized).replace(tzinfo=timezone.utc)
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    parsed = datetime.fromisoformat(normalized)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def format_nvd_datetime(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def expand_data_sources(source: str) -> list[str]:
    """Expand comma-separated local files, globs, or directories into file paths."""
    sources: list[str] = []
    for raw_part in source.split(","):
        part = raw_part.strip()
        if not part:
            continue
        if is_url(part):
            sources.append(part)
            continue

        path = Path(part)
        if path.is_dir():
            sources.extend(str(item) for item in sorted(path.glob("*.json")))
            sources.extend(str(item) for item in sorted(path.glob("*.json.gz")))
            sources.extend(str(item) for item in sorted(path.glob("*.json.zip")))
            continue

        matches = sorted(glob.glob(part)) if any(ch in part for ch in "*?[]") else []
        if matches:
            sources.extend(matches)
        else:
            sources.append(part)
    return sources


def iter_date_windows(start_value: str, end_value: str, window_days: int) -> Iterator[tuple[str, str]]:
    start_at = parse_nvd_datetime(start_value)
    end_at = parse_nvd_datetime(end_value)
    if start_at > end_at:
        return

    window_delta = timedelta(days=max(1, window_days))
    current_start = start_at
    while current_start <= end_at:
        current_end = min(current_start + window_delta - timedelta(milliseconds=1), end_at)
        yield format_nvd_datetime(current_start), format_nvd_datetime(current_end)
        current_start = current_end + timedelta(milliseconds=1)


class NvdClient:
    """Small NVD API client with date windows, paging, rate limit and backoff."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.session = requests.Session()
        if settings.nvd_api_key:
            self.session.headers.update({"apiKey": settings.nvd_api_key})
        self._last_request_at = 0.0

    def iter_cve_pages(self) -> Iterator[list[dict[str, Any]]]:
        pages_seen = 0
        for start_at, end_at in iter_date_windows(
            self.settings.nvd_pub_start,
            self.settings.nvd_pub_end,
            self.settings.nvd_window_days,
        ):
            for severity in self.settings.nvd_cvss_v3_severities:
                start_index = 0
                while True:
                    if self.settings.nvd_max_pages and pages_seen >= self.settings.nvd_max_pages:
                        return

                    payload = self._request_json(
                        {
                            "pubStartDate": start_at,
                            "pubEndDate": end_at,
                            "startIndex": start_index,
                            "resultsPerPage": self.settings.nvd_results_per_page,
                            "cvssV3Severity": severity,
                        }
                    )
                    pages_seen += 1

                    vulnerabilities = payload.get("vulnerabilities", [])
                    if vulnerabilities:
                        yield vulnerabilities

                    total_results = int(payload.get("totalResults", 0))
                    start_index += self.settings.nvd_results_per_page
                    if start_index >= total_results or not vulnerabilities:
                        break

    def _request_json(self, params: dict[str, Any]) -> dict[str, Any]:
        last_error: Exception | None = None
        for attempt in range(self.settings.nvd_max_retries + 1):
            self._wait_for_rate_limit()
            try:
                response = self.session.get(
                    self.settings.nvd_api_url,
                    params=params,
                    timeout=self.settings.nvd_timeout_seconds,
                )
                if response.status_code in {429, 500, 502, 503, 504}:
                    raise requests.HTTPError(
                        f"NVD transient status {response.status_code}",
                        response=response,
                    )
                response.raise_for_status()
                return response.json()
            except (requests.RequestException, json.JSONDecodeError) as exc:
                last_error = exc
                if attempt >= self.settings.nvd_max_retries:
                    break
                sleep_seconds = min(60.0, (2 ** attempt) + random.uniform(0.0, 0.5))
                time.sleep(sleep_seconds)
        raise RuntimeError(f"NVD request failed after retries: {last_error}")

    def _wait_for_rate_limit(self) -> None:
        delay = self.settings.nvd_request_delay_seconds
        if delay <= 0:
            return
        elapsed = time.monotonic() - self._last_request_at
        if elapsed < delay:
            time.sleep(delay - elapsed)
        self._last_request_at = time.monotonic()


def iter_nvd_feed_pages(
    source: str,
    page_size: int,
    max_pages: int = 0,
    timeout_seconds: int = 60,
) -> Iterator[list[dict[str, Any]]]:
    """Yield NVD CVE records from downloaded NVD 2.0 JSON feed snapshots."""
    pages_seen = 0
    for resolved_source in expand_data_sources(source):
        batch: list[dict[str, Any]] = []
        for vulnerability in iter_nvd_feed_items(resolved_source, timeout_seconds):
            batch.append(vulnerability)
            if len(batch) < page_size:
                continue
            if max_pages and pages_seen >= max_pages:
                return
            pages_seen += 1
            yield batch
            batch = []

        if batch:
            if max_pages and pages_seen >= max_pages:
                return
            pages_seen += 1
            yield batch


def iter_nvd_feed_items(source: str, timeout_seconds: int = 60) -> Iterator[dict[str, Any]]:
    """Stream individual NVD 2.0 vulnerability records from a file or URL."""
    if is_url(source):
        payload = load_json_resource(source, timeout_seconds=timeout_seconds)
        vulnerabilities = payload.get("vulnerabilities", [])
        if not isinstance(vulnerabilities, list):
            raise ValueError(f"Expected NVD 2.0 feed with a vulnerabilities list: {source}")
        yield from vulnerabilities
        return

    lower_source = source.lower()
    if lower_source.endswith(".gz"):
        with gzip.open(source, "rb") as stream:
            yield from ijson.items(stream, "vulnerabilities.item")
    elif lower_source.endswith(".zip"):
        with zipfile.ZipFile(source) as archive:
            json_names = [name for name in archive.namelist() if name.lower().endswith(".json")]
            if not json_names:
                raise ValueError(f"No JSON file found inside {source}")
            with archive.open(json_names[0]) as stream:
                yield from ijson.items(stream, "vulnerabilities.item")
    else:
        with Path(source).open("rb") as stream:
            yield from ijson.items(stream, "vulnerabilities.item")


def iter_csv_rows(source: str, timeout_seconds: int = 60) -> Iterator[dict[str, str]]:
    """Stream CSV rows from a local path or URL, including .gz CSV sources."""
    if not source:
        return

    if is_url(source):
        with requests.get(source, timeout=timeout_seconds, stream=True) as response:
            response.raise_for_status()
            response.raw.decode_content = True
            yield from _iter_csv_from_binary_stream(response.raw, source)
        return

    with Path(source).open("rb") as binary_stream:
        yield from _iter_csv_from_binary_stream(binary_stream, source)


def _iter_csv_from_binary_stream(binary_stream: Any, source_name: str) -> Iterator[dict[str, str]]:
    if source_name.endswith(".gz"):
        binary_stream = gzip.GzipFile(fileobj=binary_stream)
    text_stream = io.TextIOWrapper(binary_stream, encoding="utf-8", errors="replace", newline="")
    non_comment_lines = (line for line in text_stream if not line.startswith("#"))
    reader = csv.DictReader(non_comment_lines)
    for row in reader:
        yield {str(key or "").strip(): (value or "").strip() for key, value in row.items()}


def load_json_resource(source: str, timeout_seconds: int = 60) -> Any:
    data = _read_binary_resource(source, timeout_seconds=timeout_seconds)
    lower_source = source.lower()

    if lower_source.endswith(".gz") or data.startswith(b"\x1f\x8b"):
        data = gzip.decompress(data)

    if lower_source.endswith(".zip") or zipfile.is_zipfile(io.BytesIO(data)):
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            json_names = [name for name in archive.namelist() if name.lower().endswith(".json")]
            if not json_names:
                raise ValueError(f"No JSON file found inside {source}")
            data = archive.read(json_names[0])

    return json.loads(data.decode("utf-8"))


def iter_cisa_kev_records(source: str, timeout_seconds: int = 60) -> Iterator[dict[str, Any]]:
    """Read CISA KEV from CSV or the official JSON feed."""
    if not source:
        return
    lower_source = source.lower()
    if lower_source.endswith(".json"):
        payload = load_json_resource(source, timeout_seconds=timeout_seconds)
        yield from payload.get("vulnerabilities", [])
        return
    yield from iter_csv_rows(source, timeout_seconds=timeout_seconds)


def load_xml_root(source: str, timeout_seconds: int = 60) -> ElementTree.Element:
    data = _read_binary_resource(source, timeout_seconds=timeout_seconds)
    lower_source = source.lower()

    if lower_source.endswith(".gz") or data.startswith(b"\x1f\x8b"):
        data = gzip.decompress(data)

    if lower_source.endswith(".zip") or zipfile.is_zipfile(io.BytesIO(data)):
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            xml_names = [name for name in archive.namelist() if name.lower().endswith(".xml")]
            if not xml_names:
                raise ValueError(f"No XML file found inside {source}")
            data = archive.read(xml_names[0])

    return ElementTree.fromstring(data)


def _read_binary_resource(source: str, timeout_seconds: int = 60) -> bytes:
    if is_url(source):
        response = requests.get(source, timeout=timeout_seconds)
        response.raise_for_status()
        return response.content
    return Path(source).read_bytes()
