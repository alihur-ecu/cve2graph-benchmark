"""Export CVE and CWE records from Neo4j to JSON for offline / Colab use.

Writes two files to data/:
  data/cve_records.json   — list of {id, description} dicts for all CVEs
                            referenced in the splits file
  data/cwe_records.json   — list of {id, name, description} dicts for all
                            candidate CWEs

These files are committed to the repo so Colab experiments can run without
a live Neo4j connection.

Usage:
  python experiments/export_benchmark_data.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from cvekg.config import Settings, load_env_file
from neo4j import GraphDatabase

SPLITS_FILE = PROJECT_ROOT / "experiments" / "splits" / "cve_cwe_splits.json"
OUT_CVE     = PROJECT_ROOT / "experiments" / "data" / "cve_records.json"
OUT_CWE     = PROJECT_ROOT / "experiments" / "data" / "cwe_records.json"

CVE_QUERY = """
MATCH (v:Vulnerability)
WHERE v.id IN $cve_ids
  AND v.description IS NOT NULL
  AND trim(v.description) <> ''
RETURN v.id AS id,
       coalesce(v.description, '') AS description
"""

CWE_QUERY = """
MATCH (w:Weakness)
WHERE w.description IS NOT NULL AND trim(w.description) <> ''
RETURN w.id AS id,
       coalesce(w.name, '') AS name,
       coalesce(w.description, '') AS description
ORDER BY w.id
"""


def main() -> None:
    if not SPLITS_FILE.exists():
        sys.exit(f"Splits file not found: {SPLITS_FILE}\n"
                 "Run: python experiments/create_cve_cwe_splits.py")

    with open(SPLITS_FILE) as f:
        splits = json.load(f)

    all_cve_ids: list[str] = (
        splits["train"] + splits["val"] + splits["test"]
    )
    print(f"CVE IDs in splits : {len(all_cve_ids):,}")

    load_env_file()
    settings = Settings.from_env()
    driver = GraphDatabase.driver(
        settings.neo4j_uri, auth=(settings.neo4j_user, settings.neo4j_password)
    )

    try:
        with driver.session() as sess:
            # CVE records (batched to avoid Cypher list size limits)
            cve_records: list[dict] = []
            batch_size = 500
            for i in range(0, len(all_cve_ids), batch_size):
                batch = all_cve_ids[i : i + batch_size]
                rows = sess.run(CVE_QUERY, cve_ids=batch).data()
                cve_records.extend([dict(r) for r in rows])
            print(f"CVE records fetched: {len(cve_records):,}")

            # CWE records
            cwe_records = [dict(r) for r in sess.run(CWE_QUERY)]
            print(f"CWE records fetched: {len(cwe_records):,}")
    finally:
        driver.close()

    OUT_CVE.parent.mkdir(parents=True, exist_ok=True)
    with open(OUT_CVE, "w") as f:
        json.dump(cve_records, f)
    print(f"Written: {OUT_CVE}")

    with open(OUT_CWE, "w") as f:
        json.dump(cwe_records, f)
    print(f"Written: {OUT_CWE}")


if __name__ == "__main__":
    main()
