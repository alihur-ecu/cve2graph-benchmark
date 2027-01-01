# Hashed inputs for the construct-validity diagnostic

These files let a reviewer reconstruct the source-snapshot paths used by
the frozen diagnostic scripts without rebuilding the historical 2008-2022
NVD graph and without querying Neo4j.

The original scripts still expect:

- `data/snapshot_2026-05-23/`
- `data/mobile-attack.json` and `data/ics-attack.json`
- `outputs/proxy_phase26/cve_attack_proxy_chain_per_cve.csv`
- `outputs/proxy_phase26/cve_attack_proxy_chain_top10.csv`

This repository does not include the CIRCL JSONL export or the
CVE2ATT-CK CSVs. Those files are used only by optional dependence checks
and by the frozen historical scripts. The core public pathway in
`../core_public/` runs from the files in this directory plus the CTID
inputs. Frozen outputs in `../artifacts/` can still be inspected without
re-running the scripts. Retrieval instructions are in
`RETRIEVAL.md`.

Keep `NOTICE` with any copy. `SHA256SUMS` pins the redistributed bytes.
`SOURCES.md` records official URLs and the 31 December 2026 fetch check.

CTID is a curated comparator, not operational ground truth.

NVD 2008-2022 feeds are not included. They are not required for this
diagnostic. Historical graph reconstruction remains incomplete.
