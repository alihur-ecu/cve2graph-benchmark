# Diagnostic input sources, hashes, and fetch notes

The frozen diagnostic scripts read files from these repository paths:

- `data/snapshot_2026-05-23/`
- `data/mobile-attack.json`
- `data/ics-attack.json`
- `outputs/proxy_phase26/cve_attack_proxy_chain_per_cve.csv`
- `outputs/proxy_phase26/cve_attack_proxy_chain_top10.csv`
- `experiments/splits/cve_cwe_splits.json`
- `diagnostics/construct_validity/inputs/`

This directory holds the hashed snapshot files and Phase 26 proxy CSVs.
`prepare_reviewer_inputs.py` copies them into the paths expected by the
frozen scripts. The original scripts and frozen artifacts are unchanged.

Current live downloads must be hash-checked. On 31 December 2026:

| File | Official URL checked | Result |
| --- | --- | --- |
| CWE 4.20 XML zip | https://cwe.mitre.org/data/xml/cwec_v4.20.xml.zip | matched snapshot SHA-256 |
| CWE latest XML zip | https://cwe.mitre.org/data/xml/cwec_latest.xml.zip | drifted; do not use |
| CAPEC Mechanisms of Attack view | https://capec.mitre.org/data/xml/views/1000.xml.zip | matched snapshot SHA-256 |
| Enterprise ATT&CK 19.1 | https://raw.githubusercontent.com/mitre-attack/attack-stix-data/v19.1/enterprise-attack/enterprise-attack-19.1.json | uncompressed content matched the decompressed snapshot; stored snapshot bytes are gzip |
| Mobile ATT&CK 19.1 | https://raw.githubusercontent.com/mitre-attack/attack-stix-data/v19.1/mobile-attack/mobile-attack-19.1.json | uncompressed content matched; stored snapshot bytes are gzip |
| ICS ATT&CK 19.1 | https://raw.githubusercontent.com/mitre-attack/attack-stix-data/v19.1/ics-attack/ics-attack-19.1.json | uncompressed content matched; stored snapshot bytes are gzip |
| NVD 2023-2026 yearly feeds | https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-YYYY.json.gz | drifted; META hashes and sizes no longer match 23 May 2026 |
| CISA KEV JSON | https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json | drifted |

NVD 2008-2022 feeds are not required to re-run this diagnostic. They remain
absent, so historical graph reconstruction is still incomplete.

`fetch_and_verify_inputs.py` downloads the documented URLs and installs a
file only after a hash check. A mismatch is reported and is not installed.
The redistributed files in this directory remain the authoritative reviewer
inputs when a live download has drifted.

This repository does not redistribute CIRCL or CVE2ATT-CK.
Those pins and retrieval notes are in `RETRIEVAL.md`.
The core public diagnostic does not require those files.

ATT&CK snapshot files are gzip-compressed on disk. Appendix B hashes those
compressed bytes. The official 19.1 GitHub files are uncompressed JSON. The
diagnostic loader accepts either form. A fetch that installs uncompressed
19.1 JSON can reproduce the scientific tables, but the stored-byte hashes
recorded in a new `diagnostic_report.json` will then differ from the frozen
gzip pins. Use the redistributed gzip files to reproduce the frozen hashes.
