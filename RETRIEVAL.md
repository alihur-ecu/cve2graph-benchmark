# How to obtain the files that are not redistributed

This repository does not redistribute CIRCL or CVE2ATT-CK source files.
The core CTID diagnostic can be re-run without those files:

```bash
python3 diagnostics/construct_validity/core_public/run_core.py
```

Frozen diagnostic artifacts can still be inspected. A full historical
re-run of the frozen scripts needs the pinned bytes below.

Do not treat a drifted live download as the May 2026 / diagnostic pin.
Install a file only after the SHA-256 matches.

## CIRCL local JSONL export

Pinned diagnostic file:

- Path expected by frozen scripts:
  `diagnostics/construct_validity/inputs/circl_vulnerability_attack_techniques.jsonl`
- SHA-256: `6c8055021b4bd858e5c26ed8e1600465863d733874aa4e084035643f080800f9`

Official current publication:

- https://huggingface.co/datasets/CIRCL/vulnerability-attack-techniques
- Dataset card licence tag: CC BY 4.0
- The same card states mixed upstream terms: Apache-2.0 CTID mappings,
  CC BY 4.0 CIRCL descriptions, and GPLv3 CVE2CAPEC-derived
  `techniques_derived` fields.

The current Hugging Face publication is parquet, not this JSONL export.
A live download is therefore not expected to match the pinned JSONL hash,
so the checks that use this file cannot be repeated exactly from public sources.

## CVE2ATT-CK CSVs

Pinned commit: `417e4c6f7071bc8542d03e6bc0b1a6a71f10c42f`

Official files:

- https://raw.githubusercontent.com/readerbench/CVE2ATT-CK/417e4c6f7071bc8542d03e6bc0b1a6a71f10c42f/X_train.csv
- https://raw.githubusercontent.com/readerbench/CVE2ATT-CK/417e4c6f7071bc8542d03e6bc0b1a6a71f10c42f/y_train.csv
- https://raw.githubusercontent.com/readerbench/CVE2ATT-CK/417e4c6f7071bc8542d03e6bc0b1a6a71f10c42f/X_test.csv
- https://raw.githubusercontent.com/readerbench/CVE2ATT-CK/417e4c6f7071bc8542d03e6bc0b1a6a71f10c42f/y_test.csv

Expected SHA-256:

| File | SHA-256 |
| --- | --- |
| `X_train.csv` | `f0440ec950f30fde53ce5b9839b7070699b0edf2eb07997d3c9c5bdace7e23c2` |
| `y_train.csv` | `e5275ec5c26b983c83b2d56c1d75d4d496c1a0f17fc6f7fc0d02d396a2cce767` |
| `X_test.csv` | `b21a7ef6be4c5255698ba818ac84d5cbdf268c3b92d20d3185f85df28793a3ed` |
| `y_test.csv` | `596b19369a649271c4473ac27ef38fa5301c221694a5e81d2d5e98a39c44b925` |

Place matching files in
`diagnostics/construct_validity/inputs/CVE2ATT-CK/`.

The GitHub contents listing at that commit contains no LICENSE file.
This repository therefore does not redistribute those CSVs. A reviewer who
downloads them does so from the upstream repository, under whatever rights
that repository actually grants.

## Optional helper

From the repository root:

```bash
python3 diagnostics/construct_validity/fetch_excluded_diagnostic_inputs.py --verify-local
python3 diagnostics/construct_validity/fetch_excluded_diagnostic_inputs.py --download-cve2attck
```

`--download-cve2attck` installs a file only after the hash matches.
`--download-circl` is intentionally omitted: the official current CIRCL
files are not the pinned JSONL bytes.

## Other third-party files not in this repository

Raw EPSS and Exploit-DB catalogues are not redistributed.

| File | Official URL | SHA-256 |
| --- | --- | --- |
| `epss_scores-current.csv.gz` | https://epss.empiricalsecurity.com/epss_scores-current.csv.gz | `f7ea92501d7070b365debfe6b05baa1f9f53f1998b35a0804727759c91c02449` |
| `files_exploits.csv` | https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv | `4cc81da0f71a8517033b3799de4c0e7725813a972f149401e97fc00950c8d196` |

Those hashes are the 23 May 2026 snapshot pins. Current live files may
have drifted. NVD 2008-2022 feeds remain absent.

## Reviewer limitation

The frozen scripts `run_diagnostic.py` and `analyze_patterns.py` open the
CIRCL JSONL and the four CVE2ATT-CK CSVs. Those files are optional
dependence-check inputs. They are not required for the core headlines.
Without them, run `diagnostics/construct_validity/core_public/run_core.py`.
Frozen outputs in `diagnostics/construct_validity/artifacts/` remain the
scientific record and can be inspected without a re-run.
