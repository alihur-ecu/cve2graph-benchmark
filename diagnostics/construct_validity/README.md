# CVE2Graph construct-validity diagnostic

This directory contains a follow-up diagnostic of how
source-published taxonomy paths agree or diverge from independently curated
CVE-to-ATT&CK interpretations, particularly MITRE CTID KEV mappings.

The scoring rules were fixed before the scoring run, but earlier exploratory
counts had already been seen and informed them. It is not an independent
confirmatory study, and it is not a prediction leaderboard.
CTID agreement is not treated as operational correctness.

Locked benchmark results, splits, candidate universes, and model checkpoints
were not modified. Per-CVE tables in `artifacts/` are supplementary material.
The main article reports the reconstruction gate, coverage, conditional
agreement, and sensitivity checks.

Path recovery, curated-label agreement, and operational correctness are
distinct evaluation objects. This diagnostic measures curated-label agreement.
It does not replace locked Task 3 Hits@10 0.303, and it does not measure
operational correctness.

## Reproduction

The diagnostic reconstructs paths from the hashed source-snapshot files and
does not query Neo4j. It does not require restoring the dump or rebuilding
the 149,115-CVE graph. Python 3 standard library is sufficient.

Hashed reviewer inputs for MITRE, NVD, CISA KEV, and the Phase 26 proxy
CSVs are in `reviewer_inputs/`. CTID files remain in `inputs/`.

This repository does not redistribute
`inputs/circl_vulnerability_attack_techniques.jsonl` or
`inputs/CVE2ATT-CK/`. The frozen scripts open those files for secondary
dependence checks. The core headlines do not require them.

Run the core public pathway from the repository root:

```bash
python3 diagnostics/construct_validity/core_public/run_core.py
```

That pathway writes only under `core_public/artifacts/` and reproduces
201 primary CVEs, 66 complete paths, union overlap 5/66, and exploitation
overlap 1/66. Optional CIRCL and CVE2ATT-CK checks run only if those
pinned files are supplied.

Frozen outputs in `artifacts/` can be inspected without a re-run. A full
historical re-run of the frozen scripts requires the pinned excluded files
described in `RETRIEVAL.md`. If those pinned files are
present and hash-match:

```bash
python3 diagnostics/construct_validity/prepare_reviewer_inputs.py
python3 diagnostics/construct_validity/run_diagnostic.py
python3 diagnostics/construct_validity/analyze_patterns.py
```

`prepare_reviewer_inputs.py` copies the hashed files into the paths expected
by the frozen scripts and refuses to overwrite a file whose hash differs.
`fetch_and_verify_inputs.py --download` can retrieve official sources, but a
live download is installed only when the documented hash matches. On
31 December 2026 the CWE 4.20 and CAPEC view files still matched. Current
NVD 2023-2026 feeds, CISA KEV, and CWE "latest" had drifted. Use
`reviewer_inputs/` when a live download does not match.

`run_diagnostic.py` first reconstructs locked Task 3 paths and stops if the
funnel is not `2,000 -> 1,565 -> 623` or if any of the 623 archived gold-set
sizes differ. Interpretation is allowed only after that gate passes.

The frozen headline counts are 201 primary CVEs, 66 complete paths, union
overlap 5/66, and exploitation overlap 1/66. Frozen outputs in `artifacts/`
can be inspected without re-running the scripts. A re-run writes a new
`generated_at` value. The original frozen artifacts and script hashes stay
the scientific record.

The primary pathway for the locked benchmark remains the frozen Neo4j dump,
locked splits, saved evaluation artifacts, and published Phase 26 checkpoint.
NVD 2008-2022 feeds are not required for this diagnostic.

## Populations

| Role | Definition | n |
| --- | --- | ---: |
| Reconstruction gate | Locked Task 3 test CVEs | 2,000 |
| CTID KEV 2023+ | CTID KEV mappings with CVE year >= 2023 | 204 |
| Primary evaluable | Same, with a numeric snapshot NVD CWE | 201 |
| Excluded from primary | Snapshot NVD `NVD-CWE-noinfo` only | 3 |
| Conditional agreement | Primary CVEs with a complete enterprise path | 66 |
| Secondary | CTID ∩ locked eligible | 59 |
| Case series | CTID ∩ locked test | 14 |

The three excluded CVEs are `CVE-2025-2783`, `CVE-2025-3928`, and
`CVE-2025-43200`. Each is present in snapshot NVD with status `Analyzed`, but
the only weakness value is `NVD-CWE-noinfo`. CIRCL likewise supplies no numeric
CWE. None is in the locked eligible set.

Primary CWE source is snapshot NVD, matching graph `HAS_WEAKNESS` construction.
Locked `gold_by_cve` is recorded for eligible CVEs. CIRCL CWE strings are a
sensitivity check only.

## Evidence roles

1. Source-published path: snapshot CWE → CAPEC `EXPLOITED_BY` → CAPEC
   `GOLD_MAPS_TO`, restricted to live enterprise ATT&CK 19.1 IDs.
2. Curated CTID label: KEV mappings, ATT&CK 16.1, mapping framework 07/28/2025,
   kept by `exploitation_technique`, `primary_impact`, and `secondary_impact`.
3. Model candidate: saved Phase 26 top-10 lists, used only as a case series.
4. CIRCL and CVE2ATT-CK: dependent public releases, used for source-identity
   checks.
5. CIRCL `techniques_derived`: CVE2CAPEC chain output, used only as an external
   chain comparator.

## Path reconstruction

Paths follow the same ingest rules as the graph:

- CWE `Related_Attack_Pattern`
- CAPEC `Related_Weakness`
- CAPEC ATT&CK `Taxonomy_Mapping`

Task 3 gate reconstruction uses the 918-technique live universe
(enterprise + mobile + ICS). External comparisons use live enterprise IDs.
On the primary 201 CVEs, enterprise and all-domain path sets were identical.

## ATT&CK version alignment

CTID IDs are aligned conservatively:

- If the ID is live in snapshot enterprise ATT&CK 19.1, keep it.
- Otherwise follow documented STIX `revoked-by` relationships to live
  successors.
- Preserve unresolved IDs. Do not invent replacements.

Three CTID IDs required replacement:

- `T1070.001` → `T1685.005`
- `T1562` → `T1685`
- `T1562.001` → `T1685`

No CTID ID remained unresolved. Matching rules are reported separately:

- native exact
- version-aligned exact
- version-aligned parent

Parent-level results do not replace exact-ID results.

## Metrics and uncertainty

Coverage and other binomial rates use Wilson 95% intervals.

Continuous agreement measures (mean Jaccard, precision, recall) use CVE-level
bootstrap percentile 95% intervals with 2,000 replicates and seed 42.

Any-overlap and exact-match rates are proportions and therefore use Wilson
intervals only. Empty-path CVEs remain in coverage and unconditional tables and
are excluded from conditional-agreement denominators.

Exploitation, primary impact, secondary impact, and union are scored
separately. Union is a secondary summary.

## Source versions

| Source | Version used |
| --- | --- |
| Snapshot | `data/snapshot_2026-05-23` |
| NVD | 2023–2026 snapshot feeds |
| CWE | 4.20, 2026-04-30 |
| CAPEC | 3.9, 2023-01-24, Mechanisms of Attack view |
| Enterprise / mobile / ICS ATT&CK | 19.1 |
| CISA KEV | catalog 2026.05.22, 1,602 CVEs |
| CTID KEV mappings | ATT&CK 16.1, framework 07/28/2025, last update 08/28/2025, 419 CVEs |
| CIRCL | local JSONL export declaring ATT&CK 19.1 |
| CVE2ATT-CK | commit `417e4c6f7071bc8542d03e6bc0b1a6a71f10c42f` |

SHA-256 hashes are recorded in `artifacts/diagnostic_report.json` and
`artifacts/hash_manifest.json`.

## Artifacts

| File | Contents |
| --- | --- |
| `artifacts/reconstruction_gate.json` | Locked funnel and 623 gold-size check |
| `artifacts/diagnostic_report.json` | Primary scoring tables, hashes, dependence, prediction cases |
| `artifacts/summary.json` | Short gate and headline counts |
| `artifacts/primary_per_cve.json` / `.csv` | Per-CVE paths, labels, overlaps |
| `artifacts/complete_path_disagreements.json` | Complete paths with no aligned union overlap |
| `artifacts/attack_alignment.json` | Alignment table and replacement effect |
| `artifacts/inventory_gaps.csv` | CTID techniques versus CAPEC gold inventory |
| `artifacts/locked_test_ctid_cases.csv` | All 14 locked-test CTID CVEs |
| `artifacts/pattern_analysis.json` | Attrition, CWE classes, secondary populations, CIRCL sensitivity |
| `artifacts/missing_cwe_accounting.json` | The three `NVD-CWE-noinfo` CVEs |
| `artifacts/cwe_class_coverage.csv` | Complete-path rates by snapshot CWE |
| `artifacts/hash_manifest.json` | Diagnostic script and artifact hashes |
| `SCIENTIFIC_REPORT.md` | Diagnostic report |

## Out of scope

- Retraining or locked-test model selection
- Using Neo4j restore as part of diagnostic scoring. Graph-count verification
  is a separate dump restore, recorded in
  `reproducibility/dump_count_verification.json`
- Phase 27 ranking reconstruction, because the archived experiment scripts load
  Neo4j and Phase 27 rankings were not saved
- Public-chain Hits@10 repair
- Treating CTID, CIRCL, or CVE2ATT-CK as operational ground truth

CTID mappings remain subject to MITRE's terms.
