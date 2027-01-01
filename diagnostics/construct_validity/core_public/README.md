# Core public construct-validity diagnostic

This directory is a separate public pathway for the CTID construct-validity
diagnostic. It does not replace the frozen scripts or frozen artifacts.

The frozen scripts `../run_diagnostic.py` and `../analyze_patterns.py` remain
the historical scientific record. They open CIRCL and CVE2ATT-CK files for
secondary dependence checks. Those files are not required for the core
headlines.

CTID is a curated comparator, not operational ground truth. Path recovery,
curated-label agreement, and operational correctness remain distinct.

## Why CIRCL and CVE2ATT-CK are not required

The core headlines come from:

- hashed CWE, CAPEC, and ATT&CK snapshot files
- hashed NVD 2023-2026 CWE assignments
- CTID KEV mappings
- locked splits and saved Phase 26 proxy CSVs for the reconstruction gate

`run_diagnostic.py` also opens `inputs/circl_vulnerability_attack_techniques.jsonl`
and `inputs/CVE2ATT-CK/*.csv` to compute source-dependence tables.
`analyze_patterns.py` opens the CIRCL JSONL for CWE sensitivity and for
recording CIRCL CWE strings on the three `NVD-CWE-noinfo` exclusions.
Those checks do not determine 201 / 66 / 5/66 / 1/66.

## Run the core diagnostic

Python 3 standard library is sufficient. From the package or repository root:

```bash
python3 diagnostics/construct_validity/core_public/run_core.py
```

The scripts read hashed files from `reviewer_inputs/` when those copies are
present, otherwise from the historical snapshot paths. They refuse a file
whose SHA-256 does not match the pin. They write only under
`core_public/artifacts/`.

Expected core headlines:

- CTID KEV 2023+ = 204
- primary evaluable = 201
- excluded NVD-CWE-noinfo = CVE-2025-2783, CVE-2025-3928, CVE-2025-43200
- complete enterprise path = 66/201
- conditional union exact overlap = 5/66
- exploitation overlap = 1/66

A re-run writes a new `generated_at` value. Frozen artifacts in
`../artifacts/` stay unchanged.

## Optional dependence checks

If a reviewer later supplies the pinned CIRCL JSONL or CVE2ATT-CK CSVs,
place them at the paths expected by the frozen scripts and run:

```bash
python3 diagnostics/construct_validity/core_public/run_optional_dependence.py
```

If those files are absent or fail the hash check, the optional script
records that fact and exits successfully. The core result does not depend
on them.

The frozen full diagnostic can still be re-run when the excluded files are
present. That historical pathway is unchanged.

## Out of scope

- Changing locked Task 1-4 scores or protocols
- Treating CTID, CIRCL, or CVE2ATT-CK as operational ground truth
- Overwriting frozen diagnostic artifacts
