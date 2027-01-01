# Release notes

## v1.1.0

This release adds the files needed to check more of the reported results. No locked
split, saved score, graph file or model weight was changed. The graph database is still
the `v1.0.0` release asset:
https://github.com/alihur-ecu/cve2graph-benchmark/releases/tag/v1.0.0

Added:

- `diagnostics/construct_validity/`: comparison of published paths with curated CTID
  mappings, with its hashed inputs, saved outputs and a version that runs from public
  files (`core_public/run_core.py`)
- `diagnostics/label_frequency/`: label-frequency references, and per-query ranks for
  the Task 3 headline regenerated from saved rankings. This diagnostic is post hoc.
- `outputs/final_evaluations.json`: Task 1 text-only fusion and tactic oracle
  (cleaned copy)
- `outputs/cve_cwe_hierarchy_rerank_test_results.json`: CWE-hierarchy control
  (cleaned copy)
- per-CVE results of the Task 3 chains and of the CySecBERT control
- `scripts/verify_reported_values.py`: recomputes the rows of Tables 8 to 11 that have
  saved per-query ranks
- `scripts/plot_revision_figures.py`: redraws Figures 6 to 8
- `manifests/PUBLIC_COPIES.tsv`: separates unchanged originals from cleaned copies, with
  both hashes and the fields that differ
- `reproducibility/dump_count_verification.json`: graph counts after an isolated restore
- `RETRIEVAL.md`, `CITATION.cff` and fuller third-party terms in `NOTICE`

Limits:

- The five-fold Task 1 rows and the TransE and DistMult rows can be inspected but not
  recomputed, because only summaries were saved.
- One part of the seed of the Task 3 intervals at `K = 20` was not recorded. The check
  script uses reconstructed values, which are not a record of the original run.
- The original training run and the historical NVD 2008-2022 load cannot be repeated
  exactly.
- CIRCL and CVE2ATT-CK files, and the original EPSS and Exploit-DB catalogues, are not
  redistributed.
