# Label-frequency diagnostic (post hoc)

This diagnostic was written on 31 December 2026, after the locked results were
known. It does not replace, retune or rescore any locked result, and it was not
planned before the benchmark was run.

```bash
python diagnostics/label_frequency/run_label_frequency.py
```

It needs only the Python standard library, the locked splits, saved outputs and
the hashed snapshot catalogues. It does not use Neo4j or train a model.

| Output | Content |
| --- | --- |
| `artifacts/label_frequency_report.json` | Label-frequency references for the four tasks, Task 3 label concentration, label-set bootstrap intervals, and the Task 2 eligibility check |
| `artifacts/task3_k3_per_query_ranks_regenerated.csv` | Per-query ranks for the validation-selected Task 3 configuration, regenerated from saved rankings |

## How to read the Task 3 reference

The label-frequency list is one fixed ranking of all 918 techniques, ordered by
how often each occurs in the path-derived labels of the training CVEs. It is not
protocol-matched to the Task 3 chain. The chain never sees path-derived training
labels, and it ranks only the techniques reached from its CWE shortlist. The
list uses no test labels, so its score is not evidence of test leakage. It
shows how concentrated the path-derived labels are.

The original Task 3 run did not save per-query ranks. The CSV here is a
regeneration. The script stops unless it recovers the locked Hits@10 (0.303371),
MRR (0.136511) and 95% interval (0.268018 to 0.337079).

`outputs/capec_attack_hierarchy_rerank_70_30_candidates.csv` and the per-CVE
files in `outputs/proxy_phase24_base/` and `outputs/proxy_phase26/` are required
inputs. The catalogues are read from `data/` when that folder exists, and
otherwise from `diagnostics/construct_validity/reviewer_inputs/`.
