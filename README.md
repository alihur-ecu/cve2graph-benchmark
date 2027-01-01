# CVE2Graph

This repository holds the code, locked splits, saved outputs, diagnostics and ontology for the CVE2Graph paper. The Neo4j dump is the `v1.0.0` release asset. Download it and place it at `dumps/neo4j.dump` before the checksum check. Run the commands below from this directory. The code licence is `LICENSE`. Third-party terms are in `NOTICE`.

Contact: Dr Ali Hur, School of Science, Edith Cowan University, m.alihur@ecu.edu.au, ORCID [0000-0001-9537-2648](https://orcid.org/0000-0001-9537-2648). Citation details are in `CITATION.cff`.

## Reproduce the released benchmark

The tested primary pathway is dump-first:

1. Restore `dumps/neo4j.dump`.
2. Use the locked splits.
3. Inspect the saved evaluation artifacts.
4. Evaluate the published Phase 26 checkpoint if a Task 2 re-score is needed.

Reviewers do not need to rebuild the 149,115-CVE graph from historical NVD feeds in order to inspect the reported benchmark. Historical feed reconstruction is secondary and incomplete.

The dump SHA-256 is:

```text
a3abda0e7f245bc6794a4720e53f3fca2e9465932a26711634d5b5092332f677
```

## 1. Download the dump and check the files

```bash
curl -L -o dumps/neo4j.dump \
  https://github.com/alihur-ecu/cve2graph-benchmark/releases/download/v1.0.0/neo4j.dump
sha256sum dumps/neo4j.dump
sha256sum -c SHA256SUMS
```

`SHA256SUMS` lists this tree, including `README.md`, `dumps/neo4j.dump`, and `dumps/NOTICE`. The dump is not in the git tree. Size: 138759245 bytes. Capture metadata is in `dumps/DUMP_MANIFEST.json`. Keep `dumps/NOTICE` with the dump.

## 2. Restore the dump into an isolated volume

Do not load the dump into an existing project volume such as `cve2graph_neo4j_data`. Prefer an isolated volume.

The dump was captured on Neo4j Community 2026.04.0. Prefer that image when it is already available. A later Community image can restore the dump for inspection. Local count verification used `neo4j:community`, observed as 2026.06.0.

```bash
docker volume create cve2graph_restore
docker run --rm \
  -v cve2graph_restore:/data \
  -v "$PWD/dumps:/dumps:ro" \
  neo4j:community \
  neo4j-admin database load neo4j --from-path=/dumps --overwrite-destination=true

docker run -d --name cve2graph-restore \
  -p 7475:7474 -p 7688:7687 \
  -e NEO4J_AUTH=neo4j/choose-a-password \
  -v cve2graph_restore:/data \
  neo4j:community
```

After the container is healthy, check the graph:

```bash
docker exec cve2graph-restore cypher-shell -u neo4j -p choose-a-password \
  "MATCH (v:Vulnerability) RETURN count(v) AS vulnerability;
   MATCH ()-[g:GOLD_MAPS_TO]->() RETURN count(g) AS gold_maps_to;
   MATCH ()-[c:CANDIDATE_MAPS_TO]->() RETURN count(c) AS candidate_maps_to;
   MATCH ()-[m:MAPS_TO]->() RETURN count(m) AS maps_to;"
```

Expect 149115 Vulnerability nodes, 271 `GOLD_MAPS_TO`, 44720 `CANDIDATE_MAPS_TO`, and 0 `MAPS_TO`.

`dumps/system.dump` is the Neo4j system database and is not required.

## 3. Use the locked splits

The locked files are under `experiments/splits/`.

- Task 1, `experiments/splits/capec_attack_splits.json`: 105 train, 35 validation, 35 test.
- Task 2, `experiments/splits/cve_cwe_splits.json`: 6087 train, 1996 validation, 2000 test.
- Task 4, `experiments/splits/threat_actor_attack_val_test_splits.json`: 3218 train, 460 validation, 920 test.

## 4. Inspect the saved evaluation artifacts

Pinned outputs are under `outputs/`. Inspect at least:

- `outputs/rigorous_benchmark_test_results.json`
- `outputs/final_evaluations.json` (Task 1 text-only fusion and tactic oracle)
- `outputs/cve_cwe_phase26_test_results.json`
- `outputs/cve_cwe_hierarchy_rerank_test_results.json`
- `outputs/phase27_bridge_width_grid.json`
- `outputs/threat_actor_fixed_baselines.json`
- `outputs/threat_actor_fusion_validation.json` (Task 4 intervals and tuned weight)
- `outputs/task2_paired_hits10_bootstrap.json`
- `outputs/phase26_crossencoder_model/training_config.json`
- `outputs/phase26_crossencoder_model/historical_run_provenance.json`

The reported Phase 26 checkpoint was two epochs plus a one-epoch BF16 resume. `training_config.json` is the three-epoch recipe. Bitwise identity with a fresh training run is not expected.

The original Phase 27 run stored the grid and headline, not per-query ranks. The label-frequency diagnostic below regenerates those ranks from saved rankings.

Recompute the rows of Tables 8 to 11 that have saved per-query ranks. This needs only the Python standard library:

```bash
python3 scripts/verify_reported_values.py
```

It does not cover the five-fold rows, TransE and DistMult, which have a saved summary only, or the label-frequency rows and the Task 3 headline at `K = 3`, which the label-frequency diagnostic regenerates. One part of the seed of the `K = 20` intervals was not recorded. The script uses a value reconstructed later for each chain by trying all 1,000 possible values. It gives the archived intervals exactly, but it is not a record of the original run. `experiments/analyze_metric_confidence.py` is the original interval script and needs the restored graph.

`manifests/PUBLIC_COPIES.tsv` separates unchanged originals from cleaned copies, with both SHA-256 values and the fields that differ. `outputs/threat_actor_fixed_baselines.json` records the hash of its source file before cleaning, so that value matches the `original_sha256` column.

`python3 scripts/plot_revision_figures.py` redraws Figures 6 to 8 from saved outputs. It needs Matplotlib.

## 5. Evaluate the published Phase 26 checkpoint

The model weight file is not in this repository. Download the Hugging Face model `alihur-ecu/cve-cwe-crossencoder` into `outputs/phase26_crossencoder_model`:

```bash
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
pip install -r requirements-ml.txt
huggingface-cli download alihur-ecu/cve-cwe-crossencoder \
  --local-dir outputs/phase26_crossencoder_model
sha256sum outputs/phase26_crossencoder_model/model.safetensors
python experiments/train_cve_cwe_crossencoder.py \
  --skip-train --data-dir experiments/data \
  --model-dir outputs/phase26_crossencoder_model
```

The paper records `model.safetensors` SHA-256 `41b3c934d2e11ce3a82a1710d59b796e37e2e845b2bacd50146f2bbd43611f6f`. Skip-train evaluation imports the Neo4j driver, so `requirements.txt` is required even though this command reads exported JSON. The script scores the validation split at seven weights before the test split, so use a GPU. On a CPU it takes several hours. Saved `outputs/cve_cwe_phase26_test_results.json` remains sufficient to inspect the reported Task 2 Phase 26 score.

## Construct-validity diagnostic

The diagnostic scripts, frozen outputs, hashed reviewer inputs, per-CVE tables, and hash manifests are under `diagnostics/construct_validity/`. Path recovery, curated-label agreement, and operational correctness are distinct. CTID is a curated comparator, not operational ground truth. The diagnostic does not replace locked Task 3 Hits@10 0.303.

The diagnostic does not query Neo4j and does not require the historical NVD rebuild. Frozen outputs can be inspected without re-running the scripts.

This repository redistributes the hashed MITRE, NVD, CISA KEV, and CTID files needed by the diagnostic, with the notices in `NOTICE` and `diagnostics/construct_validity/reviewer_inputs/NOTICE`. It does not redistribute the CIRCL JSONL export or the CVE2ATT-CK CSVs.

The core diagnostic runs from these files alone:

```bash
python3 diagnostics/construct_validity/core_public/run_core.py
```

CIRCL and CVE2ATT-CK are optional dependence checks only. If those pinned files are later supplied, `core_public/run_optional_dependence.py` can use them. Their absence does not block the core headlines.

The frozen scripts still open CIRCL and CVE2ATT-CK. A full historical re-run of those frozen scripts needs the pinned excluded files in `RETRIEVAL.md`.

Expected core headline counts: 204 CTID KEV CVEs from 2023 onward, 201 primary CVEs, 66 complete paths, union overlap 5/66, exploitation overlap 1/66.

`fetch_and_verify_inputs.py --download` documents official URLs and installs a file only after a hash check. Current NVD, KEV, and CWE "latest" downloads are not assumed to match the May 2026 snapshot.

## Label-frequency diagnostic (post hoc)

```bash
python3 diagnostics/label_frequency/run_label_frequency.py
```

It computes the label-frequency references and regenerates the Task 3 `K = 3` per-query ranks. It stops unless it recovers the locked score and interval. It uses the hashed catalogues in `diagnostics/construct_validity/reviewer_inputs/`.

## Ontology

The ontology is `ontology/cve2graph.ttl`. The Neo4j mapping is `ontology/cve2graph-neo4j-mapping.ttl`.

Commands that pass `--data-dir experiments/data` read `experiments/data/cve_records.json` and `experiments/data/cwe_records.json`.

## CVE2ATT&CK

The comparison scripts are `experiments/load_public_cve2attack_overlap_nvd.py`, `experiments/evaluate_public_cve2attack_text_baseline.py`, and `experiments/evaluate_public_cve2attack_supervised_baseline.py`. Pinned summaries are `outputs/public_cve2attck_text_baseline.json`, `outputs/public_cve2attck_supervised_baseline.json`, and `outputs/public_cve2attck_chain_comparison.json`. The comparison used commit `417e4c6f7071bc8542d03e6bc0b1a6a71f10c42f`. The source CSVs are not redistributed here because that repository listing has no LICENSE file.

## Pilot

`research/pilot` has the external reviewer's labels (10 relevant, 34 not relevant, 6 unsure) and evidence spans in `research/pilot/final_labels.csv`, and the relevance rule in `research/pilot/reviewer_instructions.md`. The metadata-augmentation validation grid is `outputs/cve_cwe_text_augmented_val_grid.csv`.

## Phase 22 hierarchy result

The sanitized Phase 22 result is `outputs/cve_cwe_hierarchy_rerank_test_results.json`. Locked-test Hits@10 remains 0.555.

## Dump-count verification

`reproducibility/dump_count_verification.json` records an isolated restore of the released dump. The source snapshot is the 23-24 May 2026 catalogue capture. The dump is the 7 August 2026 serialization of the enriched evaluated graph. Count verification restored the dump with `neo4j:community`, observed as 2026.06.0. The dump was captured on Neo4j 2026.04.0.

## Secondary pathway: historical feed reconstruction

The evaluated graph was originally built from the 23-24 May 2026 source snapshot, including historical NVD loading for 2008-2022. That reconstruction is incomplete as a public path: the NVD 2008-2022 feeds are absent, and this package does not redistribute EPSS or ExploitDB. The historical commands remain in Appendix A for audit. They are not required to reproduce the reported benchmark.

`UPSTREAM_SHA256SUMS` lists the 23 May 2026 hash set. `manifests/HISTORICAL_UPSTREAM_HASHES.tsv` records the NVD 2008-2022 hashes. Those historical NVD files are absent here.
