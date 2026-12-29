# CVE2Graph

This folder is the package for the CVE2Graph paper: code, locked splits, pinned outputs, and the ontology. The Neo4j dump is the `v1.0.0` release asset. Download it and place it at `dumps/neo4j.dump` before the checksum check. Run the commands below from this directory. The code licence is `LICENSE`.

## Check the files

Download the dump from the `v1.0.0` release and save it as `dumps/neo4j.dump`:

```bash
curl -L -o dumps/neo4j.dump \
  https://github.com/alihur-ecu/cve2graph-benchmark/releases/download/v1.0.0/neo4j.dump
```

Then check the files:

```bash
sha256sum -c SHA256SUMS
```

`SHA256SUMS` lists this tree, including `README.md`, `dumps/neo4j.dump`, and `dumps/NOTICE`. The dump is not in the git tree.

## Not included

This folder does not include:

- `dumps/system.dump`. That file is the Neo4j system database (roles and passwords). Sign in with the password you set in `.env`.
- The model weight file. The Phase 26 checkpoint is the Hugging Face model `alihur-ecu/cve-cwe-crossencoder` (https://huggingface.co/alihur-ecu/cve-cwe-crossencoder). Download it into `outputs/phase26_crossencoder_model`:

```bash
huggingface-cli download alihur-ecu/cve-cwe-crossencoder \
  --local-dir outputs/phase26_crossencoder_model
```

The paper records `model.safetensors` SHA-256 `41b3c934d2e11ce3a82a1710d59b796e37e2e845b2bacd50146f2bbd43611f6f`. Commands that pass `--model outputs/phase26_crossencoder_model` or `--model-dir outputs/phase26_crossencoder_model` expect the weights in that directory.
- Raw NVD, CWE, CAPEC, ATT&CK, CISA KEV, EPSS, and ExploitDB files. Re-obtain them under the publishers' terms. `UPSTREAM_SHA256SUMS` lists the 23 May 2026 hash set. `manifests/HISTORICAL_UPSTREAM_HASHES.tsv` records the NVD 2008-2022 hashes. Those upstream files are absent here, so `sha256sum -c SHA256SUMS` does not check them.

## Database dump

`dumps/neo4j.dump` is the user database. Download it from https://github.com/alihur-ecu/cve2graph-benchmark/releases/tag/v1.0.0 and place it in `dumps/`. SHA-256:

```text
a3abda0e7f245bc6794a4720e53f3fca2e9465932a26711634d5b5092332f677
```

Size: 138759245 bytes. It is a Neo4j 5 database dump named `neo4j.dump`, captured with Neo4j Community 2026.04.0. Capture metadata is in `dumps/DUMP_MANIFEST.json`.

Keep `dumps/NOTICE` with the dump. It records the terms for the CVE, CWE, CAPEC, ATT&CK, NVD, CISA KEV, EPSS, and Exploit-DB material in the snapshot.

`dumps/SHA256SUMS` records the capture hash for `neo4j.dump`. Check the files that are here with the top-level command `sha256sum -c SHA256SUMS`.

## Load the dump

`docker-compose.yml` uses the image `neo4j:community`. Host port 7474 is the browser. Host port 7688 is Bolt (container port 7687).

Copy the environment file and set a password:

```bash
cp .env.example .env
```

Set `NEO4J_PASSWORD` in `.env`. Leave `NEO4J_URI=bolt://localhost:7688`. `cvekg/config.py` reads the password from the environment.

The database must be stopped before the load. `neo4j-admin database load` reads `neo4j.dump` from the directory given to `--from-path`. Keep that file name. Start the compose service so its data volume exists, wait until the service is healthy, stop it, load the dump, then start it again.

```bash
docker compose up -d
docker compose stop neo4j

docker run --rm \
  --volumes-from cve2graph-neo4j \
  -v "$PWD/dumps:/dumps:ro" \
  neo4j:community \
  neo4j-admin database load neo4j --from-path=/dumps --overwrite-destination=true

docker compose up -d
```

`--volumes-from cve2graph-neo4j` mounts the data volume of the container named in `docker-compose.yml`. Run the command from this directory so `$PWD/dumps` is the `dumps` folder in this package.

Browser: `http://localhost:7474`. Bolt: `bolt://localhost:7688`. The user and password are `NEO4J_USER` and `NEO4J_PASSWORD` from `.env`.

After the service is healthy, check the graph:

```bash
set -a
source .env
set +a
docker compose exec neo4j cypher-shell -u "$NEO4J_USER" -p "$NEO4J_PASSWORD" \
  "MATCH (v:Vulnerability) RETURN count(v) AS vulnerability;
   MATCH ()-[g:GOLD_MAPS_TO]->() RETURN count(g) AS gold_maps_to;
   MATCH ()-[c:CANDIDATE_MAPS_TO]->() RETURN count(c) AS candidate_maps_to;
   MATCH ()-[m:MAPS_TO]->() RETURN count(m) AS maps_to;"
```

Expect 149115 Vulnerability nodes, 271 `GOLD_MAPS_TO`, 44720 `CANDIDATE_MAPS_TO`, and 0 `MAPS_TO`.

## Locked splits

The locked files are under `experiments/splits/`.

- Task 1, `experiments/splits/capec_attack_splits.json`: 105 train, 35 validation, 35 test.
- Task 2, `experiments/splits/cve_cwe_splits.json`: 6087 train, 1996 validation, 2000 test.
- Task 4, `experiments/splits/threat_actor_attack_val_test_splits.json`: 3218 train, 460 validation, 920 test.

## Pinned outputs

Pinned outputs are under `outputs/`.

- Task 4 fixed baselines: `outputs/threat_actor_fixed_baselines.json`
- Task 2 paired bootstrap: `outputs/task2_paired_hits10_bootstrap.json`
- Phase 26 recipe: `outputs/phase26_crossencoder_model/training_config.json`
- Phase 26 run record: `outputs/phase26_crossencoder_model/historical_run_provenance.json`

The reported Phase 26 checkpoint was two epochs plus a one-epoch BF16 resume; training_config.json is the three-epoch recipe; bitwise identity is not expected.

## Ontology

The ontology is `ontology/cve2graph.ttl`. The Neo4j mapping is `ontology/cve2graph-neo4j-mapping.ttl`.

Commands that pass `--data-dir experiments/data` read `experiments/data/cve_records.json` and `experiments/data/cwe_records.json`.

## CVE2ATT&CK

The comparison scripts are `experiments/load_public_cve2attack_overlap_nvd.py`, `experiments/evaluate_public_cve2attack_text_baseline.py`, and `experiments/evaluate_public_cve2attack_supervised_baseline.py`. Pinned summaries are `outputs/public_cve2attck_text_baseline.json`, `outputs/public_cve2attck_supervised_baseline.json`, and `outputs/public_cve2attck_chain_comparison.json`. The comparison used commit `417e4c6f7071bc8542d03e6bc0b1a6a71f10c42f`.

## Pilot

`research/pilot` has the external reviewer's labels (10 relevant, 34 not relevant, 6 unsure) and evidence spans in `research/pilot/final_labels.csv`, and the relevance rule in `research/pilot/reviewer_instructions.md`. The metadata-augmentation validation grid is `outputs/cve_cwe_text_augmented_val_grid.csv`.

## Reproduce the experiments

Appendix A of the paper lists the command order. Install the dependencies, then run the entry scripts that are in this tree:

```bash
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt
pip install -r requirements-ml.txt

# Step 1 - Build graph
docker compose up -d
python cve2graph.py
python experiments/load_historical_nvd.py
python experiments/apply_ontology_v11_annotations.py
python validate_graph.py

# Step 2 - Create splits
python experiments/create_eval_splits.py
python experiments/create_cve_cwe_splits.py
python experiments/create_threat_actor_splits.py
python experiments/create_threat_actor_val_test_splits.py
python experiments/export_benchmark_data.py

# Step 3 - Task 1
python experiments/run_hierarchy_rerank_benchmark.py --embedding-weight 0.70 --family-weights 0.30 --write-candidates
python experiments/run_rigorous_benchmark.py
python experiments/run_capec_attack_kfold_benchmark.py
python experiments/run_final_evaluations.py
python experiments/analyze_metric_confidence.py

# Step 4 - Task 2 baselines
python experiments/run_cve_cwe_benchmark.py
python experiments/run_cve_cwe_hierarchy_rerank.py
python experiments/run_cve_cwe_text_augmented.py
python experiments/analyze_cve_cwe_label_noise.py

# Step 5 - Task 2 zero-shot cross-encoder
python experiments/run_cve_cwe_crossencoder.py \
    --best-k 200 --best-ce-weight 0.4 --data-dir experiments/data
python experiments/analyze_phase25_errors.py --data-dir experiments/data

# Step 6 - Task 2 fine-tuned cross-encoder
# Reported scores use the released weights in outputs/phase26_crossencoder_model.
python experiments/train_cve_cwe_crossencoder.py \
    --skip-train --data-dir experiments/data \
    --model-dir outputs/phase26_crossencoder_model
# A fresh training run is optional. Bitwise identity with the archived checkpoint is not expected.
# python experiments/train_cve_cwe_crossencoder.py \
#     --data-dir experiments/data --epochs 3 --negatives 4

# Step 7 - Task 3 proxy chain
python experiments/run_cve_attack_chain_benchmark.py \
    --output-dir outputs/proxy_phase24_base \
    --cve-cwe-results outputs/cve_cwe_benchmark_test_results.json
python experiments/run_cve_attack_chain_benchmark.py \
    --output-dir outputs/proxy_phase25 \
    --cve-cwe-results outputs/cve_cwe_crossencoder_test_results.json
python experiments/run_cve_attack_chain_benchmark.py \
    --output-dir outputs/proxy_phase26 \
    --cve-cwe-results outputs/cve_cwe_phase26_test_results.json
# Val CWE export requires the Phase 26 model. Use --device cpu if you have no XPU or GPU.
python experiments/eval_cve_cwe_phase26_val.py \
    --model outputs/phase26_crossencoder_model --device xpu
python experiments/run_phase27_bridge_width.py

# Step 8 - Task 4 threat actor attribution
python experiments/run_threat_actor_benchmark.py --require-splits-file
python experiments/run_threat_actor_fusion_validation.py
python experiments/run_threat_actor_grid.py

# Step 9 - Further baselines and diagnostics
python experiments/run_cve_cwe_cySecBERT_baseline.py --device cuda
python experiments/run_threat_actor_kge_benchmark.py
python experiments/analyze_task3_attrition_funnel.py
python experiments/export_proxy_label_sample.py

# Step 10 - Paper figures
python scripts/plot_paper_figures.py
python scripts/plot_paper_figures.py --export-case-study
python scripts/artifact_manifest.py

# Step 11 - Public CVE2ATT&CK baselines
git clone https://github.com/readerbench/CVE2ATT-CK.git /tmp/CVE2ATT-CK
git -C /tmp/CVE2ATT-CK checkout 417e4c6f7071bc8542d03e6bc0b1a6a71f10c42f
python experiments/load_public_cve2attack_overlap_nvd.py \
    --dataset-dir /tmp/CVE2ATT-CK
python experiments/evaluate_public_cve2attack_text_baseline.py \
    --dataset-dir /tmp/CVE2ATT-CK
python experiments/evaluate_public_cve2attack_supervised_baseline.py \
    --dataset-dir /tmp/CVE2ATT-CK
```

A full rebuild in Step 1 needs the raw source files listed above, which are not in this folder. Loading `dumps/neo4j.dump` restores the user database used for the reported graph counts.
