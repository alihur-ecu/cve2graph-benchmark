#!/usr/bin/env python3
"""Phase 26 — Fine-tune cross-encoder on in-domain CVE/CWE pairs.

Motivation
----------
Phase 25 showed that *zero-shot* MS MARCO cross-encoder reranking improves
Hits@10 by +2.65 pp and MRR by +5.06 pp.  The dominant remaining error is
CWE abstraction mismatch: NVD maps specific memory-corruption CVEs to the
generic CWE-787 umbrella, while the zero-shot cross-encoder correctly
promotes the more specific sub-types (CWE-416, CWE-121, CWE-122).

Fine-tuning on *in-domain* CVE/CWE pairs teaches the model to bridge the
incident-language ↔ weakness-type abstraction gap directly.

Approach
--------
1. Mine hard negatives: run bi-encoder + TF-IDF fusion on the training split
   (6,087 CVEs) to get per-CVE top-200 candidates; use the top-K non-gold
   CWEs as hard negatives.
2. Build (CVE desc, CWE desc) → 1/0 training pairs.
3. Fine-tune ``cross-encoder/ms-marco-MiniLM-L-6-v2`` with MSE loss (3 epochs).
4. Grid-search interpolation weight on val split; report best config.
5. Evaluate best config once on the locked test split.

Usage (Google Colab T4 GPU, ~15 minutes):
    python experiments/train_cve_cwe_crossencoder.py \\
        --data-dir experiments/data

All data is loaded from local JSON files — Neo4j is not required.

Outputs
-------
outputs/phase26_crossencoder_model/          — saved HuggingFace model
outputs/cve_cwe_phase26_val_grid.json
outputs/cve_cwe_phase26_test_results.json
"""

from __future__ import annotations

import argparse
import json
import os
import random
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

try:
    import numpy as np
    import torch
    import torch.nn as nn
    from sentence_transformers import CrossEncoder, InputExample, SentenceTransformer
    from torch.utils.data import DataLoader
    from tqdm.autonotebook import trange
except ImportError as exc:  # pragma: no cover
    raise SystemExit(
        "Phase 26 requires sentence-transformers.\n"
        "Install with: pip install sentence-transformers"
    ) from exc

try:
    from huggingface_hub import HfApi as _HfApi
    _HF_HUB_AVAILABLE = True
except ImportError:
    _HF_HUB_AVAILABLE = False

from experiments.run_cve_cwe_benchmark import (
    BATCH_SIZE,
    EMBEDDING_MODEL,
    KS,
    SPLITS_FILE,
    TfidfModel,
    build_rankings,
    cve_text,
    cwe_text,
    evaluate,
    tokenize,
    write_json,
)
from experiments.device_utils import print_device_info, resolve_device
from experiments.run_cve_cwe_crossencoder import (
    make_ce_input,
    rerank_with_crossencoder,
)

# ── Phase 26 constants ────────────────────────────────────────────────────────

BASE_CE_MODEL = "cross-encoder/ms-marco-MiniLM-L-6-v2"
BI_ENCODER_MODEL = EMBEDDING_MODEL           # all-MiniLM-L6-v2
FUSION_EMB_WEIGHT = 0.55                     # locked fusion weight (Phase 24)
FUSION_K = 200                               # candidates passed to CE

NEGATIVES_PER_POS = 4                        # hard negatives per positive pair
TRAIN_EPOCHS = 3
TRAIN_BATCH_SIZE = 32
WARMUP_STEPS = 100
RANDOM_SEED = 42

# CE weight grid: same as Phase 25
CE_WEIGHT_GRID = [0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8]

# Locked Phase 25 test baseline (zero-shot cross-encoder, best config)
PHASE25_TEST_HITS10 = 0.5815
PHASE25_TEST_MRR = 0.4139

OUTPUT_DIR = PROJECT_ROOT / "outputs"
MODEL_OUTPUT_DIR = OUTPUT_DIR / "phase26_crossencoder_model"

# ── Data helpers ──────────────────────────────────────────────────────────────


def load_all_data(data_dir: Path) -> tuple[
    dict[str, str],         # cve_id -> description
    dict[str, dict],        # cwe_id -> {id, name, description}
    list[str],              # train_ids
    list[str],              # val_ids
    list[str],              # test_ids
    dict[str, list[str]],   # gold_by_cve: cve_id -> [cwe_id, ...]
]:
    """Load all required data from local JSON files (no Neo4j needed)."""
    cve_records = json.loads((data_dir / "cve_records.json").read_text())
    cwe_records = json.loads((data_dir / "cwe_records.json").read_text())
    splits = json.loads(SPLITS_FILE.read_text())

    cve_desc = {r["id"]: r["description"] for r in cve_records}
    cwe_by_id = {r["id"]: r for r in cwe_records}

    train_ids = splits["train"]
    val_ids = splits["val"]
    test_ids = splits["test"]
    gold_by_cve: dict[str, list[str]] = splits["gold_by_cve"]

    return cve_desc, cwe_by_id, train_ids, val_ids, test_ids, gold_by_cve


# ── Hard-negative mining ──────────────────────────────────────────────────────


def mine_hard_negatives(
    train_ids: list[str],
    cve_desc: dict[str, str],
    cwe_records_list: list[dict],
    gold_by_cve: dict[str, list[str]],
    n_negatives: int,
    rng: random.Random,
) -> tuple[dict[str, list[dict]], set[str]]:
    """Run bi-encoder + TF-IDF fusion on training CVEs to get hard negatives.

    Returns fusion_rankings (top-200 per training CVE) and the candidate CWE id set.
    """
    print("\n── Hard-negative mining ─────────────────────────────────────────────")

    # Filter to CVEs with descriptions
    train_records = [
        {"id": cid, "description": cve_desc[cid]}
        for cid in train_ids
        if cid in cve_desc and cve_desc[cid].strip()
    ]
    print(f"  Training CVEs with descriptions: {len(train_records)}")

    # Bi-encoder embeddings (GPU if available)
    print(f"  Encoding with {BI_ENCODER_MODEL} ...")
    bi_encoder = SentenceTransformer(BI_ENCODER_MODEL)

    cve_texts = [cve_text(r) for r in train_records]
    cwe_texts_ = [cwe_text(r) for r in cwe_records_list]

    cve_embs = bi_encoder.encode(
        cve_texts, batch_size=BATCH_SIZE, show_progress_bar=True,
        normalize_embeddings=True, convert_to_numpy=True,
    )
    cwe_embs = bi_encoder.encode(
        cwe_texts_, batch_size=BATCH_SIZE, show_progress_bar=True,
        normalize_embeddings=True, convert_to_numpy=True,
    )

    # TF-IDF model on CWE corpus
    print("  Building TF-IDF index ...")
    tfidf = TfidfModel()
    tfidf.fit(cwe_texts_)

    # Build fusion rankings for training CVEs
    candidate_cwe_ids = {r["id"] for r in cwe_records_list}
    train_fusion_rankings = build_rankings(
        cve_records=train_records,
        cwe_records=cwe_records_list,
        cve_embs=cve_embs,
        cwe_embs=cwe_embs,
        tfidf=tfidf,
        emb_weight=FUSION_EMB_WEIGHT,
        top_k=FUSION_K,
    )

    print(f"  Fusion rankings computed for {len(train_fusion_rankings)} CVEs")
    return train_fusion_rankings, candidate_cwe_ids


# ── Training pair construction ────────────────────────────────────────────────


def build_training_pairs(
    train_fusion_rankings: dict[str, list[dict]],
    gold_by_cve: dict[str, list[str]],
    cve_desc: dict[str, str],
    cwe_by_id: dict[str, dict],
    n_negatives: int,
    rng: random.Random,
) -> list[InputExample]:
    """Build (CVE, CWE, label) pairs for CrossEncoder.fit().

    For each training CVE:
      - 1 positive:  (cve_desc, gold_cwe_desc) → label 1.0
      - n_negatives: top-K non-gold CWEs from fusion ranker → label 0.0

    Returns list of InputExample objects for sentence-transformers.
    """
    samples: list[InputExample] = []
    skipped_no_gold = 0
    skipped_no_cand = 0

    for cve_id, ranked_list in train_fusion_rankings.items():
        gold_cwes = set(gold_by_cve.get(cve_id, []))
        if not gold_cwes:
            skipped_no_gold += 1
            continue

        cve_d = cve_desc.get(cve_id, "")
        if not cve_d.strip():
            continue

        # Pick first available gold CWE that has a description
        gold_cwe_id = next((g for g in gold_cwes if g in cwe_by_id), None)
        if gold_cwe_id is None:
            skipped_no_gold += 1
            continue

        # Positive pair
        pos_text = cwe_text(cwe_by_id[gold_cwe_id])
        samples.append(InputExample(texts=[cve_d, pos_text], label=1.0))

        # Hard negatives: top ranked CWEs that are NOT gold
        hard_negs = [
            item for item in ranked_list
            if item["cwe_id"] not in gold_cwes and item["cwe_id"] in cwe_by_id
        ][:n_negatives]

        if not hard_negs:
            skipped_no_cand += 1
            continue

        for neg in hard_negs:
            neg_text = cwe_text(cwe_by_id[neg["cwe_id"]])
            samples.append(InputExample(texts=[cve_d, neg_text], label=0.0))

    print(f"  Training pairs: {len(samples)} total "
          f"(skipped {skipped_no_gold} no-gold, {skipped_no_cand} no-candidates)")
    return samples


# ── Cross-encoder training ────────────────────────────────────────────────────


def _fit_crossencoder_bf16_xpu(
    model: CrossEncoder,
    train_dataloader: DataLoader,
    epochs: int,
    warmup_steps: int,
    output_path: str | None,
    show_progress_bar: bool,
) -> None:
    """BF16 training on Intel XPU without GradScaler (Arc lacks native FP64)."""
    from tqdm.autonotebook import tqdm

    train_dataloader.collate_fn = model.smart_batching_collate
    if output_path is not None:
        model_output_dir = Path(output_path)
        model_output_dir.mkdir(parents=True, exist_ok=True)

    num_train_steps = int(len(train_dataloader) * epochs)
    param_optimizer = list(model.model.named_parameters())
    no_decay = ["bias", "LayerNorm.bias", "LayerNorm.weight"]
    optimizer_grouped_parameters = [
        {
            "params": [p for n, p in param_optimizer if not any(nd in n for nd in no_decay)],
            "weight_decay": 0.01,
        },
        {
            "params": [p for n, p in param_optimizer if any(nd in n for nd in no_decay)],
            "weight_decay": 0.0,
        },
    ]
    optimizer = torch.optim.AdamW(optimizer_grouped_parameters, lr=2e-5)
    scheduler = SentenceTransformer._get_scheduler(
        optimizer, scheduler="WarmupLinear", warmup_steps=warmup_steps, t_total=num_train_steps
    )
    loss_fct = nn.BCEWithLogitsLoss()
    activation_fct = model.default_activation_function

    for epoch in trange(epochs, desc="Epoch", disable=not show_progress_bar):
        model.model.zero_grad()
        model.model.train()
        for features, labels in tqdm(
            train_dataloader, desc="Iteration", smoothing=0.05, disable=not show_progress_bar
        ):
            with torch.autocast(device_type="xpu", dtype=torch.bfloat16, enabled=True):
                model_predictions = model.model(**features, return_dict=True)
                logits = activation_fct(model_predictions.logits).view(-1)
                loss_value = loss_fct(logits, labels)
            loss_value.backward()
            torch.nn.utils.clip_grad_norm_(model.model.parameters(), 1.0)
            optimizer.step()
            optimizer.zero_grad()
            scheduler.step()


def train_crossencoder(
    train_samples: list[InputExample],
    model_output_dir: Path,
    epochs: int,
    batch_size: int,
    warmup_steps: int,
    device: str = "cpu",
    use_bf16: bool = False,
    resume_from: Path | None = None,
) -> CrossEncoder:
    """Fine-tune the cross-encoder and save to model_output_dir."""
    if resume_from is not None:
        print(f"\n── Resuming fine-tuning from {resume_from} ───────────────────────────")
    else:
        print(f"\n── Fine-tuning {BASE_CE_MODEL} ──────────────────────────────────────")
    print(f"  Pairs: {len(train_samples)}, Epochs: {epochs}, Batch: {batch_size}")
    print(f"  Device: {device}, BF16: {use_bf16}")

    if resume_from is not None:
        model = CrossEncoder(str(resume_from), num_labels=1, max_length=512, device=device)
    else:
        model = CrossEncoder(BASE_CE_MODEL, num_labels=1, max_length=512, device=device)

    train_dataloader = DataLoader(
        train_samples, shuffle=True, batch_size=batch_size
    )

    if use_bf16 and device == "xpu":
        _fit_crossencoder_bf16_xpu(
            model,
            train_dataloader,
            epochs=epochs,
            warmup_steps=warmup_steps,
            output_path=str(model_output_dir),
            show_progress_bar=True,
        )
    else:
        model.fit(
            train_dataloader=train_dataloader,
            epochs=epochs,
            warmup_steps=warmup_steps,
            output_path=str(model_output_dir),
            show_progress_bar=True,
            use_amp=use_bf16 and device == "cuda",
        )

    model_output_dir.mkdir(parents=True, exist_ok=True)
    model.save(str(model_output_dir))
    print(f"  Model saved → {model_output_dir}")
    return model


# ── Val evaluation helpers ────────────────────────────────────────────────────


def load_split_records(
    split_ids: list[str],
    cve_desc: dict[str, str],
    gold_by_cve: dict[str, list[str]],
    cwe_records_list: list[dict],
    cwe_by_id: dict[str, dict],
    tfidf: TfidfModel,
    bi_encoder: SentenceTransformer,
    cwe_embs: np.ndarray,
) -> tuple[list[dict], dict[str, set[str]], dict[str, list[dict]], set[str]]:
    """Encode a split's CVEs, build fusion rankings, return records + gold + rankings."""
    split_records = [
        {"id": cid, "description": cve_desc[cid]}
        for cid in split_ids
        if cid in cve_desc and cve_desc[cid].strip()
    ]
    split_cve_texts = [cve_text(r) for r in split_records]
    split_embs = bi_encoder.encode(
        split_cve_texts, batch_size=BATCH_SIZE, show_progress_bar=True,
        normalize_embeddings=True, convert_to_numpy=True,
    )
    fusion_rankings = build_rankings(
        cve_records=split_records,
        cwe_records=cwe_records_list,
        cve_embs=split_embs,
        cwe_embs=cwe_embs,
        tfidf=tfidf,
        emb_weight=FUSION_EMB_WEIGHT,
        top_k=FUSION_K,
    )
    gold = {
        cid: set(gold_by_cve.get(cid, []))
        for cid in split_ids
        if cid in fusion_rankings
    }
    candidate_ids = {r["id"] for r in cwe_records_list}
    return split_records, gold, fusion_rankings, candidate_ids


# ── CE weight grid search ─────────────────────────────────────────────────────


def grid_search_ce_weight(
    val_records: list[dict],
    cwe_records_list: list[dict],
    val_fusion_rankings: dict[str, list[dict]],
    val_gold: dict[str, set[str]],
    candidate_ids: set[str],
    cross_encoder: CrossEncoder,
    ce_weight_grid: list[float],
) -> list[dict]:
    """Evaluate each ce_weight on val split; return list of result dicts."""
    print(f"\n── Val CE-weight grid ({len(ce_weight_grid)} configs) ────────────────")

    val_results = []
    for ce_w in ce_weight_grid:
        print(f"  ce_w={ce_w:.1f} ...", end=" ", flush=True)
        reranked = rerank_with_crossencoder(
            cve_records=val_records,
            cwe_records=cwe_records_list,
            fusion_rankings=val_fusion_rankings,
            cross_encoder=cross_encoder,
            candidate_k=FUSION_K,
            ce_weight=ce_w,
        )
        metrics, _ = evaluate(reranked, val_gold, candidate_ids, KS)
        print(f"Hits@10={metrics['hits_at_10']:.4f}  MRR={metrics['mrr']:.4f}")
        val_results.append({
            "ce_weight": ce_w,
            "candidate_k": FUSION_K,
            "val_hits_at_10": round(metrics["hits_at_10"], 6),
            "val_mrr": round(metrics["mrr"], 6),
        })

    best = max(val_results, key=lambda r: r["val_mrr"])
    print(f"\n  Best val config: ce_w={best['ce_weight']:.1f} "
          f"Hits@10={best['val_hits_at_10']:.4f}  MRR={best['val_mrr']:.4f}")
    return val_results


# ── Main ──────────────────────────────────────────────────────────────────────


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        description="Phase 26: fine-tune cross-encoder on CVE/CWE pairs"
    )
    parser.add_argument(
        "--data-dir",
        default=str(PROJECT_ROOT / "experiments" / "data"),
        help="Directory containing cve_records.json and cwe_records.json",
    )
    parser.add_argument(
        "--skip-train",
        action="store_true",
        help="Skip fine-tuning (load existing model from --model-dir)",
    )
    parser.add_argument(
        "--model-dir",
        default=str(MODEL_OUTPUT_DIR),
        help="Where to save / load the fine-tuned model",
    )
    parser.add_argument(
        "--epochs", type=int, default=TRAIN_EPOCHS,
        help=f"Training epochs (default {TRAIN_EPOCHS})",
    )
    parser.add_argument(
        "--negatives", type=int, default=NEGATIVES_PER_POS,
        help=f"Hard negatives per positive pair (default {NEGATIVES_PER_POS})",
    )
    parser.add_argument(
        "--device",
        default="auto",
        choices=("auto", "xpu", "cuda", "cpu"),
        help="Compute device (default: auto — prefers cuda, then xpu, then cpu)",
    )
    parser.add_argument(
        "--train-batch-size",
        type=int,
        default=TRAIN_BATCH_SIZE,
        help=f"Cross-encoder training batch size (default {TRAIN_BATCH_SIZE})",
    )
    parser.add_argument(
        "--encode-batch-size",
        type=int,
        default=BATCH_SIZE,
        help=f"Bi-encoder encode batch size (default {BATCH_SIZE})",
    )
    parser.add_argument(
        "--bf16",
        action="store_true",
        help="Use BF16 mixed precision (recommended on Intel XPU / Arc)",
    )
    parser.add_argument(
        "--resume-from",
        default=None,
        metavar="PATH",
        help="Load an existing fine-tuned checkpoint and train --epochs more",
    )
    parser.add_argument(
        "--prior-epochs",
        type=int,
        default=0,
        help="Epochs already completed before this run (for metadata; default 0)",
    )
    parser.add_argument(
        "--hub-repo",
        default=None,
        metavar="OWNER/REPO",
        help=(
            "HuggingFace Hub repo to push the fine-tuned model to after training "
            "(e.g. 'myname/cve-cwe-crossencoder-phase26'). "
            "Requires HF_TOKEN env var to be set."
        ),
    )
    args = parser.parse_args(argv)

    device = resolve_device(None if args.device == "auto" else args.device)
    resume_from = Path(args.resume_from) if args.resume_from else None
    total_epochs = args.prior_epochs + args.epochs
    rng = random.Random(RANDOM_SEED)
    data_dir = Path(args.data_dir)
    model_dir = Path(args.model_dir)
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    generated_at = datetime.now(timezone.utc).isoformat()
    print(f"═══ Phase 26: CVE/CWE Cross-Encoder Fine-Tuning ═══")
    print(f"Generated : {generated_at}")
    print(f"Data dir  : {data_dir}")
    print(f"Model dir : {model_dir}")
    print_device_info(device)
    if args.bf16:
        print("  Precision: BF16 mixed precision")
    if resume_from is not None:
        print(f"  Resume from: {resume_from}")
        print(f"  Prior epochs: {args.prior_epochs}  →  total after run: {total_epochs}")

    # ── 1. Load data ──────────────────────────────────────────────────────────
    print("\n── Loading data ─────────────────────────────────────────────────────")
    cve_desc, cwe_by_id, train_ids, val_ids, test_ids, gold_by_cve = load_all_data(
        data_dir
    )
    cwe_records_list = list(cwe_by_id.values())
    print(f"  CVEs total: {len(cve_desc)}  CWEs: {len(cwe_records_list)}")
    print(f"  Train: {len(train_ids)}  Val: {len(val_ids)}  Test: {len(test_ids)}")

    # ── 2. Encode all CVEs + CWEs once; build shared TF-IDF + emb_scores ──────
    # All splits share the same TF-IDF vocab and embedding matrix so that
    # build_rankings (which takes a cve_index into emb_scores) works correctly.
    all_cve_records = [
        {"id": cid, "description": cve_desc[cid]}
        for cid in (train_ids + val_ids + test_ids)
        if cid in cve_desc and cve_desc[cid].strip()
    ]

    print(f"\n── Building TF-IDF vocab ({len(all_cve_records)} CVEs + {len(cwe_records_list)} CWEs) ─")
    all_records_text: dict[str, list[str]] = {}
    for r in all_cve_records:
        all_records_text[r["id"]] = tokenize(cve_text(r))
    for r in cwe_records_list:
        all_records_text[r["id"]] = tokenize(cwe_text(r))
    tfidf = TfidfModel(all_records_text)

    print(f"\n── Shared encoder: {BI_ENCODER_MODEL} ──────────────────────────────")
    bi_encoder = SentenceTransformer(BI_ENCODER_MODEL, device=device)
    all_cve_texts = [cve_text(r) for r in all_cve_records]
    cwe_texts_list = [cwe_text(r) for r in cwe_records_list]

    print(f"  Encoding {len(all_cve_records)} CVEs (all splits) ...")
    all_cve_embs = bi_encoder.encode(
        all_cve_texts, batch_size=args.encode_batch_size, show_progress_bar=True,
        normalize_embeddings=True, convert_to_numpy=True,
    )
    print(f"  Encoding {len(cwe_records_list)} CWEs ...")
    cwe_embs = bi_encoder.encode(
        cwe_texts_list, batch_size=args.encode_batch_size, show_progress_bar=True,
        normalize_embeddings=True, convert_to_numpy=True,
    )
    cve_index = {r["id"]: i for i, r in enumerate(all_cve_records)}
    emb_scores = np.dot(all_cve_embs, cwe_embs.T)  # (n_all_cves, n_cwes)
    candidate_ids = {r["id"] for r in cwe_records_list}

    # Split-specific record lists (sliced from all_cve_records)
    train_id_set = set(train_ids)
    val_id_set = set(val_ids)
    test_id_set = set(test_ids)
    train_records = [r for r in all_cve_records if r["id"] in train_id_set]
    val_records   = [r for r in all_cve_records if r["id"] in val_id_set]
    test_records  = [r for r in all_cve_records if r["id"] in test_id_set]

    # ── 3. Mine hard negatives and build training pairs ───────────────────────
    if not args.skip_train:
        print("\n── Building training fusion rankings ────────────────────────────────")
        print(f"  {len(train_records)} training CVEs")
        train_fusion_rankings = build_rankings(
            train_records, cwe_records_list, tfidf, emb_scores, cve_index,
            FUSION_EMB_WEIGHT,
        )
        print(f"  Fusion rankings: {len(train_fusion_rankings)} CVEs")

        print("\n── Building training pairs ──────────────────────────────────────────")
        train_samples = build_training_pairs(
            train_fusion_rankings=train_fusion_rankings,
            gold_by_cve=gold_by_cve,
            cve_desc=cve_desc,
            cwe_by_id=cwe_by_id,
            n_negatives=args.negatives,
            rng=rng,
        )

        # ── 4. Fine-tune ──────────────────────────────────────────────────────
        cross_encoder = train_crossencoder(
            train_samples=train_samples,
            model_output_dir=model_dir,
            epochs=args.epochs,
            batch_size=args.train_batch_size,
            warmup_steps=WARMUP_STEPS,
            device=device,
            use_bf16=args.bf16,
            resume_from=resume_from,
        )
    else:
        print(f"\n── Loading existing model from {model_dir} ──────────────────────")
        cross_encoder = CrossEncoder(str(model_dir), num_labels=1, device=device)

    # ── 5. Build val fusion rankings ──────────────────────────────────────────
    print("\n── Building val fusion rankings ─────────────────────────────────────")
    val_fusion_rankings = build_rankings(
        val_records, cwe_records_list, tfidf, emb_scores, cve_index,
        FUSION_EMB_WEIGHT,
    )
    val_gold = {
        cid: set(gold_by_cve.get(cid, []))
        for cid in val_ids
        if cid in val_fusion_rankings
    }

    # ── 6. Grid search ce_weight on val ──────────────────────────────────────
    val_grid_results = grid_search_ce_weight(
        val_records=val_records,
        cwe_records_list=cwe_records_list,
        val_fusion_rankings=val_fusion_rankings,
        val_gold=val_gold,
        candidate_ids=candidate_ids,
        cross_encoder=cross_encoder,
        ce_weight_grid=CE_WEIGHT_GRID,
    )

    best_config = max(val_grid_results, key=lambda r: r["val_mrr"])
    best_ce_w = best_config["ce_weight"]

    val_doc = {
        "generated_at": generated_at,
        "base_model": BASE_CE_MODEL,
        "finetuned_model": str(model_dir),
        "epochs": total_epochs,
        "epochs_this_run": args.epochs,
        "prior_epochs": args.prior_epochs,
        "resumed_from": str(resume_from) if resume_from else None,
        "negatives_per_pos": args.negatives,
        "fusion_emb_weight": FUSION_EMB_WEIGHT,
        "device": device,
        "bf16": args.bf16,
        "train_batch_size": args.train_batch_size,
        "encode_batch_size": args.encode_batch_size,
        "best_config": best_config,
        "grid": val_grid_results,
    }
    write_json(OUTPUT_DIR / "cve_cwe_phase26_val_grid.json", val_doc)

    # ── 7. Test evaluation ────────────────────────────────────────────────────
    print("\n── Building test fusion rankings ────────────────────────────────────")
    test_fusion_rankings = build_rankings(
        test_records, cwe_records_list, tfidf, emb_scores, cve_index,
        FUSION_EMB_WEIGHT,
    )
    test_gold = {
        cid: set(gold_by_cve.get(cid, []))
        for cid in test_ids
        if cid in test_fusion_rankings
    }

    print(f"\n── Test evaluation (ce_w={best_ce_w:.1f}) ─────────────────────────────")
    test_reranked = rerank_with_crossencoder(
        cve_records=test_records,
        cwe_records=cwe_records_list,
        fusion_rankings=test_fusion_rankings,
        cross_encoder=cross_encoder,
        candidate_k=FUSION_K,
        ce_weight=best_ce_w,
    )
    test_metrics, test_per_cve = evaluate(test_reranked, test_gold, candidate_ids, KS)

    delta_hits = test_metrics["hits_at_10"] - PHASE25_TEST_HITS10
    delta_mrr = test_metrics["mrr"] - PHASE25_TEST_MRR

    print(f"\n  Test Hits@10 : {test_metrics['hits_at_10']:.4f}  "
          f"(Phase 25: {PHASE25_TEST_HITS10:.4f}, Δ={delta_hits:+.4f})")
    print(f"  Test MRR     : {test_metrics['mrr']:.4f}  "
          f"(Phase 25: {PHASE25_TEST_MRR:.4f}, Δ={delta_mrr:+.4f})")

    # Build top-20 rankings for proxy chain compatibility
    test_top20_rankings: list[dict[str, Any]] = []
    for cve_id, ranked_list in sorted(test_reranked.items()):
        for item in ranked_list[:20]:
            test_top20_rankings.append({
                "cve_id": cve_id,
                "cwe_id": item["cwe_id"],
                "rank": item["rank"],
                "score": round(float(item["score"]), 8),
            })

    test_doc = {
        "generated_at": generated_at,
        "phase": "26",
        "base_model": BASE_CE_MODEL,
        "finetuned_model": str(model_dir),
        "epochs": total_epochs,
        "epochs_this_run": args.epochs,
        "prior_epochs": args.prior_epochs,
        "resumed_from": str(resume_from) if resume_from else None,
        "negatives_per_pos": args.negatives,
        "fusion_emb_weight": FUSION_EMB_WEIGHT,
        "device": device,
        "bf16": args.bf16,
        "train_batch_size": args.train_batch_size,
        "encode_batch_size": args.encode_batch_size,
        "best_config": best_config,
        "phase25_test_base": {
            "hits_at_10": PHASE25_TEST_HITS10,
            "mrr": PHASE25_TEST_MRR,
        },
        "test_metrics": test_metrics,
        "delta_hits_at_10": round(delta_hits, 6),
        "delta_mrr": round(delta_mrr, 6),
        "per_cve": list(test_per_cve),
        "test_per_cve": list(test_per_cve),
        "test_top20_rankings": test_top20_rankings,
    }
    write_json(OUTPUT_DIR / "cve_cwe_phase26_test_results.json", test_doc)

    print("\n═══ Phase 26 complete ═══")
    print(f"  Model        : {model_dir}")
    print(f"  Val grid     : {OUTPUT_DIR}/cve_cwe_phase26_val_grid.json")
    print(f"  Test results : {OUTPUT_DIR}/cve_cwe_phase26_test_results.json")

    # ── 8. Push to HuggingFace Hub (optional) ─────────────────────────────────
    if args.hub_repo:
        if not _HF_HUB_AVAILABLE:
            print(
                "\n[WARN] huggingface_hub not installed — skipping Hub upload.\n"
                "       Install with: pip install huggingface_hub"
            )
        else:
            hf_token = os.environ.get("HF_TOKEN")
            if not hf_token:
                print(
                    "\n[WARN] HF_TOKEN env var not set — skipping Hub upload.\n"
                    "       Set it with: export HF_TOKEN=hf_..."
                )
            else:
                print(f"\n── Pushing model to HuggingFace Hub: {args.hub_repo} ─────")
                api = _HfApi()
                api.create_repo(
                    repo_id=args.hub_repo,
                    repo_type="model",
                    exist_ok=True,
                    token=hf_token,
                )
                api.upload_folder(
                    folder_path=str(model_dir),
                    repo_id=args.hub_repo,
                    repo_type="model",
                    token=hf_token,
                    commit_message=(
                        f"Phase 26 fine-tuned cross-encoder "
                        f"(Hits@10={test_metrics['hits_at_10']:.4f}, "
                        f"MRR={test_metrics['mrr']:.4f})"
                    ),
                )
                print(f"  Pushed → https://huggingface.co/{args.hub_repo}")


if __name__ == "__main__":
    main()
