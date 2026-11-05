#!/usr/bin/env python3
"""CySecBERT bi-encoder baseline for CVE-to-CWE ranking.

Reads experiments/splits/cve_cwe_splits.json and either the Neo4j graph or cve_records.json and cwe_records.json under --data-dir. The fusion weight is selected on the validation split unless --best-alpha is set. Writes outputs/phase28_cysecbert_val_grid.json, outputs/phase28_cysecbert_test_results.json, and outputs/phase28_cysecbert_test_results.csv.
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import re
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

try:
    import numpy as np
    import torch
    from sentence_transformers import SentenceTransformer
except ImportError as exc:
    raise SystemExit(
        "Phase 28 requires ML dependencies.\n"
        "Install: pip install -r requirements-ml.txt"
    ) from exc

from neo4j import GraphDatabase
from cvekg.config import Settings, load_env_file
from experiments.device_utils import print_device_info, resolve_device

# ── Constants ─────────────────────────────────────────────────────────────────

CYSECBERT_MODEL = "markusbayer/CySecBERT"
MINIML_MODEL    = "sentence-transformers/all-MiniLM-L6-v2"  # kept for direct comparison

ALPHA_GRID = [0.30, 0.40, 0.50, 0.60, 0.70, 0.80, 0.90]
KS = [1, 3, 5, 10]
BATCH_SIZE = 256
NEO4J_FETCH_BATCH = 2000

SPLITS_FILE = PROJECT_ROOT / "experiments" / "splits" / "cve_cwe_splits.json"
OUTPUT_DIR  = PROJECT_ROOT / "outputs"

# ── Neo4j queries ──────────────────────────────────────────────────────────────

CVE_QUERY = """
MATCH (v:Vulnerability)
WHERE v.id IN $cve_ids
RETURN v.id AS cve_id, coalesce(v.description, '') AS description
"""

CWE_QUERY = """
MATCH (w:Weakness)
WHERE w.description IS NOT NULL AND trim(w.description) <> ''
  AND w.id IS NOT NULL
RETURN w.id AS cwe_id,
       coalesce(w.name, '') AS name,
       coalesce(w.description, '') AS description
"""

CVE_CWE_EDGES_QUERY = """
MATCH (v:Vulnerability)-[:HAS_WEAKNESS]->(w:Weakness)
WHERE v.id IN $cve_ids AND w.description IS NOT NULL AND trim(w.description) <> ''
RETURN v.id AS cve_id, w.id AS cwe_id
"""

# ── TF-IDF (minimal, no sklearn dependency beyond what's already installed) ───

def tokenize(text: str) -> list[str]:
    return re.findall(r"[a-z0-9]+", text.lower())

def build_tfidf(docs: list[str]) -> tuple[dict[str, int], np.ndarray]:
    """Return (vocab, idf_vector). Docs are pre-joined text strings."""
    vocab: dict[str, int] = {}
    df: dict[str, int] = defaultdict(int)
    tokenized = []
    for doc in docs:
        toks = set(tokenize(doc))
        tokenized.append(toks)
        for t in toks:
            if t not in vocab:
                vocab[t] = len(vocab)
            df[t] += 1
    N = len(docs)
    idf = np.zeros(len(vocab), dtype=np.float32)
    for term, idx in vocab.items():
        idf[idx] = math.log((N + 1) / (df[term] + 1)) + 1.0
    return vocab, idf

def tfidf_vector(text: str, vocab: dict[str, int], idf: np.ndarray) -> np.ndarray:
    toks = tokenize(text)
    tf: dict[int, int] = defaultdict(int)
    for t in toks:
        if t in vocab:
            tf[vocab[t]] += 1
    vec = np.zeros(len(vocab), dtype=np.float32)
    for idx, count in tf.items():
        vec[idx] = count * idf[idx]
    norm = np.linalg.norm(vec)
    return vec / norm if norm > 0 else vec

# ── Metrics ───────────────────────────────────────────────────────────────────

def hits_and_mrr(gold_cwes: set[str], ranked: list[str]) -> dict[str, float]:
    best_rank = None
    for i, cwe in enumerate(ranked, 1):
        if cwe in gold_cwes:
            best_rank = i
            break
    mrr = 1.0 / best_rank if best_rank else 0.0
    return {
        "mrr":    mrr,
        "hits@1":  1.0 if best_rank and best_rank <= 1  else 0.0,
        "hits@3":  1.0 if best_rank and best_rank <= 3  else 0.0,
        "hits@5":  1.0 if best_rank and best_rank <= 5  else 0.0,
        "hits@10": 1.0 if best_rank and best_rank <= 10 else 0.0,
    }

def bootstrap_ci(values: list[float], n_boot: int = 1000, ci: float = 0.95) -> tuple[float, float]:
    rng = np.random.default_rng(42)
    means = [np.mean(rng.choice(values, size=len(values), replace=True)) for _ in range(n_boot)]
    lo = float(np.percentile(means, (1 - ci) / 2 * 100))
    hi = float(np.percentile(means, (1 + ci) / 2 * 100))
    return lo, hi

def aggregate(per_cve: list[dict]) -> dict[str, Any]:
    keys = ["mrr", "hits@1", "hits@3", "hits@5", "hits@10"]
    result: dict[str, Any] = {}
    for k in keys:
        vals = [r[k] for r in per_cve]
        mean = float(np.mean(vals))
        lo, hi = bootstrap_ci(vals)
        result[k] = mean
        result[f"{k}_ci95"] = [lo, hi]
    return result

# ── Fusion ranker ──────────────────────────────────────────────────────────────

def fuse_and_rank(
    query_text: str,
    cwe_ids: list[str],
    cwe_embs: np.ndarray,
    query_emb: np.ndarray,
    vocab: dict[str, int],
    idf: np.ndarray,
    cwe_tfidf: np.ndarray,
    alpha: float,
) -> list[str]:
    """Return CWE IDs ranked by fused score (dense alpha + tfidf (1-alpha))."""
    # Dense cosine
    qe = query_emb / (np.linalg.norm(query_emb) + 1e-9)
    ce = cwe_embs / (np.linalg.norm(cwe_embs, axis=1, keepdims=True) + 1e-9)
    dense = (ce @ qe).astype(np.float32)

    # TF-IDF cosine
    qtf = tfidf_vector(query_text, vocab, idf)
    lexical = (cwe_tfidf @ qtf).astype(np.float32)

    # Min-max normalise each to [0, 1]
    def minmax(v: np.ndarray) -> np.ndarray:
        lo, hi = v.min(), v.max()
        return (v - lo) / (hi - lo + 1e-9)

    fused = alpha * minmax(dense) + (1 - alpha) * minmax(lexical)
    order = np.argsort(-fused)
    return [cwe_ids[i] for i in order]

# ── Load data from Neo4j ───────────────────────────────────────────────────────

def _chunked(items: list[str], size: int) -> list[list[str]]:
    return [items[i : i + size] for i in range(0, len(items), size)]


def load_neo4j_data(
    settings: Settings,
    split_cve_ids: list[str],
    fetch_batch: int = NEO4J_FETCH_BATCH,
) -> tuple[
    dict[str, str],          # cve_id -> description
    dict[str, str],          # cwe_id -> joined text (name + description)
    list[str],               # ordered list of rankable cwe_ids
    dict[str, set[str]],     # cve_id -> {gold cwe_ids}
]:
    """Pull all texts and gold labels into memory; batch Neo4j reads by CVE id."""
    driver = GraphDatabase.driver(settings.neo4j_uri, auth=(settings.neo4j_user, settings.neo4j_password))
    cve_desc: dict[str, str] = {}
    cwe_text: dict[str, str] = {}
    gold: dict[str, set[str]] = defaultdict(set)
    try:
        with driver.session() as s:
            print(f"  Fetching CWE corpus …")
            cwe_rows = list(s.run(CWE_QUERY))
            cwe_text = {
                r["cwe_id"]: f"{r['name']} {r['description']}".strip()
                for r in cwe_rows
            }
            rankable = set(cwe_text)

            batches = _chunked(split_cve_ids, fetch_batch)
            print(f"  Fetching {len(split_cve_ids)} CVE descriptions in {len(batches)} batch(es) …")
            for i, batch in enumerate(batches, 1):
                for r in s.run(CVE_QUERY, cve_ids=batch):
                    cve_desc[r["cve_id"]] = r["description"]
                print(f"    CVE batch {i}/{len(batches)}: {len(batch)} ids")

            print(f"  Fetching gold CVE→CWE edges in {len(batches)} batch(es) …")
            for i, batch in enumerate(batches, 1):
                for r in s.run(CVE_CWE_EDGES_QUERY, cve_ids=batch):
                    if r["cwe_id"] in rankable:
                        gold[r["cve_id"]].add(r["cwe_id"])
                print(f"    edge batch {i}/{len(batches)}: {len(batch)} ids")
    finally:
        driver.close()

    cwe_ids = sorted(cwe_text.keys())
    print(f"  In memory: {len(cve_desc)} CVE texts, {len(cwe_ids)} CWE texts, "
          f"{sum(len(v) for v in gold.values())} gold edges")
    return cve_desc, cwe_text, cwe_ids, dict(gold)


def encode_texts(
    model: SentenceTransformer,
    texts: list[str],
    batch_size: int,
    device: str,
    use_bf16: bool,
    label: str,
) -> np.ndarray:
    """Encode on XPU/CUDA with optional BF16 autocast; returns float32 numpy."""
    if not texts:
        return np.zeros((0, model.get_sentence_embedding_dimension()), dtype=np.float32)

    use_amp = use_bf16 and device in ("xpu", "cuda")
    amp_dtype = torch.bfloat16 if device == "xpu" else torch.float16
    chunks: list[np.ndarray] = []
    n_batches = (len(texts) + batch_size - 1) // batch_size
    print(f"  {label}: {len(texts)} texts, batch={batch_size}, bf16={use_amp}")

    model.eval()
    for start in range(0, len(texts), batch_size):
        batch = texts[start : start + batch_size]
        batch_no = start // batch_size + 1
        with torch.inference_mode():
            if use_amp:
                with torch.autocast(device_type=device, dtype=amp_dtype):
                    embs = model.encode(
                        batch,
                        batch_size=len(batch),
                        convert_to_tensor=True,
                        normalize_embeddings=True,
                        show_progress_bar=False,
                    )
            else:
                embs = model.encode(
                    batch,
                    batch_size=len(batch),
                    convert_to_tensor=True,
                    normalize_embeddings=True,
                    show_progress_bar=False,
                )
        chunks.append(embs.detach().cpu().float().numpy())
        if batch_no == 1 or batch_no == n_batches or batch_no % max(1, n_batches // 10) == 0:
            print(f"    batch {batch_no}/{n_batches}")

    return np.vstack(chunks)


def load_json_data(data_dir: Path) -> tuple[
    dict[str, str],
    dict[str, str],
    list[str],
    dict[str, set[str]],
]:
    """Load CVE/CWE texts and gold labels from exported JSON (no Neo4j)."""
    cve_records = json.loads((data_dir / "cve_records.json").read_text(encoding="utf-8"))
    cwe_records = json.loads((data_dir / "cwe_records.json").read_text(encoding="utf-8"))
    splits = json.loads(SPLITS_FILE.read_text(encoding="utf-8"))

    cve_desc = {r["id"]: r.get("description", "") for r in cve_records}
    cwe_text = {
        r["id"]: f"{r.get('name', '')} {r.get('description', '')}".strip()
        for r in cwe_records
        if r.get("description", "").strip()
    }
    cwe_ids = sorted(cwe_text)
    rankable = set(cwe_ids)
    gold: dict[str, set[str]] = {
        cve_id: {c for c in cwes if c in rankable}
        for cve_id, cwes in splits["gold_by_cve"].items()
    }
    print(f"  In memory (JSON): {len(cve_desc)} CVE texts, {len(cwe_ids)} CWE texts")
    return cve_desc, cwe_text, cwe_ids, gold

# ── Main pipeline ──────────────────────────────────────────────────────────────

def run(args: argparse.Namespace) -> None:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    # Load splits
    splits = json.loads(SPLITS_FILE.read_text())
    train_ids = splits["train"]
    val_ids   = splits["val"]
    test_ids  = splits["test"]
    all_ids   = train_ids + val_ids + test_ids

    if args.data_dir:
        data_dir = Path(args.data_dir)
        print(f"Loading CVE + CWE data from JSON ({data_dir}) …")
        cve_desc, cwe_text, cwe_ids, gold_all = load_json_data(data_dir)
    else:
        load_env_file()
        settings = Settings.from_env()
        print(f"Loading CVE + CWE data from Neo4j ({len(all_ids)} CVEs)…")
        cve_desc, cwe_text, cwe_ids, gold_all = load_neo4j_data(
            settings, all_ids, fetch_batch=args.neo4j_batch_size,
        )

    # Materialise text lists in memory (avoid repeated dict lookups during encode)
    cwe_texts = [cwe_text[w] for w in cwe_ids]

    # Drop CVEs with no gold CWE in the rankable universe
    def eligible(ids: list[str]) -> list[str]:
        return [c for c in ids if c in gold_all and len(gold_all[c]) > 0]

    val_ids_elig  = eligible(val_ids)
    test_ids_elig = eligible(test_ids)

    # Build TF-IDF over all texts (in-memory lists)
    print("Building TF-IDF index…")
    all_cve_texts = [cve_desc.get(c, "") for c in all_ids]
    all_texts = all_cve_texts + cwe_texts
    vocab, idf = build_tfidf(all_texts)

    # Pre-compute CWE TF-IDF matrix
    cwe_tfidf = np.vstack([tfidf_vector(cwe_texts[i], vocab, idf) for i in range(len(cwe_ids))]).astype(np.float32)

    # Encode with CySecBERT on XPU
    model_name = CYSECBERT_MODEL
    print(f"Loading encoder: {model_name}…")
    device = resolve_device(None if args.device == "auto" else args.device)
    print_device_info(device)
    if args.bf16:
        print("  Encode precision: BF16 autocast")
    model = SentenceTransformer(model_name, device=device)

    encode_batch = args.batch_size
    cwe_embs = encode_texts(
        model, cwe_texts, encode_batch, device, args.bf16, label="CWE encode",
    )

    all_eval_ids = val_ids_elig + test_ids_elig
    eval_cve_texts = [cve_desc.get(c, "") for c in all_eval_ids]
    all_eval_embs = encode_texts(
        model, eval_cve_texts, encode_batch, device, args.bf16, label="CVE encode",
    )
    emb_map = {cid: all_eval_embs[i] for i, cid in enumerate(all_eval_ids)}

    # Val grid search
    if args.best_alpha is not None:
        best_alpha = args.best_alpha
        val_grid = [{"alpha": best_alpha, "note": "skipped — provided via --best-alpha"}]
        print(f"Skipping val grid; using alpha={best_alpha}")
    else:
        print(f"Val grid search over alpha ∈ {ALPHA_GRID} ({len(val_ids_elig)} CVEs)…")
        val_grid = []
        best_alpha, best_val_h10 = ALPHA_GRID[0], -1.0
        for alpha in ALPHA_GRID:
            per_cve = []
            for cid in val_ids_elig:
                ranked = fuse_and_rank(
                    cve_desc.get(cid, ""), cwe_ids, cwe_embs, emb_map[cid],
                    vocab, idf, cwe_tfidf, alpha,
                )
                per_cve.append(hits_and_mrr(gold_all[cid], ranked))
            agg = aggregate(per_cve)
            val_grid.append({"alpha": alpha, **agg})
            print(f"  alpha={alpha:.2f}  val Hits@10={agg['hits@10']:.4f}  MRR={agg['mrr']:.4f}")
            if agg["hits@10"] > best_val_h10:
                best_val_h10 = agg["hits@10"]
                best_alpha = alpha
        print(f"Best alpha: {best_alpha} (val Hits@10={best_val_h10:.4f})")

    # Test evaluation
    print(f"Test evaluation ({len(test_ids_elig)} CVEs, alpha={best_alpha})…")
    test_per_cve = []
    for cid in test_ids_elig:
        ranked = fuse_and_rank(
            cve_desc.get(cid, ""), cwe_ids, cwe_embs, emb_map[cid],
            vocab, idf, cwe_tfidf, best_alpha,
        )
        m = hits_and_mrr(gold_all[cid], ranked)
        m["cve_id"] = cid
        m["gold_cwes"] = sorted(gold_all[cid])
        m["top10"] = ranked[:10]
        test_per_cve.append(m)

    test_agg = aggregate(test_per_cve)

    # ── Comparison with MiniLM baseline (loaded from saved artifact if present)
    miniml_ref_path = OUTPUT_DIR / "cve_cwe_benchmark_test_results.json"
    miniml_ref: dict[str, Any] = {}
    if miniml_ref_path.exists():
        try:
            saved = json.loads(miniml_ref_path.read_text())
            # The Phase 22 fusion baseline result is stored under key "fusion_baseline"
            if "test_metrics" in saved:
                miniml_ref = saved["test_metrics"]
        except Exception:
            pass

    # Build output
    run_ts = datetime.now(timezone.utc).isoformat()
    result: dict[str, Any] = {
        "phase": 28,
        "description": "CySecBERT bi-encoder baseline for CVE-to-CWE",
        "model": model_name,
        "device": device,
        "bf16": args.bf16,
        "encode_batch_size": encode_batch,
        "data_source": str(args.data_dir) if args.data_dir else "neo4j",
        "neo4j_fetch_batch": args.neo4j_batch_size if not args.data_dir else None,
        "best_alpha": best_alpha,
        "n_test_cves": len(test_ids_elig),
        "n_cwe_candidates": len(cwe_ids),
        "run_at": run_ts,
        "val_grid": val_grid,
        "test_metrics": test_agg,
        "test_per_cve": [
            {
                "cve_id": row["cve_id"],
                "gold_cwes": row["gold_cwes"],
                "mrr": row["mrr"],
                "rr": row["mrr"],
                "hits_at_1": row["hits@1"],
                "hits_at_3": row["hits@3"],
                "hits_at_5": row["hits@5"],
                "hits_at_10": row["hits@10"],
            }
            for row in test_per_cve
        ],
        "comparison_miniml_fusion_baseline": miniml_ref or "reference artifact not found — run run_cve_cwe_benchmark.py first",
    }

    # Write outputs
    json_path = OUTPUT_DIR / "phase28_cysecbert_test_results.json"
    json_path.write_text(json.dumps(result, indent=2), encoding="utf-8")

    csv_path = OUTPUT_DIR / "phase28_cysecbert_test_results.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["cve_id", "mrr", "hits@1", "hits@3", "hits@5", "hits@10"])
        w.writeheader()
        for row in test_per_cve:
            w.writerow({k: row[k] for k in w.fieldnames})

    val_grid_path = OUTPUT_DIR / "phase28_cysecbert_val_grid.json"
    val_grid_path.write_text(json.dumps({"val_grid": val_grid, "best_alpha": best_alpha}, indent=2), encoding="utf-8")

    print("\n── Phase 28 Results ───────────────────────────────────────")
    for k in ["mrr", "hits@1", "hits@3", "hits@5", "hits@10"]:
        ci = test_agg.get(f"{k}_ci95", [float("nan"), float("nan")])
        print(f"  {k:12s}  {test_agg[k]:.4f}  95% CI [{ci[0]:.4f}, {ci[1]:.4f}]")
    if miniml_ref:
        mh10 = miniml_ref.get("hits@10", float("nan"))
        delta = test_agg["hits@10"] - mh10
        print(f"\n  vs MiniLM fusion baseline Hits@10 = {mh10:.4f}  Δ = {delta:+.4f}")
    print(f"\nOutputs written to:")
    print(f"  {json_path}")
    print(f"  {csv_path}")
    print(f"  {val_grid_path}")


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Phase 28 — CySecBERT bi-encoder CVE-to-CWE baseline")
    p.add_argument("--best-alpha", type=float, default=None,
                   help="Skip val grid and use this fusion weight directly")
    p.add_argument("--batch-size", type=int, default=BATCH_SIZE,
                   help=f"Encode batch size (default {BATCH_SIZE}; try 512 on 16GB XPU)")
    p.add_argument(
        "--device",
        default="auto",
        choices=("auto", "xpu", "cuda", "cpu"),
        help="Compute device (default: auto)",
    )
    p.add_argument(
        "--bf16",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="BF16 autocast during encode on XPU/CUDA (default: enabled)",
    )
    p.add_argument(
        "--data-dir",
        default=None,
        metavar="PATH",
        help="Load from exported JSON (cve_records.json, cwe_records.json) instead of Neo4j",
    )
    p.add_argument(
        "--neo4j-batch-size",
        type=int,
        default=NEO4J_FETCH_BATCH,
        help=f"Neo4j CVE/edge fetch chunk size (default {NEO4J_FETCH_BATCH})",
    )
    return p.parse_args()


if __name__ == "__main__":
    run(parse_args())
