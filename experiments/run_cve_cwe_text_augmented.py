"""
Phase 24 — CVE Text Augmentation for CVE-to-CWE Ranking
=========================================================

Baseline CVE text is a single NVD sentence (~20–30 tokens).  CWE text is
name + full taxonomy description (~150 tokens).  The length asymmetry hurts
TF-IDF and biases the embedding similarity.

This experiment appends structured metadata to the CVE source text:

  1. ``cvss``       — expand CVSS component abbreviations to vocabulary-aligned
                      tokens that overlap with CWE descriptions:
                        AV:N → "network"
                        AV:L → "local"
                        PR:N → "unauthenticated"
                        PR:H → "privilege"
                        C:H  → "confidentiality"
                        I:H  → "integrity"
                        A:H  → "availability"
                        UI:R → "user interaction"

  2. ``products``   — append the top-3 distinct Software.product names from
                      the AFFECTS relationship.

  3. ``cvss_products`` — both of the above.

  4. ``base``       — original description only (replicates locked baseline).

For each augmentation mode the embedding weight is re-tuned on the val split
(grid: 0.40, 0.45, 0.50, 0.55, 0.60, 0.65, 0.70).  The best (mode, weight)
pair is evaluated once on the held-out test split.

Usage
-----
    python experiments/run_cve_cwe_text_augmented.py

Outputs
-------
    outputs/cve_cwe_text_augmented_val_grid.json
    outputs/cve_cwe_text_augmented_val_grid.csv
    outputs/cve_cwe_text_augmented_test_results.json
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

try:
    import numpy as np
    from sentence_transformers import SentenceTransformer
except ImportError as exc:
    raise SystemExit(
        "CVE-CWE text-augmented benchmark requires optional ML dependencies.\n"
        "Install with: pip install -r requirements-ml.txt"
    ) from exc

from cvekg.config import Settings, load_env_file
from neo4j import GraphDatabase

# Reuse shared utilities from the base benchmark
from experiments.run_cve_cwe_benchmark import (
    BATCH_SIZE,
    EMBEDDING_MODEL,
    KS,
    SPLITS_FILE,
    TfidfModel,
    build_rankings,
    cwe_text,
    evaluate,
    tokenize,
    write_csv,
    write_json,
)

# ── Constants ─────────────────────────────────────────────────────────────────

EMBEDDING_WEIGHTS = [0.40, 0.45, 0.50, 0.55, 0.60, 0.65, 0.70]

# Augmentation modes: (name, use_cvss, use_products)
AUGMENT_MODES = [
    ("base", False, False),
    ("cvss", True, False),
    ("products", False, True),
    ("cvss_products", True, True),
]

# Max product tokens to append
MAX_PRODUCTS = 3

# ── CVSS expansion tables ─────────────────────────────────────────────────────

# Expansion produces tokens that overlap with CWE description vocabulary.
# Only non-trivial values produce tokens; neutral/default values produce "".

_CVSS_AV: dict[str, str] = {
    "N": "network",           # CWEs: injection, XSS, network protocol
    "A": "adjacent network",  # CWEs: network-adjacent (ARP, DHCP)
    "L": "local",             # CWEs: local privilege escalation, file system
    "P": "physical access",   # CWEs: hardware, physical
}

_CVSS_PR: dict[str, str] = {
    "N": "unauthenticated",   # CWEs: authentication bypass, injection
    "L": "low privilege",     # CWEs: improper privilege management
    "H": "privilege",         # CWEs: privilege escalation, admin access
}

_CVSS_UI: dict[str, str] = {
    "N": "",
    "R": "user interaction",  # CWEs: XSS, clickjacking, CSRF
}

_CVSS_CIA: dict[str, str] = {
    "N": "",
    "L": "",
    "H": "",  # filled per-axis below
}

# CIA axis labels — appended only when impact is H
_CIA_LABEL = {
    "c": "confidentiality",   # CWEs: info disclosure, injection
    "i": "integrity",         # CWEs: integrity violation, injection
    "a": "availability",      # CWEs: denial of service, crash, memory
}


def expand_cvss(record: dict[str, Any]) -> str:
    """Expand CVSS component abbreviations to vocabulary-aligned tokens.

    Returns a space-separated string of tokens derived from the CVE's CVSS
    vector components.  Tokens are chosen to overlap with CWE description
    vocabulary so that TF-IDF cosine similarity benefits from the signal.
    """
    parts: list[str] = []

    av = _CVSS_AV.get(record.get("cvss_av", ""), "")
    if av:
        parts.append(av)

    pr = _CVSS_PR.get(record.get("cvss_pr", ""), "")
    if pr:
        parts.append(pr)

    ui = _CVSS_UI.get(record.get("cvss_ui", ""), "")
    if ui:
        parts.append(ui)

    for axis, label in _CIA_LABEL.items():
        if record.get(f"cvss_{axis}", "") == "H":
            parts.append(label)

    return " ".join(parts)


def expand_products(record: dict[str, Any], max_products: int = MAX_PRODUCTS) -> str:
    """Return space-separated product name tokens from the AFFECTS relationship.

    Product names are normalised (underscores → spaces, lowercased) and
    deduplicated before being appended.
    """
    raw: list[str] = record.get("products", []) or []
    seen: set[str] = set()
    tokens: list[str] = []
    for p in raw[:max_products]:
        norm = str(p).replace("_", " ").lower().strip()
        if norm and norm not in seen:
            seen.add(norm)
            tokens.append(norm)
    return " ".join(tokens)


def cve_text_augmented(
    record: dict[str, Any],
    use_cvss: bool = True,
    use_products: bool = True,
) -> str:
    """CVE source text with optional CVSS expansion and/or product tokens."""
    parts: list[str] = [record.get("description", "").strip()]
    if use_cvss:
        cvss_str = expand_cvss(record)
        if cvss_str:
            parts.append(cvss_str)
    if use_products:
        prod_str = expand_products(record)
        if prod_str:
            parts.append(prod_str)
    return " ".join(p for p in parts if p)


# ── Neo4j query ───────────────────────────────────────────────────────────────

CVE_AUGMENTED_QUERY = """
MATCH (v:Vulnerability)
WHERE v.id IN $cve_ids
  AND v.description IS NOT NULL
  AND trim(v.description) <> ''
OPTIONAL MATCH (v)-[:AFFECTS]->(s:Software)
RETURN v.id              AS id,
       v.description     AS description,
       v.cvss_av         AS cvss_av,
       v.cvss_ac         AS cvss_ac,
       v.cvss_pr         AS cvss_pr,
       v.cvss_ui         AS cvss_ui,
       v.cvss_scope      AS cvss_scope,
       v.cvss_c          AS cvss_c,
       v.cvss_i          AS cvss_i,
       v.cvss_a          AS cvss_a,
       collect(DISTINCT s.product)[0..5] AS products
"""


def load_augmented_cve_data(
    settings: Settings,
    all_cve_ids: list[str],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Load CVE records with CVSS metadata + products, and all CWE records."""
    from experiments.run_cve_cwe_benchmark import CWE_QUERY

    driver = GraphDatabase.driver(
        settings.neo4j_uri, auth=(settings.neo4j_user, settings.neo4j_password)
    )
    try:
        with driver.session() as sess:
            cve_records: list[dict[str, Any]] = []
            batch_size = 500
            for i in range(0, len(all_cve_ids), batch_size):
                batch = all_cve_ids[i : i + batch_size]
                rows = sess.run(CVE_AUGMENTED_QUERY, cve_ids=batch).data()
                cve_records.extend([dict(r) for r in rows])
            cwe_records = [dict(r) for r in sess.run(CWE_QUERY)]
    finally:
        driver.close()
    return cve_records, cwe_records


# ── Main ──────────────────────────────────────────────────────────────────────

def run(args: argparse.Namespace) -> None:
    if not SPLITS_FILE.exists():
        raise FileNotFoundError(
            f"Split file not found: {SPLITS_FILE}\n"
            "Run:  python experiments/create_cve_cwe_splits.py"
        )

    load_env_file()
    settings = Settings.from_env()
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    generated_at = datetime.now(timezone.utc).isoformat()

    # ── Load splits ───────────────────────────────────────────────────────────
    print("Loading splits ...")
    split_doc = json.loads(SPLITS_FILE.read_text(encoding="utf-8"))
    val_set = set(split_doc["val"])
    test_set = set(split_doc["test"])
    gold_by_cve_all: dict[str, set[str]] = {
        k: set(v) for k, v in split_doc["gold_by_cve"].items()
    }
    all_cve_ids = split_doc["train"] + split_doc["val"] + split_doc["test"]

    val_gold = {cid: gold_by_cve_all[cid] for cid in val_set if cid in gold_by_cve_all}
    test_gold = {cid: gold_by_cve_all[cid] for cid in test_set if cid in gold_by_cve_all}

    # ── Load graph records ────────────────────────────────────────────────────
    print("Loading CVE records (with CVSS + products) and CWE records from Neo4j ...")
    cve_records, cwe_records = load_augmented_cve_data(settings, all_cve_ids)
    cve_by_id = {r["id"]: r for r in cve_records}
    candidate_cwe_ids = {r["id"] for r in cwe_records}

    val_gold = {
        cid: cwes & candidate_cwe_ids
        for cid, cwes in val_gold.items()
        if cwes & candidate_cwe_ids
    }
    test_gold = {
        cid: cwes & candidate_cwe_ids
        for cid, cwes in test_gold.items()
        if cwes & candidate_cwe_ids
    }

    print(f"  CVE records loaded  : {len(cve_records):,}")
    print(f"  CWE candidates      : {len(cwe_records)}")
    print(f"  Val CVEs (eval)     : {len(val_gold):,}")
    print(f"  Test CVEs (eval)    : {len(test_gold):,}")

    # ── Pre-encode CWE texts (shared across all augmentation modes) ───────────
    print(f"\nEncoding {len(cwe_records)} CWEs with '{args.model_name}' ...")
    encoder = SentenceTransformer(args.model_name, device=args.device)
    cwe_texts_list = [cwe_text(r) for r in cwe_records]
    cwe_embeddings = encoder.encode(
        cwe_texts_list,
        batch_size=args.batch_size,
        convert_to_numpy=True,
        normalize_embeddings=True,
        show_progress_bar=args.show_progress,
    )

    # ── Val grid — outer loop: augmentation mode ──────────────────────────────
    val_grid: list[dict[str, Any]] = []
    best_overall: dict[str, Any] | None = None

    for mode_name, use_cvss, use_products in AUGMENT_MODES:
        print(f"\n── Mode: {mode_name} (cvss={use_cvss}, products={use_products}) ──")

        # Build CVE text for this mode
        def _cve_text(rec: dict[str, Any]) -> str:
            return cve_text_augmented(rec, use_cvss=use_cvss, use_products=use_products)

        # TF-IDF
        token_doc: dict[str, list[str]] = {}
        for rec in cve_records:
            token_doc[rec["id"]] = tokenize(_cve_text(rec))
        for rec in cwe_records:
            token_doc[rec["id"]] = tokenize(cwe_text(rec))
        tfidf = TfidfModel(token_doc)

        # Encode CVE texts for this mode
        cve_texts_list = [_cve_text(r) for r in cve_records]
        cve_index = {rec["id"]: i for i, rec in enumerate(cve_records)}
        cve_embeddings = encoder.encode(
            cve_texts_list,
            batch_size=args.batch_size,
            convert_to_numpy=True,
            normalize_embeddings=True,
            show_progress_bar=args.show_progress,
        )
        emb_scores: np.ndarray = cve_embeddings @ cwe_embeddings.T

        # Sweep embedding weights on val
        for emb_w in EMBEDDING_WEIGHTS:
            method = f"text_aug_{mode_name}_emb{int(round(emb_w * 100))}"
            rankings = build_rankings(
                [cve_by_id[cid] for cid in val_gold],
                cwe_records,
                tfidf,
                emb_scores,
                cve_index,
                emb_w,
            )
            summary, _ = evaluate(rankings, val_gold, candidate_cwe_ids, KS)
            summary["method"] = method
            summary["augment_mode"] = mode_name
            summary["use_cvss"] = use_cvss
            summary["use_products"] = use_products
            summary["embedding_weight"] = emb_w
            val_grid.append(summary)

            hits10 = summary.get("hits_at_10", 0.0)
            mrr = summary["mrr"]
            print(
                f"  emb={int(round(emb_w*100)):3d}%  "
                f"Hits@10={hits10:.4f}  MRR={mrr:.4f}"
            )

            if best_overall is None or (
                hits10,
                mrr,
            ) > (
                best_overall.get("hits_at_10", 0.0),
                best_overall.get("mrr", 0.0),
            ):
                best_overall = {
                    **summary,
                    "_emb_scores": emb_scores,
                    "_cve_index": cve_index,
                    "_tfidf": tfidf,
                    "_use_cvss": use_cvss,
                    "_use_products": use_products,
                }

    # ── Select and report best val config ────────────────────────────────────
    print("\n── Best val config ──")
    print(f"  Mode        : {best_overall['augment_mode']}")
    print(f"  emb_weight  : {best_overall['embedding_weight']}")
    print(
        f"  Val Hits@10 : {best_overall.get('hits_at_10', 0.0):.4f}  "
        f"MRR : {best_overall['mrr']:.4f}"
    )

    # ── Test evaluation (one shot) ────────────────────────────────────────────
    print("\nEvaluating best config on held-out test split ...")
    test_rankings = build_rankings(
        [cve_by_id[cid] for cid in test_gold],
        cwe_records,
        best_overall["_tfidf"],
        best_overall["_emb_scores"],
        best_overall["_cve_index"],
        best_overall["embedding_weight"],
    )
    test_summary, test_per_cve = evaluate(
        test_rankings, test_gold, candidate_cwe_ids, KS
    )
    test_summary["method"] = best_overall["method"]
    test_summary["augment_mode"] = best_overall["augment_mode"]
    test_summary["embedding_weight"] = best_overall["embedding_weight"]

    test_h10 = test_summary.get("hits_at_10", 0.0)
    test_mrr = test_summary["mrr"]
    print(f"  Test Hits@10 : {test_h10:.4f}  MRR : {test_mrr:.4f}")

    # Compare against locked base (emb=50%, mode=base)
    base_entries = [
        r for r in val_grid
        if r["augment_mode"] == "base" and r["embedding_weight"] == 0.50
    ]
    if base_entries:
        base_val = base_entries[0]
        print(f"  Base val (emb=50%)   : Hits@10={base_val.get('hits_at_10', 0.0):.4f}  MRR={base_val['mrr']:.4f}")
    print(f"  vs locked test base  : ΔHits@10={test_h10 - 0.5550:+.4f}  ΔMRR={test_mrr - 0.3633:+.4f}")

    # ── Write outputs ─────────────────────────────────────────────────────────
    clean_val_grid = [
        {k: v for k, v in row.items() if not k.startswith("_")}
        for row in val_grid
    ]

    scope = {
        "model_name": args.model_name,
        "device": args.device,
        "total_cve_count": len(cve_records),
        "val_cve_count": len(val_gold),
        "test_cve_count": len(test_gold),
        "candidate_cwe_count": len(cwe_records),
        "augment_modes": [m[0] for m in AUGMENT_MODES],
        "embedding_weights_tried": EMBEDDING_WEIGHTS,
        "max_products": MAX_PRODUCTS,
        "ks": KS,
        "splits_file": str(SPLITS_FILE),
    }

    val_report: dict[str, Any] = {
        "generated_at": generated_at,
        "task": "cve_to_cwe_text_augmented",
        "scope": scope,
        "val_grid": clean_val_grid,
        "best_val_config": {
            "method": best_overall["method"],
            "augment_mode": best_overall["augment_mode"],
            "embedding_weight": best_overall["embedding_weight"],
            "val_metrics": {k: v for k, v in best_overall.items() if not k.startswith("_")},
        },
    }

    test_report: dict[str, Any] = {
        "generated_at": generated_at,
        "task": "cve_to_cwe_text_augmented",
        "scope": {**scope, "best_augment_mode": best_overall["augment_mode"],
                  "best_embedding_weight": best_overall["embedding_weight"]},
        "best_val_config": {k: v for k, v in best_overall.items() if not k.startswith("_")},
        "test_summary": test_summary,
        "test_per_cve": test_per_cve,
    }

    write_json(output_dir / "cve_cwe_text_augmented_val_grid.json", val_report)
    write_csv(output_dir / "cve_cwe_text_augmented_val_grid.csv", clean_val_grid)
    write_json(output_dir / "cve_cwe_text_augmented_test_results.json", test_report)


def main() -> None:
    parser = argparse.ArgumentParser(description="Phase 24 — CVE text augmentation benchmark.")
    parser.add_argument("--model-name", default=EMBEDDING_MODEL)
    parser.add_argument("--device", default="cpu")
    parser.add_argument("--batch-size", type=int, default=BATCH_SIZE)
    parser.add_argument("--output-dir", default=str(PROJECT_ROOT / "outputs"))
    parser.add_argument("--show-progress", action="store_true")
    run(parser.parse_args())


if __name__ == "__main__":
    main()
