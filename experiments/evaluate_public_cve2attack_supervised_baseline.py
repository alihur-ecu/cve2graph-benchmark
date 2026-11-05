#!/usr/bin/env python3
"""Evaluate supervised multi-label CVE -> ATT&CK baselines on CVE2ATT-CK.

This script complements the retrieval baseline with paper-compatible
multi-label classification metrics. It uses the public train/test split from
readerbench/CVE2ATT-CK, carves a deterministic validation split from public
train for threshold tuning, and reports final F1-style metrics on public test.
"""

from __future__ import annotations

import argparse
import random
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from cvekg.config import Settings, load_env_file
from evaluate_public_cve2attack_dataset import (
    attach_mapped_labels,
    load_public_dataset,
    load_technique_name_map,
)
from evaluate_public_cve2attack_text_baseline import DEFAULT_MODEL_NAME, public_row_text
from run_threat_actor_benchmark import write_csv, write_json

DEFAULT_OUTPUT_DIR = PROJECT_ROOT / "outputs"
DEFAULT_PREFIX = "public_cve2attck_supervised_baseline"
DEFAULT_THRESHOLDS = [round(value / 100.0, 2) for value in range(5, 96, 5)]


def require_sklearn() -> dict[str, Any]:
    try:
        from scipy.sparse import csr_matrix, hstack
        from sklearn.feature_extraction.text import TfidfVectorizer
        from sklearn.linear_model import LogisticRegression
        from sklearn.metrics import accuracy_score, hamming_loss, precision_recall_fscore_support
    except ImportError as exc:  # pragma: no cover - runtime guard for optional dependency.
        raise SystemExit(
            "The supervised public CVE2ATT-CK baseline requires optional ML dependencies. "
            "Install with: pip install -r requirements-ml.txt."
        ) from exc
    return {
        "accuracy_score": accuracy_score,
        "csr_matrix": csr_matrix,
        "hamming_loss": hamming_loss,
        "hstack": hstack,
        "LogisticRegression": LogisticRegression,
        "precision_recall_fscore_support": precision_recall_fscore_support,
        "TfidfVectorizer": TfidfVectorizer,
    }


def require_sentence_transformers() -> Any:
    try:
        from sentence_transformers import SentenceTransformer
    except ImportError as exc:  # pragma: no cover - runtime guard for optional dependency.
        raise SystemExit(
            "Semantic supervised baseline requires sentence-transformers. "
            "Install with: pip install -r requirements-ml.txt, or rerun with --skip-semantic."
        ) from exc
    return SentenceTransformer


def split_train_validation(
    train_rows: list[dict[str, Any]],
    validation_ratio: float,
    seed: int,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    target_validation = max(1, round(len(train_rows) * validation_ratio))
    remaining_label_counts = Counter(label for row in train_rows for label in row.get("label_names", []))
    shuffled = sorted(train_rows, key=lambda row: row["cve_id"])
    random.Random(seed).shuffle(shuffled)

    validation_rows: list[dict[str, Any]] = []
    fit_rows: list[dict[str, Any]] = []
    for row in shuffled:
        labels = set(row.get("label_names", []))
        can_move = len(validation_rows) < target_validation and all(
            remaining_label_counts[label] > 1 for label in labels
        )
        if can_move:
            validation_rows.append(row)
            for label in labels:
                remaining_label_counts[label] -= 1
        else:
            fit_rows.append(row)

    summary = {
        "seed": seed,
        "validation_ratio": validation_ratio,
        "fit_rows": len(fit_rows),
        "validation_rows": len(validation_rows),
        "labels_remaining_in_fit": len([count for count in remaining_label_counts.values() if count > 0]),
        "labels_seen_before_split": len(remaining_label_counts),
    }
    return sorted(fit_rows, key=lambda row: row["cve_id"]), sorted(validation_rows, key=lambda row: row["cve_id"]), summary


def labels_for_space(rows: list[dict[str, Any]], label_field: str) -> list[str]:
    return sorted({label for row in rows for label in row.get(label_field, [])})


def rows_to_matrix(rows: list[dict[str, Any]], labels: list[str], label_field: str) -> np.ndarray:
    label_index = {label: index for index, label in enumerate(labels)}
    matrix = np.zeros((len(rows), len(labels)), dtype=int)
    for row_index, row in enumerate(rows):
        for label in row.get(label_field, []):
            if label in label_index:
                matrix[row_index, label_index[label]] = 1
    return matrix


def fit_binary_logistic_models(x_train: Any, y_train: np.ndarray, max_iter: int) -> list[Any]:
    sklearn = require_sklearn()
    LogisticRegression = sklearn["LogisticRegression"]
    models: list[Any] = []
    for label_index in range(y_train.shape[1]):
        target = y_train[:, label_index]
        classes = set(int(value) for value in target)
        if len(classes) < 2:
            models.append(float(next(iter(classes))) if classes else 0.0)
            continue
        model = LogisticRegression(max_iter=max_iter, class_weight="balanced", solver="liblinear")
        model.fit(x_train, target)
        models.append(model)
    return models


def predict_probabilities(models: list[Any], x_values: Any) -> np.ndarray:
    scores = np.zeros((x_values.shape[0], len(models)), dtype=float)
    for label_index, model in enumerate(models):
        if isinstance(model, float):
            scores[:, label_index] = model
            continue
        scores[:, label_index] = model.predict_proba(x_values)[:, 1]
    return scores


def scores_to_binary(scores: np.ndarray, threshold: float, ensure_one_label: bool) -> np.ndarray:
    predictions = (scores >= threshold).astype(int)
    if ensure_one_label and scores.shape[1] > 0:
        empty_rows = np.where(predictions.sum(axis=1) == 0)[0]
        if len(empty_rows):
            predictions[empty_rows, np.argmax(scores[empty_rows], axis=1)] = 1
    return predictions


def nonempty_gold_mask(y_true: np.ndarray) -> np.ndarray:
    return y_true.sum(axis=1) > 0


def metric_dict(y_true: np.ndarray, y_pred: np.ndarray) -> dict[str, float]:
    sklearn = require_sklearn()
    precision_recall_fscore_support = sklearn["precision_recall_fscore_support"]
    accuracy_score = sklearn["accuracy_score"]
    hamming_loss = sklearn["hamming_loss"]

    if y_true.size == 0:
        return {
            "micro_precision": 0.0,
            "micro_recall": 0.0,
            "micro_f1": 0.0,
            "macro_precision": 0.0,
            "macro_recall": 0.0,
            "macro_f1": 0.0,
            "samples_precision": 0.0,
            "samples_recall": 0.0,
            "samples_f1": 0.0,
            "subset_accuracy": 0.0,
            "hamming_loss": 0.0,
        }

    micro = precision_recall_fscore_support(y_true, y_pred, average="micro", zero_division=0)
    macro = precision_recall_fscore_support(y_true, y_pred, average="macro", zero_division=0)
    samples = precision_recall_fscore_support(y_true, y_pred, average="samples", zero_division=0)
    return {
        "micro_precision": round(float(micro[0]), 6),
        "micro_recall": round(float(micro[1]), 6),
        "micro_f1": round(float(micro[2]), 6),
        "macro_precision": round(float(macro[0]), 6),
        "macro_recall": round(float(macro[1]), 6),
        "macro_f1": round(float(macro[2]), 6),
        "samples_precision": round(float(samples[0]), 6),
        "samples_recall": round(float(samples[1]), 6),
        "samples_f1": round(float(samples[2]), 6),
        "subset_accuracy": round(float(accuracy_score(y_true, y_pred)), 6),
        "hamming_loss": round(float(hamming_loss(y_true, y_pred)), 6),
    }


def percentile(sorted_values: list[float], quantile: float) -> float:
    if not sorted_values:
        return 0.0
    position = quantile * (len(sorted_values) - 1)
    lower = int(position)
    upper = min(lower + 1, len(sorted_values) - 1)
    if lower == upper:
        return sorted_values[lower]
    weight = position - lower
    return sorted_values[lower] * (1.0 - weight) + sorted_values[upper] * weight


def bootstrap_metric_ci(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    samples: int,
    seed: int,
    metric_names: list[str],
) -> dict[str, dict[str, float]]:
    if samples <= 0 or len(y_true) == 0:
        return {}
    randomizer = random.Random(seed)
    values_by_metric: dict[str, list[float]] = {metric: [] for metric in metric_names}
    row_count = len(y_true)
    for _ in range(samples):
        indices = [randomizer.randrange(row_count) for _ in range(row_count)]
        metrics = metric_dict(y_true[indices], y_pred[indices])
        for metric in metric_names:
            values_by_metric[metric].append(metrics[metric])
    intervals: dict[str, dict[str, float]] = {}
    for metric, values in values_by_metric.items():
        values.sort()
        intervals[metric] = {
            "lower": round(percentile(values, 0.025), 6),
            "upper": round(percentile(values, 0.975), 6),
        }
    return intervals


def tune_threshold(
    y_true: np.ndarray,
    scores: np.ndarray,
    thresholds: list[float],
    ensure_one_label: bool,
) -> tuple[float, list[dict[str, Any]]]:
    rows: list[dict[str, Any]] = []
    best_threshold = thresholds[0]
    best_score = -1.0
    for threshold in thresholds:
        predictions = scores_to_binary(scores, threshold, ensure_one_label=ensure_one_label)
        metrics = metric_dict(y_true, predictions)
        row = {"threshold": threshold, **metrics}
        rows.append(row)
        score = metrics["micro_f1"]
        if score > best_score or (score == best_score and threshold > best_threshold):
            best_score = score
            best_threshold = threshold
    return best_threshold, rows


def per_label_rows(
    method: str,
    label_space: str,
    labels: list[str],
    y_train: np.ndarray,
    y_validation: np.ndarray,
    y_test: np.ndarray,
    y_pred: np.ndarray,
) -> list[dict[str, Any]]:
    if len(y_test) == 0:
        return [
            {
                "method": method,
                "label_space": label_space,
                "label": label,
                "train_support": int(y_train[:, index].sum()),
                "validation_support": int(y_validation[:, index].sum()),
                "test_support": 0,
                "precision": 0.0,
                "recall": 0.0,
                "f1": 0.0,
            }
            for index, label in enumerate(labels)
        ]
    sklearn = require_sklearn()
    precision_recall_fscore_support = sklearn["precision_recall_fscore_support"]
    precision, recall, f1, support = precision_recall_fscore_support(
        y_test,
        y_pred,
        average=None,
        zero_division=0,
    )
    rows: list[dict[str, Any]] = []
    for index, label in enumerate(labels):
        rows.append(
            {
                "method": method,
                "label_space": label_space,
                "label": label,
                "train_support": int(y_train[:, index].sum()),
                "validation_support": int(y_validation[:, index].sum()),
                "test_support": int(support[index]),
                "precision": round(float(precision[index]), 6),
                "recall": round(float(recall[index]), 6),
                "f1": round(float(f1[index]), 6),
            }
        )
    return rows


def copy_mapped_labels_to_rows(rows: list[dict[str, Any]], mapped_rows: list[dict[str, Any]]) -> None:
    mapped_by_key = {
        (row["split"], row["cve_id"], row.get("description", "")): row.get("gold_technique_ids", [])
        for row in mapped_rows
    }
    for row in rows:
        key = (row["split"], row["cve_id"], row.get("description", ""))
        row["gold_technique_ids"] = list(mapped_by_key.get(key, []))


def prediction_rows(
    method: str,
    label_space: str,
    split: str,
    rows: list[dict[str, Any]],
    labels: list[str],
    y_true: np.ndarray,
    y_pred: np.ndarray,
    scores: np.ndarray,
    threshold: float,
) -> list[dict[str, Any]]:
    output_rows: list[dict[str, Any]] = []
    for row_index, row in enumerate(rows):
        gold_labels = [labels[index] for index, value in enumerate(y_true[row_index]) if value]
        predicted_labels = [labels[index] for index, value in enumerate(y_pred[row_index]) if value]
        top_index = int(np.argmax(scores[row_index])) if scores.shape[1] else -1
        output_rows.append(
            {
                "method": method,
                "label_space": label_space,
                "split": split,
                "cve_id": row["cve_id"],
                "threshold": threshold,
                "gold_count": len(gold_labels),
                "predicted_count": len(predicted_labels),
                "exact_match": gold_labels == predicted_labels,
                "gold_labels": ";".join(gold_labels),
                "predicted_labels": ";".join(predicted_labels),
                "top_label": labels[top_index] if top_index >= 0 else "",
                "top_score": round(float(scores[row_index, top_index]), 8) if top_index >= 0 else "",
            }
        )
    return output_rows


def evaluate_model(
    method: str,
    label_space: str,
    labels: list[str],
    label_field: str,
    train_rows: list[dict[str, Any]],
    validation_rows: list[dict[str, Any]],
    test_rows: list[dict[str, Any]],
    x_train: Any,
    x_validation: Any,
    x_test: Any,
    thresholds: list[float],
    max_iter: int,
    ensure_one_label: bool,
    positive_eval_only: bool,
    bootstrap_samples: int,
    bootstrap_seed: int,
) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    y_train = rows_to_matrix(train_rows, labels, label_field)
    y_validation_all = rows_to_matrix(validation_rows, labels, label_field)
    y_test_all = rows_to_matrix(test_rows, labels, label_field)
    models = fit_binary_logistic_models(x_train, y_train, max_iter=max_iter)
    validation_scores_all = predict_probabilities(models, x_validation)
    test_scores_all = predict_probabilities(models, x_test)

    validation_mask = nonempty_gold_mask(y_validation_all) if positive_eval_only else np.ones(len(validation_rows), dtype=bool)
    test_mask = nonempty_gold_mask(y_test_all) if positive_eval_only else np.ones(len(test_rows), dtype=bool)
    y_validation = y_validation_all[validation_mask]
    validation_scores = validation_scores_all[validation_mask]
    y_test = y_test_all[test_mask]
    test_scores = test_scores_all[test_mask]
    evaluated_test_rows = [row for row, keep in zip(test_rows, test_mask) if keep]

    best_threshold, threshold_rows = tune_threshold(
        y_validation,
        validation_scores,
        thresholds=thresholds,
        ensure_one_label=ensure_one_label,
    )
    test_predictions = scores_to_binary(test_scores, best_threshold, ensure_one_label=ensure_one_label)
    metrics = metric_dict(y_test, test_predictions)
    confidence_intervals = bootstrap_metric_ci(
        y_test,
        test_predictions,
        samples=bootstrap_samples,
        seed=bootstrap_seed,
        metric_names=["micro_f1", "macro_f1", "samples_f1", "subset_accuracy"],
    )

    summary = {
        "method": method,
        "label_space": label_space,
        "labels": len(labels),
        "train_rows": len(train_rows),
        "validation_rows": int(validation_mask.sum()),
        "test_rows": int(test_mask.sum()),
        "train_positive_assignments": int(y_train.sum()),
        "validation_positive_assignments": int(y_validation.sum()),
        "test_positive_assignments": int(y_test.sum()),
        "threshold": best_threshold,
        **metrics,
    }
    for metric, interval in confidence_intervals.items():
        summary[f"{metric}_ci_lower"] = interval["lower"]
        summary[f"{metric}_ci_upper"] = interval["upper"]

    threshold_output_rows = [
        {"method": method, "label_space": label_space, **row}
        for row in threshold_rows
    ]
    label_rows = per_label_rows(
        method,
        label_space,
        labels,
        y_train,
        y_validation_all,
        y_test,
        test_predictions,
    )
    predicted_rows = prediction_rows(
        method,
        label_space,
        "test",
        evaluated_test_rows,
        labels,
        y_test,
        test_predictions,
        test_scores,
        best_threshold,
    )
    return summary, threshold_output_rows, label_rows, predicted_rows


def build_feature_sets(
    train_rows: list[dict[str, Any]],
    validation_rows: list[dict[str, Any]],
    test_rows: list[dict[str, Any]],
    args: argparse.Namespace,
) -> dict[str, tuple[Any, Any, Any]]:
    sklearn = require_sklearn()
    TfidfVectorizer = sklearn["TfidfVectorizer"]
    csr_matrix = sklearn["csr_matrix"]
    hstack = sklearn["hstack"]

    train_texts = [public_row_text(row) for row in train_rows]
    validation_texts = [public_row_text(row) for row in validation_rows]
    test_texts = [public_row_text(row) for row in test_rows]
    vectorizer = TfidfVectorizer(lowercase=True, ngram_range=(1, 2), min_df=args.min_df, max_features=args.max_features)
    x_train_tfidf = vectorizer.fit_transform(train_texts)
    x_validation_tfidf = vectorizer.transform(validation_texts)
    x_test_tfidf = vectorizer.transform(test_texts)
    features: dict[str, tuple[Any, Any, Any]] = {
        "tfidf_logreg": (x_train_tfidf, x_validation_tfidf, x_test_tfidf),
    }

    if args.skip_semantic:
        return features

    SentenceTransformer = require_sentence_transformers()
    model = SentenceTransformer(args.model_name, device=args.device)
    x_train_semantic = model.encode(
        train_texts,
        batch_size=args.batch_size,
        convert_to_numpy=True,
        normalize_embeddings=True,
        show_progress_bar=args.show_progress,
    )
    x_validation_semantic = model.encode(
        validation_texts,
        batch_size=args.batch_size,
        convert_to_numpy=True,
        normalize_embeddings=True,
        show_progress_bar=args.show_progress,
    )
    x_test_semantic = model.encode(
        test_texts,
        batch_size=args.batch_size,
        convert_to_numpy=True,
        normalize_embeddings=True,
        show_progress_bar=args.show_progress,
    )
    features["minilm_logreg"] = (x_train_semantic, x_validation_semantic, x_test_semantic)
    features["tfidf_minilm_concat_logreg"] = (
        hstack([x_train_tfidf, csr_matrix(x_train_semantic)]).tocsr(),
        hstack([x_validation_tfidf, csr_matrix(x_validation_semantic)]).tocsr(),
        hstack([x_test_tfidf, csr_matrix(x_test_semantic)]).tocsr(),
    )
    return features


def build_label_spaces(rows: list[dict[str, Any]], args: argparse.Namespace) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    public_space = {
        "name": "public_label_names",
        "label_field": "label_names",
        "labels": labels_for_space(rows, "label_names"),
        "positive_eval_only": False,
    }
    if args.skip_local_label_space:
        return [public_space], {"local_label_space_skipped": True}

    load_env_file()
    settings = Settings.from_env()
    technique_ids_by_name = load_technique_name_map(settings)
    mapped_rows, mapping_summary = attach_mapped_labels(rows, technique_ids_by_name)
    copy_mapped_labels_to_rows(rows, mapped_rows)
    local_space = {
        "name": "local_attack_ids",
        "label_field": "gold_technique_ids",
        "labels": labels_for_space(rows, "gold_technique_ids"),
        "positive_eval_only": True,
    }
    return [public_space, local_space], mapping_summary


def run(args: argparse.Namespace) -> None:
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    public_rows = load_public_dataset(Path(args.dataset_dir))
    train_rows_all = [row for row in public_rows if row["split"] == "train"]
    test_rows = [row for row in public_rows if row["split"] == "test"]
    train_rows, validation_rows, split_summary = split_train_validation(
        train_rows_all,
        validation_ratio=args.validation_ratio,
        seed=args.validation_seed,
    )
    label_spaces, mapping_summary = build_label_spaces(public_rows, args)
    feature_sets = build_feature_sets(train_rows, validation_rows, test_rows, args)
    thresholds = [round(float(value), 4) for value in args.thresholds]

    summaries: list[dict[str, Any]] = []
    threshold_rows: list[dict[str, Any]] = []
    label_rows: list[dict[str, Any]] = []
    prediction_output_rows: list[dict[str, Any]] = []
    for label_space in label_spaces:
        labels = label_space["labels"]
        if not labels:
            continue
        for method, (x_train, x_validation, x_test) in feature_sets.items():
            summary, threshold_detail, label_detail, prediction_detail = evaluate_model(
                method=method,
                label_space=label_space["name"],
                labels=labels,
                label_field=label_space["label_field"],
                train_rows=train_rows,
                validation_rows=validation_rows,
                test_rows=test_rows,
                x_train=x_train,
                x_validation=x_validation,
                x_test=x_test,
                thresholds=thresholds,
                max_iter=args.max_iter,
                ensure_one_label=not args.allow_empty_predictions,
                positive_eval_only=label_space["positive_eval_only"],
                bootstrap_samples=args.bootstrap_samples,
                bootstrap_seed=args.bootstrap_seed,
            )
            summaries.append(summary)
            threshold_rows.extend(threshold_detail)
            label_rows.extend(label_detail)
            prediction_output_rows.extend(prediction_detail)

    split_counts = Counter(row["split"] for row in public_rows)
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "task": "public_cve2attck_supervised_multilabel_baseline",
        "dataset": {
            "source": "readerbench/CVE2ATT-CK",
            "local_path": str(args.dataset_dir),
            "files": ["X_train.csv", "y_train.csv", "X_test.csv", "y_test.csv"],
            "license_note": "No license file was visible in the GitHub repository page at audit time; do not commit redistributed copies without review.",
        },
        "scope": {
            "rows_total": len(public_rows),
            "split_counts": dict(sorted(split_counts.items())),
            "train_fit_rows": len(train_rows),
            "validation_rows": len(validation_rows),
            "test_rows": len(test_rows),
            "methods": sorted(feature_sets),
            "label_spaces": [
                {"name": space["name"], "labels": len(space["labels"]), "positive_eval_only": space["positive_eval_only"]}
                for space in label_spaces
            ],
            "primary_comparison_label_space": "public_label_names",
            "semantic_enabled": not args.skip_semantic,
            "model_name": args.model_name if not args.skip_semantic else "",
            "device": args.device if not args.skip_semantic else "",
            "thresholds": thresholds,
            "threshold_selection": "Select threshold with maximum validation micro-F1; ties choose the higher threshold.",
            "empty_prediction_policy": "force_top_label" if not args.allow_empty_predictions else "allow_empty",
            "bootstrap_samples": args.bootstrap_samples,
            "bootstrap_seed": args.bootstrap_seed,
        },
        "validation_split": split_summary,
        "label_mapping": mapping_summary,
        "summary": summaries,
    }

    prefix = args.prefix
    json_path = output_dir / f"{prefix}.json"
    summary_csv = output_dir / f"{prefix}_summary.csv"
    threshold_csv = output_dir / f"{prefix}_threshold_grid.csv"
    label_csv = output_dir / f"{prefix}_per_label.csv"
    predictions_csv = output_dir / f"{prefix}_predictions.csv"
    write_json(json_path, report)
    write_csv(summary_csv, summaries)
    write_csv(threshold_csv, threshold_rows)
    write_csv(label_csv, label_rows)
    write_csv(predictions_csv, prediction_output_rows)
    print(f"Wrote {json_path}")
    print(f"Wrote {summary_csv}")
    print(f"Wrote {threshold_csv}")
    print(f"Wrote {label_csv}")
    print(f"Wrote {predictions_csv}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Supervised multi-label baseline for readerbench/CVE2ATT-CK.")
    parser.add_argument("--dataset-dir", required=True, help="Local checkout of readerbench/CVE2ATT-CK")
    parser.add_argument("--output-dir", default=str(DEFAULT_OUTPUT_DIR))
    parser.add_argument("--prefix", default=DEFAULT_PREFIX)
    parser.add_argument("--validation-ratio", type=float, default=0.20)
    parser.add_argument("--validation-seed", type=int, default=20260524)
    parser.add_argument("--thresholds", type=float, nargs="+", default=DEFAULT_THRESHOLDS)
    parser.add_argument("--bootstrap-samples", type=int, default=1000)
    parser.add_argument("--bootstrap-seed", type=int, default=20260524)
    parser.add_argument("--max-iter", type=int, default=1000)
    parser.add_argument("--min-df", type=int, default=1)
    parser.add_argument("--max-features", type=int, default=20000)
    parser.add_argument("--model-name", default=DEFAULT_MODEL_NAME)
    parser.add_argument("--device", default="cpu")
    parser.add_argument("--batch-size", type=int, default=32)
    parser.add_argument("--show-progress", action="store_true")
    parser.add_argument("--skip-semantic", action="store_true")
    parser.add_argument("--skip-local-label-space", action="store_true")
    parser.add_argument("--allow-empty-predictions", action="store_true")
    return parser.parse_args()


if __name__ == "__main__":
    run(parse_args())