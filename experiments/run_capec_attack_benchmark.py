"""Evaluate CAPEC-to-ATT&CK candidate link discovery against GOLD_MAPS_TO.

Outputs:
  outputs/capec_attack_benchmark.json
  outputs/capec_attack_benchmark_summary.csv
    outputs/capec_attack_benchmark_candidates.csv
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import random
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from neo4j import GraphDatabase

from cvekg.config import Settings

TOKEN_RE = re.compile(r"[a-z0-9]+")
STOPWORDS = {
    "a",
    "an",
    "and",
    "are",
    "as",
    "at",
    "be",
    "by",
    "can",
    "for",
    "from",
    "in",
    "into",
    "is",
    "it",
    "may",
    "of",
    "on",
    "or",
    "such",
    "that",
    "the",
    "their",
    "this",
    "to",
    "using",
    "via",
    "with",
}

CAPEC_QUERY = """
MATCH (capec:AttackPattern)
WHERE capec.id STARTS WITH 'CAPEC-'
RETURN capec.id AS id,
       coalesce(capec.name, '') AS name,
       coalesce(capec.description, '') AS description
ORDER BY id
"""

ATTACK_QUERY = """
MATCH (technique:AttackPattern)
WHERE technique.id STARTS WITH 'T' AND technique.source = 'MITRE_ATTACK'
RETURN technique.id AS id,
       coalesce(technique.name, '') AS name,
       coalesce(technique.description, '') AS description,
       coalesce(technique.kill_chain_phase, '') AS kill_chain_phase,
       coalesce(technique.x_mitre_platforms, []) AS platforms
ORDER BY id
"""

GOLD_QUERY = """
MATCH (capec:AttackPattern)-[:GOLD_MAPS_TO]->(technique:AttackPattern)
RETURN capec.id AS capec_id, collect(DISTINCT technique.id) AS technique_ids
ORDER BY capec_id
"""

DELETE_CANDIDATES = """
UNWIND $methods AS method
MATCH ()-[candidate:CANDIDATE_MAPS_TO {method: method}]->()
DELETE candidate
"""

WRITE_CANDIDATES = """
UNWIND $rows AS row
MATCH (capec:AttackPattern {id: row.capec_id})
MATCH (technique:AttackPattern {id: row.technique_id})
MERGE (capec)-[candidate:CANDIDATE_MAPS_TO {method: row.method}]->(technique)
SET
  candidate.score = row.score,
  candidate.rank = row.rank,
  candidate.evidence = row.evidence,
  candidate.generated_at = row.generated_at,
  candidate.benchmark_hit = row.benchmark_hit
"""


class TextModel:
    def __init__(self, documents: dict[str, Counter[str]]) -> None:
        self.documents = documents
        document_count = len(documents)
        document_frequency: Counter[str] = Counter()
        for tokens in documents.values():
            document_frequency.update(tokens.keys())
        self.idf = {
            token: math.log((1 + document_count) / (1 + frequency)) + 1.0
            for token, frequency in document_frequency.items()
        }
        self.vectors = {document_id: self.vectorize(tokens) for document_id, tokens in documents.items()}
        self.norms = {
            document_id: math.sqrt(sum(weight * weight for weight in vector.values()))
            for document_id, vector in self.vectors.items()
        }

    def vectorize(self, tokens: Counter[str]) -> dict[str, float]:
        total = sum(tokens.values()) or 1
        return {
            token: (count / total) * self.idf.get(token, 0.0)
            for token, count in tokens.items()
        }

    def cosine(self, left_id: str, right_id: str) -> float:
        left_vector = self.vectors[left_id]
        right_vector = self.vectors[right_id]
        left_norm = self.norms[left_id]
        right_norm = self.norms[right_id]
        if left_norm == 0.0 or right_norm == 0.0:
            return 0.0
        if len(left_vector) > len(right_vector):
            left_vector, right_vector = right_vector, left_vector
        numerator = sum(weight * right_vector.get(token, 0.0) for token, weight in left_vector.items())
        return numerator / (left_norm * right_norm)


class Bm25Model:
    def __init__(
        self,
        documents: dict[str, Counter[str]],
        document_ids: set[str],
        k1: float = 1.5,
        b: float = 0.75,
    ) -> None:
        self.documents = {document_id: documents[document_id] for document_id in document_ids}
        self.k1 = k1
        self.b = b
        self.document_lengths = {
            document_id: sum(tokens.values())
            for document_id, tokens in self.documents.items()
        }
        document_count = len(self.documents)
        self.average_document_length = (
            sum(self.document_lengths.values()) / document_count if document_count else 0.0
        )
        document_frequency: Counter[str] = Counter()
        for tokens in self.documents.values():
            document_frequency.update(tokens.keys())
        self.idf = {
            token: math.log(1.0 + (document_count - frequency + 0.5) / (frequency + 0.5))
            for token, frequency in document_frequency.items()
        }

    def score(self, query_tokens: Counter[str], document_id: str) -> float:
        document_tokens = self.documents[document_id]
        document_length = self.document_lengths[document_id]
        if self.average_document_length == 0.0:
            return 0.0
        total_score = 0.0
        for token, query_count in query_tokens.items():
            frequency = document_tokens.get(token, 0)
            if frequency == 0:
                continue
            denominator = frequency + self.k1 * (
                1.0 - self.b + self.b * document_length / self.average_document_length
            )
            total_score += self.idf.get(token, 0.0) * (frequency * (self.k1 + 1.0) / denominator) * query_count
        return total_score


def tokenize(text: str) -> Counter[str]:
    tokens = [token for token in TOKEN_RE.findall(text.lower()) if token not in STOPWORDS and len(token) > 1]
    return Counter(tokens)


def entity_text(record: dict[str, Any]) -> str:
    platforms = record.get("platforms") or []
    if isinstance(platforms, list):
        platform_text = " ".join(str(platform) for platform in platforms)
    else:
        platform_text = str(platforms)
    return " ".join(
        item
        for item in [
            record.get("name", ""),
            record.get("description", ""),
            record.get("kill_chain_phase", ""),
            platform_text,
        ]
        if item
    )


def score_keyword_overlap(capec_tokens: Counter[str], technique_tokens: Counter[str]) -> float:
    capec_terms = set(capec_tokens)
    technique_terms = set(technique_tokens)
    if not capec_terms or not technique_terms:
        return 0.0
    return len(capec_terms & technique_terms) / len(capec_terms | technique_terms)


def evidence_terms(capec_tokens: Counter[str], technique_tokens: Counter[str], limit: int = 12) -> str:
    shared_terms = set(capec_tokens) & set(technique_tokens)
    ranked_terms = sorted(
        shared_terms,
        key=lambda token: (capec_tokens[token] + technique_tokens[token], token),
        reverse=True,
    )
    return ",".join(ranked_terms[:limit])


def normalize_scores(scores: dict[str, float]) -> dict[str, float]:
    if not scores:
        return {}
    min_score = min(scores.values())
    max_score = max(scores.values())
    if max_score == min_score:
        return {key: 0.0 for key in scores}
    return {key: (value - min_score) / (max_score - min_score) for key, value in scores.items()}


def rank_hybrid_lexical(
    capec_id: str,
    technique_records: list[dict[str, Any]],
    token_counts: dict[str, Counter[str]],
    text_model: TextModel,
    bm25_model: Bm25Model,
) -> list[dict[str, Any]]:
    keyword_scores: dict[str, float] = {}
    tfidf_scores: dict[str, float] = {}
    bm25_scores: dict[str, float] = {}

    for technique_record in technique_records:
        technique_id = technique_record["id"]
        keyword_scores[technique_id] = score_keyword_overlap(
            token_counts[capec_id],
            token_counts[technique_id],
        )
        tfidf_scores[technique_id] = text_model.cosine(capec_id, technique_id)
        bm25_scores[technique_id] = bm25_model.score(token_counts[capec_id], technique_id)

    normalized_keyword = normalize_scores(keyword_scores)
    normalized_tfidf = normalize_scores(tfidf_scores)
    normalized_bm25 = normalize_scores(bm25_scores)

    scored_rows: list[dict[str, Any]] = []
    for technique_record in technique_records:
        technique_id = technique_record["id"]
        score = (
            0.50 * normalized_tfidf[technique_id]
            + 0.35 * normalized_bm25[technique_id]
            + 0.15 * normalized_keyword[technique_id]
        )
        scored_rows.append(
            {
                "technique_id": technique_id,
                "technique_name": technique_record["name"],
                "score": score,
                "evidence": evidence_terms(token_counts[capec_id], token_counts[technique_id]),
            }
        )
    return scored_rows


def rank_candidates(
    method: str,
    capec_records: list[dict[str, Any]],
    technique_records: list[dict[str, Any]],
    token_counts: dict[str, Counter[str]],
    text_model: TextModel,
    bm25_model: Bm25Model,
    seed: int,
) -> dict[str, list[dict[str, Any]]]:
    rankings: dict[str, list[dict[str, Any]]] = {}
    for capec_record in capec_records:
        capec_id = capec_record["id"]
        if method == "hybrid_lexical":
            scored_rows = rank_hybrid_lexical(
                capec_id,
                technique_records,
                token_counts,
                text_model,
                bm25_model,
            )
        else:
            scored_rows = []
            for technique_record in technique_records:
                technique_id = technique_record["id"]
                if method == "random":
                    score = random_score(seed, capec_id, technique_id)
                    evidence = ""
                elif method == "keyword_overlap":
                    score = score_keyword_overlap(token_counts[capec_id], token_counts[technique_id])
                    evidence = evidence_terms(token_counts[capec_id], token_counts[technique_id])
                elif method == "tfidf":
                    score = text_model.cosine(capec_id, technique_id)
                    evidence = evidence_terms(token_counts[capec_id], token_counts[technique_id])
                elif method == "bm25":
                    score = bm25_model.score(token_counts[capec_id], technique_id)
                    evidence = evidence_terms(token_counts[capec_id], token_counts[technique_id])
                else:
                    raise ValueError(f"Unknown method: {method}")
                scored_rows.append(
                    {
                        "technique_id": technique_id,
                        "technique_name": technique_record["name"],
                        "score": score,
                        "evidence": evidence,
                    }
                )
        scored_rows.sort(key=lambda row: (-row["score"], row["technique_id"]))
        for rank, row in enumerate(scored_rows, start=1):
            row["rank"] = rank
        rankings[capec_id] = scored_rows
    return rankings


def random_score(seed: int, capec_id: str, technique_id: str) -> float:
    seeded_random = random.Random(f"{seed}:{capec_id}:{technique_id}")
    return seeded_random.random()


def evaluate_method(
    method: str,
    rankings: dict[str, list[dict[str, Any]]],
    gold_by_capec: dict[str, set[str]],
    candidate_technique_ids: set[str],
    ks: list[int],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    rows: list[dict[str, Any]] = []
    totals = {
        "mrr": 0.0,
        "candidate_gold_coverage": 0.0,
        **{f"hits_at_{limit}": 0.0 for limit in ks},
        **{f"precision_at_{limit}": 0.0 for limit in ks},
        **{f"recall_at_{limit}": 0.0 for limit in ks},
    }

    evaluated_capec_ids = sorted(capec_id for capec_id in gold_by_capec if capec_id in rankings)
    for capec_id in evaluated_capec_ids:
        gold_targets = gold_by_capec[capec_id]
        gold_targets_in_corpus = gold_targets & candidate_technique_ids
        rank_by_technique = {
            row["technique_id"]: row["rank"]
            for row in rankings[capec_id]
        }
        gold_ranks = sorted(
            rank_by_technique[target]
            for target in gold_targets
            if target in rank_by_technique
        )
        reciprocal_rank = 1.0 / gold_ranks[0] if gold_ranks else 0.0
        target_coverage = len(gold_targets_in_corpus) / len(gold_targets) if gold_targets else 0.0

        row = {
            "method": method,
            "capec_id": capec_id,
            "gold_targets": sorted(gold_targets),
            "gold_targets_in_candidate_corpus": sorted(gold_targets_in_corpus),
            "candidate_gold_coverage": target_coverage,
            "first_relevant_rank": gold_ranks[0] if gold_ranks else None,
            "reciprocal_rank": reciprocal_rank,
        }
        totals["mrr"] += reciprocal_rank
        totals["candidate_gold_coverage"] += target_coverage

        for limit in ks:
            top_targets = {candidate["technique_id"] for candidate in rankings[capec_id][:limit]}
            relevant_in_top = len(top_targets & gold_targets)
            hit = 1.0 if relevant_in_top > 0 else 0.0
            precision = relevant_in_top / limit
            recall = relevant_in_top / len(gold_targets) if gold_targets else 0.0
            row[f"hits_at_{limit}"] = hit
            row[f"precision_at_{limit}"] = precision
            row[f"recall_at_{limit}"] = recall
            totals[f"hits_at_{limit}"] += hit
            totals[f"precision_at_{limit}"] += precision
            totals[f"recall_at_{limit}"] += recall

        rows.append(row)

    evaluated_count = len(evaluated_capec_ids) or 1
    summary = {
        "method": method,
        "evaluated_capecs": len(evaluated_capec_ids),
        "candidate_techniques": len(candidate_technique_ids),
        "gold_edges": sum(len(targets) for targets in gold_by_capec.values()),
        "gold_edges_in_candidate_corpus": sum(
            len(targets & candidate_technique_ids) for targets in gold_by_capec.values()
        ),
    }
    for metric, total in totals.items():
        summary[metric] = round(total / evaluated_count, 6)
    return summary, rows


def top_candidate_rows(
    method: str,
    capec_records_by_id: dict[str, dict[str, Any]],
    rankings: dict[str, list[dict[str, Any]]],
    gold_by_capec: dict[str, set[str]],
    top_k: int,
    generated_at: str,
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for capec_id, candidates in rankings.items():
        gold_targets = gold_by_capec.get(capec_id, set())
        capec_record = capec_records_by_id[capec_id]
        for candidate in candidates[:top_k]:
            rows.append(
                {
                    "method": method,
                    "capec_id": capec_id,
                    "capec_name": capec_record["name"],
                    "technique_id": candidate["technique_id"],
                    "technique_name": candidate["technique_name"],
                    "rank": candidate["rank"],
                    "score": round(candidate["score"], 8),
                    "evidence": candidate["evidence"],
                    "benchmark_hit": candidate["technique_id"] in gold_targets,
                    "generated_at": generated_at,
                }
            )
    return rows


def write_candidate_edges(settings: Settings, candidate_rows: list[dict[str, Any]], methods: list[str]) -> int:
    driver = GraphDatabase.driver(settings.neo4j_uri, auth=(settings.neo4j_user, settings.neo4j_password))
    try:
        with driver.session() as session:
            session.run(DELETE_CANDIDATES, methods=methods).consume()
            total = 0
            for batch_start in range(0, len(candidate_rows), settings.batch_size):
                batch = candidate_rows[batch_start : batch_start + settings.batch_size]
                session.run(WRITE_CANDIDATES, rows=batch).consume()
                total += len(batch)
            return total
    finally:
        driver.close()


def write_json(path: Path, value: dict[str, Any]) -> None:
    path.write_text(json.dumps(json_safe(value), indent=2, sort_keys=True) + "\n", encoding="utf-8")


def write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    fieldnames: list[str] = []
    for row in rows:
        for key in row:
            if key not in fieldnames:
                fieldnames.append(key)
    with path.open("w", newline="", encoding="utf-8") as file_obj:
        writer = csv.DictWriter(file_obj, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow({key: encode_csv_value(row.get(key)) for key in fieldnames})


def json_safe(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): json_safe(item) for key, item in value.items()}
    if isinstance(value, list):
        return [json_safe(item) for item in value]
    if isinstance(value, set):
        return sorted(json_safe(item) for item in value)
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def encode_csv_value(value: Any) -> str:
    if isinstance(value, (list, dict, set)):
        return json.dumps(json_safe(value), sort_keys=True)
    return "" if value is None else str(value)


def load_graph_records(settings: Settings) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, set[str]]]:
    driver = GraphDatabase.driver(settings.neo4j_uri, auth=(settings.neo4j_user, settings.neo4j_password))
    try:
        with driver.session() as session:
            capec_records = session.run(CAPEC_QUERY).data()
            technique_records = session.run(ATTACK_QUERY).data()
            gold_rows = session.run(GOLD_QUERY).data()
    finally:
        driver.close()

    gold_by_capec = {
        row["capec_id"]: set(row["technique_ids"])
        for row in gold_rows
    }
    return capec_records, technique_records, gold_by_capec


def run(args: argparse.Namespace) -> None:
    settings = Settings.from_env()
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    generated_at = datetime.now(timezone.utc).isoformat()

    capec_records, technique_records, gold_by_capec = load_graph_records(settings)
    capec_records_by_id = {record["id"]: record for record in capec_records}
    candidate_technique_ids = {record["id"] for record in technique_records}

    all_records = capec_records + technique_records
    token_counts = {record["id"]: tokenize(entity_text(record)) for record in all_records}
    text_model = TextModel(token_counts)
    bm25_model = Bm25Model(token_counts, candidate_technique_ids)

    summaries: list[dict[str, Any]] = []
    per_capec_results: list[dict[str, Any]] = []
    candidate_rows: list[dict[str, Any]] = []

    for method in args.methods:
        rankings = rank_candidates(
            method,
            capec_records,
            technique_records,
            token_counts,
            text_model,
            bm25_model,
            args.seed,
        )
        summary, per_capec_rows = evaluate_method(
            method,
            rankings,
            gold_by_capec,
            candidate_technique_ids,
            args.ks,
        )
        summaries.append(summary)
        per_capec_results.extend(per_capec_rows)
        candidate_rows.extend(
            top_candidate_rows(
                method,
                capec_records_by_id,
                rankings,
                gold_by_capec,
                args.candidate_top_k,
                generated_at,
            )
        )

    report = {
        "generated_at": generated_at,
        "scope": {
            "capec_count": len(capec_records),
            "candidate_attack_technique_count": len(technique_records),
            "gold_capec_count": len(gold_by_capec),
            "gold_edge_count": sum(len(targets) for targets in gold_by_capec.values()),
            "candidate_universe": "ATT&CK techniques with source=MITRE_ATTACK",
            "methods": args.methods,
            "ks": args.ks,
            "candidate_top_k": args.candidate_top_k,
            "seed": args.seed,
        },
        "summary": summaries,
        "per_capec": per_capec_results,
    }

    json_path = output_dir / f"{args.prefix}.json"
    summary_path = output_dir / f"{args.prefix}_summary.csv"
    candidates_path = output_dir / f"{args.prefix}_candidates.csv"
    write_json(json_path, report)
    write_csv(summary_path, summaries)
    write_csv(candidates_path, candidate_rows)

    print(f"Wrote {json_path}")
    print(f"Wrote {summary_path}")
    print(f"Wrote {candidates_path}")

    if args.write_candidates:
        written = write_candidate_edges(settings, candidate_rows, args.methods)
        print(f"Wrote CANDIDATE_MAPS_TO relationships: {written}")


def parse_ks(value: str) -> list[int]:
    return sorted({int(item.strip()) for item in value.split(",") if item.strip()})


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Evaluate CAPEC-to-ATT&CK link discovery baselines.")
    parser.add_argument("--output-dir", default="outputs")
    parser.add_argument("--prefix", default="capec_attack_benchmark")
    parser.add_argument(
        "--methods",
        nargs="+",
        default=["random", "keyword_overlap", "tfidf", "bm25", "hybrid_lexical"],
    )
    parser.add_argument("--ks", type=parse_ks, default=parse_ks("1,3,5,10"))
    parser.add_argument("--candidate-top-k", type=int, default=10)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--write-candidates", action="store_true")
    return parser.parse_args()


if __name__ == "__main__":
    run(parse_args())
