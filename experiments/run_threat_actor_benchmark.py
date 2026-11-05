#!/usr/bin/env python3
"""Topology-dominant threat-actor attribution benchmark.

This benchmark predicts missing (:ThreatActor)-[:USES_TECHNIQUE]->(:AttackPattern)
links using only structural graph signal extracted from Neo4j Community Edition.

Workflow:
  1. Extract topology with the Neo4j Python driver (no gds.* calls).
  2. Mask 20% of known ThreatActor→Technique edges for evaluation.
  3. Build a local graph from remaining topology.
  4. Learn structural embeddings via random-walk co-occurrence + SVD.
  5. Rank candidate ATT&CK techniques per actor by cosine similarity.
  6. Report Hits@10 and MRR on masked edges.

Default outputs:
  outputs/threat_actor_benchmark.json
  outputs/threat_actor_benchmark_summary.csv
  outputs/threat_actor_benchmark_masked_edges.csv
  outputs/threat_actor_benchmark_top_predictions.csv
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import random
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

try:
    import networkx as nx
    import numpy as np
except ImportError as exc:  # pragma: no cover
    raise SystemExit(
        "Threat-actor benchmark requires optional ML dependencies.\n"
        "Install with: pip install -r requirements-ml.txt"
    ) from exc

from neo4j import GraphDatabase

from cvekg.config import Settings

DEFAULT_PREFIX = "threat_actor_benchmark"
DEFAULT_K = 10
DEFAULT_SPLITS_FILE = PROJECT_ROOT / "experiments" / "splits" / "threat_actor_attack_splits.json"

ATTACK_TECHNIQUE_QUERY = """
MATCH (technique:AttackPattern)
WHERE technique.id STARTS WITH 'T'
  AND coalesce(technique.source, '') = 'MITRE_ATTACK'
RETURN technique.id AS technique_id,
       coalesce(technique.name, '') AS technique_name
ORDER BY technique_id
"""

LABELS_QUERY = """
CALL db.labels() YIELD label
RETURN collect(label) AS labels
"""

THREAT_ACTOR_TECHNIQUE_QUERY = """
MATCH (actor:ThreatActor)-[:USES_TECHNIQUE]->(technique:AttackPattern)
WHERE technique.id STARTS WITH 'T'
  AND coalesce(technique.source, '') = 'MITRE_ATTACK'
RETURN coalesce(actor.id, elementId(actor)) AS actor_id,
       coalesce(actor.name, '') AS actor_name,
       technique.id AS technique_id,
       coalesce(technique.name, '') AS technique_name
ORDER BY actor_id, technique_id
"""

ACTOR_MALWARE_QUERY = """
MATCH (actor:ThreatActor)-[rel]->(malware:Malware)
WHERE type(rel) IN ['USES', 'USES_MALWARE', 'USES_SOFTWARE']
RETURN coalesce(actor.id, elementId(actor)) AS actor_id,
       coalesce(actor.name, '') AS actor_name,
       coalesce(malware.id, malware.name, elementId(malware)) AS malware_id,
       coalesce(malware.name, '') AS malware_name,
    type(rel) AS relationship_type,
    coalesce(rel.confidence_score, 1.0) AS confidence_score
ORDER BY actor_id, malware_id
"""

ACTOR_TOOL_QUERY = """
MATCH (actor:ThreatActor)-[rel]->(tool:Tool)
WHERE type(rel) IN ['USES', 'USES_TOOL', 'USES_SOFTWARE']
RETURN coalesce(actor.id, elementId(actor)) AS actor_id,
       coalesce(actor.name, '') AS actor_name,
       coalesce(tool.id, tool.name, elementId(tool)) AS tool_id,
       coalesce(tool.name, '') AS tool_name,
    type(rel) AS relationship_type,
    coalesce(rel.confidence_score, 1.0) AS confidence_score
ORDER BY actor_id, tool_id
"""

MALWARE_TECHNIQUE_QUERY = """
MATCH (malware:Malware)-[rel]->(technique:AttackPattern)
WHERE type(rel) IN ['USES', 'USES_TECHNIQUE', 'IMPLEMENTS_TECHNIQUE']
  AND technique.id STARTS WITH 'T'
  AND coalesce(technique.source, '') = 'MITRE_ATTACK'
RETURN coalesce(malware.id, malware.name, elementId(malware)) AS malware_id,
       coalesce(malware.name, '') AS malware_name,
       technique.id AS technique_id,
       coalesce(technique.name, '') AS technique_name,
    type(rel) AS relationship_type,
    coalesce(rel.confidence_score, 1.0) AS confidence_score
ORDER BY malware_id, technique_id
"""

TOOL_TECHNIQUE_QUERY = """
MATCH (tool:Tool)-[rel]->(technique:AttackPattern)
WHERE type(rel) IN ['USES', 'USES_TECHNIQUE', 'IMPLEMENTS_TECHNIQUE']
  AND technique.id STARTS WITH 'T'
  AND coalesce(technique.source, '') = 'MITRE_ATTACK'
RETURN coalesce(tool.id, tool.name, elementId(tool)) AS tool_id,
       coalesce(tool.name, '') AS tool_name,
       technique.id AS technique_id,
       coalesce(technique.name, '') AS technique_name,
    type(rel) AS relationship_type,
    coalesce(rel.confidence_score, 1.0) AS confidence_score
ORDER BY tool_id, technique_id
"""


def actor_node_key(actor_id: str) -> str:
    return f"actor::{actor_id}"


def technique_node_key(technique_id: str) -> str:
    return f"technique::{technique_id}"


def malware_node_key(malware_id: str) -> str:
    return f"malware::{malware_id}"


def tool_node_key(tool_id: str) -> str:
    return f"tool::{tool_id}"


def write_json(path: Path, value: dict[str, Any]) -> None:
    path.write_text(json.dumps(json_safe(value), indent=2, sort_keys=True) + "\n", encoding="utf-8")


def write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    fieldnames: list[str] = []
    for row in rows:
        for key in row:
            if key not in fieldnames:
                fieldnames.append(key)
    if not fieldnames:
        return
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


def split_uses_edges(
    edges: list[tuple[str, str]],
    holdout_ratio: float,
    seed: int,
) -> tuple[set[tuple[str, str]], set[tuple[str, str]], dict[str, Any]]:
    if not 0.0 < holdout_ratio < 1.0:
        raise ValueError("holdout_ratio must be in (0, 1)")

    unique_edges = sorted(set(edges))
    if not unique_edges:
        return set(), set(), {
            "requested_holdout_ratio": holdout_ratio,
            "requested_holdout_edges": 0,
            "actual_holdout_edges": 0,
            "actual_holdout_ratio": 0.0,
            "actors_total": 0,
            "actors_with_holdout": 0,
        }

    randomizer = random.Random(seed)
    by_actor: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for edge in unique_edges:
        by_actor[edge[0]].append(edge)

    for actor_edges in by_actor.values():
        randomizer.shuffle(actor_edges)

    requested_holdout = max(1, int(round(len(unique_edges) * holdout_ratio)))
    removable_capacity = sum(max(0, len(actor_edges) - 1) for actor_edges in by_actor.values())
    target_holdout = min(requested_holdout, removable_capacity)

    holdout_edges: list[tuple[str, str]] = []
    reserve_candidates: list[tuple[str, str]] = []

    for actor_edges in by_actor.values():
        max_removable = max(0, len(actor_edges) - 1)
        initial = min(max_removable, int(math.floor(len(actor_edges) * holdout_ratio)))
        if initial > 0:
            holdout_edges.extend(actor_edges[:initial])
        remaining = actor_edges[initial:]
        additional_capacity = max_removable - initial
        if additional_capacity > 0:
            reserve_candidates.extend(remaining[:additional_capacity])

    randomizer.shuffle(reserve_candidates)
    while len(holdout_edges) < target_holdout and reserve_candidates:
        holdout_edges.append(reserve_candidates.pop())

    holdout_set = set(holdout_edges)
    train_set = set(unique_edges) - holdout_set

    actors_with_holdout = len({actor_id for actor_id, _ in holdout_set})
    actual_ratio = len(holdout_set) / len(unique_edges) if unique_edges else 0.0

    split_report = {
        "requested_holdout_ratio": holdout_ratio,
        "requested_holdout_edges": requested_holdout,
        "actual_holdout_edges": len(holdout_set),
        "actual_holdout_ratio": round(actual_ratio, 6),
        "actors_total": len(by_actor),
        "actors_with_holdout": actors_with_holdout,
    }
    return train_set, holdout_set, split_report


def edge_rows_to_set(rows: list[dict[str, Any]]) -> set[tuple[str, str]]:
    return {
        (str(row["actor_id"]), str(row["technique_id"]))
        for row in rows
        if row.get("actor_id") and row.get("technique_id")
    }


def edge_set_to_rows(edges: set[tuple[str, str]]) -> list[dict[str, str]]:
    return [
        {"actor_id": actor_id, "technique_id": technique_id}
        for actor_id, technique_id in sorted(edges)
    ]


def load_locked_split(
    path: Path,
    all_edges: list[tuple[str, str]],
) -> tuple[set[tuple[str, str]], set[tuple[str, str]], dict[str, Any]]:
    split_doc = json.loads(path.read_text(encoding="utf-8"))
    train_edges = edge_rows_to_set(split_doc.get("train_edges", []))
    holdout_edges = edge_rows_to_set(split_doc.get("holdout_edges", []))
    all_edge_set = set(all_edges)

    unknown_train_edges = train_edges - all_edge_set
    unknown_holdout_edges = holdout_edges - all_edge_set
    if unknown_train_edges or unknown_holdout_edges:
        raise ValueError(
            f"Split file {path} contains edges that are not present in the current graph: "
            f"train={len(unknown_train_edges)}, holdout={len(unknown_holdout_edges)}"
        )
    if not holdout_edges:
        raise ValueError(f"Split file {path} contains zero holdout edges")

    missing_edges = all_edge_set - train_edges - holdout_edges
    if missing_edges:
        train_edges = train_edges | missing_edges

    split_report = dict(split_doc.get("split", {}))
    split_report.update(
        {
            "split_source": str(path),
            "requested_holdout_ratio": split_doc.get("holdout_ratio"),
            "requested_holdout_edges": split_doc.get("requested_holdout_edges"),
            "actual_holdout_edges": len(holdout_edges),
            "actual_holdout_ratio": round(len(holdout_edges) / len(all_edge_set), 6) if all_edge_set else 0.0,
            "actors_total": len({actor_id for actor_id, _ in all_edge_set}),
            "actors_with_holdout": len({actor_id for actor_id, _ in holdout_edges}),
            "missing_current_edges_added_to_train": len(missing_edges),
        }
    )
    return train_edges, holdout_edges, split_report


def group_edges_by_actor(edges: set[tuple[str, str]]) -> dict[str, set[str]]:
    grouped: dict[str, set[str]] = defaultdict(set)
    for actor_id, technique_id in edges:
        grouped[actor_id].add(technique_id)
    return grouped


def load_topology(settings: Settings) -> dict[str, list[dict[str, Any]]]:
    driver = GraphDatabase.driver(settings.neo4j_uri, auth=(settings.neo4j_user, settings.neo4j_password))
    try:
        with driver.session() as session:
            label_row = session.run(LABELS_QUERY).single()
            labels = set(label_row["labels"] if label_row else [])
            has_malware = "Malware" in labels
            has_tool = "Tool" in labels
            return {
                "techniques": session.run(ATTACK_TECHNIQUE_QUERY).data(),
                "actor_technique": session.run(THREAT_ACTOR_TECHNIQUE_QUERY).data(),
                "actor_malware": session.run(ACTOR_MALWARE_QUERY).data() if has_malware else [],
                "actor_tool": session.run(ACTOR_TOOL_QUERY).data() if has_tool else [],
                "malware_technique": session.run(MALWARE_TECHNIQUE_QUERY).data() if has_malware else [],
                "tool_technique": session.run(TOOL_TECHNIQUE_QUERY).data() if has_tool else [],
            }
    finally:
        driver.close()


def build_topology_graph(
    technique_rows: list[dict[str, Any]],
    actor_rows: list[dict[str, Any]],
    actor_tech_train_edges: set[tuple[str, str]],
    actor_malware_rows: list[dict[str, Any]],
    actor_tool_rows: list[dict[str, Any]],
    malware_technique_rows: list[dict[str, Any]],
    tool_technique_rows: list[dict[str, Any]],
    include_context_edges: bool,
) -> tuple[nx.Graph, dict[str, str], dict[str, str], dict[str, int]]:
    graph = nx.Graph()

    actor_name_by_id: dict[str, str] = {}
    technique_name_by_id: dict[str, str] = {}

    for row in actor_rows:
        actor_id = row.get("actor_id")
        if not actor_id:
            continue
        actor_name_by_id[actor_id] = row.get("actor_name", "")

    for row in technique_rows:
        technique_id = row.get("technique_id")
        if not technique_id:
            continue
        technique_name = row.get("technique_name", "")
        technique_name_by_id[technique_id] = technique_name
        graph.add_node(
            technique_node_key(technique_id),
            node_type="technique",
            entity_id=technique_id,
            name=technique_name,
        )

    edge_counts = {
        "train_actor_technique": 0,
        "actor_malware": 0,
        "actor_tool": 0,
        "malware_technique": 0,
        "tool_technique": 0,
    }

    for actor_id, technique_id in sorted(actor_tech_train_edges):
        actor_key = actor_node_key(actor_id)
        technique_key = technique_node_key(technique_id)
        graph.add_node(
            actor_key,
            node_type="actor",
            entity_id=actor_id,
            name=actor_name_by_id.get(actor_id, ""),
        )
        if not graph.has_node(technique_key):
            graph.add_node(
                technique_key,
                node_type="technique",
                entity_id=technique_id,
                name=technique_name_by_id.get(technique_id, ""),
            )
        if not graph.has_edge(actor_key, technique_key):
            graph.add_edge(actor_key, technique_key, edge_type="USES_TECHNIQUE")
            edge_counts["train_actor_technique"] += 1

    if include_context_edges:
        for row in actor_malware_rows:
            actor_id = row.get("actor_id")
            malware_id = row.get("malware_id")
            if not actor_id or not malware_id:
                continue
            actor_key = actor_node_key(actor_id)
            malware_key = malware_node_key(malware_id)
            graph.add_node(
                actor_key,
                node_type="actor",
                entity_id=actor_id,
                name=row.get("actor_name", actor_name_by_id.get(actor_id, "")),
            )
            graph.add_node(
                malware_key,
                node_type="malware",
                entity_id=malware_id,
                name=row.get("malware_name", ""),
            )
            if not graph.has_edge(actor_key, malware_key):
                graph.add_edge(actor_key, malware_key, edge_type=row.get("relationship_type", "USES"))
                edge_counts["actor_malware"] += 1

        for row in actor_tool_rows:
            actor_id = row.get("actor_id")
            tool_id = row.get("tool_id")
            if not actor_id or not tool_id:
                continue
            actor_key = actor_node_key(actor_id)
            tool_key = tool_node_key(tool_id)
            graph.add_node(
                actor_key,
                node_type="actor",
                entity_id=actor_id,
                name=row.get("actor_name", actor_name_by_id.get(actor_id, "")),
            )
            graph.add_node(
                tool_key,
                node_type="tool",
                entity_id=tool_id,
                name=row.get("tool_name", ""),
            )
            if not graph.has_edge(actor_key, tool_key):
                graph.add_edge(actor_key, tool_key, edge_type=row.get("relationship_type", "USES"))
                edge_counts["actor_tool"] += 1

        for row in malware_technique_rows:
            malware_id = row.get("malware_id")
            technique_id = row.get("technique_id")
            if not malware_id or not technique_id:
                continue
            malware_key = malware_node_key(malware_id)
            technique_key = technique_node_key(technique_id)
            graph.add_node(
                malware_key,
                node_type="malware",
                entity_id=malware_id,
                name=row.get("malware_name", ""),
            )
            if not graph.has_node(technique_key):
                graph.add_node(
                    technique_key,
                    node_type="technique",
                    entity_id=technique_id,
                    name=row.get("technique_name", technique_name_by_id.get(technique_id, "")),
                )
            if not graph.has_edge(malware_key, technique_key):
                graph.add_edge(malware_key, technique_key, edge_type=row.get("relationship_type", "USES"))
                edge_counts["malware_technique"] += 1

        for row in tool_technique_rows:
            tool_id = row.get("tool_id")
            technique_id = row.get("technique_id")
            if not tool_id or not technique_id:
                continue
            tool_key = tool_node_key(tool_id)
            technique_key = technique_node_key(technique_id)
            graph.add_node(
                tool_key,
                node_type="tool",
                entity_id=tool_id,
                name=row.get("tool_name", ""),
            )
            if not graph.has_node(technique_key):
                graph.add_node(
                    technique_key,
                    node_type="technique",
                    entity_id=technique_id,
                    name=row.get("technique_name", technique_name_by_id.get(technique_id, "")),
                )
            if not graph.has_edge(tool_key, technique_key):
                graph.add_edge(tool_key, technique_key, edge_type=row.get("relationship_type", "USES"))
                edge_counts["tool_technique"] += 1

    return graph, actor_name_by_id, technique_name_by_id, edge_counts


def generate_random_walks(
    graph: nx.Graph,
    walk_length: int,
    walks_per_node: int,
    seed: int,
) -> list[list[str]]:
    randomizer = random.Random(seed)
    nodes = sorted(graph.nodes())
    walks: list[list[str]] = []

    for _ in range(walks_per_node):
        for start_node in nodes:
            walk = [start_node]
            current = start_node
            for _ in range(max(1, walk_length) - 1):
                neighbors = list(graph.neighbors(current))
                if not neighbors:
                    break
                current = randomizer.choice(neighbors)
                walk.append(current)
            walks.append(walk)
    return walks


def build_cooccurrence_matrix(
    walks: list[list[str]],
    node_to_index: dict[str, int],
    context_window: int,
) -> np.ndarray:
    size = len(node_to_index)
    matrix = np.zeros((size, size), dtype=np.float32)

    for walk in walks:
        walk_indices = [node_to_index[node] for node in walk if node in node_to_index]
        for center_pos, center_idx in enumerate(walk_indices):
            start = max(0, center_pos - context_window)
            end = min(len(walk_indices), center_pos + context_window + 1)
            for context_pos in range(start, end):
                if context_pos == center_pos:
                    continue
                context_idx = walk_indices[context_pos]
                matrix[center_idx, context_idx] += 1.0
    return matrix


def positive_pmi_matrix(matrix: np.ndarray) -> np.ndarray:
    total = float(matrix.sum())
    if total <= 0.0:
        return matrix

    row_sums = matrix.sum(axis=1, keepdims=True)
    col_sums = matrix.sum(axis=0, keepdims=True)

    with np.errstate(divide="ignore", invalid="ignore"):
        pmi = np.log((matrix * total + 1e-9) / ((row_sums @ col_sums) + 1e-9))
    pmi[~np.isfinite(pmi)] = 0.0
    pmi[pmi < 0.0] = 0.0
    return pmi.astype(np.float32)


def matrix_to_embeddings(matrix: np.ndarray, embedding_dim: int) -> np.ndarray:
    if matrix.size == 0 or not np.any(matrix):
        raise ValueError("Embedding matrix is empty; cannot learn structural vectors")

    u_matrix, singular_values, _ = np.linalg.svd(matrix, full_matrices=False)
    usable_rank = int(np.sum(singular_values > 1e-8))
    if usable_rank == 0:
        raise ValueError("Embedding matrix is degenerate; no singular values above threshold")

    rank = min(embedding_dim, usable_rank)
    embeddings = u_matrix[:, :rank] * np.sqrt(singular_values[:rank])

    norms = np.linalg.norm(embeddings, axis=1, keepdims=True)
    norms[norms == 0.0] = 1.0
    embeddings = embeddings / norms
    return embeddings.astype(np.float32)


def build_structural_embeddings(
    graph: nx.Graph,
    embedding_dim: int,
    walk_length: int,
    walks_per_node: int,
    context_window: int,
    seed: int,
) -> dict[str, np.ndarray]:
    if graph.number_of_nodes() == 0:
        raise ValueError("Topology graph has no nodes")
    if graph.number_of_edges() == 0:
        raise ValueError("Topology graph has no edges")

    node_ids = sorted(graph.nodes())
    node_to_index = {node_id: index for index, node_id in enumerate(node_ids)}

    walks = generate_random_walks(
        graph,
        walk_length=walk_length,
        walks_per_node=walks_per_node,
        seed=seed,
    )
    cooccurrence = build_cooccurrence_matrix(
        walks,
        node_to_index=node_to_index,
        context_window=context_window,
    )
    ppmi = positive_pmi_matrix(cooccurrence)
    embedding_matrix = matrix_to_embeddings(ppmi, embedding_dim=embedding_dim)

    return {
        node_id: embedding_matrix[node_to_index[node_id]]
        for node_id in node_ids
    }


def evaluate_masked_edges(
    rankings_by_actor: dict[str, list[tuple[str, float]]],
    holdout_by_actor: dict[str, set[str]],
    k: int,
) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
    per_edge_rows: list[dict[str, Any]] = []
    per_actor_rows: list[dict[str, Any]] = []

    total_masked = sum(len(targets) for targets in holdout_by_actor.values())
    reciprocal_rank_sum = 0.0
    hits_at_k_count = 0

    for actor_id in sorted(holdout_by_actor):
        ranking = rankings_by_actor.get(actor_id, [])
        rank_lookup = {
            technique_id: rank
            for rank, (technique_id, _score) in enumerate(ranking, start=1)
        }

        masked_targets = sorted(holdout_by_actor[actor_id])
        actor_target_ranks: list[int] = []

        for technique_id in masked_targets:
            rank = rank_lookup.get(technique_id)
            reciprocal_rank = 1.0 / rank if rank else 0.0
            hit_at_k = bool(rank and rank <= k)
            if hit_at_k:
                hits_at_k_count += 1
            reciprocal_rank_sum += reciprocal_rank

            if rank:
                actor_target_ranks.append(rank)

            per_edge_rows.append(
                {
                    "actor_id": actor_id,
                    "masked_technique_id": technique_id,
                    "rank": rank,
                    "reciprocal_rank": round(reciprocal_rank, 8),
                    f"hit_at_{k}": hit_at_k,
                }
            )

        actor_first_rank = min(actor_target_ranks) if actor_target_ranks else None
        actor_rr = 1.0 / actor_first_rank if actor_first_rank else 0.0
        per_actor_rows.append(
            {
                "actor_id": actor_id,
                "masked_edge_count": len(masked_targets),
                "first_relevant_rank": actor_first_rank,
                "actor_reciprocal_rank": round(actor_rr, 8),
                f"actor_hit_at_{k}": bool(actor_first_rank and actor_first_rank <= k),
            }
        )

    mrr = reciprocal_rank_sum / total_masked if total_masked else 0.0
    hits_at_k = hits_at_k_count / total_masked if total_masked else 0.0

    summary = {
        "masked_edges": total_masked,
        "actors_evaluated": len(holdout_by_actor),
        "mrr": round(mrr, 6),
        f"hits_at_{k}": round(hits_at_k, 6),
    }
    return summary, per_edge_rows, per_actor_rows


def bootstrap_confidence_intervals(
    edge_rows: list[dict[str, Any]],
    k: int,
    samples: int,
    seed: int,
    confidence_level: float = 0.95,
) -> dict[str, Any]:
    if samples <= 0 or not edge_rows:
        return {}

    hit_key = f"hit_at_{k}"
    values = [
        (
            float(row.get("reciprocal_rank") or 0.0),
            1.0 if row.get(hit_key) else 0.0,
        )
        for row in edge_rows
    ]
    sample_size = len(values)
    randomizer = random.Random(seed)

    mrr_samples: list[float] = []
    hit_samples: list[float] = []
    for _ in range(samples):
        mrr_total = 0.0
        hit_total = 0.0
        for _ in range(sample_size):
            reciprocal_rank, hit = values[randomizer.randrange(sample_size)]
            mrr_total += reciprocal_rank
            hit_total += hit
        mrr_samples.append(mrr_total / sample_size)
        hit_samples.append(hit_total / sample_size)

    def percentile(sorted_values: list[float], quantile: float) -> float:
        if not sorted_values:
            return 0.0
        position = quantile * (len(sorted_values) - 1)
        lower = int(math.floor(position))
        upper = int(math.ceil(position))
        if lower == upper:
            return sorted_values[lower]
        weight = position - lower
        return sorted_values[lower] * (1.0 - weight) + sorted_values[upper] * weight

    alpha = 1.0 - confidence_level
    mrr_samples.sort()
    hit_samples.sort()
    return {
        "samples": samples,
        "seed": seed,
        "confidence_level": confidence_level,
        "resample_unit": "masked_edge",
        "mrr": {
            "lower": round(percentile(mrr_samples, alpha / 2.0), 6),
            "upper": round(percentile(mrr_samples, 1.0 - alpha / 2.0), 6),
        },
        f"hits_at_{k}": {
            "lower": round(percentile(hit_samples, alpha / 2.0), 6),
            "upper": round(percentile(hit_samples, 1.0 - alpha / 2.0), 6),
        },
    }


def attach_confidence_intervals(
    summary: dict[str, Any],
    edge_rows: list[dict[str, Any]],
    k: int,
    samples: int,
    seed: int,
) -> None:
    intervals = bootstrap_confidence_intervals(edge_rows, k=k, samples=samples, seed=seed)
    if intervals:
        summary["confidence_intervals"] = intervals


def technique_popularity_counts(train_edges: set[tuple[str, str]]) -> Counter[str]:
    return Counter(technique_id for _actor_id, technique_id in train_edges)


def rank_candidates(
    actor_id: str,
    train_by_actor: dict[str, set[str]],
    all_technique_ids: list[str],
    score_by_technique: dict[str, float],
) -> list[tuple[str, float]]:
    seen_training_targets = train_by_actor.get(actor_id, set())
    ranking = [
        (technique_id, float(score_by_technique.get(technique_id, 0.0)))
        for technique_id in all_technique_ids
        if technique_id not in seen_training_targets
    ]
    ranking.sort(key=lambda item: (-item[1], item[0]))
    return ranking


def build_popularity_rankings(
    holdout_by_actor: dict[str, set[str]],
    train_by_actor: dict[str, set[str]],
    all_technique_ids: list[str],
    train_edges: set[tuple[str, str]],
) -> dict[str, list[tuple[str, float]]]:
    popularity = technique_popularity_counts(train_edges)
    return {
        actor_id: rank_candidates(actor_id, train_by_actor, all_technique_ids, popularity)
        for actor_id in sorted(holdout_by_actor)
    }


def row_weight(row: dict[str, Any]) -> float:
    value = row.get("confidence_score")
    if value is None or value == "":
        return 1.0
    try:
        return float(value)
    except (TypeError, ValueError):
        return 1.0


def build_software_bridge_rankings(
    holdout_by_actor: dict[str, set[str]],
    train_by_actor: dict[str, set[str]],
    all_technique_ids: list[str],
    actor_malware_rows: list[dict[str, Any]],
    actor_tool_rows: list[dict[str, Any]],
    malware_technique_rows: list[dict[str, Any]],
    tool_technique_rows: list[dict[str, Any]],
) -> dict[str, list[tuple[str, float]]]:
    actor_software_weights: dict[str, dict[str, float]] = defaultdict(lambda: defaultdict(float))
    software_technique_weights: dict[str, dict[str, float]] = defaultdict(lambda: defaultdict(float))

    for row in actor_malware_rows:
        actor_id = row.get("actor_id")
        malware_id = row.get("malware_id")
        if actor_id and malware_id:
            actor_software_weights[str(actor_id)][malware_node_key(str(malware_id))] += row_weight(row)

    for row in actor_tool_rows:
        actor_id = row.get("actor_id")
        tool_id = row.get("tool_id")
        if actor_id and tool_id:
            actor_software_weights[str(actor_id)][tool_node_key(str(tool_id))] += row_weight(row)

    for row in malware_technique_rows:
        malware_id = row.get("malware_id")
        technique_id = row.get("technique_id")
        if malware_id and technique_id:
            software_technique_weights[malware_node_key(str(malware_id))][str(technique_id)] += row_weight(row)

    for row in tool_technique_rows:
        tool_id = row.get("tool_id")
        technique_id = row.get("technique_id")
        if tool_id and technique_id:
            software_technique_weights[tool_node_key(str(tool_id))][str(technique_id)] += row_weight(row)

    rankings_by_actor: dict[str, list[tuple[str, float]]] = {}
    for actor_id in sorted(holdout_by_actor):
        scores: dict[str, float] = defaultdict(float)
        for software_key, actor_weight in actor_software_weights.get(actor_id, {}).items():
            for technique_id, technique_weight in software_technique_weights.get(software_key, {}).items():
                scores[technique_id] += actor_weight * technique_weight
        rankings_by_actor[actor_id] = rank_candidates(
            actor_id,
            train_by_actor,
            all_technique_ids,
            scores,
        )
    return rankings_by_actor


def build_common_neighbor_rankings(
    graph: nx.Graph,
    holdout_by_actor: dict[str, set[str]],
    train_by_actor: dict[str, set[str]],
    all_technique_ids: list[str],
    weighted: bool = False,
) -> dict[str, list[tuple[str, float]]]:
    rankings_by_actor: dict[str, list[tuple[str, float]]] = {}
    for actor_id in sorted(holdout_by_actor):
        actor_key = actor_node_key(actor_id)
        scores: dict[str, float] = {}
        for technique_id in all_technique_ids:
            technique_key = technique_node_key(technique_id)
            if not graph.has_node(actor_key) or not graph.has_node(technique_key):
                scores[technique_id] = 0.0
                continue
            common = set(nx.common_neighbors(graph, actor_key, technique_key))
            if weighted:
                scores[technique_id] = sum(
                    1.0 / math.log(max(3, graph.degree(neighbor) + 1))
                    for neighbor in common
                )
            else:
                scores[technique_id] = float(len(common))
        rankings_by_actor[actor_id] = rank_candidates(
            actor_id,
            train_by_actor,
            all_technique_ids,
            scores,
        )
    return rankings_by_actor


def normalize_ranking_scores(ranking: list[tuple[str, float]]) -> dict[str, float]:
    if not ranking:
        return {}
    scores = {technique_id: score for technique_id, score in ranking}
    values = list(scores.values())
    minimum = min(values)
    maximum = max(values)
    if maximum <= minimum:
        return {technique_id: 0.0 for technique_id in scores}
    return {
        technique_id: (score - minimum) / (maximum - minimum)
        for technique_id, score in scores.items()
    }


def build_score_fusion_rankings(
    method_a_rankings: dict[str, list[tuple[str, float]]],
    method_b_rankings: dict[str, list[tuple[str, float]]],
    holdout_by_actor: dict[str, set[str]],
    train_by_actor: dict[str, set[str]],
    all_technique_ids: list[str],
    method_a_weight: float,
) -> dict[str, list[tuple[str, float]]]:
    rankings_by_actor: dict[str, list[tuple[str, float]]] = {}
    method_b_weight = 1.0 - method_a_weight
    for actor_id in sorted(holdout_by_actor):
        method_a_scores = normalize_ranking_scores(method_a_rankings.get(actor_id, []))
        method_b_scores = normalize_ranking_scores(method_b_rankings.get(actor_id, []))
        fused_scores = {
            technique_id: (
                method_a_weight * method_a_scores.get(technique_id, 0.0)
                + method_b_weight * method_b_scores.get(technique_id, 0.0)
            )
            for technique_id in all_technique_ids
        }
        rankings_by_actor[actor_id] = rank_candidates(
            actor_id,
            train_by_actor,
            all_technique_ids,
            fused_scores,
        )
    return rankings_by_actor


def build_embedding_rankings(
    embeddings: dict[str, np.ndarray],
    holdout_by_actor: dict[str, set[str]],
    train_by_actor: dict[str, set[str]],
    all_technique_ids: list[str],
    actor_name_by_id: dict[str, str],
    technique_name_by_id: dict[str, str],
    top_k: int,
) -> tuple[dict[str, list[tuple[str, float]]], list[dict[str, Any]]]:
    rankings_by_actor: dict[str, list[tuple[str, float]]] = {}
    top_prediction_rows: list[dict[str, Any]] = []

    for actor_id in sorted(holdout_by_actor):
        actor_key = actor_node_key(actor_id)
        actor_vector = embeddings.get(actor_key)
        if actor_vector is None:
            rankings_by_actor[actor_id] = []
            continue

        seen_training_targets = train_by_actor.get(actor_id, set())
        masked_targets = holdout_by_actor.get(actor_id, set())
        ranking: list[tuple[str, float]] = []

        for technique_id in all_technique_ids:
            if technique_id in seen_training_targets:
                continue
            technique_vector = embeddings.get(technique_node_key(technique_id))
            if technique_vector is None:
                continue
            score = float(np.dot(actor_vector, technique_vector))
            ranking.append((technique_id, score))

        ranking.sort(key=lambda item: (-item[1], item[0]))
        rankings_by_actor[actor_id] = ranking

        actor_name = actor_name_by_id.get(actor_id, "")
        for rank, (technique_id, score) in enumerate(ranking[:top_k], start=1):
            top_prediction_rows.append(
                {
                    "actor_id": actor_id,
                    "actor_name": actor_name,
                    "rank": rank,
                    "technique_id": technique_id,
                    "technique_name": technique_name_by_id.get(technique_id, ""),
                    "score": round(score, 8),
                    "is_masked_gold": technique_id in masked_targets,
                }
            )

    return rankings_by_actor, top_prediction_rows


def build_random_rankings(
    holdout_by_actor: dict[str, set[str]],
    train_by_actor: dict[str, set[str]],
    all_technique_ids: list[str],
    seed: int,
) -> dict[str, list[tuple[str, float]]]:
    rankings_by_actor: dict[str, list[tuple[str, float]]] = {}
    for actor_id in sorted(holdout_by_actor):
        seen_training_targets = train_by_actor.get(actor_id, set())
        ranking = [
            (
                technique_id,
                random.Random(f"{seed}:random:{actor_id}:{technique_id}").random(),
            )
            for technique_id in all_technique_ids
            if technique_id not in seen_training_targets
        ]
        ranking.sort(key=lambda item: (-item[1], item[0]))
        rankings_by_actor[actor_id] = ranking
    return rankings_by_actor


def summary_csv_row(
    method: str,
    summary: dict[str, Any],
    split_report: dict[str, Any],
    graph: nx.Graph,
    candidate_technique_count: int,
    context_edges_enabled: bool,
    k: int,
) -> dict[str, Any]:
    intervals = summary.get("confidence_intervals", {})
    mrr_interval = intervals.get("mrr", {}) if intervals else {}
    hits_interval = intervals.get(f"hits_at_{k}", {}) if intervals else {}
    return {
        "method": method,
        "masked_edges": summary["masked_edges"],
        "actors_evaluated": summary["actors_evaluated"],
        "mrr": summary["mrr"],
        "mrr_ci_lower": mrr_interval.get("lower", ""),
        "mrr_ci_upper": mrr_interval.get("upper", ""),
        f"hits_at_{k}": summary[f"hits_at_{k}"],
        f"hits_at_{k}_ci_lower": hits_interval.get("lower", ""),
        f"hits_at_{k}_ci_upper": hits_interval.get("upper", ""),
        "holdout_ratio_requested": split_report.get("requested_holdout_ratio"),
        "holdout_ratio_actual": split_report["actual_holdout_ratio"],
        "graph_nodes": graph.number_of_nodes(),
        "graph_edges": graph.number_of_edges(),
        "candidate_techniques": candidate_technique_count,
        "context_edges_enabled": context_edges_enabled,
        "split_source": split_report.get("split_source", "generated_in_run"),
    }


def run(args: argparse.Namespace) -> None:
    settings = Settings.from_env()
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    generated_at = datetime.now(timezone.utc).isoformat()

    print("Loading topology from Neo4j ...")
    topology = load_topology(settings)

    actor_technique_rows = topology["actor_technique"]
    if not actor_technique_rows:
        raise RuntimeError(
            "No ThreatActor-USES_TECHNIQUE edges found. "
            "Load ATT&CK adversary data before running this benchmark."
        )

    all_actor_technique_edges = [
        (str(row["actor_id"]), str(row["technique_id"]))
        for row in actor_technique_rows
        if row.get("actor_id") and row.get("technique_id")
    ]

    print(
        f"  actors: {len({edge[0] for edge in all_actor_technique_edges})} | "
        f"known USES_TECHNIQUE edges: {len(set(all_actor_technique_edges))}"
    )

    splits_file = Path(args.splits_file) if args.splits_file else None
    if splits_file and splits_file.exists():
        print(f"Loading locked holdout split from {splits_file} ...")
        train_edges, holdout_edges, split_report = load_locked_split(
            splits_file,
            all_actor_technique_edges,
        )
    else:
        if args.require_splits_file:
            raise FileNotFoundError(f"Required split file not found: {splits_file}")
        print(f"Applying strict holdout split ({args.holdout_ratio:.0%}) ...")
        train_edges, holdout_edges, split_report = split_uses_edges(
            all_actor_technique_edges,
            holdout_ratio=args.holdout_ratio,
            seed=args.seed,
        )
        split_report["split_source"] = "generated_in_run"
    if not holdout_edges:
        raise RuntimeError(
            "Holdout split produced zero masked edges. "
            "Increase data volume or adjust holdout constraints."
        )

    print(
        f"  masked edges: {split_report['actual_holdout_edges']} "
        f"({split_report['actual_holdout_ratio']:.2%} actual)"
    )

    graph, actor_name_by_id, technique_name_by_id, context_edge_counts = build_topology_graph(
        technique_rows=topology["techniques"],
        actor_rows=actor_technique_rows,
        actor_tech_train_edges=train_edges,
        actor_malware_rows=topology["actor_malware"],
        actor_tool_rows=topology["actor_tool"],
        malware_technique_rows=topology["malware_technique"],
        tool_technique_rows=topology["tool_technique"],
        include_context_edges=not args.disable_context_edges,
    )

    print(
        f"Building structural embeddings on graph with "
        f"{graph.number_of_nodes()} nodes / {graph.number_of_edges()} edges ..."
    )
    embeddings = build_structural_embeddings(
        graph,
        embedding_dim=args.embedding_dim,
        walk_length=args.walk_length,
        walks_per_node=args.walks_per_node,
        context_window=args.context_window,
        seed=args.seed,
    )

    train_by_actor = group_edges_by_actor(train_edges)
    holdout_by_actor = group_edges_by_actor(holdout_edges)

    all_technique_ids = sorted(
        {
            str(row["technique_id"])
            for row in topology["techniques"]
            if row.get("technique_id")
        }
    )

    rankings_by_actor, top_prediction_rows = build_embedding_rankings(
        embeddings=embeddings,
        holdout_by_actor=holdout_by_actor,
        train_by_actor=train_by_actor,
        all_technique_ids=all_technique_ids,
        actor_name_by_id=actor_name_by_id,
        technique_name_by_id=technique_name_by_id,
        top_k=args.top_k,
    )

    summary, masked_edge_rows, actor_metric_rows = evaluate_masked_edges(
        rankings_by_actor=rankings_by_actor,
        holdout_by_actor=holdout_by_actor,
        k=args.k,
    )
    summary["method"] = "random_walk_ppmi_svd"
    attach_confidence_intervals(
        summary,
        masked_edge_rows,
        k=args.k,
        samples=args.bootstrap_samples,
        seed=args.bootstrap_seed,
    )

    random_rankings = build_random_rankings(
        holdout_by_actor=holdout_by_actor,
        train_by_actor=train_by_actor,
        all_technique_ids=all_technique_ids,
        seed=args.seed,
    )
    popularity_rankings = build_popularity_rankings(
        holdout_by_actor=holdout_by_actor,
        train_by_actor=train_by_actor,
        all_technique_ids=all_technique_ids,
        train_edges=train_edges,
    )
    software_bridge_rankings = build_software_bridge_rankings(
        holdout_by_actor=holdout_by_actor,
        train_by_actor=train_by_actor,
        all_technique_ids=all_technique_ids,
        actor_malware_rows=topology["actor_malware"] if not args.disable_context_edges else [],
        actor_tool_rows=topology["actor_tool"] if not args.disable_context_edges else [],
        malware_technique_rows=topology["malware_technique"] if not args.disable_context_edges else [],
        tool_technique_rows=topology["tool_technique"] if not args.disable_context_edges else [],
    )
    baseline_rankings = {
        "random_candidate_order": random_rankings,
        "technique_popularity": popularity_rankings,
        "software_bridge_voting": software_bridge_rankings,
        "popularity_bridge_fusion_50": build_score_fusion_rankings(
            method_a_rankings=popularity_rankings,
            method_b_rankings=software_bridge_rankings,
            holdout_by_actor=holdout_by_actor,
            train_by_actor=train_by_actor,
            all_technique_ids=all_technique_ids,
            method_a_weight=0.50,
        ),
        "common_neighbor_count": build_common_neighbor_rankings(
            graph=graph,
            holdout_by_actor=holdout_by_actor,
            train_by_actor=train_by_actor,
            all_technique_ids=all_technique_ids,
            weighted=False,
        ),
        "resource_allocation": build_common_neighbor_rankings(
            graph=graph,
            holdout_by_actor=holdout_by_actor,
            train_by_actor=train_by_actor,
            all_technique_ids=all_technique_ids,
            weighted=True,
        ),
    }

    baseline_summaries: dict[str, dict[str, Any]] = {}
    baseline_actor_metrics: dict[str, list[dict[str, Any]]] = {}
    baseline_masked_edge_ranks: dict[str, list[dict[str, Any]]] = {}
    for baseline_method, baseline_ranking in baseline_rankings.items():
        baseline_summary, baseline_edge_rows, baseline_actor_rows = evaluate_masked_edges(
            rankings_by_actor=baseline_ranking,
            holdout_by_actor=holdout_by_actor,
            k=args.k,
        )
        baseline_summary["method"] = baseline_method
        attach_confidence_intervals(
            baseline_summary,
            baseline_edge_rows,
            k=args.k,
            samples=args.bootstrap_samples,
            seed=args.bootstrap_seed,
        )
        baseline_summaries[baseline_method] = baseline_summary
        baseline_actor_metrics[baseline_method] = baseline_actor_rows
        baseline_masked_edge_ranks[baseline_method] = baseline_edge_rows

    random_summary = baseline_summaries["random_candidate_order"]
    random_actor_metric_rows = baseline_actor_metrics["random_candidate_order"]
    random_masked_edge_rows = baseline_masked_edge_ranks["random_candidate_order"]

    report = {
        "generated_at": generated_at,
        "task": "threat_actor_uses_technique_structural_link_prediction",
        "method": "random_walk_ppmi_svd",
        "constraints": {
            "neo4j_community_only": True,
            "uses_gds": False,
            "extract_and_train_pattern": True,
        },
        "scope": {
            "holdout_ratio": args.holdout_ratio,
            "seed": args.seed,
            "embedding_dim": args.embedding_dim,
            "walk_length": args.walk_length,
            "walks_per_node": args.walks_per_node,
            "context_window": args.context_window,
            "evaluation_k": args.k,
            "bootstrap_samples": args.bootstrap_samples,
            "bootstrap_seed": args.bootstrap_seed,
            "context_edges_enabled": not args.disable_context_edges,
            "splits_file": str(splits_file) if splits_file else "",
        },
        "graph_counts": {
            "nodes": graph.number_of_nodes(),
            "edges": graph.number_of_edges(),
            **context_edge_counts,
            "raw_actor_technique_edges": len(set(all_actor_technique_edges)),
            "raw_actor_malware_edges": len(topology["actor_malware"]),
            "raw_actor_tool_edges": len(topology["actor_tool"]),
            "raw_malware_technique_edges": len(topology["malware_technique"]),
            "raw_tool_technique_edges": len(topology["tool_technique"]),
            "candidate_techniques": len(all_technique_ids),
        },
        "split": split_report,
        "random_summary": random_summary,
        "random_actor_metrics": random_actor_metric_rows,
        "random_masked_edge_ranks": random_masked_edge_rows,
        "baseline_summaries": baseline_summaries,
        "baseline_actor_metrics": baseline_actor_metrics,
        "baseline_masked_edge_ranks": baseline_masked_edge_ranks,
        "summary": summary,
        "actor_metrics": actor_metric_rows,
        "masked_edge_ranks": masked_edge_rows,
        "top_predictions": top_prediction_rows,
    }

    summary_rows = [
        summary_csv_row(
            baseline_method,
            baseline_summary,
            split_report,
            graph,
            len(all_technique_ids),
            not args.disable_context_edges,
            args.k,
        )
        for baseline_method, baseline_summary in baseline_summaries.items()
    ]
    summary_rows.append(
        summary_csv_row(
            "random_walk_ppmi_svd",
            summary,
            split_report,
            graph,
            len(all_technique_ids),
            not args.disable_context_edges,
            args.k,
        )
    )

    prefix = args.prefix or DEFAULT_PREFIX
    report_json = output_dir / f"{prefix}.json"
    summary_csv = output_dir / f"{prefix}_summary.csv"
    masked_csv = output_dir / f"{prefix}_masked_edges.csv"
    top_predictions_csv = output_dir / f"{prefix}_top_predictions.csv"

    write_json(report_json, report)
    write_csv(summary_csv, summary_rows)
    write_csv(masked_csv, masked_edge_rows)
    write_csv(top_predictions_csv, top_prediction_rows)

    print("\nThreat-actor structural benchmark complete")
    for row in summary_rows:
        print(
            f"  {row['method']:<26} "
            f"MRR={float(row['mrr']):.6f}  "
            f"Hits@{args.k}={float(row[f'hits_at_{args.k}']):.6f}"
        )
    print(f"  Outputs  : {report_json}, {summary_csv}, {masked_csv}, {top_predictions_csv}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Topology-dominant threat-actor attribution benchmark (no Neo4j GDS)."
    )
    parser.add_argument(
        "--output-dir",
        default=str(PROJECT_ROOT / "outputs"),
        help="Directory to write outputs (default: PROJECT_ROOT/outputs).",
    )
    parser.add_argument(
        "--prefix",
        default=DEFAULT_PREFIX,
        help=f"Output filename prefix (default: {DEFAULT_PREFIX}).",
    )
    parser.add_argument(
        "--holdout-ratio",
        type=float,
        default=0.20,
        help="Fraction of ThreatActor-USES_TECHNIQUE edges to mask (default: 0.20).",
    )
    parser.add_argument(
        "--splits-file",
        default=str(DEFAULT_SPLITS_FILE),
        help=(
            "Locked split file to use when it exists "
            f"(default: {DEFAULT_SPLITS_FILE})."
        ),
    )
    parser.add_argument(
        "--require-splits-file",
        action="store_true",
        help="Fail instead of generating a dynamic split when --splits-file is missing.",
    )
    parser.add_argument(
        "--embedding-dim",
        type=int,
        default=64,
        help="Structural embedding dimension (default: 64).",
    )
    parser.add_argument(
        "--walk-length",
        type=int,
        default=20,
        help="Random walk length per start node (default: 20).",
    )
    parser.add_argument(
        "--walks-per-node",
        type=int,
        default=20,
        help="Number of random walks per node (default: 20).",
    )
    parser.add_argument(
        "--context-window",
        type=int,
        default=5,
        help="Random-walk context window size (default: 5).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Random seed for split and walks (default: 42).",
    )
    parser.add_argument(
        "--k",
        type=int,
        default=DEFAULT_K,
        help=f"Hits@K cutoff (default: {DEFAULT_K}).",
    )
    parser.add_argument(
        "--top-k",
        type=int,
        default=20,
        help="Write top-K predictions per actor to CSV (default: 20).",
    )
    parser.add_argument(
        "--bootstrap-samples",
        type=int,
        default=1000,
        help="Bootstrap resamples for masked-edge confidence intervals (default: 1000; 0 disables).",
    )
    parser.add_argument(
        "--bootstrap-seed",
        type=int,
        default=20260524,
        help="Bootstrap random seed (default: 20260524).",
    )
    parser.add_argument(
        "--disable-context-edges",
        action="store_true",
        help="Disable optional actor-malware/tool-technique context edges.",
    )
    return parser.parse_args()


if __name__ == "__main__":
    run(parse_args())