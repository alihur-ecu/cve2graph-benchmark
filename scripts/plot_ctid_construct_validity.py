#!/usr/bin/env python3
"""Plot the CTID construct-validity diagnostic from frozen artifacts.

This figure reports coverage and curated-label agreement. It is not a
Task 3 Hits@10 chart, and CTID agreement is not operational correctness.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import paper_figure_style as sty  # noqa: E402

sty.apply_style()

ART = ROOT / "diagnostics" / "construct_validity" / "artifacts"
OUT = ROOT / "research" / "papers" / "generated"


def load(name: str) -> dict:
    with (ART / name).open() as f:
        return json.load(f)


def main() -> None:
    report = load("diagnostic_report.json")
    coverage = report["coverage"]["primary_evaluable_201"]
    union = report["agreement"]["union"]["version_aligned_exact"]
    exploitation = report["agreement"]["exploitation_technique"]["version_aligned_exact"]
    primary = report["agreement"]["primary_impact"]["version_aligned_exact"]
    secondary = report["agreement"]["secondary_impact"]["version_aligned_exact"]

    fig = sty.make_figure(3.15)
    ax1 = sty.add_axes_in(fig, left=0.72, bottom=0.62, right=3.55, top=0.28)
    ax2 = sty.add_axes_in(fig, left=4.05, bottom=0.62, right=0.18, top=0.28)

    cov_labels = [
        "Numeric\nCWE",
        "Reach\nCAPEC",
        "Complete\npath",
    ]
    cov_vals = [
        coverage["with_snapshot_cwe"],
        coverage["reach_capec"],
        coverage["complete_enterprise_path"],
    ]
    x = np.arange(len(cov_labels))
    sty_bars = ax1.bar(
        x,
        cov_vals,
        width=0.62,
        color=sty.BLUE_BAR,
        edgecolor=sty.BLUE,
        linewidth=sty.LW_EDGE,
        zorder=2,
    )
    for rect, val in zip(sty_bars, cov_vals):
        sty.bar_label(ax1, rect.get_x() + rect.get_width() / 2, val, f"{val}")
    ax1.set_xticks(x)
    ax1.set_xticklabels(cov_labels)
    ax1.set_ylim(0, 240)
    ax1.set_ylabel("CTID KEV CVEs, 2023+")
    ax1.set_title("Path coverage on 201 evaluable CVEs", loc="left", pad=6)
    ax1.axhline(201, color=sty.HAIR, lw=0.8, zorder=1)

    agr_labels = [
        "Exploitation",
        "Primary\nimpact",
        "Secondary\nimpact",
        "Union",
    ]
    agr_k = [
        exploitation["conditional_complete_path"]["any_overlap"]["k"],
        primary["conditional_complete_path"]["any_overlap"]["k"],
        secondary["conditional_complete_path"]["any_overlap"]["k"],
        union["conditional_complete_path"]["any_overlap"]["k"],
    ]
    agr_n = [
        exploitation["conditional_complete_path"]["any_overlap"]["n"],
        primary["conditional_complete_path"]["any_overlap"]["n"],
        secondary["conditional_complete_path"]["any_overlap"]["n"],
        union["conditional_complete_path"]["any_overlap"]["n"],
    ]
    agr_rates = [k / n for k, n in zip(agr_k, agr_n)]
    x2 = np.arange(len(agr_labels))
    bars2 = ax2.bar(
        x2,
        agr_rates,
        width=0.62,
        color=sty.SERIES_ORANGE,
        edgecolor="#C47A1A",
        linewidth=sty.LW_EDGE,
        zorder=2,
    )
    for rect, k, n in zip(bars2, agr_k, agr_n):
        sty.bar_label(
            ax2,
            rect.get_x() + rect.get_width() / 2,
            rect.get_height(),
            f"{k}/{n}",
        )
    ax2.set_xticks(x2)
    ax2.set_xticklabels(agr_labels)
    ax2.set_ylim(0, 0.22)
    ax2.set_ylabel("Any exact overlap")
    ax2.set_title("Agreement given a complete path", loc="left", pad=6)

    problems = sty.save_figure(fig, OUT, "ctid_construct_validity")
    if problems:
        raise SystemExit("figure checks failed")
    print(OUT / "ctid_construct_validity.pdf")


if __name__ == "__main__":
    main()
