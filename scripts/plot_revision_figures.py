#!/usr/bin/env python3
"""Figures introduced in the December 2026 editorial revision.

Reads locked JSON and the post hoc label-frequency report. Writes new files only.
"""
from __future__ import annotations

import json
from pathlib import Path

import matplotlib as mpl
import numpy as np

import paper_figure_style as sty

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "research" / "papers" / "generated"


def load(rel: str):
    return json.loads((ROOT / rel).read_text(encoding="utf-8"))


def rate(block):
    return block["k"] / block["n"], block["low"], block["high"]


def whisker(ax, x, low, high, color=sty.INK, *, horizontal=False):
    """Interval with end caps, so that short intervals stay visible beside a marker."""
    mid, err = (low + high) / 2, (high - low) / 2
    kw = dict(fmt="none", ecolor=color, elinewidth=1.3, capsize=3.2, capthick=1.3, zorder=4)
    if horizontal:
        ax.errorbar([mid], [x], xerr=[err], **kw)
    else:
        ax.errorbar([x], [mid], yerr=[err], **kw)


def frequency_reference():
    ref = load("diagnostics/label_frequency/artifacts/label_frequency_report.json")["label_frequency_reference"]
    saved = {m["method"]: m["confidence_intervals"]["hits_at_10"]
             for m in load("outputs/threat_actor_fusion_validation.json")["test_summary"]}
    task4 = {k: (saved[k]["lower"], saved[k]["upper"]) for k in ("popularity_bridge_fusion_50", "technique_popularity")}
    rows = [
        ("Task 1\nCAPEC to ATT&CK", "35 patterns\n918 candidates", 0.857, (0.743, 0.971), ref["task1_training_capecs"]["hits_at_10"]),
        ("Task 2\nCVE to CWE", "2,000 CVEs\n969 candidates", 0.717, (0.697, 0.736), ref["task2_training_cves"]["hits_at_10"]),
        ("Task 3\nCVE to ATT&CK path", "623 CVEs\nmean 99 candidates", 0.303, (0.268, 0.337), ref["task3_training_path_labels"]["hits_at_10"]),
        ("Task 4\nactor to technique", "920 edges\n918 candidates, filtered", 0.236, task4["popularity_bridge_fusion_50"], ref["task4_locked_popularity_baseline"]["hits_at_10"]),
    ]
    fig = sty.make_figure(3.0)
    ax = sty.add_axes_in(fig, 0.62, 0.76, 0.08, 0.36)
    width = 0.34
    for i, (_, size, value, ci, freq) in enumerate(rows):
        ax.annotate(size, (i, 0), xytext=(0, -29), textcoords="offset points", ha="center", va="top",
                    color=sty.MUTED, annotation_clip=False)
        ax.bar(i - width / 2 - 0.02, value, width, color=sty.BLUE_BAR, edgecolor=sty.BLUE, linewidth=sty.LW_EDGE, zorder=2,
               label="Locked headline" if i == 0 else None)
        if i < 3:  # post hoc fixed list
            ax.bar(i + width / 2 + 0.02, freq, width, color="white", edgecolor=sty.INK, hatch="////", linewidth=sty.LW_EDGE,
                   zorder=2, label="Post hoc frequency list" if i == 0 else None)
        else:  # Task 4: locked baseline, filtered for each actor
            ax.bar(i + width / 2 + 0.02, freq, width, color=sty.NEUTRAL, edgecolor=sty.INK, linewidth=sty.LW_EDGE,
                   zorder=2, label="Locked popularity baseline")
        top = value
        if ci:
            whisker(ax, i - width / 2 - 0.02, *ci)
            top = ci[1]
        sty.bar_label(ax, i - width / 2 - 0.02, top, f"{value:.3f}")
        top = freq
        if i == 3:  # archived interval; none was computed for the post hoc lists
            whisker(ax, i + width / 2 + 0.02, *task4["technique_popularity"])
            top = task4["technique_popularity"][1]
        sty.bar_label(ax, i + width / 2 + 0.02, top, f"{freq:.3f}")
    ax.set_xticks(range(len(rows)))
    ax.set_xticklabels([r[0] for r in rows])
    ax.tick_params(axis="x", length=0)
    ax.set_ylim(0, 1.05)
    ax.set_ylabel("Hits@10")
    ax.legend(loc="lower right", bbox_to_anchor=(1.0, 1.0), ncol=3, borderaxespad=0.1)
    return sty.save_figure(fig, OUT, "task_frequency_reference")


def composition():
    fig = sty.make_figure(2.95)
    half = sty.TEXT_WIDTH_IN / 2
    ax1 = sty.add_axes_in(fig, 0.62, 0.52, half + 0.22, 0.34)
    models = ["Bi-encoder\nfusion", "Zero-shot\ncross-encoder", "Fine-tuned\ncross-encoder"]
    up = [(0.555, 0.532, 0.578), (0.582, 0.560, 0.602), (0.717, 0.697, 0.736)]
    down = [(0.273, 0.242, 0.307), (0.294, 0.258, 0.327), (0.266, 0.233, 0.302)]
    pool = [171, 172, 326]
    x = np.arange(3)
    for data, color, marker in ((up, sty.BLUE_BAR, "o"), (down, sty.PURPLE, "s")):
        ax1.plot(x, [d[0] for d in data], color=color, marker=marker, ms=3.6, lw=1.0, zorder=3)
        for xi, d in zip(x, data):
            whisker(ax1, xi, *d[1:], color)
            sty.bar_label(ax1, xi, d[2], f"{d[0]:.3f}", color=color)
    for xi, n in zip(x, pool):
        ax1.text(xi, 0.185, f"{n} cand.", ha="center", va="top", color=sty.MUTED)
    ax1.text(-0.25, 0.855, "Task 2, CWE ranking (2,000 CVEs)", color=sty.BLUE_BAR, ha="left", va="bottom")
    ax1.text(-0.25, 0.445, "Task 3, path recovery (623 CVEs)", color=sty.PURPLE, ha="left", va="bottom")
    ax1.set_xlim(-0.35, 2.35)
    ax1.set_ylim(0, 0.94)
    ax1.set_yticks([0, 0.2, 0.4, 0.6, 0.8])
    ax1.set_xticks(x)
    ax1.set_xticklabels(models)
    ax1.set_ylabel("Hits@10")
    ax1.set_title("(a) Three Stage A models, $K$ = 20", loc="left", pad=7)

    grid = load("outputs/phase27_bridge_width_grid.json")
    rows = sorted(grid["grid"], key=lambda r: r["cwe_top_k"])
    ks = [r["cwe_top_k"] for r in rows]
    hits = [r["hits_at_10"] for r in rows]
    cands = [r["avg_candidate_count"] for r in rows]
    ax2 = sty.add_axes_in(fig, half + 0.58, 0.52, 0.62, 0.34)
    xi = np.arange(len(ks))
    twin = ax2.twinx()
    twin.spines["right"].set_visible(True)
    twin.bar(xi, cands, 0.62, color=sty.BLUE_PALE, edgecolor=sty.BLUE_TINT, linewidth=sty.LW_EDGE)
    twin.set_ylim(0, 640)
    twin.set_yticks([0, 100, 200, 300])
    twin.set_ylabel("Mean candidates (bars)")
    ax2.set_zorder(twin.get_zorder() + 1)
    ax2.patch.set_visible(False)
    ax2.plot(xi, hits, color=sty.PURPLE, marker="s", ms=3.6, lw=1.0, zorder=3)
    archived = {3: (0.268, 0.337), 20: (0.233, 0.302)}  # only these widths have an archived interval
    for a, h, k in zip(xi, hits, ks):
        top = h
        if k in archived:
            whisker(ax2, a, *archived[k], sty.PURPLE)
            top = archived[k][1]
        if k in (1, 10):  # the line runs above these points, so their labels go below
            ax2.annotate(f"{h:.3f}", (a, h), xytext=(0, -5), textcoords="offset points", ha="center", va="top", color=sty.PURPLE)
        else:
            sty.bar_label(ax2, a, top, f"{h:.3f}", dy_pt=3 if k in archived else 5, color=sty.PURPLE)
    sel = ks.index(3)
    ax2.plot([sel], [hits[sel]], marker="s", ms=9, mfc="none", mec=sty.GREEN, mew=1.4, zorder=4)
    ax2.annotate("selected on\nvalidation", (sel, archived[3][0]), xytext=(0, -3), textcoords="offset points",
                 ha="center", va="top", color=sty.GREEN)
    ax2.set_ylim(0, 0.4)
    ax2.set_yticks([0, 0.1, 0.2, 0.3, 0.4])
    ax2.set_xticks(xi)
    ax2.set_xticklabels(ks)
    ax2.set_xlabel("CWE shortlist width $K$")
    ax2.set_ylabel("Task 3 Hits@10")
    ax2.set_title("(b) Shortlist width, fine-tuned model", loc="left", pad=7)
    return sty.save_figure(fig, OUT, "composition_diagnostics")


def two_populations():
    rep = load("diagnostics/construct_validity/artifacts/diagnostic_report.json")
    pick = {
        role: rep["agreement"][key]["version_aligned_exact"]["conditional_complete_path"]["any_overlap"]
        for role, key in (("exploitation", "exploitation_technique"), ("primary_impact", "primary_impact"),
                          ("secondary_impact", "secondary_impact"), ("union", "union"))
    }
    print({r: (b["k"], b["n"]) for r, b in pick.items()})

    fig = sty.make_figure(2.7)
    half = sty.TEXT_WIDTH_IN / 2
    ax1 = sty.add_axes_in(fig, 0.62, 0.48, half + 0.12, 0.62)
    stages = ["With a CWE", "Reach\nCAPEC", "Complete\npath"]
    locked, ctid = [2000, 1565, 623], [201, 159, 66]
    w = 0.36
    for i in range(3):
        for off, counts, fill, edge, label in (
            (-w / 2 - 0.01, locked, sty.BLUE_BAR, sty.BLUE, "Locked test split (2,000 CVEs)"),
            (w / 2 + 0.01, ctid, sty.SERIES_ORANGE, "#C47A1A", "CTID KEV, 2023 onward (201 CVEs)"),
        ):
            share = 100 * counts[i] / counts[0]
            ax1.bar(i + off, share, w, color=fill, edgecolor=edge, linewidth=sty.LW_EDGE, zorder=2, label=label if i == 0 else None)
            sty.bar_label(ax1, i + off, share, f"{counts[i]:,}")
    ax1.set_xticks(range(3))
    ax1.set_xticklabels(stages)
    ax1.tick_params(axis="x", length=0)
    ax1.set_ylim(0, 112)
    ax1.set_ylabel("Share of CVEs (%)")
    ax1.legend(loc="lower left", bbox_to_anchor=(-0.02, 1.0), borderaxespad=0.0, handlelength=1.2, labelspacing=0.2)
    fig.text(0.02, 1 - 0.09 / 2.7, "(a)  Coverage of the published chain", va="top")

    ax2 = sty.add_axes_in(fig, half + 1.32, 0.48, 0.5, 0.62)
    labels = [("exploitation", "Exploitation"), ("primary_impact", "Primary impact"), ("secondary_impact", "Secondary impact"), ("union", "Any role")]
    for y, (role, label) in enumerate(reversed(labels)):
        b = pick[role]
        p = b["k"] / b["n"]
        whisker(ax2, y, 100 * b["low"], 100 * b["high"], horizontal=True)
        ax2.plot([100 * p], [y], "o", color="#C47A1A", ms=6, zorder=5)
        ax2.annotate(f"{b['k']}/{b['n']}", (100 * b["high"], y), xytext=(4, 0), textcoords="offset points", va="center")
    ax2.set_yticks(range(4))
    ax2.set_yticklabels([lab for _, lab in reversed(labels)])
    ax2.set_ylim(-0.5, 3.5)
    ax2.set_xlim(0, 20)
    ax2.set_xlabel("CVEs with a shared technique (%)")
    fig.text(half / sty.TEXT_WIDTH_IN + 0.06, 1 - 0.09 / 2.7, "(b)  Agreement with curated labels", va="top")
    return sty.save_figure(fig, OUT, "coverage_and_agreement")


if __name__ == "__main__":
    sty.apply_style()
    mpl.rcParams["hatch.linewidth"] = 0.5
    problems = frequency_reference() + composition() + two_populations()
    if problems:
        raise SystemExit("figure checks failed")
