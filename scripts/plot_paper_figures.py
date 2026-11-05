#!/usr/bin/env python3
"""Generate paper figures from existing outputs/ JSON artifacts.

The eight charts that ship in the paper (``research/papers/main.tex`` includes
each at ``\\textwidth``) are drawn at that exact width with the shared look in
``scripts/paper_figure_style.py``: palette, one type scale (all text >= 8 pt),
line weights and layout helpers.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import matplotlib.patheffects as pe
import matplotlib.pyplot as plt
import numpy as np

try:  # run as a script
    import paper_figure_style as sty
except ImportError:  # imported as scripts.plot_paper_figures
    from scripts import paper_figure_style as sty

sty.apply_style()

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "research" / "papers" / "generated"

# Hits@10 point, then bootstrap 95% CI. None means the table prints no interval.
# Table tab:task2 (live main.tex): Base [0.532, 0.578]; hierarchy cell empty;
# CySecBERT [0.476, 0.520]; zero-shot [0.560, 0.602]; fine-tuned [0.697, 0.736].
PHASES = [
    ("Base", 0.555, 0.532, 0.578),
    ("+ Hierarchy", 0.555, None, None),
    ("CySecBERT", 0.497, 0.476, 0.520),
    ("+ Zero-shot CE", 0.582, 0.560, 0.602),
    ("+ Fine-tuned CE", 0.717, 0.697, 0.736),
]


def load_json(path: Path) -> dict | list:
    with path.open() as f:
        return json.load(f)


def _bars(ax, x, values, *, width=0.62, color=None, horizontal=False, **kw):
    """Bars in the shared style: blue fill, strong-blue 0.6 pt outline."""
    fn = ax.barh if horizontal else ax.bar
    size = {"height" if horizontal else "width": width}
    return fn(
        x,
        values,
        color=sty.BLUE_BAR if color is None else color,
        edgecolor=sty.BLUE,
        linewidth=sty.LW_EDGE,
        zorder=2,
        **size,
        **kw,
    )


# ---------------------------------------------------------------------------
# Task 2 phase ladder
# ---------------------------------------------------------------------------
def plot_phase_ladder(out: Path):
    names, hits, lo, hi = zip(*PHASES)
    y = np.arange(len(names))
    fig = sty.make_figure(2.70)
    ax = sty.add_axes_in(fig, left=1.07, bottom=0.50, right=0.15, top=0.10)
    _bars(ax, y, hits, width=0.60, horizontal=True)
    for i, (h, l, u) in enumerate(zip(hits, lo, hi)):
        if l is None or u is None:
            # Table cell is empty: point estimate only, no whisker.
            label = f"{h:.3f}"
            anchor = h
        else:
            # Black whiskers: 1,000-bootstrap 95% confidence interval.
            ax.plot([l, u], [i, i], color="black", lw=1.25, solid_capstyle="butt", zorder=4)
            for e in (l, u):
                ax.plot([e, e], [i - 0.13, i + 0.13], color="black", lw=1.25, solid_capstyle="butt", zorder=4)
            label = f"{h:.3f} [{l:.3f}, {u:.3f}]"
            anchor = u
        ax.annotate(
            label,
            xy=(anchor, i),
            xytext=(5, 0),
            textcoords="offset points",
            ha="left",
            va="center",
            fontsize=sty.FS_TEXT,
        )
    ax.set_yticks(y)
    ax.set_yticklabels(names)
    ax.tick_params(axis="y", length=0, pad=5)
    ax.set_xlabel("Hits@10")
    ax.set_xlim(0, 1.0)
    ax.set_xticks(np.arange(0, 1.01, 0.2))
    ax.set_xticklabels([f"{v:.1f}" for v in np.arange(0, 1.01, 0.2)])
    ax.set_ylim(-0.6, len(names) - 0.4)
    sty.save_figure(fig, out, "task2_phase_ladder")


# ---------------------------------------------------------------------------
# Task 3 oracle decomposition
# ---------------------------------------------------------------------------
def plot_waterfall(out: Path):
    stages = [
        "Gold-path\nATT&CK\ncandidate\noracle",
        "Source-CWE\noracle",
        "Phase 24",
        "Phase 26",
        "Phase 27\nK=3",
    ]
    hits = [0.729, 0.679, 0.273, 0.266, 0.303]
    # Rounded average candidate counts, one per bar:
    # Gold ATT&CK 40.815 -> 41, Gold CWE 66.798 -> 67,
    # Phase 24 predicted chain 171.414 -> 171,
    # Phase 26 325.979 -> 326, Phase 27 K=3 98.799 -> 99.
    cands = [41, 67, 171, 326, 99]
    # The four-line label needs 0.25 in more room under the axis.
    # The axes box is unchanged, so the bracket and the dots stay put.
    fig = sty.make_figure(3.60)
    ax1 = sty.add_axes_in(fig, left=0.72, bottom=0.67, right=0.86, top=0.08)
    x = np.arange(len(stages))
    _bars(ax1, x, hits, width=0.62)
    # Values sit at the base of each bar, clear of the bracket and the candidate line.
    for i, h in enumerate(hits):
        ax1.annotate(
            f"{h:.3f}",
            xy=(i, 0),
            xytext=(0, 4),
            textcoords="offset points",
            ha="center",
            va="bottom",
            fontsize=sty.FS_TEXT,
            color="white",
            zorder=5,
        )
    ax1.set_ylabel("Hits@10")
    ax1.set_ylim(0, 1.05)
    ax1.set_yticks(np.arange(0, 1.01, 0.2))
    ax1.set_yticklabels([f"{v:.1f}" for v in np.arange(0, 1.01, 0.2)])
    ax1.set_xticks(x)
    ax1.set_xticklabels(stages)
    ax1.tick_params(axis="x", length=0, pad=5)
    ax1.set_xlim(-0.55, 4.78)

    # Bracket from the gold ATT&CK bar (0.729) to the Phase 26 bar (0.266).
    # The right leg stays just right of the 326 dot and stops above that dot,
    # so the dashed candidate line falling toward Phase 27 does not cross it.
    yb = 0.925
    gap = 0.014
    x_right = 3.12
    y_right = 0.851
    b = dict(color=sty.BLUE, lw=1.0, solid_capstyle="butt", zorder=4)
    ax1.plot([0, 0], [0.729 + gap, yb], **b)
    ax1.plot([0, x_right], [yb, yb], **b)
    ax1.plot([x_right, x_right], [y_right, yb], **b)
    ax1.annotate(
        "46.2 percentage points",
        xy=(1.5, yb),
        xytext=(0, 3),
        textcoords="offset points",
        ha="center",
        va="bottom",
        fontsize=sty.FS_TEXT,
        color=sty.BLUE,
    )

    ax2 = ax1.twinx()
    ax2.spines["right"].set_visible(True)
    ax2.spines["right"].set_color(sty.PURPLE)
    # Same category coordinates as the bars, so each dot is centered on its bar.
    (cand_line,) = ax2.plot(
        x,
        cands,
        "o--",
        color=sty.PURPLE,
        lw=sty.LW_LINE,
        markersize=5,
        zorder=3,
    )
    # A hairline white halo keeps the dashed line readable where it crosses a bar.
    cand_line.set_path_effects([pe.Stroke(linewidth=sty.LW_LINE + 1.6, foreground="white"), pe.Normal()])
    ax2.set_ylabel("Avg ATT&CK candidates", color=sty.PURPLE)
    ax2.set_ylim(0, 420)
    ax2.set_yticks([0, 41, 67, 99, 171, 326])
    ax2.tick_params(axis="y", colors=sty.PURPLE)
    sty.save_figure(fig, out, "oracle_waterfall")


# ---------------------------------------------------------------------------
# Task 2 label-noise audit
# ---------------------------------------------------------------------------
def plot_label_noise(out: Path, noise_json: Path | None):
    counts: dict[str, int] = {}
    if noise_json is not None and noise_json.exists():
        data = load_json(noise_json)
        counts = data.get("miss_gold_cwe_counts") or data.get("top_miss_labels", {})

    if not counts:
        p26_path = ROOT / "outputs" / "cve_cwe_phase26_test_results.json"
        if p26_path.exists():
            from collections import Counter

            c: Counter[str] = Counter()
            for item in load_json(p26_path).get("per_cve", []):
                if (item.get("first_gold_rank") or 99) > 10:
                    for g in item.get("gold_cwes", []):
                        c[g] += 1
            counts = dict(c)

    if not counts:
        return

    items = sorted(counts.items(), key=lambda x: -x[1])[:8]
    labels = [k for k, _ in items][::-1]
    values = [v for _, v in items][::-1]
    y = np.arange(len(labels))
    fig = sty.make_figure(2.90)
    ax = sty.add_axes_in(fig, left=0.80, bottom=0.50, right=0.15, top=0.10)
    _bars(ax, y, values, width=0.62, horizontal=True)
    for yi, val in zip(y, values):
        ax.annotate(
            str(val),
            xy=(val, yi),
            xytext=(4, 0),
            textcoords="offset points",
            ha="left",
            va="center",
            fontsize=sty.FS_TEXT,
        )
    ax.set_yticks(y)
    ax.set_yticklabels(labels)
    ax.tick_params(axis="y", length=0, pad=5)
    ax.set_xlabel("Count among Phase 26 misses (rank above 10)")
    ax.set_xlim(0, 85)
    ax.set_xticks(np.arange(0, 81, 10))
    ax.set_ylim(-0.6, len(labels) - 0.4)
    sty.save_figure(fig, out, "label_noise_misses")


# ---------------------------------------------------------------------------
# Task 3 bridge-width sensitivity
# ---------------------------------------------------------------------------
def plot_bridge_width(out: Path, grid_json: Path | None = None):
    path = grid_json or ROOT / "outputs" / "phase27_bridge_width_grid.json"
    if not path.exists():
        return
    data = load_json(path)
    grid = data.get("grid", [])
    if not grid:
        return
    # Test-split curve. K=20 is 0.266 here, the same Phase 26 proxy Hits@10 as the results table.
    ks = [row["cwe_top_k"] for row in grid]
    hits = [round(row["hits_at_10"], 3) for row in grid]
    cands = [int(round(row["avg_candidate_count"])) for row in grid]

    fig = sty.make_figure(3.30)
    ax1 = sty.add_axes_in(fig, left=0.82, bottom=0.50, right=0.86, top=0.08)
    ax1.plot(
        ks,
        hits,
        "o-",
        color=sty.BLUE_BAR,
        lw=sty.LW_LINE,
        markersize=5.5,
        markeredgecolor=sty.BLUE,
        markeredgewidth=sty.LW_MARK_EDGE,
        zorder=4,
    )
    # Hits@10 labels: placed where no line passes, offsets in points.
    place = {
        1: (0, -7, "center", "top"),
        2: (0, 7, "center", "bottom"),
        3: (0, -10, "center", "top"),
        5: (0, 7, "center", "bottom"),
        10: (4, 6, "left", "bottom"),
        20: (0, 7, "center", "bottom"),
    }
    for k, h in zip(ks, hits):
        dx, dy, ha, va = place.get(k, (0, 7, "center", "bottom"))
        ax1.annotate(
            f"{h:.3f}",
            xy=(k, h),
            xytext=(dx, dy),
            textcoords="offset points",
            ha=ha,
            va=va,
            fontsize=sty.FS_TEXT,
            color=sty.BLUE,
            zorder=6,
        )
    # K=3 is the width selected on validation.
    sel = hits[ks.index(3)]
    ax1.plot(
        [3],
        [sel],
        "o",
        markersize=12,
        markerfacecolor="none",
        markeredgecolor=sty.BLUE,
        markeredgewidth=1.3,
        zorder=5,
    )
    ax1.annotate(
        "selected on validation",
        xy=(3, sel + 0.0058),
        xytext=(3, 0.349),
        fontsize=sty.FS_TEXT,
        ha="center",
        va="bottom",
        color=sty.BLUE,
        arrowprops=dict(arrowstyle="->", color=sty.BLUE, lw=0.8, shrinkA=2, shrinkB=0),
    )
    ax1.set_xlabel("CWE bridge width K")
    ax1.set_ylabel("Proxy-chain Hits@10", color=sty.BLUE)
    ax1.set_xticks(ks)
    ax1.set_ylim(0.24, 0.36)
    ax1.set_yticks(np.arange(0.24, 0.361, 0.02))
    ax1.set_yticklabels([f"{v:.2f}" for v in np.arange(0.24, 0.361, 0.02)])
    ax1.set_xlim(0, 22)

    ax2 = ax1.twinx()
    ax2.spines["right"].set_visible(True)
    ax2.spines["right"].set_color(sty.PURPLE)
    ax2.plot(
        ks,
        cands,
        "s--",
        color=sty.PURPLE,
        lw=sty.LW_LINE,
        markersize=5,
        markeredgewidth=0,
        zorder=3,
    )
    for k, c in zip(ks, cands):
        ax2.annotate(
            str(c),
            xy=(k, c),
            xytext=(0, 7),
            textcoords="offset points",
            ha="center",
            va="bottom",
            fontsize=sty.FS_TEXT,
            color=sty.PURPLE,
            zorder=6,
        )
    ax2.set_ylabel("Avg ATT&CK candidates", color=sty.PURPLE)
    ax2.set_ylim(0, 400)
    ax2.tick_params(axis="y", colors=sty.PURPLE)
    sty.save_figure(fig, out, "bridge_width_sensitivity")


# ---------------------------------------------------------------------------
# Task 3 attrition funnel
# ---------------------------------------------------------------------------
def plot_attrition_funnel(out: Path):
    stages = [
        "Locked test\n(2,000)",
        "Rankable\nCWE",
        "Reach\nCAPEC",
        "Reach\nATT&CK gold",
    ]
    counts = [2000, 2000, 1565, 623]
    fig = sty.make_figure(2.70)
    ax = sty.add_axes_in(fig, left=0.78, bottom=0.40, right=0.15, top=0.08)
    x = np.arange(len(stages))
    _bars(ax, x, counts, width=0.52)
    for i, count in enumerate(counts):
        sty.bar_label(ax, i, count, f"{count:,}")
    # Absolute drops sit in the gaps between bars, never on a bar.
    for i in range(1, len(counts)):
        drop = counts[i - 1] - counts[i]
        if drop > 0:
            ax.text(
                i - 0.5,
                (counts[i - 1] + counts[i]) / 2,
                f"drop {drop}",
                fontsize=sty.FS_TEXT,
                color=sty.RED_TEXT,
                ha="center",
                va="center",
            )
    ax.set_xticks(x)
    ax.set_xticklabels(stages)
    ax.tick_params(axis="x", length=0, pad=5)
    ax.set_ylabel("CVE count")
    ax.set_ylim(0, 2300)
    ax.set_yticks(np.arange(0, 2001, 500))
    sty.thousands(ax, "y")
    sty.save_figure(fig, out, "attrition_funnel")


# ---------------------------------------------------------------------------
# Four-task overview (conceptual, non-empirical)
# ---------------------------------------------------------------------------
def plot_task_signal_regimes(out: Path):
    tasks = ["Task 1\nCAPEC to ATT&CK", "Task 2\nCVE to CWE", "Task 3\nProxy chain", "Task 4\nActor to ATT&CK"]
    text_rich = [0.95, 0.35, 0.55, 0.15]
    hops = [0.25, 0.20, 0.95, 0.30]
    sparsity = [0.80, 0.45, 0.70, 0.95]
    y = np.arange(len(tasks))
    h = 0.22
    fig = sty.make_figure(2.90)
    left, right = 1.22, 0.15
    ax = sty.add_axes_in(fig, left=left, bottom=0.56, right=right, top=0.08)
    # Caption colors: text signal blue, multi-hop orange, label sparsity red.
    # None of them is the gold label red or the CAPEC orange.
    kw = dict(height=h, edgecolor="white", linewidth=sty.LW_EDGE, zorder=2)
    b1 = ax.barh(y + h, text_rich, label="Text signal", color=sty.SERIES_BLUE, **kw)
    b2 = ax.barh(y, hops, label="Multi-hop / composition", color=sty.SERIES_ORANGE, **kw)
    b3 = ax.barh(y - h, sparsity, label="Label sparsity / bias", color=sty.SERIES_RED, **kw)
    ax.set_yticks(y)
    ax.set_yticklabels(tasks)
    for lab in ax.get_yticklabels():
        lab.set_multialignment("right")
    ax.tick_params(axis="y", length=3, pad=4)
    ax.set_xticks([])
    ax.set_xlim(0, 1.0)
    ax.set_ylim(-0.62, len(tasks) - 0.38)
    ax.spines["bottom"].set_visible(False)
    ax.set_xlabel("Relative challenge intensity (conceptual, non-empirical)", labelpad=5)
    w, hgt = fig.get_size_inches()
    center = (left + (w - left - right) / 2) / w
    fig.legend(
        [b1, b2, b3],
        ["Text signal", "Multi-hop / composition", "Label sparsity / bias"],
        loc="lower center",
        bbox_to_anchor=(center, 0.05 / hgt),
        ncol=3,
        handlelength=1.7,
        handleheight=0.8,
        columnspacing=2.2,
        handletextpad=0.6,
        borderaxespad=0.0,
    )
    sty.save_figure(fig, out, "task_signal_regimes")


# ---------------------------------------------------------------------------
# Task 1 five-fold cross-validation vs locked split
# ---------------------------------------------------------------------------
def plot_capec_kfold(out: Path, kfold_json: Path | None = None):
    path = kfold_json or ROOT / "outputs" / "capec_attack_kfold_benchmark.json"
    if not path.exists():
        return
    data = load_json(path)
    folds = data.get("fold_results", [])
    if not folds:
        return
    agg = data.get("aggregate", {})
    locked = data.get("locked_split_reference", {})
    mean_h = agg.get("test_hits_at_10_mean", 0.0)
    std_h = agg.get("test_hits_at_10_std", 0.0)
    locked_h = locked.get("test_hits_at_10")

    height = 3.00
    fig = sty.make_figure(height)
    w, _ = fig.get_size_inches()
    left, bottom, top, right = 0.66, 0.32, 0.46, 0.15
    ax = sty.add_axes_in(fig, left=left, bottom=bottom, right=right, top=top)
    x = np.arange(len(folds))
    hits = [f["test_hits_at_10"] for f in folds]
    _bars(ax, x, hits, width=0.64)
    # Values at the base of each bar, clear of both reference lines.
    for i, hv in enumerate(hits):
        ax.annotate(
            f"{hv:.3f}",
            xy=(i, 0),
            xytext=(0, 4),
            textcoords="offset points",
            ha="center",
            va="bottom",
            fontsize=sty.FS_TEXT,
            color="white",
            zorder=5,
        )
    mean_line = ax.axhline(mean_h, color=sty.RED_TEXT, linestyle=(0, (4.5, 2.5)), linewidth=1.4, zorder=3)
    locked_line = None
    if locked_h is not None:
        locked_line = ax.axhline(locked_h, color=sty.GREEN, linestyle=(0, (1.0, 1.7)), linewidth=1.6, zorder=3)
    ax.set_xticks(x)
    ax.set_xticklabels([f"Fold {f['fold']}" for f in folds])
    ax.tick_params(axis="x", length=0, pad=5)
    ax.set_ylabel("Test Hits@10")
    ax.set_ylim(0, 1.0)
    ax.set_yticks(np.arange(0, 1.01, 0.2))
    ax.set_yticklabels([f"{v:.1f}" for v in np.arange(0, 1.01, 0.2)])
    ax.set_xlim(-0.55, len(folds) - 0.45)

    handles = [mean_line]
    labels_leg = [f"Five-fold mean {mean_h:.3f} \u00b1 {std_h:.3f}"]
    if locked_line is not None:
        handles.append(locked_line)
        labels_leg.append(f"Locked split {locked_h:.3f}")
    fig.legend(
        handles,
        labels_leg,
        loc="upper left",
        bbox_to_anchor=(left / w, 1 - 0.06 / height),
        ncol=2,
        frameon=False,
        handlelength=2.6,
        columnspacing=2.0,
        handletextpad=0.7,
        borderaxespad=0.0,
        borderpad=0.0,
    )

    sty.save_figure(fig, out, "capec_kfold_hits")


# ---------------------------------------------------------------------------
# Task 1 first-relevant-rank distribution
# ---------------------------------------------------------------------------
def plot_capec_rank_tiers(out: Path, test_json: Path | None = None):
    path = test_json or ROOT / "outputs" / "rigorous_benchmark_test_results.json"
    if not path.exists():
        return
    rows = load_json(path).get("test_per_capec", [])
    if not rows:
        return
    tiers = {"rank 1": 0, "rank 2 to 5": 0, "rank 6 to 10": 0, "outside top 10": 0}
    for row in rows:
        rank = row.get("first_relevant_rank")
        if rank is None:
            tiers["outside top 10"] += 1
        elif rank == 1:
            tiers["rank 1"] += 1
        elif rank <= 5:
            tiers["rank 2 to 5"] += 1
        elif rank <= 10:
            tiers["rank 6 to 10"] += 1
        else:
            tiers["outside top 10"] += 1
    labels = list(tiers.keys())
    values = [tiers[k] for k in labels]
    x = np.arange(len(labels))
    fig = sty.make_figure(2.60)
    ax = sty.add_axes_in(fig, left=0.78, bottom=0.32, right=0.15, top=0.08)
    bars = _bars(ax, x, values, width=0.64, color=sty.BLUE_BAR)
    for bar, val in zip(bars, values):
        sty.bar_label(ax, bar.get_x() + bar.get_width() / 2, val, str(val))
    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.tick_params(axis="x", length=0, pad=5)
    ax.set_ylabel("Test CAPECs (n = 35)")
    ax.set_ylim(0, 17.5)
    ax.set_yticks([0, 5, 10, 15])
    sty.save_figure(fig, out, "capec_rank_tiers")


def export_case_study(base_path: Path, p26_path: Path) -> str:
    base = {x["cve_id"]: x for x in load_json(base_path)}
    p26 = {x["cve_id"]: x for x in load_json(p26_path)}
    for cid, b in base.items():
        p = p26.get(cid)
        if not p:
            continue
        br, pr = b.get("gold_rank", 99), p.get("gold_rank", 99)
        gold = str(b.get("gold_cwes") or b.get("gold_cwe") or "")
        if br > 10 and pr <= 10 and ("787" in gold or "20" in gold):
            return (
                f"\\textbf{{{cid}}}: base rank={br}, Phase~26 rank={pr}, gold={gold}. "
                f"Description excerpt: ``{str(b.get('description', ''))[:120]}...''"
            )
    return "No case found; inspect outputs manually."


def plot_rank_cdf(predictions_path: Path, out: Path):
    """Auxiliary Task 2 rank CDF (not included in the paper)."""
    data = load_json(predictions_path)
    ranks = []
    for item in data:
        r = item.get("gold_rank") or item.get("best_gold_rank")
        if r is not None:
            ranks.append(int(r))
    if not ranks:
        return
    ks = [1, 3, 5, 10, 20, 50]
    hits = [np.mean([r <= k for r in ranks]) for k in ks]
    fig, ax = plt.subplots(figsize=(5.5, 4))
    ax.step(ks, hits, where="post", linewidth=2)
    ax.set_xlabel("K")
    ax.set_ylabel("Hits@K")
    ax.set_ylim(0, 1.02)
    ax.set_title("Task 2 Phase 26: rank CDF")
    fig.tight_layout()
    fig.savefig(out / "task2_rank_cdf.pdf")
    plt.close(fig)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--export-case-study", action="store_true")
    ap.add_argument("--out", type=Path, default=OUT, help="output directory (default: research/papers/generated)")
    args = ap.parse_args()
    out: Path = args.out
    out.mkdir(parents=True, exist_ok=True)

    # Paper order: Figure 2 to Figure 10.
    plot_task_signal_regimes(out)
    plot_attrition_funnel(out)
    plot_capec_rank_tiers(out)
    plot_capec_kfold(out)
    plot_phase_ladder(out)

    for candidate in [
        ROOT / "outputs" / "label_noise_analysis.json",
        ROOT / "outputs" / "cve_cwe_label_noise.json",
        ROOT / "outputs" / "cve_cwe_label_noise_analysis.json",
    ]:
        plot_label_noise(out, candidate if candidate.exists() else None)
        break
    else:
        plot_label_noise(out, None)

    plot_waterfall(out)
    plot_bridge_width(out)

    for candidate in [
        ROOT / "outputs" / "phase26" / "test_predictions.json",
        ROOT / "outputs" / "cve_cwe_phase26" / "test_predictions.json",
    ]:
        if candidate.exists():
            plot_rank_cdf(candidate, out)
            break

    if args.export_case_study:
        base = ROOT / "outputs" / "cve_cwe_base" / "test_predictions.json"
        p26 = ROOT / "outputs" / "phase26" / "test_predictions.json"
        if base.exists() and p26.exists():
            print(export_case_study(base, p26))

    print(f"Figures written to {out}")


if __name__ == "__main__":
    main()
