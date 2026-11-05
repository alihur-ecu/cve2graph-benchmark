"""Shared look for the CVE2Graph paper charts (Matplotlib).

One palette, one type scale, one set of line weights and a few layout helpers,
so the eight charts in ``research/papers/generated`` read as a set.

Every chart is drawn at the exact include width used in ``main.tex``
(``\\includegraphics[width=\\textwidth]``; A4 with 2 cm side margins gives a
17 cm text width), so type prints at its nominal size and is never rescaled.
All printed text is at least 8 pt. PDFs are vector with embedded TrueType
(Type 42) fonts.
"""
from __future__ import annotations

from pathlib import Path

import matplotlib as mpl
import matplotlib.pyplot as plt
from matplotlib.ticker import FuncFormatter

# ---------------------------------------------------------------------------
# Page geometry
# ---------------------------------------------------------------------------
TEXT_WIDTH_IN = 170.0 / 25.4  # 17 cm text width, 6.693 in
MIN_FONT_PT = 8.0
PNG_DPI = 160

# ---------------------------------------------------------------------------
# Palette (shared visual system, used in muted form for charts)
# ---------------------------------------------------------------------------
INK = "#1F2A37"  # text and arrows
MUTED = "#5B6675"  # secondary text
HAIR = "#DDE2E8"  # hairlines and grid
NEUTRAL = "#C9D1DB"  # context fills

BLUE = "#2C5E9E"  # strong blue: lines, bar edges, annotation text
BLUE_BAR = "#3569A2"  # bar fill and blue series (white text on it is 5.7:1)
BLUE_MID = "#6C98CC"  # tints for ordered tiers
BLUE_TINT = "#AFC8E6"
BLUE_PALE = "#D3E1F2"

# Task-signal chart: the caption names blue, orange and red. The three tones sit
# at clearly different lightness so they also separate in grayscale, and none is
# the gold label red (#8E1B24) or the CAPEC orange (#C9741A).
SERIES_BLUE = BLUE_BAR
SERIES_ORANGE = "#EEA84F"
SERIES_RED = "#D94F43"

RED_TEXT = "#C0392B"  # red annotations and the red reference line (5.4:1 on white)
GREEN = "#2F7D5B"  # validated or selected (the locked-split line)
PURPLE = "#6B4C9A"  # average ATT&CK candidates (right axes)

# ---------------------------------------------------------------------------
# Type scale (points at print size) and line weights
# ---------------------------------------------------------------------------
FS_TEXT = 8.0  # ticks, data labels, legends, annotations
FS_AXIS = 9.0  # axis titles
LW_SPINE = 0.8
LW_EDGE = 0.6  # bar outlines, hairlines
LW_LINE = 1.25  # data lines and reference lines
LW_MARK_EDGE = 0.8

STYLE = {
    "font.family": "DejaVu Sans",
    "font.size": FS_TEXT,
    "text.color": INK,
    "axes.labelsize": FS_AXIS,
    "axes.labelcolor": INK,
    "axes.titlesize": FS_TEXT,
    "axes.edgecolor": INK,
    "axes.linewidth": LW_SPINE,
    "axes.spines.top": False,
    "axes.spines.right": False,
    "axes.axisbelow": True,
    "axes.grid": False,
    "xtick.labelsize": FS_TEXT,
    "ytick.labelsize": FS_TEXT,
    "xtick.color": INK,
    "ytick.color": INK,
    "xtick.major.width": LW_SPINE,
    "ytick.major.width": LW_SPINE,
    "xtick.major.size": 3.0,
    "ytick.major.size": 3.0,
    "xtick.major.pad": 3.0,
    "ytick.major.pad": 3.0,
    "legend.fontsize": FS_TEXT,
    "legend.frameon": False,
    "lines.linewidth": LW_LINE,
    "patch.linewidth": LW_EDGE,
    "figure.facecolor": "white",
    "axes.facecolor": "white",
    "savefig.facecolor": "white",
    "pdf.fonttype": 42,
    "ps.fonttype": 42,
    "svg.fonttype": "none",
    "axes.unicode_minus": True,
}


def apply_style() -> None:
    """Install the shared rcParams."""
    mpl.rcParams.update(STYLE)


# ---------------------------------------------------------------------------
# Layout helpers
# ---------------------------------------------------------------------------
def make_figure(height_in: float):
    """A figure exactly as wide as the text block."""
    return plt.figure(figsize=(TEXT_WIDTH_IN, height_in))


def add_axes_in(fig, left: float, bottom: float, right: float, top: float, **kw):
    """Axes placed by margins in inches, so margins are even and reproducible."""
    w, h = fig.get_size_inches()
    return fig.add_axes(
        [left / w, bottom / h, (w - left - right) / w, (h - bottom - top) / h], **kw
    )


def thousands(ax, axis: str = "y") -> None:
    """Thousands separators on tick labels, matching the paper's 2,000 style."""
    fmt = FuncFormatter(lambda v, _pos: f"{int(round(v)):,}")
    (ax.yaxis if axis == "y" else ax.xaxis).set_major_formatter(fmt)


def bar_label(ax, x, y, text, *, dy_pt: float = 3.0, color: str = INK, **kw):
    """Data label sitting just above (x, y) with a fixed offset in points."""
    return ax.annotate(
        text,
        xy=(x, y),
        xytext=(0, dy_pt),
        textcoords="offset points",
        ha="center",
        va="bottom",
        fontsize=FS_TEXT,
        color=color,
        annotation_clip=False,
        **kw,
    )


# ---------------------------------------------------------------------------
# Quality gates and saving
# ---------------------------------------------------------------------------
def _text_boxes(fig):
    fig.canvas.draw()
    renderer = fig.canvas.get_renderer()
    boxes = []
    for t in fig.findobj(mpl.text.Text):
        s = t.get_text()
        if not s or not t.get_visible():
            continue
        # Text only (an Annotation's own extent would include its arrow).
        bb = mpl.text.Text.get_window_extent(t, renderer)
        if bb.width <= 0 or bb.height <= 0:
            continue
        boxes.append((s.replace("\n", " / "), t.get_fontsize(), bb))
    return boxes


def check_figure(fig, name: str, min_pt: float = MIN_FONT_PT) -> list[str]:
    """Return a list of problems: small text, text outside the canvas, text overlaps."""
    problems: list[str] = []
    boxes = _text_boxes(fig)
    wpx, hpx = fig.canvas.get_width_height()
    for s, fs, bb in boxes:
        if fs < min_pt - 1e-6:
            problems.append(f"{name}: '{s}' is {fs:.1f} pt (< {min_pt:.0f} pt)")
        if bb.x0 < -0.5 or bb.y0 < -0.5 or bb.x1 > wpx + 0.5 or bb.y1 > hpx + 0.5:
            problems.append(f"{name}: '{s}' leaves the canvas")
    for i in range(len(boxes)):
        for j in range(i + 1, len(boxes)):
            a, b = boxes[i][2], boxes[j][2]
            if a.overlaps(b):
                # ignore sub-pixel touches
                dx = min(a.x1, b.x1) - max(a.x0, b.x0)
                dy = min(a.y1, b.y1) - max(a.y0, b.y0)
                if dx > 1.0 and dy > 1.0:
                    problems.append(f"{name}: text overlap '{boxes[i][0]}' x '{boxes[j][0]}'")
    return problems


def save_figure(fig, out_dir: Path, name: str, *, png: bool = True) -> list[str]:
    """Check, then write <name>.pdf (vector, Type 42) and a 160 dpi PNG preview."""
    problems = check_figure(fig, name)
    out_dir.mkdir(parents=True, exist_ok=True)
    meta = {
        "Title": name,
        "Creator": "scripts/plot_paper_figures.py",
        "CreationDate": None,  # reproducible bytes
    }
    fig.savefig(out_dir / f"{name}.pdf", metadata=meta)
    if png:
        fig.savefig(out_dir / f"{name}.png", dpi=PNG_DPI)
    plt.close(fig)
    for p in problems:
        print("WARNING", p)
    return problems
