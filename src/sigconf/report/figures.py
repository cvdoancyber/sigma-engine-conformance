"""Figures of docs/RESULTS.md, drawn from results/ with plain matplotlib.

Each figure's title states its takeaway, computed from the numbers, so a re-run on other data
cannot leave a stale claim on a figure.
"""

from __future__ import annotations

import csv
import json
from collections import Counter
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
from matplotlib.patches import Patch  # noqa: E402

INK, INK2 = "#1a1a1a", "#5c5c5c"
SIZES = (9, 8, 7)                                # base / legend and notes / ticks (figures are 7.2 in wide)

ORDER = ["pysigma/harness", "rsigma/harness", "sigma-rust/harness", "zircolite/harness", "chainsaw/harness",
         "hayabusa/harness", "zircolite/native", "chainsaw/native", "hayabusa/native", "hayabusa/native-all",
         "rsigma/native"]
NAME = {"pysigma": "pySigma", "rsigma": "rsigma", "sigma-rust": "sigma-rust", "zircolite": "Zircolite",
        "chainsaw": "Chainsaw", "hayabusa": "Hayabusa"}
MODE = {"harness": "khung", "native": "gốc", "native-all": "gốc, mọi luật"}


def label(key: str) -> str:
    eng, mode = key.split("/")
    return f"{NAME[eng]} ({MODE[mode]})"


# (key, label, colour, hatch): colour-blind-safe hues, and a hatch on every miss so greyscale still separates them
A_SEGMENTS = [
    ("exact", "Khớp đúng số lần", "#0072B2", ""),
    ("count", "Khớp, khác số lần", "#56B4E9", ""),
    ("L0", "Im lặng: luật không được nạp (L0)", "#E69F00", "///"),
    ("L1", "Im lặng: nguồn log (L1)", "#CC79A7", "\\\\\\"),
    ("L2", "Im lặng: ánh xạ trường (L2)", "#009E73", "xxx"),
    ("L2/L3", "Im lặng: đã chuyển đổi, vẫn im (L2/L3)", "#8c8c8c", "..."),
    ("L3", "Im lặng: so khớp (L3)", "#D55E00", "---"),
]
B_VERDICT = {  # verdict -> (label, face, edge, marker text)
    "pass": ("Đúng đặc tả", "#0072B2", "#0072B2", ""),
    "fail": ("Sai đặc tả", "#D55E00", "#D55E00", "✕"),
    "error": ("Từ chối luật", "#ffffff", "#E69F00", "–"),
    "open:match": ("Ca mở: khớp", "#9a9a9a", "#9a9a9a", ""),
    "open:no-match": ("Ca mở: không khớp", "#ffffff", "#9a9a9a", ""),
    "open:error": ("Ca mở: từ chối luật", "#ffffff", "#E69F00", "–"),
}
C_LAYERS = [("L0", "Luật không được nạp (L0)", "#E69F00", "///"),
            ("L1/L2", "Nguồn log hoặc ánh xạ trường của chế độ gốc (L1/L2)", "#CC79A7", "\\\\\\"),
            ("L2", "Engine đổi tên trường JSON (L2, chế độ khung)", "#009E73", "xxx"),
            ("L1-L3", "Chưa tách được tầng (chế độ khung không thấy trường)", "#9a9a9a", "..."),
            ("L3", "So khớp (L3)", "#D55E00", "---")]


def style() -> None:
    base, mid, small = SIZES
    plt.rcParams.update({
        "font.family": "DejaVu Sans", "font.size": base, "axes.titlesize": base, "axes.labelsize": base,
        "xtick.labelsize": small, "ytick.labelsize": small, "legend.fontsize": mid, "figure.titlesize": base,
        "axes.titlelocation": "left", "axes.titleweight": "regular", "axes.spines.top": False,
        "axes.spines.right": False, "xtick.direction": "out", "ytick.direction": "out", "legend.frameon": False,
        "savefig.dpi": 200, "savefig.bbox": "tight", "savefig.pad_inches": 0.06, "axes.edgecolor": "#444444",
        "text.color": INK, "axes.labelcolor": INK, "xtick.color": "#444444", "ytick.color": "#444444",
        "pdf.fonttype": 42, "hatch.linewidth": 0.6, "hatch.color": "#ffffff",
    })


def _csv(path: Path) -> list[dict]:
    with open(path, encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def load(results: Path) -> dict:
    r = {}
    for name in ("regression", "regression_misses", "suite", "corpora"):
        p = results / f"{name}.json"
        if p.exists():
            r[name] = json.loads(p.read_text(encoding="utf-8"))
    for name in ("regression_tests", "regression_misses", "suite_verdicts", "corpora_departures"):
        p = results / f"{name}.csv"
        if p.exists():
            r[name + "_rows"] = _csv(p)
    return r


def phase_a_counts(r: dict) -> dict[str, Counter]:
    """Per engine/mode: exact, other count, and silent tests by the layer of their attribution."""
    tests = r["regression"]["tests"]
    out = {}
    misses = Counter()
    for row in r["regression_misses_rows"]:
        lay = "count" if int(row["got"]) > 0 else row["layer"]
        misses[(row["engine"], lay)] += 1
    for eng in r["regression"]["summary"]:
        c = Counter({k: v for (e, k), v in misses.items() if e == eng})
        c["exact"] = tests - sum(c.values())
        out[eng] = c
    return out


def fig_phase_a(r: dict):
    counts = phase_a_counts(r)
    keys = [k for k in ORDER if k in counts]
    tests = r["regression"]["tests"]
    fig, ax = plt.subplots(figsize=(7.1, 3.9), layout="constrained")
    y = np.arange(len(keys))[::-1]
    for (seg, lab, col, hat) in A_SEGMENTS:
        left = np.array([sum(counts[k][s] for s, *_ in A_SEGMENTS[:[x[0] for x in A_SEGMENTS].index(seg)])
                         for k in keys])
        w = np.array([counts[k][seg] for k in keys])
        if w.sum() == 0:
            continue
        ax.barh(y, w, left=left, color=col, hatch=hat, edgecolor="white", linewidth=0.4, height=0.72, label=lab)
    for yi, k in zip(y, keys, strict=True):
        ex = counts[k]["exact"]
        ax.text(min(ex, tests) - 6 if ex > 60 else ex + 6, yi, f"{ex}", va="center",
                ha="right" if ex > 60 else "left", color="white" if ex > 60 else INK, fontsize=SIZES[2])
    ax.set_yticks(y, [label(k) for k in keys])
    ax.set_xlim(0, tests)
    ax.set_xlabel(f"Ca kiểm thử hồi quy của SigmaHQ (n = {tests}; mỗi ca một mẫu EVTX và số lần luật phải khớp)")
    best = max(counts[k]["exact"] for k in keys)
    worst = min(counts[k]["exact"] for k in keys)
    ax.set_title(f"Cùng luật, cùng mẫu: số ca khớp đúng dao động từ {worst} đến {best} trên {tests} "
                 "tuỳ engine và chế độ")
    fig.legend(loc="outside lower center", ncols=3, handlelength=1.6, columnspacing=1.2)
    return fig


def suite_matrix(r: dict):
    rows = r["suite_verdicts_rows"]
    engines = [c for c in rows[0] if c not in ("case", "group", "expected", "spec")]
    div = set(r["suite"]["divergent"])
    keep = [row for row in rows if row["case"] in div]
    return engines, keep


def _cell(verdict: str, expected: str) -> str:
    if expected == "":
        return f"open:{verdict}"
    if verdict == "error":
        return "error"
    return "pass" if (verdict == "match") == (expected == "true") else "fail"


def fig_phase_b(r: dict):
    engines, keep = suite_matrix(r)
    score = r["suite"]["score"]
    decided = r["suite"]["decided"]
    fig = plt.figure(figsize=(7.1, 0.15 * len(keep) + 1.5), layout="constrained")
    gs = fig.add_gridspec(2, 2, width_ratios=[1.0, 1.5], height_ratios=[1.0, 2.2])
    ax1 = fig.add_subplot(gs[0, 0])
    y = np.arange(len(engines))[::-1]
    left = np.zeros(len(engines))
    for key in ("pass", "fail", "error"):
        lab, face, edge, _ = B_VERDICT[key]
        w = np.array([score[e].get(key, 0) for e in engines])
        ax1.barh(y, w, left=left, color=face, edgecolor=edge, linewidth=0.8, height=0.7, label=lab)
        for yi, li, wi in zip(y, left, w, strict=True):
            if wi >= 5:
                ax1.text(li + wi / 2, yi, str(wi), ha="center", va="center", fontsize=SIZES[2],
                         color="white" if key != "error" else INK)
        left += w
    ax1.set_yticks(y, [NAME[e] for e in engines])
    ax1.set_xlim(0, decided)
    ax1.set_xlabel(f"Ca có đáp án theo đặc tả (n = {decided})")
    ax1.set_title("a  Tuân thủ đặc tả", loc="left")

    ax2 = fig.add_subplot(gs[:, 1])
    groups = [row["group"] for row in keep]
    for i, row in enumerate(keep):
        yi = len(keep) - 1 - i
        for j, e in enumerate(engines):
            kind = _cell(row[e], row["expected"])
            lab, face, edge, mark = B_VERDICT[kind]
            ax2.add_patch(plt.Rectangle((j - 0.36, yi - 0.34), 0.72, 0.68, facecolor=face, edgecolor=edge,
                                        linewidth=0.9))
            if mark:
                ax2.text(j, yi, mark, ha="center", va="center", fontsize=SIZES[2],
                         color="white" if mark == "✕" else edge)
    ax2.set_xlim(-0.6, len(engines) - 0.4)
    ax2.set_ylim(-0.6, len(keep) - 0.4)
    ax2.set_xticks(range(len(engines)), [NAME[e] for e in engines], rotation=35, ha="right")
    ax2.set_yticks(range(len(keep))[::-1], [row["case"] for row in keep])
    ax2.tick_params(length=0)
    for sp in ax2.spines.values():
        sp.set_visible(False)
    for i in range(1, len(keep)):
        if groups[i] != groups[i - 1]:
            ax2.axhline(len(keep) - i - 0.5, color="#bbbbbb", linewidth=0.6)
    ax2.set_title(f"b  {len(keep)} ca mà các engine trả lời khác nhau", loc="left")

    axl = fig.add_subplot(gs[1, 0])
    axl.axis("off")
    order = ("pass", "fail", "error", "open:match", "open:no-match")
    handles = [Patch(facecolor=B_VERDICT[k][1], edgecolor=B_VERDICT[k][2], linewidth=0.9,
                     label=B_VERDICT[k][0] + (" (✕)" if k == "fail" else " (–)" if k == "error" else ""))
               for k in order]
    axl.legend(handles=handles, loc="upper left", handlelength=1.6, title="Ô và thanh", title_fontsize=SIZES[1],
               alignment="left")
    n_bad = sum(1 for e in engines if score[e].get("fail", 0) or score[e].get("error", 0))
    fig.suptitle(f"{n_bad} trên {len(engines)} engine trả lời sai hoặc từ chối ít nhất một ca mà đặc tả Sigma "
                 "đã quyết định", x=0.0, ha="left")
    return fig


def _jac_text(v: float) -> str:
    if v >= 0.99995:
        return "1"
    return (f"{v:.3f}" if v >= 0.995 else f"{v:.2f}").lstrip("0")      # .998 is not printed as 1.00


def _n(x: float) -> str:
    return f"{int(x):,}".replace(",", ".")


def fig_phase_c(r: dict):
    ag = r["corpora"]["agreement"]
    keys = [k for k in ORDER if k in ag["engines"]]
    jac = np.array([[ag["jaccard"][a][b] for b in keys] for a in keys])
    fig = plt.figure(figsize=(7.1, 8.4), layout="constrained")
    gs = fig.add_gridspec(2, 2, height_ratios=[1.3, 1.0], width_ratios=[1.0, 0.04])
    ax1 = fig.add_subplot(gs[0, 0])
    lo = float(np.floor(jac.min() * 20) / 20)
    im = ax1.imshow(jac, cmap="viridis", vmin=lo, vmax=1.0)
    for i in range(len(keys)):
        for j in range(len(keys)):
            v = jac[i, j]
            ax1.text(j, i, _jac_text(v), ha="center", va="center", fontsize=SIZES[2],
                     color="white" if v < lo + 0.55 * (1 - lo) else INK)
    ax1.set_xticks(range(len(keys)), [label(k) for k in keys], rotation=40, ha="right")
    ax1.set_yticks(range(len(keys)), [label(k) for k in keys])
    ax1.tick_params(length=0)
    for sp in ax1.spines.values():
        sp.set_visible(False)
    cax = fig.add_subplot(gs[0, 1])
    cb = fig.colorbar(im, cax=cax)
    cb.set_label("Jaccard: cảnh báo chung / hợp")
    ax1.set_title("a  Trùng khớp cảnh báo (luật, tệp, bản ghi) giữa các chế độ", loc="left")

    ax2 = fig.add_subplot(gs[1, :])
    y = np.arange(len(keys))[::-1]
    dep = ag["alerts_departing"]
    left = np.zeros(len(keys))
    for lay, lab, col, hat in C_LAYERS:
        w = np.array([dep.get(k, {}).get(lay, 0) for k in keys], dtype=float)
        if not w.any():
            continue
        ax2.barh(y, w, left=left, color=col, hatch=hat, edgecolor="white", linewidth=0.4, height=0.7, label=lab)
        left += w
    for yi, tot in zip(y, left, strict=True):
        ax2.text(tot + left.max() * 0.01, yi, _n(tot), va="center", fontsize=SIZES[2])
    ax2.set_yticks(y, [label(k) for k in keys])
    ax2.set_xlabel(f"Cảnh báo lệch khỏi tham chiếu: thiếu + thừa (tham chiếu = {_n(ag['reference'])} cảnh báo)")
    ax2.set_xlim(0, max(left.max() * 1.12, 1))
    ax2.set_title("b  Lệch khỏi tham chiếu, theo tầng nguyên nhân", loc="left")
    ax2.legend(loc="upper center", bbox_to_anchor=(0.45, -0.13), ncols=2, handlelength=1.6, columnspacing=1.0)
    rec = {k: ag["per_engine"][k]["recall"] for k in keys if ag["per_engine"][k]["recall"] is not None}
    low = min(rec, key=rec.get)
    eng, mode = low.split("/")
    fig.suptitle(f"Trên {_n(r['corpora']['records'])} bản ghi tấn công, độ phủ so với tham chiếu thấp nhất là "
                 f"{rec[low]:.0%}, ở {NAME[eng]} chế độ {MODE[mode]}", x=0.0, ha="left")
    return fig


FIGURES = {"fig1_regression.png": fig_phase_a, "fig2_conformance.png": fig_phase_b,
           "fig3_corpora.png": fig_phase_c}
