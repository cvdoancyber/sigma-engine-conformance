"""Report: figures, docs/RESULTS.md and the README's results block, all from results/."""

from __future__ import annotations

import re
from pathlib import Path

from .figures import FIGURES, load, style
from .results_md import readme_block, results_md

BEGIN, END = "<!-- results:begin -->", "<!-- results:end -->"


def draw(results: Path) -> dict:
    """Name -> open matplotlib figure, for every figure whose results exist (the caller saves and closes)."""
    style()
    r = load(results)
    need = {"fig1_regression.png": "regression", "fig2_conformance.png": "suite", "fig3_corpora.png": "corpora"}
    return {name: fn(r) for name, fn in FIGURES.items() if need[name] in r}


def write_text(results: Path, docs: Path, readme: Path | None) -> None:
    r = load(results)
    (docs / "RESULTS.md").write_text(results_md(r), encoding="utf-8")
    if readme and readme.exists():
        text = readme.read_text(encoding="utf-8")
        block = f"{BEGIN}\n{readme_block(r)}\n{END}"
        if BEGIN in text:
            text = re.sub(re.escape(BEGIN) + r".*?" + re.escape(END), lambda _: block, text, flags=re.S)
            readme.write_text(text, encoding="utf-8")


def build(results: Path, figdir: Path, readme: Path | None) -> None:
    import matplotlib.pyplot as plt
    figdir.mkdir(parents=True, exist_ok=True)
    for name, fig in draw(results).items():
        fig.savefig(figdir / name)
        plt.close(fig)
    write_text(results, figdir.parent, readme)
