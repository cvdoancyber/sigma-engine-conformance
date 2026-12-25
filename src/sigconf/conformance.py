"""Phase B: run the spec-derived cases (`suite.CASES`) on every engine in harness mode.

Each case is one rule and one event; an engine's verdict on a case is `match`, `no-match` or
`error` (the engine rejected or skipped the rule). Engines that evaluate every rule on every
event get the whole suite at once and are filtered to (case rule, case event) pairs; the
bookkeeping fields the adapters add to events (a line number, a timestamp, a channel) hold
values that no case tests.
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path

from . import engines as E
from .suite import CASES, Case

ENGINES = ("pysigma", "sigma-rust", "rsigma", "zircolite", "chainsaw", "hayabusa")


def stage(cases: list[Case], dest: Path) -> dict[str, Path]:
    dest.mkdir(parents=True, exist_ok=True)
    for f in dest.glob("*.yml"):
        f.unlink()
    out = {}
    for c in cases:
        p = dest / f"{c.rule_id}.yml"
        p.write_text(c.rule_yaml(), encoding="utf-8")
        out[c.rule_id] = p
    return out


def verdicts(cases: list[Case], run: E.Run) -> dict[str, str]:
    out = {}
    for i, c in enumerate(cases):
        if c.rule_id in run.errors:
            out[c.id] = "error"
        else:
            out[c.id] = "match" if (c.rule_id, i) in run.matches else "no-match"
    return out


def run_suite(p: E.Paths, work: Path, cases: list[Case] = CASES, log=print) -> dict:
    rule_dir = work / "suite-rules"
    rules = stage(cases, rule_dir)
    events = [dict(c.event) for c in cases]
    routing = [[c.rule_id] for c in cases]
    runners = {
        "pysigma": lambda: E.pysigma_harness(p, rules, events, routing),
        "sigma-rust": lambda: E.sigma_rust_harness(p, rules, events, routing),
        "rsigma": lambda: E.rsigma_harness(p, rule_dir, events, routing, {rid: rid for rid in rules}),
        "zircolite": lambda: E.zircolite_harness(p, rule_dir, events, routing),
        "chainsaw": lambda: E.chainsaw_harness(p, rule_dir, events, routing),
        "hayabusa": lambda: E.hayabusa_harness(p, rule_dir, events, routing),
    }
    out_v, logs, errors = {}, {}, {}
    for name, fn in runners.items():
        run = fn()
        out_v[name], logs[name] = verdicts(cases, run), run.log
        errors[name] = {c.id: run.errors[c.rule_id] for c in cases if c.rule_id in run.errors}
        if log:
            log(f"  {name}: " + ", ".join(f"{k} {v}" for k, v in sorted(Counter(out_v[name].values()).items())))
    return {"cases": [{"id": c.id, "group": c.group, "spec": c.spec, "expected": c.expected, "rule_id": c.rule_id,
                       "note": c.note} for c in cases],
            "verdicts": out_v, "errors": errors, "logs": logs}


def isolated(p: E.Paths, work: Path, case_ids: list[str], log=None) -> dict[str, dict[str, str]]:
    """Re-run single cases one at a time (one rule, one event per engine process)."""
    by = {c.id: c for c in CASES}
    return {cid: {k: v[cid] for k, v in run_suite(p, work, [by[cid]], log=log)["verdicts"].items()}
            for cid in case_ids}


def score_suite(res: dict) -> dict:
    """Per engine: pass / fail / error on decided cases; verdict counts on open ones."""
    out = {}
    for eng, v in res["verdicts"].items():
        c = Counter()
        for case in res["cases"]:
            got = v[case["id"]]
            if case["expected"] is None:
                c[f"open:{got}"] += 1
            elif got == "error":
                c["error"] += 1
            else:
                c["pass" if (got == "match") == case["expected"] else "fail"] += 1
        out[eng] = dict(sorted(c.items()))
    return out


def divergent(res: dict) -> list[str]:
    """Cases where engines do not all give the same verdict, or a decided case some engine gets wrong."""
    out = []
    for case in res["cases"]:
        got = {v[case["id"]] for v in res["verdicts"].values()}
        exp = case["expected"]
        wrong = exp is not None and any(g != ("match" if exp else "no-match") for g in got)
        if len(got) > 1 or wrong:
            out.append(case["id"])
    return out
