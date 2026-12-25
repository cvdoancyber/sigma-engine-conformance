"""Command line: run the study's phases and build the report."""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import time
from pathlib import Path


def _csv(path: Path, header: list[str], rows) -> None:
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(header)
        w.writerows(rows)


def _departures(path: Path, rows: list[dict], idx: dict) -> None:
    keys = ["engine", "rule_id", "reference", "engine_alerts", "missed", "extra", "layer", "why"]
    _csv(path, keys[:2] + ["rule_path"] + keys[2:],
         ([r["engine"], r["rule_id"], idx[r["rule_id"]].path if r["rule_id"] in idx else ""] + [r[k] for k in keys[2:]]
          for r in sorted(rows, key=lambda r: (r["engine"], r["rule_id"]))))


def _agreement_summary(ag: dict) -> dict:
    return {k: v for k, v in ag.items() if k != "rule_rows"}


def _write_regression(res: dict, out: Path, sigma_root: Path) -> dict:
    from .experiment import dump
    from .rules import index_rules
    idx = index_rules(sigma_root)
    sc = res["scored"]
    names = list(sc["summary"])
    _csv(out / "regression_tests.csv", ["rule_id", "rule_path", "category", "service", "sample", "expected"] + names,
         ([row["rule"], idx[row["rule"]].path, idx[row["rule"]].logsource.get("category", ""),
           idx[row["rule"]].logsource.get("service", ""), row["file"], row["expected"]] + [row[n] for n in names]
          for row in sc["per_test"]))
    _departures(out / "regression_departures.csv", res["agreement"]["rule_rows"], idx)
    dump(out / "regression.json", {k: res[k] for k in ("rules", "samples", "records", "hayabusa_converted_rules")}
         | {"tests": sc["tests"], "summary": sc["summary"], "loaded": res["loaded"],
            "rule_errors": {k: dict(sorted(v.items())) for k, v in res["rule_errors"].items()},
            "agreement": _agreement_summary(res["agreement"])})
    return idx


def _attribute(out: Path, work: Path, sigma: Path, paths, converter_log: str | None, idx: dict | None = None) -> list:
    """Phase A attribution of every miss to a layer, from the phase's outputs and work folder."""
    from .attribution import (
        attribute,
        chainsaw_lint,
        chainsaw_mapping,
        converted_channels,
        converter_failures,
        summarise,
    )
    from .evtxflat import read_evtx
    from .experiment import dump
    from .rules import index_rules
    idx = idx or index_rules(sigma)
    reg = json.loads((out / "regression.json").read_text(encoding="utf-8"))
    with open(out / "regression_tests.csv", encoding="utf-8") as fh:
        samples = sorted({row["sample"] for row in csv.DictReader(fh)})
    by_file = {f: read_evtx(sigma / f, sigma) for f in samples}
    rows = attribute(out / "regression_tests.csv", sigma, idx, by_file,
                     chainsaw_lint_out=chainsaw_lint(paths.chainsaw, work / "rules"),
                     chainsaw_map=chainsaw_mapping(Path(paths.chainsaw_mapping)),
                     conv_fail=converter_failures(Path(converter_log), sigma) if converter_log else {},
                     conv_chan=converted_channels(work / "hayabusa-rules"), rule_errors=reg["rule_errors"])
    keys = ["engine", "rule_id", "rule_path", "sample", "expected", "got", "layer", "cause", "detail"]
    _csv(out / "regression_misses.csv", keys, ([r[k] for k in keys] for r in rows))
    dump(out / "regression_misses.json", summarise(rows))
    return rows


def _phase_a(args) -> int:
    from . import engines as E
    from .attribution import summarise
    from .experiment import dump, phase_regression
    out, work, sigma = Path(args.out), Path(args.work), Path(args.sigma)
    out.mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    paths = E.Paths.load(args.engines)
    res = phase_regression(sigma, paths, work, log=lambda m: print(m, flush=True))
    idx = _write_regression(res, out, sigma)
    if args.dump:
        dump(Path(args.dump), {k: res[k] for k in ("matches", "logs", "sha256")})
    rows = _attribute(out, work, sigma, paths, args.converter_log, idx)
    print(json.dumps(res["scored"]["summary"], indent=1, sort_keys=True))
    print(json.dumps(summarise(rows), indent=1))
    print(f"phase A done in {time.time() - t0:.0f}s", flush=True)
    return 0


def _phase_a_attribute(args) -> int:
    from . import engines as E
    from .attribution import summarise
    rows = _attribute(Path(args.out), Path(args.work), Path(args.sigma), E.Paths.load(args.engines),
                      args.converter_log)
    print(json.dumps(summarise(rows), indent=1))
    return 0


def _phase_b(args) -> int:
    import yaml

    from . import engines as E
    from .conformance import divergent, isolated, run_suite, score_suite
    from .experiment import dump
    from .suite import by_id
    out, work = Path(args.out), Path(args.work)
    out.mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    p = E.Paths.load(args.engines)
    batch = run_suite(p, work / "batch", log=lambda m: print("batch" + m, flush=True))
    ids = [c["id"] for c in batch["cases"]]
    iso = isolated(p, work / "isolated", ids)                 # primary verdicts: one rule, one event
    engines = list(batch["verdicts"])
    res = dict(batch)
    res["verdicts"] = {e: {cid: iso[cid][e] for cid in ids} for e in engines}
    context = sorted((cid, e, batch["verdicts"][e][cid], iso[cid][e]) for cid in ids for e in engines
                     if batch["verdicts"][e][cid] != iso[cid][e])
    div = divergent(res)
    exp = {c["id"]: c for c in res["cases"]}
    # how many SigmaHQ Windows rules can meet each divergence, from their text alone
    from collections import Counter

    from .experiment import windows_rules
    from .rules import exposure, index_rules
    sigma = Path(args.sigma)
    rules = windows_rules(index_rules(sigma))
    expo = {rid: sorted(exposure(yaml.safe_load((sigma / r.path).read_text(encoding="utf-8")) or {}))
            for rid, r in sorted(rules.items())}
    _csv(out / "exposure.csv", ["rule_id", "rule_path", "exposure"],
         ([rid, rules[rid].path, "; ".join(v)] for rid, v in expo.items()))
    expo_counts = dict(sorted(Counter(x for v in expo.values() for x in v).items()))
    _csv(out / "suite_verdicts.csv", ["case", "group", "expected", "spec"] + engines,
         ([cid, exp[cid]["group"], "" if exp[cid]["expected"] is None else str(exp[cid]["expected"]).lower(),
           exp[cid]["spec"]] + [res["verdicts"][e][cid] for e in engines] for cid in ids))
    dump(out / "suite.json", {"cases": len(ids), "decided": sum(c["expected"] is not None for c in res["cases"]),
                              "score": score_suite(res), "divergent": div,
                              "exposure": {"windows_rules": len(rules), "rules_per_feature": expo_counts},
                              "context_dependent": [list(x) for x in context],
                              "errors": {e: dict(sorted(v.items())) for e, v in batch["errors"].items()}})
    rep = Path(args.reproducers)
    rep.mkdir(parents=True, exist_ok=True)
    cases = by_id()
    for cid in div:
        d = rep / cid
        d.mkdir(exist_ok=True)
        c = cases[cid]
        (d / "rule.yml").write_text(c.rule_yaml(), encoding="utf-8")
        (d / "event.json").write_text(json.dumps(c.event, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
        verdict = {"case": cid, "spec": c.spec, "expected": c.expected,
                   "verdicts": {e: res["verdicts"][e][cid] for e in engines},
                   "errors": {e: batch["errors"][e][cid] for e in engines if cid in batch["errors"][e]}}
        (d / "verdicts.yml").write_text(yaml.safe_dump(verdict, sort_keys=False, allow_unicode=True), encoding="utf-8")
    print(json.dumps(score_suite(res), indent=1))
    print(f"{len(div)} divergent cases; context-dependent: {context}")
    print(f"phase B done in {time.time() - t0:.0f}s", flush=True)
    return 0


def _phase_c(args) -> int:
    from . import engines as E
    from .experiment import dump, phase_corpora
    from .rules import index_rules
    out, sigma = Path(args.out), Path(args.sigma)
    out.mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    res = phase_corpora(sigma, E.Paths.load(args.engines), [Path(r) for r in args.corpus], Path(args.work),
                        log=lambda m: print(m, flush=True), skip=tuple(args.skip))
    idx = index_rules(sigma)
    _departures(out / "corpora_departures.csv", res["agreement"]["rule_rows"], idx)
    keep = ("rules", "files", "duplicates", "records", "records_by_corpus", "channels", "skipped_engines", "loaded")
    dump(out / "corpora.json", {k: res[k] for k in keep}
         | {"rule_errors": {k: len(v) for k, v in res["rule_errors"].items()},
            "agreement": _agreement_summary(res["agreement"])})
    if args.dump:
        dump(Path(args.dump), {k: res[k] for k in ("matches", "logs", "sha256", "duplicate_files", "rule_errors")})
    print(json.dumps(_agreement_summary(res["agreement"])["per_engine"], indent=1))
    print(f"phase C done in {time.time() - t0:.0f}s", flush=True)
    return 0


def _report(args) -> int:
    from .report import build
    build(Path(args.results), Path(args.figures), Path(args.readme) if args.readme else None)
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="sigconf", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(a, work):
        a.add_argument("--sigma", default=".cache/sigma")
        a.add_argument("--engines", default=".cache/engines.json", help="engine paths (scripts/build_engines.sh)")
        a.add_argument("--work", default=work)
        a.add_argument("--out", default="results")
        a.add_argument("--dump", help="also write every match and engine log (JSON) to this file")

    a = sub.add_parser("regression", help="phase A: every engine on SigmaHQ's regression samples")
    common(a, ".cache/work-regression")
    a.add_argument("--converter-log", help="sigma-to-hayabusa-converter's log, to name why a rule was not converted")
    a.set_defaults(func=_phase_a)
    aa = sub.add_parser("attribute", help="phase A again from its outputs: attribute each miss to a layer")
    common(aa, ".cache/work-regression")
    aa.add_argument("--converter-log")
    aa.set_defaults(func=_phase_a_attribute)
    b = sub.add_parser("suite", help="phase B: the spec-derived conformance cases")
    common(b, ".cache/work-suite")
    b.add_argument("--reproducers", default="reproducers")
    b.set_defaults(func=_phase_b)
    c = sub.add_parser("corpora", help="phase C: every engine on public EVTX attack corpora")
    common(c, ".cache/work-corpora")
    c.add_argument("--corpus", action="append", required=True, help="a corpus directory (repeatable)")
    c.add_argument("--skip", action="append", default=["rsigma/native"], help="engine/mode to leave out")
    c.set_defaults(func=_phase_c)
    r = sub.add_parser("report", help="figures and README tables from results/")
    r.add_argument("--results", default="results")
    r.add_argument("--figures", default="docs/figures")
    r.add_argument("--readme", default="README.md")
    r.set_defaults(func=_report)
    args = ap.parse_args(argv)
    # Engines run in their own working directories, so every folder they are handed must be absolute.
    for name in ("work", "out", "dump", "reproducers"):
        if getattr(args, name, None):
            setattr(args, name, os.path.abspath(getattr(args, name)))
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
