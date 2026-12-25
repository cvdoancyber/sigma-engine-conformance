"""The study.

Phase A, regression corpus: every SigmaHQ regression test says that rule R matches sample S
exactly k times (checked in SigmaHQ's CI with one engine). Every engine is run on every sample,
natively and through the harness, and each test is scored: exact (k matches), fires (at least
one), silent (none), or not loaded (the engine rejected or skipped the rule).

Phase C, attack corpora: the same engines on public EVTX attack samples with every Windows
rule; agreement is measured per (rule, record) pair.
"""

from __future__ import annotations

import json
import os
import shutil
import time
from collections import Counter, defaultdict
from pathlib import Path

import yaml

from . import engines as E
from .evtxflat import file_sha256, read_evtx
from .regression import load_tests
from .rules import index_rules
from .thor import Thor

SKIP_STATUS = ("deprecated", "unsupported")


def windows_rules(idx: dict) -> dict:
    return {rid: r for rid, r in idx.items() if r.logsource.get("product") == "windows"
            and r.status not in SKIP_STATUS and not r.is_correlation}


def stage_rules(sigma_root: Path, rules: dict, dest: Path) -> dict[str, Path]:
    """One file per rule, named by id (rule files can share names across directories)."""
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    out = {}
    for rid, r in sorted(rules.items()):
        target = dest / f"{rid}.yml"
        shutil.copyfile(sigma_root / r.path, target)        # copies: some engines skip symlinks
        out[rid] = target
    return out


def stage_converted(converted: Path, keep: set[str], dest: Path) -> dict[str, str]:
    """Hayabusa's converted copies of the kept rules; returns converted id -> SigmaHQ id."""
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    out = {}
    for p in sorted(converted.rglob("*.yml")):
        try:
            doc = yaml.safe_load(p.read_text(encoding="utf-8"))
        except yaml.YAMLError:
            continue
        if not isinstance(doc, dict):
            continue
        orig = next((str(x.get("id")) for x in doc.get("related") or [] if x.get("type") == "derived"), None)
        if orig in keep:
            rel = p.relative_to(converted)
            target = dest / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(p, target)
            out[str(doc.get("id"))] = orig
    return out


def route_events(records, rules: dict, thor: Thor):
    """Harness view: flat events, the rule ids each is routed to, and route field aliases."""
    routes = {rid: thor.routes(r.logsource) for rid, r in rules.items()}
    by_route = defaultdict(list)
    for rid, rs in routes.items():
        for rt in rs:
            by_route[rt].append(rid)
    events, routing = [], []
    for rec in records:
        ev = dict(rec.flat)
        ids = []
        for rt, rids in by_route.items():
            if rt.admits(ev):
                ids += rids
                for src_field, dst_field in rt.fieldmap:       # e.g. Image -> NewProcessName on 4688
                    if src_field not in ev and dst_field in ev:
                        ev[src_field] = ev[dst_field]
        events.append(ev)
        routing.append(sorted(set(ids)))
    return events, routing, routes


def _to_matches(run: E.Run, records) -> set:
    return {(rid, records[n].file, records[n].record_id) for rid, n in run.matches}


def _hayabusa_list(path: Path) -> set[str]:
    """Rule ids listed in a hayabusa-rules config file (first token of each line; # starts a comment)."""
    if not path.exists():
        return set()
    return {line.split()[0] for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")}


def hayabusa_native_errors(rules: dict, conv: dict, config: Path, noisy_enabled: bool) -> dict[str, str]:
    """SigmaHQ rules that Hayabusa's native run does not evaluate: no converted copy, or every converted copy
    listed in hayabusa-rules' exclude_rules.txt (or noisy_rules.txt, unless noisy rules are enabled)."""
    copies: dict[str, set] = {}
    for cid, orig in conv.items():
        copies.setdefault(orig, set()).add(cid)
    excl, noisy = _hayabusa_list(config / "exclude_rules.txt"), _hayabusa_list(config / "noisy_rules.txt")
    out = {}
    for rid in rules:
        cids = copies.get(rid, set())
        if not cids:
            out[rid] = "no converted copy"
        elif cids <= excl:
            out[rid] = "every converted copy is in hayabusa-rules config/exclude_rules.txt"
        elif not noisy_enabled and cids <= excl | noisy:
            out[rid] = "disabled as noisy (hayabusa-rules config/noisy_rules.txt)"
    return out


NATIVE = ("chainsaw/native", "hayabusa/native", "hayabusa/native-all", "zircolite/native", "rsigma/native")
HARNESS = ("sigma-rust/harness", "pysigma/harness", "rsigma/harness", "zircolite/harness", "chainsaw/harness",
           "hayabusa/harness")


def run_engines(paths: E.Paths, corpus_root: Path, evidence: list[Path], records: list, rules: dict, staged: dict,
                conv: dict, thor: Thor, log=print, hayabusa_rules: Path | None = None,
                skip: tuple[str, ...] = ()) -> dict[str, E.Run]:
    """Every engine in both modes; harness matches are mapped back to (rule, file, EventRecordID)."""
    rules_dir = next(iter(staged.values())).parent
    events, routing, _ = route_events(records, rules, thor)
    runs: dict[str, E.Run] = {}
    t = time.time()
    hp = E.Paths(**{**paths.__dict__, "hayabusa_converted": str(hayabusa_rules)}) if hayabusa_rules else paths
    ident = {rid: rid for rid in staged}
    todo = {
        "chainsaw/native": lambda: E.chainsaw_native(paths, evidence, corpus_root, rules_dir),
        "hayabusa/native": lambda: E.hayabusa_native(hp, evidence, corpus_root, conv),
        "hayabusa/native-all": lambda: E.hayabusa_native(hp, evidence, corpus_root, conv, all_rules=True),
        "zircolite/native": lambda: E.zircolite_native(paths, evidence, corpus_root, [rules_dir]),
        "rsigma/native": lambda: E.rsigma_native(paths, evidence, corpus_root, rules_dir),
        "sigma-rust/harness": lambda: E.sigma_rust_harness(paths, staged, events, routing),
        "pysigma/harness": lambda: E.pysigma_harness(paths, staged, events, routing),
        "rsigma/harness": lambda: E.rsigma_harness(paths, rules_dir, events, routing, ident),
        "zircolite/harness": lambda: E.zircolite_harness(paths, rules_dir, events, routing),
        "chainsaw/harness": lambda: E.chainsaw_harness(paths, rules_dir, events, routing),
        "hayabusa/harness": lambda: E.hayabusa_harness(paths, rules_dir, events, routing),
    }
    from .attribution import chainsaw_lint, chainsaw_mapping
    for name, fn in todo.items():
        if name in skip:
            continue
        r = fn()
        if name.endswith("/harness"):
            r.matches = _to_matches(r, records)
        elif name == "chainsaw/native":            # what Chainsaw's linter rejects or its mapping excludes
            excl = chainsaw_mapping(Path(paths.chainsaw_mapping))["exclusions"]
            r.errors = chainsaw_lint(paths.chainsaw, rules_dir)
            r.errors.update({rid: "excluded by the mapping file" for rid, ri in rules.items() if ri.title in excl})
        elif name.startswith("hayabusa/native"):
            r.errors = hayabusa_native_errors(rules, conv, Path(paths.hayabusa_rules_config),
                                              noisy_enabled=name.endswith("-all"))
        runs[name] = r
        log(f"  {name}: {len(r.matches)} matches, {len(r.errors)} rule errors ({time.time() - t:.0f}s)")
    return runs


def score_regression(tests, runs: dict[str, E.Run], records_by_file: dict) -> dict:
    per_test = []
    for t in tests:
        row = {"rule": t.rule_id, "file": t.path, "expected": t.match_count}
        recs = {r.record_id for r in records_by_file.get(t.path, [])}
        for name, run in runs.items():
            n = sum(1 for (rid, f, rec) in run.matches if rid == t.rule_id and f == t.path and rec in recs)
            row[name] = n
        per_test.append(row)
    summary = {}
    for name in runs:
        c = Counter()
        for row in per_test:
            n = row[name]
            c["exact" if n == row["expected"] else "fires" if n > 0 else "silent"] += 1
            c["fires_any"] += n > 0
        summary[name] = dict(c)
    return {"tests": len(per_test), "summary": summary, "per_test": per_test}


def _prepare(sigma_root: Path, paths: E.Paths, work: Path):
    idx = index_rules(sigma_root)
    rules = windows_rules(idx)
    staged = stage_rules(sigma_root, rules, work / "rules")
    conv = stage_converted(Path(paths.hayabusa_converted), set(rules), work / "hayabusa-rules")
    thor = Thor.load(sigma_root / "tests" / "thor.yml")
    return idx, rules, staged, conv, thor


def _summary(runs: dict, rules: dict, staged: dict) -> dict:
    from .analysis import agreement
    from .attribution import rule_fields
    fields = {rid: rule_fields(yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {})
              for rid, path in staged.items()}
    json_fields = {}
    for name in runs:
        if name.endswith("/harness"):
            issues = {rid: E.json_field_issues(name.split("/")[0], f) for rid, f in fields.items()}
            json_fields[name] = {rid: why for rid, why in issues.items() if why}
    return agreement({k: v.matches for k, v in runs.items()}, set(rules),
                     errors={k: v.errors for k, v in runs.items()}, json_fields=json_fields)


def phase_regression(sigma_root: Path, paths: E.Paths, work: Path, log=print) -> dict:
    idx, rules, staged, conv, thor = _prepare(sigma_root, paths, work)
    tests = [t for t in load_tests(sigma_root) if t.kind == "evtx" and t.rule_id in rules]
    evidence = sorted({sigma_root / t.path for t in tests})
    records = []
    by_file = {}
    for f in evidence:
        rs = read_evtx(f, sigma_root)
        by_file[str(f.relative_to(sigma_root))] = rs
        records += rs
    log(f"{len(rules)} Windows rules, {len(tests)} regression tests, {len(evidence)} samples, {len(records)} records")
    runs = run_engines(paths, sigma_root, evidence, records, rules, staged, conv, thor, log,
                       hayabusa_rules=work / "hayabusa-rules")
    scored = score_regression(tests, runs, by_file)
    return {"rules": len(rules), "samples": len(evidence), "records": len(records),
            "hayabusa_converted_rules": len(conv), "scored": scored,
            "loaded": {k: v.loaded for k, v in runs.items()},
            "rule_errors": {k: v.errors for k, v in runs.items() if v.errors},
            "agreement": _summary(runs, rules, staged),
            "matches": {k: sorted(map(list, v.matches)) for k, v in runs.items()},
            "logs": {k: v.log for k, v in runs.items()},
            "sha256": {str(f.relative_to(sigma_root)): file_sha256(f) for f in evidence}}


def collect_evidence(roots: list[Path]) -> tuple[list[Path], list[tuple[str, str]], dict[str, str]]:
    """Every .evtx file under the roots, de-duplicated by SHA-256 (the first path in sorted order is kept)."""
    files = sorted(f for r in roots for f in Path(r).rglob("*")
                   if f.is_file() and f.suffix.lower() == ".evtx" and ".git" not in f.parts)
    seen: dict[str, Path] = {}
    dups = []
    for f in files:
        h = file_sha256(f)
        if h in seen:
            dups.append((str(f), str(seen[h])))
        else:
            seen[h] = f
    return list(seen.values()), dups, {str(f): h for h, f in seen.items()}


def phase_corpora(sigma_root: Path, paths: E.Paths, roots: list[Path], work: Path, log=print,
                  skip: tuple[str, ...] = ("rsigma/native",)) -> dict:
    idx, rules, staged, conv, thor = _prepare(sigma_root, paths, work)
    roots = [Path(r).resolve() for r in roots]       # file names in the results are relative to these
    common = Path(os.path.commonpath([str(r) for r in roots]))
    evidence, dups, sha = collect_evidence(roots)
    records = []
    for f in evidence:
        records += read_evtx(f, common)
    chans = Counter(str(r.flat.get("Channel")) for r in records)
    log(f"{len(rules)} Windows rules, {len(evidence)} unique EVTX files ({len(dups)} duplicates), "
        f"{len(records)} records")
    runs = run_engines(paths, common, evidence, records, rules, staged, conv, thor, log,
                       hayabusa_rules=work / "hayabusa-rules", skip=skip)
    return {"rules": len(rules), "files": len(evidence), "duplicates": len(dups), "records": len(records),
            "records_by_corpus": dict(Counter(r.file.split("/")[0] for r in records)),
            "channels": dict(chans.most_common()), "skipped_engines": list(skip),
            "loaded": {k: v.loaded for k, v in runs.items()},
            "rule_errors": {k: v.errors for k, v in runs.items() if v.errors},
            "agreement": _summary(runs, rules, staged),
            "matches": {k: sorted(map(list, v.matches)) for k, v in runs.items()},
            "logs": {k: v.log for k, v in runs.items()},
            "sha256": {str(Path(f).resolve().relative_to(common)): h for f, h in sha.items()},
            "duplicate_files": [[str(Path(a).resolve().relative_to(common)), str(Path(b).resolve().relative_to(common))]
                                for a, b in dups]}


def dump(path: Path, obj) -> None:
    path.write_text(json.dumps(obj, indent=1, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
