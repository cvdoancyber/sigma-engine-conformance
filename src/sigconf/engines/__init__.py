"""Adapters: each runs one engine and returns its matches as (SigmaHQ rule id, file, EventRecordID).

Two modes:

* **native**: the engine reads the EVTX files itself, configured the way its documentation
  recommends for SigmaHQ rules on Windows event logs (its own log source and field mapping);
* **harness**: the engine sees the same flattened events (`evtxflat.flatten`) and the harness
  keeps only (rule, event) pairs that SigmaHQ's THOR routing allows, so differences come from
  rule loading and matching alone.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

Match = tuple[str, str, int]          # (rule id, file relative to the corpus root, EventRecordID)


@dataclass
class Paths:
    """Where the engines and their configuration live (written by scripts/build_engines.sh)."""
    chainsaw: str = ""
    chainsaw_mapping: str = ""
    hayabusa: str = ""
    hayabusa_home: str = ""           # hayabusa checkout (its ./config holds the output profiles)
    hayabusa_rules_config: str = ""   # hayabusa-rules/config
    hayabusa_converted: str = ""      # SigmaHQ rules converted by sigma-to-hayabusa-converter
    zircolite: str = ""               # zircolite checkout (zircolite.py)
    python: str = ""                  # interpreter of the engines' virtualenv
    rsigma: str = ""
    sigma_rust_runner: str = ""

    @classmethod
    def load(cls, path) -> Paths:
        return cls(**json.loads(Path(path).read_text()))


@dataclass
class Run:
    matches: set = field(default_factory=set)
    loaded: int | None = None          # rules the engine reported as loaded, when it says
    errors: dict = field(default_factory=dict)   # rule id -> load error, when the engine says
    log: str = ""


_ABS_PATH = re.compile(r"(?:/[^\s:()\[\]'\"/]+)+/([^\s:()\[\]'\"/]+)")


def clean(msg: str) -> str:
    """An engine message without machine paths: every absolute path is cut to its last component."""
    return _ABS_PATH.sub(r"\1", msg)


def _run(cmd, cwd=None, timeout=7200, env=None) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout,
                          env={**os.environ, **(env or {})})


def _link(src: Path, dst: Path) -> None:
    """A hard link where possible, else a copy (engines may skip symbolic links)."""
    try:
        os.link(src, dst)
    except OSError:
        import shutil
        shutil.copyfile(src, dst)


def _rel(path: str, root: Path) -> str:
    try:
        return str(Path(path).resolve().relative_to(root.resolve()))
    except ValueError:
        return str(path)


# ------------------------------------------------------------------------------------------ native
def chainsaw_native(p: Paths, evidence: list[Path], root: Path, rules: Path) -> Run:
    cmd = [p.chainsaw, "hunt", *map(str, evidence), "-s", str(rules), "--mapping", p.chainsaw_mapping,
           "--jsonl", "--skip-errors"]
    cp = _run(cmd)
    run = Run(log=cp.stderr[-4000:])
    for line in cp.stdout.splitlines():
        if not line.startswith("{"):
            continue
        d = json.loads(line)
        docs = [d["document"]] if "document" in d else d.get("documents", [])
        for doc in docs:
            rec = doc["data"]["Event"]["System"]["EventRecordID"]
            run.matches.add((d["id"], _rel(doc["path"], root), int(rec)))
    for line in cp.stderr.splitlines():
        if "Loaded" in line and "rules" in line:
            digits = [int(t) for t in line.replace("(", " ").split() if t.isdigit()]
            if digits:
                run.loaded = digits[0]
    return run


def hayabusa_native(p: Paths, evidence: list[Path], root: Path, converted_to_orig: dict,
                    all_rules: bool = False) -> Run:
    run = Run()
    with tempfile.TemporaryDirectory() as td:
        listing = Path(td) / "evtx"
        listing.mkdir()
        for i, f in enumerate(evidence):            # one directory of copies: one Hayabusa process
            _link(Path(f), listing / f"{i:06d}.evtx")
        names = {f"{i:06d}.evtx": _rel(str(f), root) for i, f in enumerate(evidence)}
        out = Path(td) / "out.jsonl"
        cmd = [p.hayabusa, "dfir-timeline", "-d", str(listing), "-r", p.hayabusa_converted,
               "-c", p.hayabusa_rules_config, "-w", "-q", "-N", "-K", "-U", "-O", "-C", "-Q",
               "-t", "jsonl", "-p", "verbose", "-o", str(out)]
        if all_rules:
            cmd += ["-n", "-D", "-u", "-L"]
        cp = _run(cmd, cwd=p.hayabusa_home)
        run.log = (cp.stdout + cp.stderr)[-4000:]
        if out.exists():
            for line in out.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                d = json.loads(line)
                orig = converted_to_orig.get(d.get("RuleID"))
                if orig:
                    run.matches.add((orig, names.get(Path(d["EvtxFile"]).name, d["EvtxFile"]), int(d["RecordID"])))
    return run


def zircolite_run(p: Paths, events_dir: Path, rules: list[Path], td: Path, extra: list[str]) -> tuple[list, dict, str]:
    """One Zircolite process. Zircolite keeps one rule per distinct SQL text (it drops the others before
    running), so the converted ruleset is saved too and every rule id is mapped to the ids that share
    its SQL: their verdicts are identical by construction.

    Returns (Zircolite's results, rule id -> ids with the same SQL, console and log text).
    """
    out, log = td / "out.json", td / "log.txt"
    home = Path(p.zircolite)
    cmd = [p.python, str(home / "zircolite.py"), "--events", str(events_dir), "-r", *map(str, rules),
           "-c", str(home / "config" / "config.yaml"),             # Zircolite's default, named in full
           "-sr", "-o", str(out), "-l", str(log), "-q", "-d", str(td / "db.sqlite"), *extra]
    cp = _run(cmd, cwd=td)                       # -sr writes the converted ruleset to the working directory
    text = (cp.stdout + cp.stderr) + (log.read_text(errors="replace") if log.exists() else "")
    results = json.loads(out.read_text(encoding="utf-8")) if out.exists() and out.stat().st_size else []
    by_sql: dict = {}
    for f in sorted(td.glob("ruleset-*.json")):
        for r in json.loads(f.read_text(encoding="utf-8")):
            if r.get("rule"):
                by_sql.setdefault(tuple(r["rule"]), []).append(str(r.get("id")))
    same = {rid: ids for ids in by_sql.values() for rid in ids}
    return results, same, text


def zircolite_native(p: Paths, evidence: list[Path], root: Path, rules: list[Path],
                     pipelines=("sysmon", "windows-logsources")) -> Run:
    run = Run()
    with tempfile.TemporaryDirectory() as td:
        listing = Path(td) / "ev"
        listing.mkdir()
        names = {}
        for i, f in enumerate(evidence):
            name = f"{i:06d}{Path(f).suffix}"
            _link(Path(f), listing / name)
            names[name] = _rel(str(f), root)
        extra = [x for pl in pipelines for x in ("-p", pl)]
        results, same, text = zircolite_run(p, listing, rules, Path(td), extra)
        run.log = text[-8000:]
        for r in results:
            for m in r.get("matches", []):
                where = (names.get(m.get("OriginalLogfile"), m.get("OriginalLogfile")), int(m["EventRecordID"]))
                for rid in same.get(str(r["id"]), [str(r["id"])]):
                    run.matches.add((rid, *where))
        run.loaded = len(same)
        for d in rules:
            for f in (Path(d).glob("*.yml") if Path(d).is_dir() else [Path(d)]):
                if f.stem not in same:
                    run.errors[f.stem] = "no SQL in Zircolite's converted ruleset"
    return run


def rsigma_native(p: Paths, evidence: list[Path], root: Path, rules: Path, pipelines=("sysmon",),
                  workers: int = 2) -> Run:
    """rsigma reads one EVTX file per process (its output does not name the file)."""
    from concurrent.futures import ThreadPoolExecutor
    run = Run()

    def one(f):
        cmd = [p.rsigma, "engine", "eval", "-r", str(rules), "-e", f"@{f}", "--output-format", "ndjson",
               "-q", "--include-event"] + [x for pl in pipelines for x in ("-p", pl)]
        return f, _run(cmd)

    with ThreadPoolExecutor(max_workers=workers) as ex:
        for f, cp in ex.map(one, evidence):
            for line in cp.stdout.splitlines():
                if line.startswith("{"):
                    d = json.loads(line)
                    ev = d.get("event") or {}
                    sysd = (ev.get("Event") or {}).get("System") or {}
                    rec = sysd.get("EventRecordID", ev.get("EventRecordID"))
                    if rec is not None:
                        run.matches.add((d["rule_id"], _rel(str(f), root), int(rec)))
            if cp.stderr.strip():
                run.log = cp.stderr[-2000:]
    return run


# ------------------------------------------------------------------------------------------ harness
def write_events(path: Path, events: list[dict]) -> None:
    """NDJSON, one flat event per line."""
    with open(path, "w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev) + "\n")


def write_routed(path: Path, groups_path: Path, events: list[dict], routing: list[list[str]]) -> None:
    """Events for the library runners: each line `{"__group":n,...}`, and one line per group listing the rule
    keys its events are routed to (events share a handful of routes, so the list is written once per group)."""
    gid: dict[tuple, int] = {}
    with open(path, "w", encoding="utf-8") as fh:
        for ev, keys in zip(events, routing, strict=True):
            g = gid.setdefault(tuple(keys), len(gid))
            body = json.dumps(ev)
            fh.write('{"__group":' + str(g) + ("," + body[1:] if len(body) > 2 else "}") + "\n")
    groups_path.write_text("".join(f"{g}\t{','.join(k)}\n" for k, g in gid.items()), encoding="utf-8")


def _chunks(n: int, workers: int) -> list[tuple[int, int]]:
    workers = max(1, min(workers, n or 1))
    size = -(-n // workers) if n else 0
    return [(i, min(i + size, n)) for i in range(0, n, size)] if n else [(0, 0)]


def _runner_parallel(cmd_for, events: list[dict], routing: list[list[str]], workers: int, name: str) -> Run:
    """Run a library runner on contiguous slices of the events in parallel; matches keep global line numbers."""
    from concurrent.futures import ThreadPoolExecutor
    run = Run()

    def one(span):
        a, b = span
        with tempfile.TemporaryDirectory() as td:
            grp, evp = Path(td) / "groups.tsv", Path(td) / "events.ndjson"
            write_routed(evp, grp, events[a:b], routing[a:b])
            return a, _run(cmd_for(td, grp, evp))

    with ThreadPoolExecutor(max_workers=workers) as ex:
        results = list(ex.map(one, _chunks(len(events), workers)))
    for a, cp in results:
        run.log = cp.stderr[-2000:]
        if cp.returncode:
            raise RuntimeError(f"{name} runner failed: {cp.stderr[-1000:]}")
        for line in cp.stdout.splitlines():
            parts = line.split("\t")
            if parts[0] == "MATCH":
                run.matches.add((parts[1], a + int(parts[2])))
            elif parts[0] == "RULE_ERROR":
                run.errors[parts[1]] = clean(parts[2])
            elif parts[0] == "MATCH_ERROR":
                run.errors.setdefault(parts[1], "match error: " + parts[3])
    return run


def sigma_rust_harness(p: Paths, rules: dict[str, Path], events: list[dict], routing: list[list[str]],
                       workers: int | None = None) -> Run:
    with tempfile.TemporaryDirectory() as td:
        lst = Path(td) / "rules.tsv"
        lst.write_text("".join(f"{k}\t{v}\n" for k, v in rules.items()))
        return _runner_parallel(lambda _td, grp, evp: [p.sigma_rust_runner, str(lst), str(grp), str(evp)],
                                events, routing, workers or os.cpu_count() or 1, "sigma-rust")


PYSIGMA_RUNNER = r'''
import json, sys, datetime
from sigma.collection import SigmaCollection
from sigma.matching.compiler import MatchCompiler
from sigma.matching.event import Event, EventLogSource
from sigma.matching.rule_matcher import SigmaRuleMatcher
rules = {}
comp = MatchCompiler()
for line in open(sys.argv[1], encoding="utf-8"):
    key, path = line.rstrip("\n").split("\t", 1)
    try:
        coll = SigmaCollection.from_yaml(open(path, encoding="utf-8").read())
        rule = [r for r in coll.rules if r.__class__.__name__ == "SigmaRule"][0]
        rules[key] = SigmaRuleMatcher(rule, comp)
    except Exception as e:
        print("RULE_ERROR\t%s\t%s" % (key, (type(e).__name__ + ": " + str(e)).replace("\n", " ").replace("\t", " ")))
groups = {}
for line in open(sys.argv[2], encoding="utf-8"):
    gid, keys = line.rstrip("\n").split("\t", 1)
    groups[int(gid)] = [k for k in keys.split(",") if k]
ts = datetime.datetime(2000, 1, 1, tzinfo=datetime.timezone.utc)
for n, line in enumerate(open(sys.argv[3], encoding="utf-8")):
    data = json.loads(line)
    routed = groups.get(data.pop("__group"), [])
    ev = Event(timestamp=ts, logsource=EventLogSource(), data=data)
    for key in routed:
        m = rules.get(key)
        if m is None:
            continue
        try:
            if m.matches(ev) is not None:
                print("MATCH\t%s\t%d" % (key, n))
        except Exception as e:
            print("MATCH_ERROR\t%s\t%d\t%s" % (key, n, type(e).__name__))
'''


def pysigma_harness(p: Paths, rules: dict[str, Path], events: list[dict], routing: list[list[str]],
                    workers: int | None = None) -> Run:
    with tempfile.TemporaryDirectory() as td:
        lst, script = Path(td) / "rules.tsv", Path(td) / "runner.py"
        lst.write_text("".join(f"{k}\t{v}\n" for k, v in rules.items()))
        script.write_text(PYSIGMA_RUNNER)
        return _runner_parallel(lambda _td, grp, evp: [p.python, "-I", str(script), str(lst), str(grp), str(evp)],
                                events, routing, workers or os.cpu_count() or 1, "pySigma")


def rsigma_harness(p: Paths, rule_dir: Path, events: list[dict], routing: list[list[str]], idmap: dict) -> Run:
    """rsigma evaluates every rule on every event (no pipeline, no log source); routing is applied after."""
    run = Run()
    with tempfile.TemporaryDirectory() as td:
        evp = Path(td) / "events.ndjson"
        tagged = [{**ev, "__sigconf_line": i} for i, ev in enumerate(events)]
        write_events(evp, tagged)
        cp = _run([p.rsigma, "engine", "eval", "-r", str(rule_dir), "-e", f"@{evp}", "--output-format", "ndjson",
                   "--include-event"])
        run.log = cp.stderr[-4000:]
        run.errors = {idmap.get(k, k): v for k, v in _uuid_errors(cp.stderr).items()}
        allowed = {(k, i) for i, ks in enumerate(routing) for k in ks}
        for line in cp.stdout.splitlines():
            if line.startswith("{"):
                d = json.loads(line)
                key = idmap.get(d.get("rule_id"))
                n = (d.get("event") or {}).get("__sigconf_line")
                if key is not None and n is not None and (key, n) in allowed:
                    run.matches.add((key, int(n)))
    return run


# ------------------------------------------------------- harness mode for engines that read JSON
_NON_ALNUM = re.compile(r"[^A-Za-z0-9]")


def json_field_convention(engine: str, field: str) -> str | None:
    """Why an engine cannot see a field of a flat JSON event under the name a rule uses, if it cannot.

    Zircolite names a column after an unmapped key with every non-alphanumeric character removed
    (`Provider_Name` becomes `ProviderName`); Hayabusa's JSON reader takes the provider name from
    `SourceName` (the Winlogbeat/NXLog convention), not from `Provider_Name`."""
    if engine == "zircolite" and _NON_ALNUM.search(field):
        return f"Zircolite stores JSON key {field} as {_NON_ALNUM.sub('', field)}"
    if engine == "hayabusa" and field == "Provider_Name":
        return "Hayabusa's JSON reader takes Provider_Name from SourceName"
    return None


def json_field_issues(engine: str, fields: set[str]) -> str | None:
    found = [r for f in sorted(fields) if (r := json_field_convention(engine, f))]
    return "; ".join(found) if found else None
def _allowed(routing: list[list[str]]) -> set[tuple[str, int]]:
    return {(k, i) for i, ks in enumerate(routing) for k in ks}


def _rule_fields(rule_dir: Path) -> set[str]:
    import yaml
    out = set()
    for f in sorted(Path(rule_dir).glob("*.yml")):
        try:
            doc = yaml.safe_load(f.read_text(encoding="utf-8"))
        except yaml.YAMLError:
            continue
        for name, item in ((doc or {}).get("detection") or {}).items():
            if name in ("condition", "timeframe"):
                continue
            for m in (item if isinstance(item, list) else [item]):
                if isinstance(m, dict):
                    out.update(str(k).split("|")[0] for k in m if str(k).split("|")[0])
    return out


def _uuid_errors(text: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        m = re.search(r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.yml", line)
        if m:
            out.setdefault(m.group(1), clean(line.strip())[:300])
    return out


CHAINSAW_JSON_MAPPING = """---
name: sigma-engine-conformance pass-through mapping (flat JSON events)
kind: json
rules: sigma
groups:
  - name: Harness
    timestamp: SigconfTime
    filter:
      SigconfKind: harness
    fields:
"""


def chainsaw_harness(p: Paths, rule_dir: Path, events: list[dict], routing: list[list[str]]) -> Run:
    """Chainsaw on flat JSON events, with a mapping that passes every field name through unchanged."""
    run = Run()
    names = sorted(_rule_fields(rule_dir) | {k for ev in events for k in ev}
                   | {"SigconfLine", "SigconfKind", "SigconfTime"})
    with tempfile.TemporaryDirectory() as td:       # a .json file holding one array (Chainsaw's json kind)
        evp, mp = Path(td) / "events.json", Path(td) / "mapping.yml"
        tagged = [{**ev, "SigconfLine": i, "SigconfKind": "harness", "SigconfTime": "2000-01-01T00:00:00Z"}
                  for i, ev in enumerate(events)]
        evp.write_text(json.dumps(tagged), encoding="utf-8")
        fields = "".join(f"      - from: {json.dumps(n)}\n        to: {json.dumps(n)}\n" for n in names)
        mp.write_text(CHAINSAW_JSON_MAPPING + fields, encoding="utf-8")
        cp = _run([p.chainsaw, "hunt", str(evp), "-s", str(rule_dir), "--mapping", str(mp), "--jsonl", "--skip-errors"])
        lint = _run([p.chainsaw, "lint", "--kind", "sigma", str(rule_dir)])
    ok = _allowed(routing)
    for line in cp.stdout.splitlines():
        if line.startswith("{"):
            d = json.loads(line)
            for doc in ([d["document"]] if "document" in d else d.get("documents", [])):
                n = (doc.get("data") or {}).get("SigconfLine")
                if n is not None and (str(d.get("id")), int(n)) in ok:
                    run.matches.add((str(d.get("id")), int(n)))
    run.errors = _uuid_errors(re.sub(r"\x1b\[[0-9;]*m", "", lint.stdout + lint.stderr))
    run.log = (cp.stderr + lint.stdout + lint.stderr)[-6000:]
    if cp.returncode and not run.matches and not run.errors:       # no rule rejected, yet Chainsaw failed
        raise RuntimeError(f"chainsaw failed: {cp.stderr[-1000:]}")
    return run


def hayabusa_harness(p: Paths, rule_dir: Path, events: list[dict], routing: list[list[str]]) -> Run:
    """Hayabusa on JSON lines (`-J`) with the Sigma rules as they are (no conversion).

    Its JSON reader drops records without `Channel` and takes the record number from `RecordNumber`
    and the time from `@timestamp`; those are added (a real Channel is kept)."""
    run = Run()
    logs = Path(p.hayabusa_home) / "logs"
    before = set(logs.glob("errorlog-*.log")) if logs.exists() else set()
    with tempfile.TemporaryDirectory() as td:
        ev = Path(td) / "ev"
        ev.mkdir()
        with open(ev / "events.jsonl", "w", encoding="utf-8") as fh:
            for i, e in enumerate(events):
                fh.write(json.dumps({"Channel": "Microsoft-Windows-Sysmon/Operational", **e, "RecordNumber": i,
                                     "@timestamp": "2000-01-01T00:00:00.000Z"}) + "\n")
        out = Path(td) / "out.jsonl"
        cp = _run([p.hayabusa, "dfir-timeline", "-d", str(ev), "-J", "-r", str(rule_dir), "-c", p.hayabusa_rules_config,
                   "-w", "-q", "-N", "-K", "-U", "-O", "-C", "-n", "-D", "-u", "-L", "-t", "jsonl", "-p", "verbose",
                   "-o", str(out)], cwd=p.hayabusa_home)
        run.log = (cp.stdout + cp.stderr)[-4000:]
        ok = _allowed(routing)
        if out.exists():
            for line in out.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    d = json.loads(line)
                    key = (str(d.get("RuleID")), int(d.get("RecordID")))
                    if key in ok:
                        run.matches.add(key)
    for f in sorted(set(logs.glob("errorlog-*.log")) - before) if logs.exists() else []:
        lines = f.read_text(errors="replace").splitlines()
        f.unlink()
        for i, line in enumerate(lines):
            for rid, msg in _uuid_errors(line).items():
                nxt = lines[i + 1].strip() if i + 1 < len(lines) else ""
                run.errors.setdefault(rid, (msg + " " + nxt)[:300])
                run.log += "\n" + line + "\n" + nxt
    return run


def zircolite_harness(p: Paths, rule_dir: Path, events: list[dict], routing: list[list[str]]) -> Run:
    """Zircolite on JSON lines with no processing pipeline (rules converted to SQL as written).

    A rule absent from Zircolite's converted ruleset (no SQL) is reported as an error."""
    run = Run()
    with tempfile.TemporaryDirectory() as td:
        ev = Path(td) / "ev"
        ev.mkdir()
        write_events(ev / "events.json", [{**e, "SigconfLine": i} for i, e in enumerate(events)])
        results, same, text = zircolite_run(p, ev, [rule_dir], Path(td), ["-j"])
    ok = _allowed(routing)
    for r in results:
        for m in r.get("matches", []):
            n = next((v for k, v in m.items() if k.lower() == "sigconfline"), None)
            if n is None:
                continue
            for rid in same.get(str(r.get("id")), [str(r.get("id"))]):
                if (rid, int(n)) in ok:
                    run.matches.add((rid, int(n)))
    ids = {f.stem for f in Path(rule_dir).glob("*.yml")}
    run.errors = {rid: "no SQL in Zircolite's converted ruleset" for rid in ids if rid not in same}
    run.log = text[-6000:]
    run.loaded = len(same)
    return run
