"""Why an engine misses a regression test.

Each miss is put in the first layer that explains it:

* **L0 rule loading**: the engine (or Hayabusa's converter) rejected or skipped the rule;
* **L1 log source**: the rule was loaded but not applied to the sample's channel or event ID;
* **L2 field mapping**: a field the rule uses is not where the engine looks for it;
* **L3 matching**: the rule was applied to the right fields and still gave another verdict.

The checks read each engine's own artefacts (Chainsaw's linter and mapping file, the converter's
log and output), so a cause is only named where the engine's own material shows it.
"""

from __future__ import annotations

import csv
import re
import subprocess
from collections import Counter, defaultdict
from pathlib import Path

import yaml

from .engines import clean, json_field_issues

ANSI = re.compile(r"\x1b\[[0-9;]*m")


def rule_fields(doc: dict) -> set[str]:
    out = set()
    for name, item in (doc.get("detection") or {}).items():
        if name in ("condition", "timeframe"):
            continue
        for m in (item if isinstance(item, list) else [item]):
            if isinstance(m, dict):
                out.update(k.split("|")[0] for k in m if k.split("|")[0])
    return out


def chainsaw_lint(chainsaw: str, rules_dir: Path) -> dict[str, str]:
    cp = subprocess.run([chainsaw, "lint", "--kind", "sigma", str(rules_dir)], capture_output=True, text=True)
    out = {}
    for line in ANSI.sub("", cp.stdout + cp.stderr).splitlines():
        m = re.search(r"([0-9a-f-]{36})\.yml:\s*(.*)", line)
        if m:
            out[m.group(1)] = clean(m.group(2).strip())
    return out


def chainsaw_mapping(path: Path) -> dict:
    doc = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    targets = {f["from"]: f.get("to", "") for g in doc.get("groups", []) for f in g.get("fields", []) if "from" in f}
    pre = (doc.get("extensions") or {}).get("preconditions") or []
    return {"exclusions": set(doc.get("exclusions") or []), "fields": set(targets), "targets": targets,
            "preconditions": pre}


def _resolve(nested: dict, path: str):
    cur = nested
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _value_ok(want, got) -> bool:
    wants = want if isinstance(want, list) else [want]
    return any(str(w) == "*" and got is not None or str(w) == str(got) for w in wants)


FLAT_NAME = {"Provider": "Provider_Name"}       # Chainsaw's mapping name -> the flat event's name


def precondition_admits(filters, ev: dict) -> bool:
    """Chainsaw precondition filters: a map (AND) or a list of maps (OR); keys may be `int(Field)`."""
    for f in (filters if isinstance(filters, list) else [filters]):
        ok = True
        for k, v in f.items():
            name = re.sub(r"^int\((.*)\)$", r"\1", k)
            ok = ok and _value_ok(v, ev.get(FLAT_NAME.get(name, name)))
        if ok:
            return True
    return False


def chainsaw_preconditions_for(logsource: dict, pre: list, rule_id: str | None = None) -> list:
    """The filters of every precondition whose selector (`logsource.<key>` or a rule `id`) picks the rule."""
    out = []
    for p in pre:
        cond = p.get("for") or {}

        def picks(k, v):
            if k == "id":
                return rule_id is not None and str(v) == rule_id
            return k.startswith("logsource.") and logsource.get(k.split(".", 1)[1]) == v

        if cond and all(picks(k, v) for k, v in cond.items()):
            out.append(p.get("filter"))
    return out


def converter_failures(log: Path, sigma_root: Path) -> dict[str, str]:
    """Rule path (relative to the SigmaHQ root) -> the converter's reason for skipping a variant."""
    out: dict[str, str] = {}
    root = str(Path(sigma_root).resolve())
    for line in Path(log).read_text(errors="replace").splitlines():
        m = re.search(r"\[(/[^\]]+\.yml)\]:?\s*(.*)", line)
        if not m or "ERROR" not in line and "WARNING" not in line:
            continue
        path = m.group(1)
        for prefix in (root, str(sigma_root)):
            if path.startswith(prefix):
                path = path[len(prefix):].lstrip("/")
        reason = re.sub(r"\{.*\}", "{...}", m.group(2)).replace("Conversion skipped.", "").strip(" .")
        reason = clean(reason)
        out.setdefault(path, reason)
    return out


def converted_channels(converted_dir: Path) -> dict[str, set[str]]:
    """SigmaHQ rule id -> the channels its converted copies select (from their Channel conditions)."""
    out: dict[str, set[str]] = defaultdict(set)
    for p in sorted(Path(converted_dir).rglob("*.yml")):
        try:
            doc = yaml.safe_load(p.read_text(encoding="utf-8"))
        except yaml.YAMLError:
            continue
        orig = next((str(x.get("id")) for x in (doc.get("related") or []) if x.get("type") == "derived"), None)
        if not orig:
            continue
        chans = set()
        for item in (doc.get("detection") or {}).values():
            for m in (item if isinstance(item, list) else [item]):
                if isinstance(m, dict) and "Channel" in m:
                    v = m["Channel"]
                    chans.update(map(str, v if isinstance(v, list) else [v]))
        out[orig].update(chans or {"*"})
    return out


def hints(doc: dict, events: list[dict]) -> str:
    """What about the rule and the sample makes matching delicate (a hint for the reader, not a proof)."""
    from .rules import features_of
    out = []
    fields = rule_fields(doc)
    feats = features_of(doc)
    if "keywords" in feats:
        out.append("keyword search")
    for ev in events:
        for f in sorted(fields):
            v = ev.get(f)
            if isinstance(v, bool):
                out.append(f"boolean field {f}")
            elif isinstance(v, list):
                out.append(f"list-valued field {f}")
    if "cond:not" in feats and any(f not in ev for ev in events for f in fields):
        out.append("negated selection on a field absent from the event")
    return "; ".join(dict.fromkeys(out))


def attribute(tests_csv: Path, sigma_root: Path, idx: dict, records_by_file: dict, *, chainsaw_lint_out: dict,
              chainsaw_map: dict, conv_fail: dict, conv_chan: dict, rule_errors: dict) -> list[dict]:
    rows = []
    with open(tests_csv, encoding="utf-8") as fh:
        tests = list(csv.DictReader(fh))
    engines = [c for c in tests[0] if "/" in c]
    for t in tests:
        rid, sample, expected = t["rule_id"], t["sample"], int(t["expected"])
        info = idx[rid]
        doc = yaml.safe_load((sigma_root / info.path).read_text(encoding="utf-8"))
        fields = rule_fields(doc)
        recs = records_by_file.get(sample, [])
        evs = [r.flat for r in recs]
        chans = {str(e.get("Channel")) for e in evs}
        for eng in engines:
            got = int(t[eng])
            if got == expected:
                continue
            row = {"engine": eng, "rule_id": rid, "rule_path": info.path, "sample": sample, "expected": expected,
                   "got": got, "layer": "", "cause": "", "detail": ""}
            if got > 0:
                row.update(layer="count", cause="other match count")
            elif eng.endswith("/harness"):            # same routing and flat fields for every engine: L0, L2 or L3
                conv = json_field_issues(eng.split("/")[0], fields)
                if rid in rule_errors.get(eng, {}):
                    row.update(layer="L0", cause="rejected by the engine", detail=rule_errors[eng][rid])
                elif conv:
                    row.update(layer="L2", cause="the engine renames or remaps a JSON field", detail=conv)
                else:
                    row.update(layer="L3", cause="matching", detail=hints(doc, evs))
            elif eng.startswith("chainsaw"):
                missing = sorted(f for f in fields if f not in chainsaw_map["fields"])
                # a mapped field whose target path is absent from every event though the event has the field
                wrong = sorted(f"{f} -> {chainsaw_map['targets'][f]}" for f in fields
                               if f in chainsaw_map["targets"] and any(f in e for e in evs)
                               and all(_resolve(r.nested, chainsaw_map["targets"][f]) is None for r in recs))
                pre = chainsaw_preconditions_for(info.logsource, chainsaw_map["preconditions"], rid)
                if rid in chainsaw_lint_out:
                    row.update(layer="L0", cause="rejected by Chainsaw", detail=chainsaw_lint_out[rid])
                elif info.title in chainsaw_map["exclusions"]:
                    row.update(layer="L0", cause="excluded by the mapping file", detail=info.title)
                elif pre and not any(precondition_admits(f, e) for f in pre for e in evs):
                    row.update(layer="L1", cause="mapping precondition excludes the sample's events",
                               detail=str(pre)[:200])
                elif missing:
                    row.update(layer="L2", cause="field not in the mapping file", detail=", ".join(missing))
                elif wrong:
                    row.update(layer="L2", cause="mapping points to a path absent from the event",
                               detail=", ".join(wrong))
                else:
                    row.update(layer="L3", cause="unexplained by loading, preconditions or mapping")
            elif eng.startswith("hayabusa"):
                have = conv_chan.get(rid, set())
                err = rule_errors.get(eng, {}).get(rid)
                if not have:
                    row.update(layer="L0", cause="not converted", detail=conv_fail.get(info.path, "no converted copy"))
                elif err:
                    row.update(layer="L0", cause="disabled by Hayabusa's rule configuration", detail=err)
                elif "*" not in have and not (have & chans):
                    row.update(layer="L1", cause="converted only for other channels",
                               detail=f"converted for {sorted(have)}; sample {sorted(chans)}; "
                                      + conv_fail.get(info.path, ""))
                else:
                    row.update(layer="L2/L3", cause="converted for the sample's channel, still silent",
                               detail=f"converted for {sorted(have)}")
            elif rid in rule_errors.get(eng, {}):
                row.update(layer="L0", cause="rejected by the engine", detail=rule_errors[eng][rid])
            elif eng == "rsigma/native":
                row.update(layer="L2", cause="EVTX read as nested Event.System / Event.EventData",
                           detail="flat SigmaHQ field names are not found")
            else:
                row.update(layer="L3", cause="matching", detail=hints(doc, evs))
            rows.append(row)
    return rows


def summarise(rows: list[dict]) -> dict:
    out: dict = defaultdict(Counter)
    for r in rows:
        out[r["engine"]][f'{r["layer"]}: {r["cause"]}'] += 1
    return {k: dict(sorted(v.items(), key=lambda kv: -kv[1])) for k, v in sorted(out.items())}
