"""Agreement between engines on a corpus, per (rule, file, EventRecordID) alert.

There is no ground truth on attack corpora, so engines are compared with each other and with a
reference: the alerts on which two independent harness implementations (pySigma's matcher and
rsigma) agree. Alerts that one of them reports and the other does not are *contested* and kept
apart. Each engine's departures from the reference are then attributed, rule by rule:

* L0: the engine rejected or skipped the rule (its own error output, linter, or converter);
* L1/L2: the engine's native run differs but its harness run (same engine, the harness's routing
  and flat fields) agrees with the reference, so the difference comes from the engine's own log
  source and field handling;
* L3: the harness run differs too, so the difference is in matching itself; except where the
  engine itself renames or remaps a field of the flat JSON event (L2, `engines.json_field_convention`).
"""

from __future__ import annotations

from collections import Counter, defaultdict

REF_A, REF_B = "pysigma/harness", "rsigma/harness"


def by_rule(matches: set) -> dict[str, set]:
    out: dict[str, set] = defaultdict(set)
    for rid, f, rec in matches:
        out[rid].add((f, rec))
    return out


def jaccard(a: set, b: set) -> float:
    u = a | b
    return round(len(a & b) / len(u), 4) if u else 1.0


def agreement(runs: dict, rules: set[str], errors: dict[str, dict] | None = None,
              native_loaded: dict[str, set] | None = None, json_fields: dict[str, dict] | None = None) -> dict:
    """runs: engine -> set of (rule, file, record); rules: the rule ids every engine was given;
    json_fields: engine -> rule id -> why that engine cannot see one of the rule's fields in flat JSON."""
    json_fields = json_fields or {}
    names = sorted(runs)
    union = set().union(*runs.values()) if runs else set()
    ref = runs[REF_A] & runs[REF_B] if REF_A in runs and REF_B in runs else set()
    contested = (runs[REF_A] ^ runs[REF_B]) if REF_A in runs and REF_B in runs else set()
    patterns = Counter(" + ".join(n for n in names if a in runs[n]) for a in union)
    pair = {a: {b: jaccard(runs[a], runs[b]) for b in names} for a in names}
    per = {}
    rb = {n: by_rule(runs[n]) for n in names}
    ref_r = by_rule(ref)
    con_r = by_rule(contested)
    for n in names:
        s = runs[n]
        per[n] = {"alerts": len(s), "in_reference": len(s & ref), "missed_reference": len(ref - s),
                  "extra": len(s - ref - contested), "contested": len(s & contested),
                  "recall": round(len(s & ref) / len(ref), 4) if ref else None,
                  "rules_firing": len(rb[n])}
    # rule-level attribution of departures from the reference
    rows = []
    errors = errors or {}
    for n in names:
        family = n.split("/")[0]
        harness = f"{family}/harness"
        for rid in sorted(rules):
            got, want = rb[n].get(rid, set()), ref_r.get(rid, set())
            con = con_r.get(rid, set())
            if (got - con) == (want - con):
                continue
            missed, extra = len(want - got - con), len((got - want) - con)
            if rid in errors.get(n, {}):
                layer, why = "L0", errors[n][rid]
            elif native_loaded is not None and n in native_loaded and rid not in native_loaded[n]:
                layer, why = "L0", "not loaded by the native configuration"
            elif n.endswith("/harness") and rid in json_fields.get(n, {}):
                layer, why = "L2", json_fields[n][rid]
            elif n.endswith("/harness"):
                layer, why = "L3", ""
            elif rid in json_fields.get(harness, {}):
                layer, why = "L1-L3", "the harness run of the same engine cannot see one of the rule's fields"
            elif harness in rb and (rb[harness].get(rid, set()) - con) == (want - con):
                layer, why = "L1/L2", "harness run of the same engine agrees with the reference"
            else:
                layer, why = "L3", "harness run of the same engine differs too"
            rows.append({"engine": n, "rule_id": rid, "reference": len(want), "engine_alerts": len(got),
                         "missed": missed, "extra": extra, "layer": layer, "why": why[:200]})
    layer_counts = defaultdict(Counter)
    for r in rows:
        layer_counts[r["engine"]][r["layer"]] += 1
    alert_layers = defaultdict(Counter)
    for r in rows:
        alert_layers[r["engine"]][r["layer"]] += r["missed"] + r["extra"]
    return {"engines": names, "alerts_union": len(union), "reference": len(ref), "contested": len(contested),
            "reference_rules": len(ref_r), "patterns": dict(sorted(patterns.items(), key=lambda kv: (-kv[1], kv[0]))),
            "jaccard": pair,
            "per_engine": per, "rules_departing": {k: dict(v) for k, v in sorted(layer_counts.items())},
            "alerts_departing": {k: dict(v) for k, v in sorted(alert_layers.items())}, "rule_rows": rows}
