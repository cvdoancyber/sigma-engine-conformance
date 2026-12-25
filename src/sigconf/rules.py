"""SigmaHQ rules: index by id, and the Sigma features each rule uses (for attributing divergences)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

RULE_DIRS = ("rules", "rules-emerging-threats", "rules-threat-hunting", "rules-dfir", "rules-compliance")
_ID = re.compile(r"^id:\s*['\"]?([0-9a-fA-F-]{36})", re.M)


@dataclass
class RuleInfo:
    id: str
    path: str                  # relative to the SigmaHQ root
    title: str
    level: str
    status: str
    logsource: dict
    features: frozenset = field(default_factory=frozenset)
    is_correlation: bool = False


def _walk_values(v, out: set):
    if isinstance(v, list):
        for x in v:
            _walk_values(x, out)
    elif v is None:
        out.add("value:null")
    elif isinstance(v, bool):
        out.add("value:bool")
    elif isinstance(v, (int, float)):
        out.add("value:number")
    elif isinstance(v, str):
        unesc = re.sub(r"\\[\\*?]", "", v)
        if "*" in unesc:
            out.add("value:wildcard*")
        if "?" in unesc:
            out.add("value:wildcard?")
        if re.search(r"\\[*?]", v):
            out.add("value:escaped-wildcard")
        if v == "":
            out.add("value:empty")
        if any(ord(c) > 127 for c in v):
            out.add("value:non-ascii")


def features_of(doc: dict) -> frozenset:
    out: set = set()
    det = doc.get("detection") or {}
    cond = det.get("condition", "")
    conds = cond if isinstance(cond, list) else [cond]
    for c in conds:
        c = str(c)
        if re.search(r"\b1 of\b", c):
            out.add("cond:1-of")
        if re.search(r"\ball of\b", c):
            out.add("cond:all-of")
        if re.search(r"\bnot\b", c):
            out.add("cond:not")
        if "|" in c:
            out.add("cond:aggregation")
        if len(conds) > 1:
            out.add("cond:list")
    for name, item in det.items():
        if name in ("condition", "timeframe"):
            continue
        maps = item if isinstance(item, list) else [item]
        if isinstance(item, (str, int)) or (isinstance(item, list) and item and not isinstance(item[0], dict)):
            out.add("keywords")
            _walk_values(item, out)
            continue
        for m in maps:
            if not isinstance(m, dict):
                out.add("keywords")
                _walk_values(m, out)
                continue
            if len(maps) > 1:
                out.add("selection:list-of-maps")
            for key, val in m.items():
                fieldname, *mods = str(key).split("|")
                if not fieldname:
                    out.add("keywords")
                if " " in fieldname:
                    out.add("field:space")
                if "." in fieldname:
                    out.add("field:dotted")
                for mod in mods:
                    out.add(f"mod:{mod}")
                _walk_values(val, out)
    return frozenset(out)


def index_rules(root: Path) -> dict[str, RuleInfo]:
    """Every rule of the rule directories, by id (correlation documents included, flagged)."""
    out: dict[str, RuleInfo] = {}
    for d in RULE_DIRS:
        for p in sorted((root / d).rglob("*.yml")):
            try:
                docs = [x for x in yaml.safe_load_all(p.read_text(encoding="utf-8")) if isinstance(x, dict)]
            except yaml.YAMLError:
                continue
            for doc in docs:
                rid = str(doc.get("id", ""))
                if not rid or rid in out:
                    continue
                out[rid] = RuleInfo(
                    id=rid, path=str(p.relative_to(root)), title=str(doc.get("title", "")),
                    level=str(doc.get("level", "")), status=str(doc.get("status", "")),
                    logsource=doc.get("logsource") or {}, features=features_of(doc),
                    is_correlation="correlation" in doc)
    return out


_TOKENS = re.compile(r"\(|\)|[^\s()]+")


def precedence_sensitive(condition) -> bool:
    """True when `and` and `or` meet at one bracket depth, so the result depends on their precedence."""
    for cond in (condition if isinstance(condition, list) else [condition]):
        depth_ops: list[set] = [set()]
        for tok in _TOKENS.findall(str(cond).split("|")[0]):
            if tok == "(":
                depth_ops.append(set())
            elif tok == ")":
                if len(depth_ops) > 1 and {"and", "or"} <= depth_ops.pop():
                    return True
            elif tok.lower() in ("and", "or"):
                depth_ops[-1].add(tok.lower())
        if any({"and", "or"} <= ops for ops in depth_ops):
            return True
    return False


def exposure(doc: dict) -> set[str]:
    """Which of the divergences found in phase B a rule can meet, from its text alone."""
    det = doc.get("detection") or {}
    feats = features_of(doc)
    out = set()
    cond = det.get("condition", "")
    if precedence_sensitive(cond):
        out.add("and/or without brackets")
    conds = " ".join(map(str, cond if isinstance(cond, list) else [cond]))
    if re.search(r"\bnot\b", conds):
        out.add("not")
    if re.search(r"\bof them\b", conds):
        out.add("of them")
    for pat in re.findall(r"\bof\s+([^\s()]+)", conds):
        if pat != "them" and "*" in pat and not (pat.endswith("*") and pat.count("*") == 1):
            out.add("of-pattern wildcard not at the end")
    if any(str(k).startswith("_") for k in det if k != "condition"):
        out.add("identifier starting with _")
    if "keywords" in feats:
        out.add("keywords")
    if "value:number" in feats:
        out.add("number value")
    if "value:bool" in feats:
        out.add("boolean value")
    for name, item in det.items():
        if name in ("condition", "timeframe"):
            continue
        for m in (item if isinstance(item, list) else [item]):
            if isinstance(m, dict):
                for k in m:
                    f = str(k).split("|")[0]
                    if f and re.search(r"[^A-Za-z0-9]", f):
                        out.add("field name with non-alphanumeric characters")
                    if f in ("Initiated", "SourceIsIpv6", "DestinationIsIpv6", "HasFullTrust"):
                        out.add("field that EVTX stores as a boolean")
    return out
