"""Windows event records: EVTX -> nested JSON (as parsers render it) -> flat Sigma-style events.

The flat form follows the convention SigmaHQ rules are written against: every EventData (or
UserData) field under its own name (and, for names with spaces, also without them), and the
System fields `EventID`, `Channel`, `Provider_Name`, `Computer`, `Level`, `Task`, `Opcode`,
`Keywords`, `EventRecordID` and `Version`. Values keep
the type the parser gives them (integers stay integers), because engines differ on how they
compare numbers with strings, and that is one of the behaviours under test.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

SYSTEM_SCALARS = ("Channel", "Computer", "Level", "Task", "Opcode", "Keywords", "EventRecordID", "Version")


@dataclass(frozen=True)
class Record:
    file: str            # path relative to the corpus root
    record_id: int       # EventRecordID (falls back to the parser's record number)
    nested: dict         # {"Event": {"System": ..., "EventData": ...}}
    flat: dict


def _text(v):
    """A rendered XML value: `{"#text": x, "#attributes": ...}` -> x."""
    if isinstance(v, dict) and "#text" in v:
        return v["#text"]
    return v


def flatten(nested: dict) -> dict:
    e = nested.get("Event", nested)
    sysd = e.get("System") or {}
    out: dict = {}
    eid = _text(sysd.get("EventID"))
    if eid is not None:
        out["EventID"] = eid
    prov = (sysd.get("Provider") or {}).get("#attributes") or {}
    if prov.get("Name") is not None:
        out["Provider_Name"] = prov["Name"]
    for k in SYSTEM_SCALARS:
        v = _text(sysd.get(k))
        if v is not None and not isinstance(v, dict):
            out[k] = v
    ed = e.get("EventData")
    if isinstance(ed, dict):
        for k, v in ed.items():
            if k == "#attributes":
                continue
            out[k] = _text(v)
    elif ed is not None and not isinstance(ed, dict):
        out["Data"] = ed
    ud = e.get("UserData")
    if isinstance(ud, dict):
        for child in ud.values():
            if isinstance(child, dict):
                for k, v in child.items():
                    if k != "#attributes":
                        out.setdefault(k, _text(v))
    # SigmaHQ writes fields whose EVTX names contain spaces without them ("New Value" -> NewValue)
    for k in [k for k in out if " " in k]:
        out.setdefault(k.replace(" ", ""), out[k])
    return {k: v for k, v in out.items() if v is not None}


def read_evtx(path: Path, root: Path) -> list[Record]:
    from evtx import PyEvtxParser
    rel = str(path.relative_to(root))
    out = []
    for r in PyEvtxParser(str(path)).records_json():
        nested = json.loads(r["data"])
        flat = flatten(nested)
        rid = flat.get("EventRecordID", r["event_record_id"])
        try:
            rid = int(rid)
        except (TypeError, ValueError):
            rid = int(r["event_record_id"])
        out.append(Record(rel, rid, nested, flat))
    return out


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()
