"""Log source routing from SigmaHQ's `tests/thor.yml`, the configuration the reference checker of
SigmaHQ's regression tests uses.

A category entry (`process_creation_1`: category process_creation, `EventID: 1`, rewritten to
service sysmon) chains to a service entry (`windows-sysmon`: channel
`Microsoft-Windows-Sysmon/Operational`). A rule is routed to every chain whose entries match its
logsource; an event belongs to a route when its channel and event ID satisfy the chain's
conditions. Field mappings (for example `Image: NewProcessName` for Security 4688) come with the
route. Library engines, which see no logsource, get exactly the events this routing gives them.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml


@dataclass(frozen=True)
class Route:
    name: str
    channels: frozenset[str]                      # empty: any channel
    conditions: tuple[tuple[str, frozenset], ...]  # (field, allowed values as strings)
    fieldmap: tuple[tuple[str, str], ...] = ()

    def admits(self, ev: dict) -> bool:
        if self.channels and str(ev.get("Channel", "")) not in self.channels:
            return False
        return all(str(ev.get(f, "")) in vals for f, vals in self.conditions)


@dataclass
class Thor:
    entries: dict = field(default_factory=dict)

    @classmethod
    def load(cls, path: Path) -> Thor:
        return cls(yaml.safe_load(Path(path).read_text(encoding="utf-8"))["logsources"])

    @staticmethod
    def _applies(entry: dict, ls: dict) -> bool:
        keys = [k for k in ("product", "category", "service") if k in entry]
        return bool(keys) and all(ls.get(k) == entry[k] for k in keys)

    def _service_channels(self, product: str, service: str) -> frozenset[str]:
        chans = set()
        for e in self.entries.values():
            if e.get("product") == product and e.get("service") == service and "category" not in e:
                for s in e.get("sources") or []:
                    chans.add(s.split(":", 1)[1] if s.startswith("WinEventLog:") else s)
        return frozenset(chans)

    def routes(self, logsource: dict) -> list[Route]:
        ls = {k: logsource.get(k) for k in ("product", "category", "service") if logsource.get(k)}
        if set(ls) == {"product"}:                    # product only (keyword rules): every event of it
            return [Route(f"product:{ls['product']}", frozenset(), ())]
        out = []
        for name, e in self.entries.items():
            if not self._applies(e, ls):
                continue
            conds = tuple(sorted((k, frozenset(str(x) for x in (v if isinstance(v, list) else [v])))
                                 for k, v in (e.get("conditions") or {}).items()))
            fmap = tuple(sorted((e.get("fieldmappings") or {}).items()))
            if "rewrite" in e:
                rw = e["rewrite"]
                chans = self._service_channels(rw.get("product"), rw.get("service"))
            elif "sources" in e:
                chans = frozenset(s.split(":", 1)[1] if s.startswith("WinEventLog:") else s for s in e["sources"])
            else:
                chans = frozenset()
            out.append(Route(name, chans, conds, fmap))
        # a rule with both a category and a service would match category and service entries:
        # keep the most specific (those whose entry names the category)
        if ls.get("category"):
            specific = [r for r in out if "category" in self.entries[r.name]]
            if specific:
                out = specific
        return sorted(out, key=lambda r: r.name)
