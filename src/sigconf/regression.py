"""SigmaHQ's regression corpus: each test says that a rule must match a sample a given number of times."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml


@dataclass(frozen=True)
class RegressionTest:
    rule_id: str
    name: str
    kind: str          # evtx | json | ndjson | jsonl
    path: str          # relative to the SigmaHQ root
    match_count: int
    info: str          # the info.yml, relative


def load_tests(root: Path) -> list[RegressionTest]:
    out = []
    for info in sorted((root / "regression_data").rglob("info.yml")):
        doc = yaml.safe_load(info.read_text(encoding="utf-8")) or {}
        rule_ids = [str(m.get("id")) for m in doc.get("rule_metadata") or [] if m.get("id")]
        for t in doc.get("regression_tests_info") or []:
            for rid in rule_ids:
                out.append(RegressionTest(rid, str(t.get("name", "")), str(t.get("type", "")).lower(),
                                          str(t.get("path", "")), int(t.get("match_count", 1)),
                                          str(info.relative_to(root))))
    return out
