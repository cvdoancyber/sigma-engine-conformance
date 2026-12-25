"""Spec-derived conformance cases: (rule, event, verdict the Sigma specification requires).

Each case cites the passage of the specification (SigmaHQ/sigma-specification, files
`sigma-rules-specification.md` = R and `sigma-appendix-modifiers.md` = M) that decides it.
`expected=None` marks behaviour the specification leaves open; such cases are run and reported
but not scored.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass

import yaml

NS = uuid.UUID("6f1d0a5e-3c7b-4c2e-9a51-1b7e2f4d8c90")
B = "\\"                     # one backslash, to keep the escape cases readable


@dataclass(frozen=True)
class Case:
    id: str
    group: str
    spec: str                # where the specification decides it
    detection: dict          # search identifiers (the condition is added unless given)
    event: dict
    expected: bool | None
    condition: str = "selection"
    note: str = ""

    @property
    def rule_id(self) -> str:
        return str(uuid.uuid5(NS, self.id))

    def rule_yaml(self) -> str:
        doc = {"title": f"Conformance {self.id}", "id": self.rule_id, "status": "test",
               "description": self.note or self.id, "author": "sigma-engine-conformance", "date": "2026-12-25",
               "logsource": {"product": "windows", "category": "process_creation"},
               "detection": {**self.detection, "condition": self.condition}, "level": "high"}
        return yaml.safe_dump(doc, sort_keys=False, allow_unicode=True)


SPECIAL = "R Special Field Values: their application depends on the target SIEM system"
KW_OPEN = ("R Keywords search: substring or whole value not stated "
           "(the spec's ' -ExternalUrl ' example implies substring)")


def _kw(cid, spec, keywords, event, expected):
    return Case(cid, "keyword", spec, {"keywords": keywords}, event, expected, "keywords")


def _c(cid, group, spec, sel, event, expected, condition="selection", note="", detection=None):
    return Case(cid, group, spec, detection if detection is not None else {"selection": sel}, event, expected,
                condition, note)


CMD = "CommandLine"
IMG = "Image"

CASES: list[Case] = [
    # --- case sensitivity: "All values are treated as case-insensitive strings." (R, General)
    _c("case.eq-upper", "case", "R General: values are case-insensitive",
       {IMG: f"C:{B}Windows{B}System32{B}cmd.exe"}, {IMG: f"c:{B}windows{B}system32{B}CMD.EXE"}, True),
    _c("case.contains", "case", "R General", {f"{CMD}|contains": "MIMIKATZ"}, {CMD: "run mimikatz now"}, True),
    _c("case.startswith", "case", "R General", {f"{CMD}|startswith": "POWERSHELL"}, {CMD: "powershell -nop"}, True),
    _c("case.endswith", "case", "R General", {f"{IMG}|endswith": f"{B}RUNDLL32.EXE"},
       {IMG: f"C:{B}Windows{B}rundll32.exe"}, True),
    _c("case.trailing-space", "case", "R String Wildcard: a value without wildcards is the whole value",
       {"LogonProcessName": "NtLmSsp"}, {"LogonProcessName": "NtLmSsp "}, False,
       note="Windows writes LogonProcessName of event 4624 as 'NtLmSsp ' (trailing space)"),
    _c("case.non-ascii", "case", "R General (Unicode case folding not specified)", {f"{CMD}|contains": "ÄRGER"},
       {CMD: "x ärger y"}, None, note="non-ASCII case folding"),
    _c("case.cased-differs", "case", "M cased: values are applied case sensitively", {f"{CMD}|cased": "Mimikatz"},
       {CMD: "mimikatz"}, False),
    _c("case.cased-same", "case", "M cased", {f"{CMD}|cased": "Mimikatz"}, {CMD: "Mimikatz"}, True),
    _c("case.cased-contains", "case", "M cased", {f"{CMD}|contains|cased": "Mimi"}, {CMD: "x mimi y"}, False),
    _c("case.re-default", "case", "R General: regular expressions are case-sensitive by default",
       {f"{CMD}|re": "Mimikatz"}, {CMD: "mimikatz"}, False),
    _c("case.re-i", "case", "M re sub-modifier i", {f"{CMD}|re|i": "Mimikatz"}, {CMD: "x mimikatz"}, True),
    # --- wildcards in plain values (R String Wildcard)
    _c("wild.star-prefix", "wildcard", "R String Wildcard: * unbounded", {IMG: f"*{B}cmd.exe"},
       {IMG: f"C:{B}Windows{B}cmd.exe"}, True),
    _c("wild.star-empty", "wildcard", "R String Wildcard: * unbounded (zero length)", {IMG: "cmd*.exe"},
       {IMG: "cmd.exe"}, True),
    _c("wild.qmark-one", "wildcard", "R String Wildcard: ? one mandatory character", {IMG: "prog?.exe"},
       {IMG: "progA.exe"}, True),
    _c("wild.qmark-zero", "wildcard", "R String Wildcard: ? mandatory", {IMG: "prog?.exe"}, {IMG: "prog.exe"}, False),
    _c("wild.qmark-two", "wildcard", "R String Wildcard: ? one character", {IMG: "prog?.exe"},
       {IMG: "progAB.exe"}, False),
    _c("wild.anchored", "wildcard", "R String Wildcard: no wildcard, whole value", {IMG: "cmd.exe"},
       {IMG: f"C:{B}cmd.exe"}, False),
    _c("wild.in-contains", "wildcard", "M contains + R String Wildcard", {f"{CMD}|contains": "a*b"},
       {CMD: "xxaZZbyy"}, True),
    _c("wild.in-startswith", "wildcard", "M startswith + R String Wildcard", {f"{CMD}|startswith": "a?c"},
       {CMD: "abcdef"}, True),
    _c("wild.in-endswith", "wildcard", "M endswith + R String Wildcard", {f"{CMD}|endswith": "x*z"},
       {CMD: "--x-y-z"}, True),
    _c("wild.star-empty-value", "wildcard", "R String Wildcard: * unbounded (an empty value)", {CMD: "*"},
       {IMG: "a", CMD: ""}, True),
    _c("wild.star-absent", "wildcard", "R String Wildcard (a lone * on an absent field not specified)", {CMD: "*"},
       {IMG: "a"}, None),
    _c("wild.newline", "wildcard", "R String Wildcard (newlines not specified)", {CMD: "a*b"}, {CMD: "a\nb"}, None,
       note="does * cross a newline"),
    # --- escaping (R Escape Character)
    _c("esc.star-literal", "escape", "R Escape: \\* is a plain star", {CMD: f"a{B}*b"}, {CMD: "a*b"}, True),
    _c("esc.star-not-wild", "escape", "R Escape: \\* is a plain star", {CMD: f"a{B}*b"}, {CMD: "aXb"}, False),
    _c("esc.qmark-literal", "escape", "R Escape: \\? is a plain question mark", {CMD: f"a{B}?b"}, {CMD: "a?b"}, True),
    _c("esc.qmark-not-wild", "escape", "R Escape: \\? is a plain question mark", {CMD: f"a{B}?b"}, {CMD: "aXb"},
       False),
    _c("esc.bs-then-wild", "escape", "R Escape: \\\\* is a backslash followed by a wildcard",
       {CMD: f"C:{B}{B}*"}, {CMD: f"C:{B}Windows"}, True),
    _c("esc.bs-and-star", "escape", "R Escape: \\\\\\* is a backslash and a plain star",
       {CMD: f"a{B}{B}{B}*"}, {CMD: f"a{B}*"}, True),
    _c("esc.bs-and-star-not-wild", "escape", "R Escape: \\\\\\* is a backslash and a plain star",
       {CMD: f"a{B}{B}{B}*"}, {CMD: f"a{B}X"}, False),
    _c("esc.four-bs", "escape", "R Escape: \\\\\\\\ is a plain double backslash", {CMD: f"{B}{B}{B}{B}server"},
       {CMD: f"{B}{B}server"}, True),
    _c("esc.four-bs-not-one", "escape", "R Escape: \\\\\\\\ is a plain double backslash",
       {CMD: f"{B}{B}{B}{B}server"}, {CMD: f"{B}server"}, False),
    _c("esc.single-bs", "escape", "R Escape: a plain backslash as \\", {IMG: f"C:{B}Windows"},
       {IMG: f"C:{B}Windows"}, True),
    _c("esc.double-bs-is-one", "escape", "R Escape: a plain backslash can be written \\\\", {IMG: f"C:{B}{B}Windows"},
       {IMG: f"C:{B}Windows"}, True, note="double backslash not before a wildcard = one backslash"),
    _c("esc.trailing-bs", "escape", "R Escape: a plain backslash as \\", {f"{IMG}|endswith": f"Temp{B}"},
       {IMG: f"C:{B}Temp{B}"}, True),
    _c("esc.three-bs", "escape", "R Escape: three backslashes = double backslash", {CMD: f"x{B}{B}{B}y"},
       {CMD: f"x{B}{B}y"}, True),
    # --- string modifiers (M)
    _c("mod.contains", "modifier", "M contains", {f"{CMD}|contains": "whoami"}, {CMD: "cmd /c whoami /all"}, True),
    _c("mod.startswith-no", "modifier", "M startswith", {f"{CMD}|startswith": "whoami"}, {CMD: "cmd /c whoami"},
       False),
    _c("mod.endswith-no", "modifier", "M endswith", {f"{IMG}|endswith": f"{B}cmd.exe"}, {IMG: f"C:{B}cmd.exe.bak"},
       False),
    _c("mod.all-yes", "modifier", "M all: list linked with AND", {f"{CMD}|contains|all": ["-nop", "-enc"]},
       {CMD: "powershell -enc AAAA -nop"}, True),
    _c("mod.all-no", "modifier", "M all", {f"{CMD}|contains|all": ["-nop", "-enc"]}, {CMD: "powershell -nop"}, False),
    _c("mod.list-or", "modifier", "R Lists: values linked with OR", {f"{IMG}|endswith": [f"{B}a.exe", f"{B}b.exe"]},
       {IMG: f"C:{B}b.exe"}, True),
    _c("mod.windash-slash", "modifier", "M windash: - and / interchangeable", {f"{CMD}|windash|contains": " -enc "},
       {CMD: "powershell /enc AAAA"}, True),
    _c("mod.windash-endash", "modifier", "M windash: en dash", {f"{CMD}|windash|contains": " -enc "},
       {CMD: "powershell \u2013enc AAAA"}, True),
    _c("mod.windash-emdash", "modifier", "M windash: em dash", {f"{CMD}|windash|contains": " -enc "},
       {CMD: "powershell \u2014enc AAAA"}, True),
    _c("mod.windash-hbar", "modifier", "M windash: horizontal bar", {f"{CMD}|windash|contains": " -enc "},
       {CMD: "powershell \u2015enc AAAA"}, True),
    _c("mod.base64-contains", "modifier", "M base64", {f"{CMD}|base64|contains": "whoami"},
       {CMD: "x d2hvYW1p y"}, True),
    _c("mod.base64offset", "modifier", "M base64offset", {f"{CMD}|base64offset|contains": "whoami"},
       {CMD: "-e eHdob2FtaQ=="}, True, note="'xwhoami' encoded: the value at offset 1"),
    _c("mod.utf16le-base64offset", "modifier", "M utf16le + base64offset",
       {f"{CMD}|utf16le|base64offset|contains": "whoami"}, {CMD: "-enc dwBoAG8AYQBtAGkA"}, True),
    _c("mod.wide-base64offset", "modifier", "M wide = utf16le", {f"{CMD}|wide|base64offset|contains": "whoami"},
       {CMD: "-enc dwBoAG8AYQBtAGkA"}, True),
    _c("mod.re-quant", "modifier", "M re flavour: groups, alternation, classes, {n,m}",
       {f"{CMD}|re": "^(ab|cd)[0-9]{2}$"}, {CMD: "cd42"}, True),
    _c("mod.re-class-neg", "modifier", "M re flavour: negated class", {f"{CMD}|re": "^[^x]+$"}, {CMD: "abc"}, True),
    _c("mod.startswith-list", "modifier", "M startswith + R Lists (OR)", {f"{CMD}|startswith": ["x", "POW"]},
       {CMD: "powershell -nop"}, True),
    _c("mod.re-search", "modifier", "M re (match anywhere vs whole value not specified)", {f"{CMD}|re": "bc"},
       {CMD: "abcd"}, None, note="unanchored regex"),
    _c("mod.re-anchors", "modifier", "M re anchors", {f"{CMD}|re": "^a.*z$"}, {CMD: "abcz"}, True),
    _c("mod.re-dot-newline", "modifier", "M re: . does not match newline without s", {f"{CMD}|re": "^a.b$"},
       {CMD: "a\nb"}, False),
    _c("mod.re-s", "modifier", "M re sub-modifier s", {f"{CMD}|re|s": "^a.b$"}, {CMD: "a\nb"}, True),
    _c("mod.re-m", "modifier", "M re sub-modifier m", {f"{CMD}|re|m": "^b$"}, {CMD: "a\nb\nc"}, True),
    _c("mod.re-no-m", "modifier", "M re: ^ and $ are value anchors without m", {f"{CMD}|re": "^b$"},
       {CMD: "a\nb\nc"}, False),
    _c("mod.cidr-v4-in", "modifier", "M cidr", {"DestinationIp|cidr": "10.0.0.0/8"}, {"DestinationIp": "10.1.2.3"},
       True),
    _c("mod.cidr-v4-out", "modifier", "M cidr", {"DestinationIp|cidr": "10.0.0.0/8"}, {"DestinationIp": "11.0.0.1"},
       False),
    _c("mod.cidr-v4-odd", "modifier", "M cidr (non-octet prefix)", {"DestinationIp|cidr": "172.16.0.0/12"},
       {"DestinationIp": "172.31.255.1"}, True),
    _c("mod.cidr-v6", "modifier", "M cidr: IPv6", {"DestinationIp|cidr": "fe80::/10"}, {"DestinationIp": "fe80::1"},
       True),
    _c("mod.gt-int", "modifier", "M gt", {"DestinationPort|gt": 1000}, {"DestinationPort": 8080}, True),
    _c("mod.gt-str", "modifier", "M numeric modifiers vs R General (values are strings): a numeric string",
       {"DestinationPort|gt": 1000}, {"DestinationPort": "8080"}, None, note="numeric comparison of a numeric string"),
    _c("mod.lte-no", "modifier", "M lte", {"DestinationPort|lte": 1000}, {"DestinationPort": 8080}, False),
    _c("mod.exists-yes", "modifier", "M exists: presence only, even if empty", {"ParentImage|exists": True},
       {IMG: "a", "ParentImage": ""}, True),
    _c("mod.exists-no", "modifier", "M exists", {"ParentImage|exists": True}, {IMG: "a"}, False),
    _c("mod.exists-false", "modifier", "M exists false", {"ParentImage|exists": False}, {IMG: "a"}, True),
    _c("mod.fieldref-eq", "modifier", "M fieldref", {"TargetUserName|fieldref": "SubjectUserName"},
       {"TargetUserName": "bob", "SubjectUserName": "bob"}, True),
    _c("mod.fieldref-ne", "modifier", "M fieldref", {"TargetUserName|fieldref": "SubjectUserName"},
       {"TargetUserName": "bob", "SubjectUserName": "alice"}, False),
    _c("mod.neq-yes", "modifier", "M neq", {f"{IMG}|neq": "a.exe"}, {IMG: "b.exe"}, True),
    _c("mod.neq-no", "modifier", "M neq", {f"{IMG}|neq": "a.exe"}, {IMG: "a.exe"}, False),
    # --- types and special values (R General, R Special Field Values)
    _c("type.int-int", "type", "R General", {"EventID": 4688}, {"EventID": 4688}, True),
    _c("type.int-str", "type", "R General: values are strings", {"EventID": 4688}, {"EventID": "4688"}, True),
    _c("type.str-int", "type", "R General: values are strings", {"EventID": "4688"}, {"EventID": 4688}, True),
    _c("type.int-leading-zero", "type", "R General: values are strings, so '04688' is not '4688'", {"EventID": 4688},
       {"EventID": "04688"}, False),
    _c("type.bool-str", "type", "R General: values are strings (a boolean is 'true')", {"Enabled": True},
       {"Enabled": "true"}, True),
    _c("type.bool-bool", "type", "R General: values are strings (a boolean is 'true')", {"Enabled": True},
       {"Enabled": True}, True, note="EVTX Boolean fields such as Sysmon's Initiated parse to JSON true"),
    _c("type.str-bool", "type", "R General: values are strings (a boolean is 'true')", {"Initiated": "true"},
       {"Initiated": True}, True),
    _c("type.empty-eq", "type", SPECIAL, {"ParentCommandLine": ""}, {IMG: "a", "ParentCommandLine": ""}, None),
    _c("type.empty-not-x", "type", SPECIAL, {"ParentCommandLine": ""}, {IMG: "a", "ParentCommandLine": "x"}, None),
    _c("type.empty-absent", "type", SPECIAL, {"ParentCommandLine": ""}, {IMG: "a"}, None),
    _c("type.null-absent", "type", SPECIAL, {"PasswordLastSet": None}, {IMG: "a"}, None),
    _c("type.null-present", "type", SPECIAL, {"PasswordLastSet": None}, {IMG: "a", "PasswordLastSet": "x"}, None),
    _c("type.absent-field", "type", "R Maps: a field that is absent cannot equal a value", {"ParentImage": "a.exe"},
       {IMG: "a.exe"}, False),
    _c("type.not-absent", "type", "R Condition: not of a non-matching selection", {"ParentImage": "a.exe"},
       {IMG: "a.exe"}, True, condition="not selection"),
    # --- keywords (R Keywords search). The spec says a keyword is searched "across an entire event" but not
    # whether it must equal a field's whole value or may sit inside one; cases that need the latter are open.
    _kw("kw.whole-value", "R Keywords search across an entire event", ["mimikatz"], {CMD: "mimikatz"}, True),
    _kw("kw.whole-value-case", "R Keywords + R General (case-insensitive)", ["mimikatz"], {CMD: "MIMIKATZ"}, True),
    _kw("kw.other-field", "R Keywords search across an entire event", ["event::clear"],
        {IMG: "a.exe", "ParentCommandLine": "event::clear"}, True),
    _kw("kw.list-or", "R Lists: strings linked with OR", ["event::clear", "event::drop"], {CMD: "event::drop"}, True),
    _kw("kw.absent", "R Keywords search", ["mimikatz"], {CMD: "notepad.exe"}, False),
    _kw("kw.all-fields", "R Keywords with |all (AND)", {"|all": ["OabVirtualDirectory", " -ExternalUrl "]},
        {CMD: "OabVirtualDirectory", "ParentCommandLine": " -ExternalUrl "}, True),
    _kw("kw.all-no", "R Keywords with |all (AND)", {"|all": ["OabVirtualDirectory", " -ExternalUrl "]},
        {CMD: "Set-OabVirtualDirectory"}, False),
    _kw("kw.wildcard", "R Keywords + R String Wildcard", ["abc*xyz"], {CMD: "abc-123-xyz"}, True),
    _kw("kw.substring", KW_OPEN, ["mimikatz"], {CMD: "run mimikatz.exe now"}, None),
    _kw("kw.all-substring", KW_OPEN, {"|all": ["OabVirtualDirectory", " -ExternalUrl "]},
        {CMD: "Set-OabVirtualDirectory -ExternalUrl https://x"}, None),
    # --- conditions (R Condition)
    _c("cond.precedence", "condition", "R Condition: and binds tighter than or", None, {IMG: "a", CMD: "x"}, True,
       condition="sel_a or sel_b and sel_c",
       detection={"sel_a": {IMG: "a"}, "sel_b": {IMG: "b"}, "sel_c": {CMD: "y"}}),
    _c("cond.not-precedence", "condition", "R Condition: not binds tightest", None, {IMG: "a", CMD: "x"}, False,
       condition="not sel_a and sel_b", detection={"sel_a": {IMG: "a"}, "sel_b": {CMD: "x"}}),
    _c("cond.1-of-wild", "condition", "R Condition: 1 of with wildcard", None, {IMG: "b"}, True,
       condition="1 of sel_*", detection={"sel_a": {IMG: "a"}, "sel_b": {IMG: "b"}}),
    _c("cond.all-of-wild", "condition", "R Condition: all of with wildcard", None, {IMG: "a", CMD: "x"}, True,
       condition="all of sel_*", detection={"sel_a": {IMG: "a"}, "sel_b": {CMD: "x"}}),
    _c("cond.all-of-wild-no", "condition", "R Condition: all of", None, {IMG: "a", CMD: "y"}, False,
       condition="all of sel_*", detection={"sel_a": {IMG: "a"}, "sel_b": {CMD: "x"}}),
    _c("cond.1-of-them", "condition", "R Condition: 1 of them", None, {CMD: "x"}, True,
       condition="1 of them", detection={"sel_a": {IMG: "a"}, "sel_b": {CMD: "x"}}),
    _c("cond.all-of-them", "condition", "R Condition: all of them", None, {IMG: "a"}, False,
       condition="all of them", detection={"sel_a": {IMG: "a"}, "sel_b": {CMD: "x"}}),
    _c("cond.not-1-of", "condition", "R Condition: not 1 of", None, {IMG: "a", CMD: "z"}, True,
       condition="sel and not 1 of filter_*",
       detection={"sel": {IMG: "a"}, "filter_a": {CMD: "x"}, "filter_b": {CMD: "y"}}),
    _c("cond.parens", "condition", "R Condition: parentheses", None, {IMG: "a", CMD: "x"}, False,
       condition="(sel_a or sel_b) and not sel_c",
       detection={"sel_a": {IMG: "a"}, "sel_b": {IMG: "b"}, "sel_c": {CMD: "x"}}),
    _c("cond.them-underscore", "condition", "R Condition: 1 of them leaves out identifiers starting with _", None,
       {IMG: "a"}, False, condition="1 of them", detection={"_hidden": {IMG: "a"}, "sel": {CMD: "x"}}),
    _c("cond.of-wild-start", "condition", "R Condition: pattern wildcards at arbitrary positions", None, {CMD: "x"},
       True, condition="1 of *_b", detection={"sel_a": {IMG: "a"}, "x_b": {CMD: "x"}}),
    _c("cond.map-and", "condition", "R Maps: fields linked with AND", {IMG: "a", CMD: "x"}, {IMG: "a", CMD: "y"},
       False),
    _c("cond.list-of-maps", "condition", "R Lists: list of maps linked with OR", None, {CMD: "x"}, True,
       detection={"selection": [{IMG: "a"}, {CMD: "x"}]}),
    # --- field names and field shapes (not specified)
    _c("field.case", "field", "R Fields (field name case not specified)", {"image": "a.exe"}, {IMG: "a.exe"}, None),
    _c("field.array-element", "field", "R Maps (a field holding a list of values not specified)",
       {"Data|contains": "lsass.exe"}, {"Data": ["x", "lsass.exe crashed"]}, None,
       note="unnamed EventData items, e.g. Application Error 1000, parse to a list"),
    _c("field.array-all-split", "field", "R Maps + M all (a field holding a list of values not specified)",
       {"Data|contains|all": ["lsass.exe", "WLDAP32.dll"]}, {"Data": ["lsass.exe", "WLDAP32.dll"]}, None),
]


def by_id() -> dict[str, Case]:
    return {c.id: c for c in CASES}
