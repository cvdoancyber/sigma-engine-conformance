import uuid

import yaml

from sigconf.suite import CASES, NS, by_id


def test_ids_unique_and_rule_ids_stable():
    ids = [c.id for c in CASES]
    assert len(ids) == len(set(ids))
    for c in CASES:
        assert c.rule_id == str(uuid.uuid5(NS, c.id))


def test_every_case_is_a_valid_single_rule():
    for c in CASES:
        doc = yaml.safe_load(c.rule_yaml())
        assert doc["id"] == c.rule_id
        assert doc["logsource"] == {"product": "windows", "category": "process_creation"}
        det = doc["detection"]
        assert det["condition"] == c.condition
        assert set(det) - {"condition"}, c.id
        assert c.expected in (True, False, None)
        assert c.spec.startswith(("R ", "M ")), c.id   # every case names the spec passage that decides it


def test_open_cases_say_why():
    for c in CASES:
        if c.expected is None:
            assert "not" in c.spec or "depends" in c.spec or "vs" in c.spec, c.id


def test_escape_cases_hold_the_backslashes_the_spec_describes():
    # "\\*" in the rule value is a backslash followed by a wildcard; "\\\\" (four) is a plain double backslash
    assert yaml.safe_load(by_id()["esc.bs-then-wild"].rule_yaml())["detection"]["selection"]["CommandLine"] == "C:\\\\*"
    four = yaml.safe_load(by_id()["esc.four-bs"].rule_yaml())["detection"]["selection"]["CommandLine"]
    assert four == "\\\\\\\\server"
