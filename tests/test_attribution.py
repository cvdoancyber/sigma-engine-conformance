from sigconf.attribution import chainsaw_preconditions_for, converter_failures, precondition_admits, rule_fields

PRE = [{"for": {"logsource.category": "process_creation"},
        "filter": [{"Provider": "Microsoft-Windows-Sysmon", "int(EventID)": 1},
                   {"Provider": "Microsoft-Windows-Security-Auditing", "int(EventID)": 4688}]}]


def test_chainsaw_preconditions():
    (f,) = chainsaw_preconditions_for({"product": "windows", "category": "process_creation"}, PRE)
    assert precondition_admits(f, {"Provider_Name": "Microsoft-Windows-Sysmon", "EventID": 1})
    assert precondition_admits(f, {"Provider_Name": "Microsoft-Windows-Security-Auditing", "EventID": "4688"})
    assert not precondition_admits(f, {"Provider_Name": "Microsoft-Windows-Sysmon", "EventID": 3})
    assert chainsaw_preconditions_for({"product": "windows", "service": "security"}, PRE) == []
    by_id = [{"for": {"id": "abc"}, "filter": {"Provider": "x"}}]
    assert chainsaw_preconditions_for({}, by_id, "abc") == [{"Provider": "x"}]
    assert chainsaw_preconditions_for({}, by_id, "other") == []


def test_converter_log_reasons(tmp_path):
    log = tmp_path / "c.log"
    log.write_text("[ERROR:x.py:1] Error while converting rule [/s/rules/windows/a.yml]: This rule has "
                   "incompatible field: {'x': 1}. Conversion skipped.\n[INFO:x.py:2] done\n")
    assert list(converter_failures(log, tmp_path / "nowhere")) == ["/s/rules/windows/a.yml"]   # not under the root
    assert converter_failures(log, "/s") == {"rules/windows/a.yml": "This rule has incompatible field: {...}"}


def test_rule_fields():
    doc = {"detection": {"sel": {"Image|endswith": "x", "CommandLine": "y"}, "kw": ["a"],
                         "lst": [{"ParentImage": "p"}], "condition": "sel"}}
    assert rule_fields(doc) == {"Image", "CommandLine", "ParentImage"}
