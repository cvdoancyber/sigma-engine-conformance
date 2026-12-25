from sigconf.thor import Thor

CFG = {
    "process_creation_1": {"category": "process_creation", "product": "windows", "conditions": {"EventID": 1},
                           "rewrite": {"product": "windows", "service": "sysmon"}},
    "process_creation_2": {"category": "process_creation", "product": "windows", "conditions": {"EventID": 4688},
                           "rewrite": {"product": "windows", "service": "security"},
                           "fieldmappings": {"Image": "NewProcessName"}},
    "windows-sysmon": {"product": "windows", "service": "sysmon",
                       "sources": ["WinEventLog:Microsoft-Windows-Sysmon/Operational"]},
    "windows-security": {"product": "windows", "service": "security", "sources": ["WinEventLog:Security"]},
}


def test_category_routes_chain_to_service_channels():
    t = Thor(CFG)
    rs = t.routes({"product": "windows", "category": "process_creation"})
    assert [r.name for r in rs] == ["process_creation_1", "process_creation_2"]
    sysmon, sec = rs
    assert sysmon.admits({"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": 1})
    assert not sysmon.admits({"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": 3})
    assert not sysmon.admits({"Channel": "Security", "EventID": 1})
    assert sec.admits({"Channel": "Security", "EventID": "4688"})      # compared as strings
    assert sec.fieldmap == (("Image", "NewProcessName"),)


def test_product_only_rules_see_every_event():
    (r,) = Thor(CFG).routes({"product": "windows"})
    assert r.admits({"Channel": "anything", "EventID": 7})


def test_service_rules():
    (r,) = Thor(CFG).routes({"product": "windows", "service": "security"})
    assert r.name == "windows-security" and r.admits({"Channel": "Security"})
