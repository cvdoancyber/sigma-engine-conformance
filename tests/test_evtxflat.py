from sigconf.evtxflat import flatten


def test_flatten_system_eventdata_userdata_and_spaces():
    nested = {"Event": {
        "System": {"EventID": {"#text": 4657, "#attributes": {"Qualifiers": 0}}, "Channel": "Security",
                   "Provider": {"#attributes": {"Name": "Microsoft-Windows-Security-Auditing"}},
                   "EventRecordID": 42, "Computer": "WS1", "TimeCreated": {"#attributes": {"SystemTime": "x"}}},
        "EventData": {"#attributes": {"Name": "x"}, "ObjectName": "\\REGISTRY\\x", "New Value": "1"},
        "UserData": {"LogFileCleared": {"SubjectUserName": "bob", "ObjectName": "ignored, EventData wins"}},
    }}
    f = flatten(nested)
    assert f["EventID"] == 4657 and isinstance(f["EventID"], int)       # types are kept
    assert f["Provider_Name"] == "Microsoft-Windows-Security-Auditing"
    assert f["Channel"] == "Security" and f["EventRecordID"] == 42 and f["Computer"] == "WS1"
    assert f["ObjectName"] == "\\REGISTRY\\x"
    assert f["SubjectUserName"] == "bob"
    assert f["New Value"] == "1" and f["NewValue"] == "1"
    assert "TimeCreated" not in f and "#attributes" not in f


def test_flatten_non_dict_eventdata():
    assert flatten({"Event": {"System": {"EventID": 1}, "EventData": "blob"}})["Data"] == "blob"
