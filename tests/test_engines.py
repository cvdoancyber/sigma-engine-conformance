import json

from sigconf.engines import Paths, _allowed, clean, write_events


def test_clean_cuts_absolute_paths_only():
    assert clean("(FilePath : /tmp/x/y/1e2b2bc2-9104-562f-925b-cedbe2c77bbd.yml)") == \
        "(FilePath : 1e2b2bc2-9104-562f-925b-cedbe2c77bbd.yml)"
    assert clean("  - /srv/work/rules/a.yml: Unknown modifier") == "  - a.yml: Unknown modifier"
    assert clean("C:\\Windows\\cmd.exe and a/b") == "C:\\Windows\\cmd.exe and a/b"


def test_allowed_pairs():
    assert _allowed([["r1", "r2"], [], ["r1"]]) == {("r1", 0), ("r2", 0), ("r1", 2)}


def test_write_routed_groups(tmp_path):
    from sigconf.engines import write_routed
    ev, gr = tmp_path / "e.ndjson", tmp_path / "g.tsv"
    write_routed(ev, gr, [{"a": 1}, {}, {"b": "x"}], [["r1", "r2"], [], ["r1", "r2"]])
    lines = ev.read_text().splitlines()
    assert lines == ['{"__group":0,"a": 1}', '{"__group":1}', '{"__group":0,"b": "x"}']
    assert gr.read_text() == "0\tr1,r2\n1\t\n"
    assert json.loads(lines[2]) == {"__group": 0, "b": "x"}


def test_write_events(tmp_path):
    p = tmp_path / "e.ndjson"
    write_events(p, [{"a": 1}])
    assert p.read_text() == '{"a": 1}\n'


def test_paths_load(tmp_path):
    p = tmp_path / "engines.json"
    p.write_text(json.dumps({"chainsaw": "/x/chainsaw", "python": "/x/python"}))
    paths = Paths.load(p)
    assert paths.chainsaw == "/x/chainsaw" and paths.hayabusa == ""


def test_json_field_conventions():
    from sigconf.engines import json_field_convention, json_field_issues
    assert json_field_convention("zircolite", "Provider_Name") == \
        "Zircolite stores JSON key Provider_Name as ProviderName"
    assert json_field_convention("zircolite", "CommandLine") is None
    assert json_field_convention("hayabusa", "Provider_Name").startswith("Hayabusa")
    assert json_field_convention("chainsaw", "Provider_Name") is None
    assert json_field_issues("zircolite", {"Image", "New Value"}) == "Zircolite stores JSON key New Value as NewValue"
