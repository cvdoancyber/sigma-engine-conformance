from sigconf.rules import features_of


def test_features():
    doc = {"detection": {
        "selection": {"CommandLine|contains|all": ["a", "b"], "Image|endswith": "\\x.exe", "Hashes": None},
        "keywords": ["mimikatz"], "filter_1": [{"User": "a*b"}, {"User": "c\\?d"}],
        "condition": "selection and not 1 of filter_* or keywords"}}
    f = features_of(doc)
    assert {"mod:contains", "mod:all", "mod:endswith", "value:null", "keywords", "cond:1-of", "cond:not",
            "selection:list-of-maps", "value:wildcard*", "value:escaped-wildcard"} <= f


def test_precedence_sensitive():
    from sigconf.rules import precedence_sensitive
    assert precedence_sensitive("a or b and c")
    assert precedence_sensitive("selection and not filter or other")
    assert not precedence_sensitive("selection and not 1 of filter_*")
    assert not precedence_sensitive("(a or b) and c")
    assert precedence_sensitive("x and (a or b and c)")
    assert not precedence_sensitive(["a and b", "c or d"])


def test_exposure():
    from sigconf.rules import exposure
    doc = {"detection": {"_x": {"Initiated": "true"}, "sel": {"Provider_Name": "x", "EventID": 1},
                         "condition": "sel or _x and 1 of them"}}
    assert {"and/or without brackets", "of them", "identifier starting with _", "number value",
            "field name with non-alphanumeric characters", "field that EVTX stores as a boolean"} <= exposure(doc)


def test_of_pattern_wildcards():
    from sigconf.rules import exposure
    ok = {"detection": {"filter_a": {"x": 1}, "condition": "sel and not (1 of filter_*)"}}
    bad = {"detection": {"a_b": {"x": 1}, "condition": "1 of *_b"}}
    assert "of-pattern wildcard not at the end" not in exposure(ok)
    assert "of-pattern wildcard not at the end" in exposure(bad)


def test_hayabusa_native_errors(tmp_path):
    from sigconf.experiment import hayabusa_native_errors
    (tmp_path / "exclude_rules.txt").write_text("c1 # replaced\n")
    (tmp_path / "noisy_rules.txt").write_text("# header\nc2\n")
    conv = {"c1": "r1", "c2": "r2", "c3": "r3", "c4": "r3"}
    rules = {"r1": None, "r2": None, "r3": None, "r4": None}
    e = hayabusa_native_errors(rules, conv, tmp_path, noisy_enabled=False)
    assert set(e) == {"r1", "r2", "r4"} and e["r4"] == "no converted copy"
    assert set(hayabusa_native_errors(rules, conv, tmp_path, noisy_enabled=True)) == {"r1", "r4"}
