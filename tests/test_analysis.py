from sigconf.analysis import agreement


def test_reference_contested_and_layers():
    a = ("f.evtx", 1)
    b = ("f.evtx", 2)
    runs = {
        "pysigma/harness": {("r1", *a), ("r2", *b)},
        "rsigma/harness": {("r1", *a), ("r2", *b), ("r3", *a)},          # r3 is contested
        "x/harness": {("r1", *a)},                                       # misses r2: matching (L3)
        "x/native": {("r1", *a)},                                        # same miss as its harness: L3
        "y/harness": {("r1", *a), ("r2", *b)},
        "y/native": {("r2", *b)},                                        # harness agrees: L1/L2
        "z/native": set(),                                               # rejected r1: L0
    }
    ag = agreement(runs, {"r1", "r2", "r3"}, errors={"z/native": {"r1": "unsupported"}})
    assert ag["reference"] == 2 and ag["contested"] == 1
    layers = {(r["engine"], r["rule_id"]): r["layer"] for r in ag["rule_rows"]}
    assert layers[("x/harness", "r2")] == "L3"
    assert layers[("x/native", "r2")] == "L3"
    assert layers[("y/native", "r1")] == "L1/L2"
    assert layers[("z/native", "r1")] == "L0"
    assert ("rsigma/harness", "r3") not in layers                        # contested alerts are set apart
    assert ag["per_engine"]["y/native"]["recall"] == 0.5
    assert list(ag["patterns"]) == sorted(ag["patterns"], key=lambda k: (-ag["patterns"][k], k))


def test_json_field_issue_is_l2_in_harness_mode():
    a = ("f.evtx", 1)
    runs = {"pysigma/harness": {("r1", *a)}, "rsigma/harness": {("r1", *a)}, "zircolite/harness": set()}
    ag = agreement(runs, {"r1"}, json_fields={"zircolite/harness": {"r1": "renamed"}})
    (row,) = ag["rule_rows"]
    assert (row["engine"], row["layer"], row["why"]) == ("zircolite/harness", "L2", "renamed")


def test_native_layer_undetermined_when_harness_cannot_see_a_field():
    a = ("f.evtx", 1)
    runs = {"pysigma/harness": {("r1", *a)}, "rsigma/harness": {("r1", *a)}, "hayabusa/harness": set(),
            "hayabusa/native": set()}
    ag = agreement(runs, {"r1"}, json_fields={"hayabusa/harness": {"r1": "SourceName"}})
    layers = {r["engine"]: r["layer"] for r in ag["rule_rows"]}
    assert layers == {"hayabusa/harness": "L2", "hayabusa/native": "L1-L3"}
