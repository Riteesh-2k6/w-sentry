import json

import numpy as np
import pandas as pd
import pytest

from models.novelty import p6

FAMILIES = ("flood_tcp", "flood_udp", "flood_icmp", "scan_port", "scan_host", "mqtt_auth_abuse", "mqtt_topic_abuse")


def by_set(fpr=0.01, usual=0.9, tenth=0.7, ba=0.95, network=0.8, forest=0.7, units=500, **second):
    """Two equal sets; second: other values for the second one."""
    def one(fpr, usual, tenth, ba, network, forest, units):
        m = {"profile": {"fpr": {v: (fpr if v == "lamp-01" else 0.0) for v in p6.NEW}, "recall": {"usual": usual, "tenth": tenth}, "balanced_accuracy": {"usual": ba}},
             "network": {"balanced_accuracy": {"usual": network}}, "forest": {"balanced_accuracy": {"usual": forest}}}
        return {"units": {v: (units if v == "door-sensor-01" else 500) for v in p6.NEW}, "methods": m}
    kw = dict(fpr=fpr, usual=usual, tenth=tenth, ba=ba, network=network, forest=forest, units=units)
    return {"P6-43": one(**kw), "P6-47": one(**{**kw, **second})}


@pytest.mark.parametrize("kw, want", [
    ({}, ("supported",) * 3),
    ({"fpr": 0.02, "usual": 0.8, "tenth": 0.6, "ba": 0.9, "network": 0.8}, ("supported",) * 3),  # on the limits
    ({"fpr": 0.01, "units": 199}, ("inconclusive", "supported", "supported")),
    ({"units": 199, "fpr": 0.03}, ("not supported", "supported", "supported")),  # another device misses the limit: that counts
])
def test_verdict(kw, want):
    assert tuple(x["verdict"] for x in p6.verdict(by_set(**kw)).values()) == want


@pytest.mark.parametrize("key, value, which", [("fpr", 0.021, 0), ("usual", 0.79, 1), ("tenth", 0.59, 1), ("network", 0.86, 2), ("forest", 0.86, 2), ("usual", None, 1), ("ba", None, 2)])
def test_one_row_in_one_set_is_enough_to_fail_and_only_its_own_hypothesis(key, value, which):
    data = by_set()
    m = data["P6-47"]["methods"]
    if key in ("usual", "tenth"):
        m["profile"]["recall"][key] = value
    elif key == "fpr":
        m["profile"]["fpr"]["lamp-01"] = value
    else:
        m["profile" if key == "ba" else key]["balanced_accuracy"]["usual"] = value
    got = [x["verdict"] for x in p6.verdict(data).values()]
    assert got == ["not supported" if i == which else "supported" for i in range(3)]


def test_kinds_new_wins_over_seen_and_rare_is_not_an_ordinary_kind():
    t = np.arange(0, 20, 2.0)
    watch = t < 6
    acts = [("report", False, 1, 1), ("report", False, 9, 9), ("query", False, 8.5, 12.5), ("firmware", True, 15, 17)]
    assert p6.kinds(t, watch, acts).tolist() == ["seen", "none", "none", "none", "new", "new", "new", "none", "none", "none"]


def test_activities_and_the_one_rare(tmp_path, monkeypatch):
    monkeypatch.setattr(p6, "REPO_ROOT", tmp_path)
    log = tmp_path / "dataset/raw/e/logs/lamp-01.log"
    log.parent.mkdir(parents=True)
    ev = lambda name, ts, kind, rare=False: 'lamp-01-1  | 2026-12-25T00:00:00Z ' + json.dumps({"ts": ts, "event": name, "kind": kind, "rare": rare})  # noqa: E731
    lines = [ev("activity_start", 1, "a"), ev("activity_start", 2, "a"), ev("activity_stop", 3, "a"), ev("activity_start", 5, "fw", True), "Traceback", ev("activity_stop", 20, "fw", True)]
    log.write_text("\n".join(lines))
    assert p6.activities("e", "lamp-01") == [("a", False, 1, 3), ("a", False, 2, np.inf), ("fw", True, 5, 20)]
    assert p6.rare_one("e", "lamp-01") == ("fw", True, 5, 20)
    log.write_text("\n".join(lines[:4]))  # never finished
    with pytest.raises(ValueError):
        p6.rare_one("e", "lamp-01")


def units():
    """Every device runs each attack once per level: 14 captures, each device with 10 benign units, 2 attack units that hold packets and 1 that does not."""
    rows = []
    for d, v in enumerate(p6.NEW):
        for i in range(14):
            fam, level = FAMILIES[i % 7], p6.LEVELS[i // 7]
            for k in range(20):
                attack = 12 <= k < 15
                rows.append({"exp_id": f"e{i}", "device_id": v, "k": k, "ts": 2.0 * k + 100 * d, "family": fam if attack else "benign", "level": level if attack else "none", "active": k != 3, "holds": k in (12, 13),
                             "watch": k < 1, "judged": k > 1, "after_stop": k == 19, "echo": k in (15, 16), "rare": k == 5, "rare_echo": k == 6, "seen_kind": "seen", "profile_score": 1.0 if k in (3, 5, 6, 12, 14, 15, 19) else 0.0})
    t = pd.DataFrame(rows)
    for f in p6.P.FEATURES:
        t[f"without_{f}"] = t.profile_score
    for s in p6.p4.SEEDS:
        t[f"network_s{s}"], t[f"forest_s{s}"] = 1.0, 0.0
    return t


def test_rates_count_only_what_the_protocol_counts():
    r = p6.rates(units(), 0.5)
    prof, net, forest = (r["methods"][m] for m in ("profile", "network", "forest"))
    # benign and scored: 2, 4, 6..11, 17, 18 (not silent 3, rare 5, echo 15 and 16, tail 19); flagged: 6
    assert r["units"]["lamp-01"] == 140 and prof["fpr"]["lamp-01"] == pytest.approx(0.1)
    assert prof["recall"] == {"usual": 0.5, "tenth": 0.5} and prof["recall_whole_window"]["usual"] == pytest.approx(2 / 3)
    assert prof["balanced_accuracy"]["usual"] == pytest.approx(0.7) and net["balanced_accuracy"]["usual"] == forest["balanced_accuracy"]["usual"] == 0.5
    assert net["condemned"] == list(p6.NEW) and prof["condemned"] == []
    assert len(prof["attacks"]) == 56 and prof["attacks"][0]["seconds_to_first_flag"] == [2.0]
    assert len(prof["rare"]) == 56 and prof["rare"][0]["flagged_share"] == 1
    assert prof["without_16s_after_rare"]["fpr"]["lamp-01"] == 0 and net["without_16s_after_rare"]["fpr"]["lamp-01"] == 1
    assert prof["alarms_per_hour"]["lamp-01"] == pytest.approx(14 / (14 * 11 * 2 / 3600))
    json.dumps(r)


def test_a_short_device_is_judged_only_if_another_one_misses_the_limit():
    data = by_set()
    a = data["P6-43"]
    a["units"]["lamp-01"], a["methods"]["profile"]["fpr"]["lamp-01"] = 150, 0.5
    assert p6.verdict(data)["E-P6-1"]["verdict"] == "inconclusive"  # its own rate on too few units decides nothing
    a["units"]["door-sensor-01"] = 150
    assert p6.verdict(data)["E-P6-1"]["verdict"] == "not supported"


def test_a_crashed_device_and_the_achieved_counts(tmp_path, monkeypatch):
    monkeypatch.setattr(p6, "REPO_ROOT", tmp_path)
    logs = tmp_path / "dataset/raw/e/logs"
    logs.mkdir(parents=True)
    for v in (*p6.NEW, "cloud-01"):
        (logs / f"{v}.log").write_text('x | {"ts": 1, "event": "flood_begin"}\nx | {"ts": 2, "event": "flood_end", "sent": 42}\nx | {"ts": 3, "event": "stop"}\n')
    m = {"exp_id": "e", "services": {v: {"exit_code": 0} for v in (*p6.NEW, "cloud-01")}, "attacks": [{"device_id": "lamp-01", "family": "flood_tcp", "level": "tenth", "rate": 2.1}]}
    p6.ran_to_the_end(m)
    assert p6.achieved(m) == [{"device_id": "lamp-01", "family": "flood_tcp", "level": "tenth", "rate": 2.1, "sent": 42}]
    m["services"]["cloud-01"]["exit_code"] = 1
    with pytest.raises(ValueError):
        p6.ran_to_the_end(m)


def test_nothing_runs_without_a_registration():
    if p6.REGISTERED is None:
        with pytest.raises(SystemExit):
            p6.preflight()
