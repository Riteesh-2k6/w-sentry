"""Controlled predictions: synthetic event streams through the policy engine and the dry-run renderer, no model.
Run: python -m pytest gateway/tests/test_controlled.py. Events arrive every 2 s with 16 s windows, as the time-bin TCN emits them."""
import ast
import io
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from enforcement import nft_dryrun  # noqa: E402
from monitoring.replay import replay  # noqa: E402
from policy import engine as engine_module  # noqa: E402
from policy.engine import DEFAULTS, MAX_DURATION_S, PolicyEngine, protected_from_manifest  # noqa: E402

INV = {"temp-sensor-01": "10.10.1.11", "smart-plug-01": "10.10.1.12", "plc-01": "10.10.1.21", "coap-sensor-01": "10.10.1.31",
       "attacker-01": "10.10.1.66", "plc-poller-01": "10.10.2.22", "broker": "10.10.2.10", "gateway": "10.10.1.254"}
T0 = 1797939000.0
RESTRICT = {"rate_limit", "block_temp", "isolate_device"}


def ev(dev, t, p=0.99, fam="flood_tcp", **extra):
    e = {"iface_version": "0.2", "ts": T0 + t, "device_id": dev, "flow_ids": [],
         "window": {"n": 8, "stride": 1, "unit": "bins", "bin_s": 2.0, "start_ts": T0 + t - 16, "end_ts": T0 + t},
         "binary": {"p_attack": p}, "multiclass": {fam: p, "benign": 1 - p}}
    e.update(extra)
    return e


def abstain(dev, t, reason="unknown_device"):
    return {"iface_version": "0.2", "ts": T0 + t, "device_id": dev, "abstain": {"reason": reason}}


def rollback(dev, t, by="riya"):
    return {"iface_version": "0.2", "ts": T0 + t, "device_id": dev, "operator": {"command": "rollback", "by": by, "reason": "false alarm"}}


def proto(dev, t, **p):
    return {"iface_version": "0.2", "ts": T0 + t, "device_id": dev, "protocol": p}


def engine(**kw):
    return PolicyEngine(**{"inventory": INV, "engineering_hosts": ["10.10.2.22"], "gateway_mac": "02:42:0a:0a:01:fe", **kw})


def feed(e, recs):
    return [e.handle(r) for r in recs]


def restrict(e, dev, t=0):
    """Two disjoint windows of hits: the device is rate limited from t + 16."""
    return feed(e, [ev(dev, t + 2 * i) for i in range(9)])[-1]


def test_escalation_step_by_step():
    ds = feed(engine(), [ev("attacker-01", 2 * i) for i in range(25)])
    first = {}
    for d in ds:
        first.setdefault(d["rule"], d["ts"] - T0)
    assert first == {"R-EVID-1": 0, "R-EVID-ALERT": 4, "R-EVID-LIMIT": 16, "R-EVID-ISOLATE": 48}
    assert [d["severity"] for d in ds if d["enforce"]] == ["low", "medium", "high"]


def test_decay_benign_windows_and_silence():
    e = engine()
    restrict(e, "attacker-01")                                       # 2 units
    assert e.devices["attacker-01"].units == 2
    e.handle(ev("attacker-01", 18, 0.1))
    assert e.devices["attacker-01"].units == 1                       # one benign window takes one back, not all
    e.handle(ev("attacker-01", 20, 0.1))
    assert e.devices["attacker-01"].units == 0
    e = engine()
    restrict(e, "attacker-01")
    e.handle(ev("attacker-01", 16 + 21))                             # silence of 21 s: two stretches of 10 s
    assert e.devices["attacker-01"].units == 1
    # abstentions and harmless protocol facts neither add nor remove evidence
    e = engine()
    restrict(e, "attacker-01")
    feed(e, [abstain("attacker-01", 17, "no_active_bin_at_end"), proto("attacker-01", 17.5, mqtt_connect_rate=1.0)])
    assert e.devices["attacker-01"].units == 2


def test_restriction_expires_even_under_constant_evidence():
    e = engine(isolate_units=100)
    ds = feed(e, [ev("attacker-01", 2 * i) for i in range(60)])
    on = [d["ts"] - T0 for d in ds if d["enforce"] and d["action"] == "rate_limit"]
    assert on == [16, 92], on                                        # 60 s, then the evidence has to build up again from zero
    assert "rate_limit expired" in next(d for d in ds if d["ts"] == T0 + 76)["reason"]
    assert all(d["duration_s"] <= 60 for d in ds)


def test_idempotent_no_repeated_commands():
    e = engine()
    ds = feed(e, [ev("attacker-01", 2 * i) for i in range(20)])
    assert sum(d["action"] == "rate_limit" for d in ds) == 12 and sum(d["enforce"] and d["action"] == "rate_limit" for d in ds) == 1
    same = feed(e, [ev("attacker-01", 38)] * 5)                      # the same event again is not more evidence
    assert e.devices["attacker-01"].units == 3 and not any(d["enforce"] for d in same)
    assert all(nft_dryrun.apply(d)["commands"] == [] for d in same)
    twice = feed(e, [rollback("attacker-01", 40), rollback("attacker-01", 40)])
    assert nft_dryrun.render(twice[0]) == nft_dryrun.render(twice[1])


def test_operator_rollback_and_hold():
    e = engine()
    assert restrict(e, "plc-01")["action"] == "rate_limit" and "plc-01" in e.restricted()
    d = e.handle(rollback("plc-01", 17))
    assert d["rule"] == "R-OPERATOR-ROLLBACK" and d["release"] and "riya" in d["reason"] and not e.restricted()
    cmds = nft_dryrun.apply(d)["commands"]
    assert [c for c in cmds if c.startswith("delete")] == [f"delete element inet iotv2 {s} {{ 10.10.1.21 }}" for s in ("logged", "limited", "blocked", "isolated")]
    assert nft_dryrun.apply(d, protected={"plc-01"})["commands"] == cmds   # releasing is never refused
    ds = feed(e, [ev("plc-01", 18 + 2 * i) for i in range(200)])
    assert not RESTRICT & {d["action"] for d in ds} and ds[-1]["rule"] == "R-OPERATOR-HOLD"
    assert e.handle(proto("plc-01", 420, modbus_write={"function": 6}))["action"] == "block_temp"   # hard facts still act
    late = feed(e, [ev("plc-01", 3700 + 2 * i) for i in range(9)])
    assert late[-1]["action"] == "rate_limit"                        # the hold ends


def test_rollback_after_restart(tmp_path):
    log = tmp_path / "decisions.jsonl"
    e = engine(log_path=log)
    restrict(e, "plc-01")
    left = e.restricted()
    e.close()
    with open(log, "a") as fh:
        fh.write('{"decision": {"decision_id": "d000')               # torn last line
    e2 = engine(log_path=log)
    assert e2.restricted() == left and e2.n == e.n
    again = e2.handle(ev("plc-01", 18))
    assert again["decision_id"] == "d00000010" and not again["enforce"]   # no duplicate id, no second restriction
    assert e2.handle(rollback("plc-01", 19))["release"] and not e2.restricted()
    e2.close()
    assert replay(str(log), out=sys.stderr)["mismatches"] == 0
    assert b'"d000 #incomplete\n{"decision"' in log.read_bytes()       # nothing was removed, and the reader steps over it
    e3 = engine(log_path=log)
    assert e3.n == 11 and not e3.restricted()
    e3.close()
    with pytest.raises(ValueError, match="new log"):                 # another configuration must not reinterpret the state
        engine(log_path=log, max_restricted=5)
    good = log.read_text().splitlines(True)
    for name, lines in {"middle": good[:3] + ["garbage\n"] + good[3:], "last": good[:-1] + ["#" + good[-1][1:]], "number": good + ["5\n"], "empty object": good + ["{}\n"],
                        "second header": good + good[:1], "header": ["{\n"] + good[1:]}.items():
        log.write_text("".join(lines), newline="\n")
        with pytest.raises(ValueError, match="complete but damaged"):    # a whole line was a returned decision: never dropped
            engine(log_path=log)
        assert log.read_text() == "".join(lines), name                   # and the evidence of it stays
    log.write_text("".join(good), newline="\n")
    engine(log_path=log).close()                                     # unchanged, it opens
    log.write_text("".join(good).replace('"action": "rate_limit"', '"action": "log_only"'), newline="\n")
    with pytest.raises(ValueError, match="does not replay"):
        engine(log_path=log)


def test_protected_assets_are_never_restricted(tmp_path):
    man = tmp_path / "m.json"
    man.write_text(json.dumps({"devices": [{"device_id": "gateway", "role": "gateway", "ip": "10.10.1.254"}, {"device_id": "broker", "role": "mqtt_broker", "ip": "10.10.2.10"},
                                           {"device_id": "admin", "role": "management", "ip": "10.10.2.5"}, {"device_id": "plc-01", "role": "plc", "ip": "10.10.1.21"}]}))
    prot = protected_from_manifest(man)
    assert prot == {"gateway", "10.10.1.254", "broker", "10.10.2.10", "admin", "10.10.2.5"}
    e = engine(allowlist=prot, inventory={**INV, "admin": "10.10.2.5"})
    for dev in ("gateway", "broker", "admin"):
        ds = feed(e, [ev(dev, 2 * i) for i in range(40)] + [proto(dev, 80, modbus_write={"function": 6}), proto(dev, 81, mqtt_connect_rate=99.0)])
        assert not RESTRICT & {d["action"] for d in ds} and any(d["rule"] == "R-ALLOWLIST" for d in ds)
    # another device cannot act under a protected address, and the gateway is protected without any configuration
    assert e.handle({**proto("new-name", 90, modbus_write={"function": 6}), "src_ip": "10.10.2.10"})["rule"] == "R-ADDRESS"
    assert not RESTRICT & {d["action"] for d in feed(engine(), [ev("gateway", 2 * i) for i in range(40)])}
    # enforcement refuses on its own if the policy layer failed
    for dev, ip in (("gateway", "10.10.1.254"), ("x", "10.10.2.10")):
        r = nft_dryrun.apply({"action": "isolate_device", "device_id": dev, "src_ip": ip, "duration_s": 60}, prot)
        assert r["commands"] == [] and "refused" in r["error"]


def test_cap_on_restricted_devices():
    e = engine()
    devs = ["temp-sensor-01", "smart-plug-01", "plc-01", "coap-sensor-01"]
    ds = feed(e, [ev(d, 2 * i + 0.01 * k) for i in range(40) for k, d in enumerate(devs)])
    assert set(e.restricted()) == set(devs[:2])
    capped = [d for d in ds if d["rule"] == "R-CAP"]
    assert {d["device_id"] for d in capped} == set(devs[2:]) and all(d["action"] == "log_only" and d["severity"] == "high" for d in capped)
    assert any(d["action"] == "isolate_device" for d in ds)          # a device already restricted can still go up a step
    e.handle(rollback("temp-sensor-01", 80))
    assert e.handle(ev("plc-01", 80.1))["action"] in RESTRICT        # a free place is used


def test_bursts_of_overlapping_false_positives_never_restrict():
    e = engine()
    t, ds = 0, []
    for _ in range(50):                                              # 7 overlapping hits, then 5 benign windows, for 20 minutes
        ds += feed(e, [ev("plc-poller-01", t + 2 * i) for i in range(7)] + [ev("plc-poller-01", t + 14 + 2 * i, 0.02) for i in range(5)])
        t += 24
    assert not RESTRICT & {d["action"] for d in ds} and any(d["rule"] == "R-EVID-ALERT" for d in ds)
    one = feed(engine(), [ev("plc-poller-01", 2 * i) for i in range(8)])
    assert not RESTRICT & {d["action"] for d in one}                 # 8 hits in a row all share data with the first


def test_topic_abuse_alone_only_alerts():
    ds = feed(engine(), [ev("attacker-01", 2 * i, fam="mqtt_topic_abuse") for i in range(60)])
    assert {d["action"] for d in ds} == {"log_only"} and "can only alert" in ds[-1]["reason"]


def test_unknown_device_with_constant_positives():
    e = engine()
    ds = feed(e, [abstain("camera-07", 2 * i) for i in range(60)])   # what the adapter sends
    assert {(d["action"], d["rule"]) for d in ds} == {("allow", "R-ABSTAIN")}
    ds = feed(e, [{**ev("camera-07", 200 + 2 * i), "src_ip": "10.10.1.77"} for i in range(60)])   # a producer without that rule
    assert {d["action"] for d in ds} == {"log_only"} and ds[-1]["rule"] == "R-UNKNOWN-DEVICE" and not any(d["enforce"] for d in ds)
    d = e.handle({**proto("camera-07", 330, modbus_write={"function": 6}), "src_ip": "10.10.1.77"})   # nor on a hard fact
    assert d["action"] == "log_only" and d["rule"] == "R-UNKNOWN-DEVICE" and not e.restricted()


@pytest.mark.parametrize("late", [5.5, 900, 3600 * 24, T0])
def test_late_record_changes_nothing(late):
    e = engine()
    feed(e, [ev("attacker-01", 2 * i) for i in range(25)])
    feed(e, [ev("plc-01", 48 + 2 * i) for i in range(9)] + [rollback("plc-01", 65), ev("smart-plug-01", 66)])
    def state():
        return e.now, e.wall, e.restricted(), {k: (s.units, s.hits, s.hold_until) for k, s in e.devices.items()}
    before = state()
    for r in (abstain("temp-sensor-01", 66 - late), ev("smart-plug-01", 66 - late, 0.0), ev("attacker-01", 66 - late), proto("coap-sensor-01", 66 - late, modbus_write={"function": 6})):
        d = e.handle(r)
        assert d["rule"] == "R-LATE" and d["action"] == "allow" and not d["enforce"] and state() == before
    e.handle(ev("temp-sensor-01", 67, 0.0))
    assert e.now == before[0] + 1                                    # one second passed, not the lateness
    left = e.restricted()["attacker-01"][1]
    assert e.handle(ev("attacker-01", 67))["duration_s"] == left == 600 - 19


def test_late_records_cannot_hide_an_attack():
    e = engine()
    acts = set()
    for i in range(60):
        acts.add(e.handle(ev("attacker-01", 2 * i))["action"])
        e.handle(abstain("temp-sensor-01", 2 * i - 6))
    assert "isolate_device" in acts
    # a little disorder between devices is normal and is not late; within one device the older event is ignored
    e = engine()
    e.handle(ev("temp-sensor-01", 4, 0.0))
    assert e.handle(ev("attacker-01", 2))["rule"] == "R-EVID-1" and e.now == 0
    e.handle(ev("attacker-01", 4))
    d = e.handle(ev("attacker-01", 3))
    assert d["rule"] == "R-EVID-ALERT" and e.devices["attacker-01"].hits == 3


def test_forward_step_is_bounded():
    e = engine(impaired_after=100)
    restrict(e, "attacker-01")
    before = e.now, e.wall, e.restricted()
    for ts in (16 + 3601, 86400, 1e8):
        d = e.handle(abstain("temp-sensor-01", ts))
        assert d["rule"] == "R-CLOCK" and (e.now, e.wall, e.restricted()) == before
    for ts in (1e308, -1.0, float("inf"), 4.2e9):
        assert e.handle({"ts": ts, "device_id": "plc-01", "abstain": {"reason": "x"}})["rule"] == "R-MALFORMED" and e.now == before[0]
    assert engine().handle({"ts": 1e308, "device_id": "plc-01", "abstain": {"reason": "x"}})["rule"] == "R-MALFORMED"   # nor as the first record
    d = e.handle(ev("attacker-01", 18))
    assert d["action"] == "rate_limit" and d["duration_s"] == 58     # the engine carries on where it was
    d = e.handle(ev("attacker-01", 18 + 61))                         # an accepted outage: time passes, evidence is dropped
    assert "outage" in d["reason"] and "expired" in d["reason"] and e.devices["attacker-01"].units == 1 and not e.restricted()
    e = engine()
    feed(e, [ev("attacker-01", 2 * i) for i in range(75)])           # more evidence than 62 s of silence takes back
    assert e.devices["attacker-01"].units > 8
    e.handle(ev("attacker-01", 148 + 62))
    assert e.devices["attacker-01"].units == 1


def live(e, recs, off=0.0):
    """Feed (arrival second, record) pairs with the arrival time of the caller's clock."""
    return [e.handle(r, now=T0 + t + off) for t, r in recs]


@pytest.mark.parametrize("jump", [None, 60, 600, 3000, -60, -3000, 1e8])
def test_live_one_wrong_clock_cannot_hide_an_attack(jump):
    attack = [(2 * i, ev("attacker-01", 2 * i)) for i in range(1, 61)]
    e, clean = engine(), engine()
    for x in (e, clean):
        live(x, [(0, ev("plc-01", 0, 0.01))])
    if jump:
        state = e.now, e.wall, e.devices
        d = live(e, [(1, ev("plc-01", jump, 0.01))])[0]
        assert d["rule"] == ("R-CLOCK" if jump > 0 else "R-LATE") and not d["enforce"] and (e.now, e.wall, e.devices) == state
    got, want = ([(d["rule"], d["action"], d["duration_s"], d["enforce"]) for d in live(x, attack)] for x in (e, clean))
    assert got == want and {"R-EVID-ALERT", "R-EVID-LIMIT", "R-EVID-ISOLATE"} <= {x[0] for x in got}


def test_live_lateness_limit_both_ways():
    for off, rule in ((5, "R-EVID-1"), (-5, "R-EVID-1"), (5.01, "R-CLOCK"), (-5.01, "R-LATE")):
        e = engine()
        assert live(e, [(100, ev("plc-01", 100 + off))])[0]["rule"] == rule      # the first record sets nothing either
    e = engine()
    live(e, [(0, ev("plc-01", 0, 0.0)), (10, ev("plc-01", 14, 0.0))])
    assert e.now == 10                                                          # the arrival time counts, not the record's


@pytest.mark.parametrize("off", [-3600, -30, 30, 600])
def test_live_sensor_clock_that_is_always_off(off):
    e = engine()
    out = {"plc-01": [], "attacker-01": []}
    for i in range(60):
        out["plc-01"] += live(e, [(2 * i, ev("plc-01", 2 * i + off))])
        out["attacker-01"] += live(e, [(2 * i + 0.1, ev("attacker-01", 2 * i))])
    rules = [d["rule"] for d in out["plc-01"]]
    assert [i for i, r in enumerate(rules) if r == "R-IMPAIRED"] == [4, 34] and set(rules) == {"R-IMPAIRED", "R-CLOCK" if off > 0 else "R-LATE"}
    w = out["plc-01"][4]
    assert w["severity"] == "high" and "and plc-01 (5 of 5 records refused)" in w["reason"] and w["action"] == "allow" and not w["enforce"]
    assert "isolate_device" in {d["action"] for d in out["attacker-01"]} and e.devices.keys() == {"attacker-01"}   # the others are judged as usual


@pytest.mark.parametrize("back", [3, 30, 7200])
def test_live_arrival_clock_steps_back(back):
    e = engine()
    ds = live(e, [(2 * i, ev("attacker-01", 2 * i)) for i in range(9)])
    assert ds[-1]["action"] == "rate_limit" and e.now == 16
    ds = live(e, [(16 - back + 2 * i, ev("attacker-01", 16 - back + 2 * i)) for i in range(1, 60)])
    left = [d["duration_s"] for d in ds if d["action"] == "rate_limit" and not d["enforce"]]
    assert left == sorted(left, reverse=True) and max(left) <= 60                # engine time never runs backwards
    assert e.now >= 16 + 2 * 59 - 5                                              # and does not wait for the old time to come round again
    assert "R-EVID-ALERT" in [d["rule"] for d in ds[:6]] or back == 3
    assert any(d["enforce"] and d["action"] in RESTRICT for d in ds) and "R-IMPAIRED" not in {d["rule"] for d in ds}


def test_live_outage_of_any_length_needs_no_new_log():
    e = engine()
    live(e, [(2 * i, ev("attacker-01", 2 * i)) for i in range(9)])
    d = live(e, [(90000, ev("attacker-01", 90000))])[0]
    assert d["rule"] == "R-EVID-1" and "outage" in d["reason"] and not e.restricted()


@pytest.mark.parametrize("now", [float("nan"), float("inf"), -1, "1797939000", True, 10 ** 400, 4.2e9, []], ids=range(8))
def test_invalid_arrival_time_is_refused_and_logged(now, tmp_path):
    log = tmp_path / "d.jsonl"
    e = engine(log_path=log)
    assert e.handle(ev("plc-01", 0), now=now)["rule"] == "R-MALFORMED" and e.wall is None
    assert live(e, [(0, ev("plc-01", 0))])[0]["rule"] == "R-EVID-1"
    e.close()
    assert engine(log_path=log).n == 2 and replay(str(log))["mismatches"] == 0


def test_live_engine_never_falls_back_to_record_time(tmp_path):
    log = tmp_path / "d.jsonl"
    e = engine(log_path=log)
    live(e, [(2 * i, ev("attacker-01", 2 * i)) for i in range(9)])
    e.close()
    e = engine(log_path=log)                                                    # nor after a restart
    d = e.handle(ev("plc-01", 600, 0.01))
    assert d["rule"] == "R-CLOCK" and "no arrival time" in d["reason"] and e.now == 16
    assert e.handle(rollback("attacker-01", 600))["release"] and not e.restricted()   # an operator's command needs none


def test_restart_with_arrival_times_gives_the_same_state(tmp_path):
    def state(e):
        return (e.n, e.now, e.wall, e.live, e.watch, e.restricted(),
                {k: [list(getattr(s, a)) if a == "run" else getattr(s, a) for a in s.__slots__] for k, s in e.devices.items()})
    log = tmp_path / "d.jsonl"
    recs = [(2 * i + 0.3, ev("attacker-01", 2 * i)) for i in range(12)] + [(24, ev("plc-01", 624)), (25, ev("plc-01", 25)), (26, rollback("attacker-01", 9999))]
    recs += [(27 + i, ev("smart-plug-01", i - 900)) for i in range(7)] + [(40 - 1800, ev("plc-01", 40 - 1800)), (42 - 1800, "junk"), (43 - 1800, ev("plc-01", 9000))]
    e = engine(log_path=log)
    for k, r in enumerate(recs):
        live(e, [r])
        copy = tmp_path / f"{k}.jsonl"
        copy.write_bytes(log.read_bytes())
        assert state(engine(log_path=copy)) == state(e), k                      # whenever it stops
    e.close()
    lines = [json.loads(x) for x in log.read_text().splitlines()][1:]
    assert [x["now"] for x in lines] == [T0 + t for t, _ in recs] and {"R-IMPAIRED", "R-CLOCK", "R-LATE", "R-MALFORMED"} <= {x["decision"]["rule"] for x in lines}
    assert replay(str(log))["mismatches"] == 0
    good = log.read_text()
    log.write_text(good.replace(f'"now": {T0 + 24}', f'"now": {T0 + 620}'))      # a changed arrival time does not pass
    with pytest.raises(ValueError, match="does not replay"):
        engine(log_path=log)


def test_refused_share_gives_a_warning():
    # replay: one record 600 s ahead hides what follows, and now it shows
    e = engine()
    rules = [d["rule"] for d in feed(e, [ev("plc-01", 0, 0.01), ev("plc-01", 600, 0.01)] + [ev("attacker-01", 2 * i) for i in range(1, 61)])]
    assert rules[2:7] == ["R-LATE"] * 4 + ["R-IMPAIRED"] and set(rules[7:]) == {"R-LATE", "R-IMPAIRED"} and rules.count("R-IMPAIRED") == 2   # device, all input
    # records of no known device count for all input; an operator's command counts for nothing
    e = engine()
    junk = ["x", {"ts": T0}, {"ts": T0, "device_id": "ghost", "src_ip": INV["plc-01"], "abstain": {"reason": "x"}}, None]
    assert "R-IMPAIRED" not in {d["rule"] for d in feed(e, [ev("plc-01", 0)] + junk + [rollback("plc-01", 1), rollback("ghost", 1)])}
    d = e.handle("x")
    assert d["rule"] == "R-IMPAIRED" and "for all input (5 of 6 records refused)," in d["reason"] and "R-MALFORMED" in d["reason"]
    assert "R-IMPAIRED" not in {d["rule"] for d in feed(e, junk * 5)}            # once per window
    # a few refused among many good ones are no reason
    e = engine()
    assert "R-IMPAIRED" not in {d["rule"] for i in range(1200) for d in live(e, [(i / 2, ev("plc-01", i / 2 - (9 if i % 20 == 0 else 0), 0.01))])}


def warnings(e, recs):
    return [round(t) for (t, _), d in zip(recs, live(e, recs)) if d["rule"] == "R-IMPAIRED"]


def test_accepted_records_do_not_hide_refused_ones():
    late = [x for i in range(300) for x in ((2 * i, ev("attacker-01", 2 * i, 0.01)), (2 * i + 0.5, proto("attacker-01", 2 * i - 5.5, modbus_write={"function": 6})),
                                            (2 * i + 0.6, proto("attacker-01", 2 * i - 5.5, modbus_write={"function": 6})))]
    broken = [x for i in range(300) for x in [(2 * i, ev("plc-01", 2 * i, 0.01))] + [(2 * i, '{"device_id": "attacker-01", BROKEN')] * 4]
    blind = [(2 * i, abstain("attacker-01", 2 * i, "malformed_input")) for i in range(300)]
    slow = [(20 * i, ev("plc-01", 20 * i - 30)) for i in range(30)]              # fewer than five records a minute
    for name, recs, most in (("late facts", late, 61), ("broken lines", broken, 61), ("blind adapter", blind, 71), ("slow device", slow, 101)):
        w = warnings(engine(), recs)
        assert w[0] <= 80 and max(b - a for a, b in zip(w, w[1:] + [600])) <= most, (name, w)   # soon, and again and again
    normal = [(2 * i, abstain("plc-01", 2 * i, "no_active_bin_at_end")) for i in range(300)]
    assert warnings(engine(), normal) == []


def test_producers_with_different_clocks_are_both_heard():
    for lag in (1, 4.9, -4.9):
        e = engine()
        ds = [d for i in range(30) for d in live(e, [(2 * i, ev("attacker-01", 2 * i)), (2 * i + 0.01, ev("attacker-01", 2 * i - lag))])]
        assert "R-LATE" not in {d["rule"] for d in ds} and e.devices["attacker-01"].hits > 3
        first = next(i for i, d in enumerate(ds) if d["action"] == "rate_limit")
        assert first >= 16                                                       # two producers do not make the evidence come faster
    e = engine()                                                                 # a benign-looking record dated ahead no longer silences the device
    ds = [d for i in range(30) for d in live(e, ([(2 * i, ev("attacker-01", 2 * i + 4.9, 0.0))] if i % 10 == 0 else []) + [(2 * i + 0.1, ev("attacker-01", 2 * i))])]
    assert {"R-EVID-ALERT", "R-EVID-LIMIT"} <= {d["rule"] for d in ds} and "R-LATE" not in {d["rule"] for d in ds}


def test_wandering_clock_does_not_make_evidence_disjoint():
    import random
    rng = random.Random(5)
    for _ in range(200):                                                         # any order, any clock error inside the tolerance
        e, seen, t = engine(isolate_units=100), [], 0.0
        for _ in range(40):
            t += rng.uniform(0, 4)
            before = e.devices["plc-01"].units if e.devices else 0
            ts = t + rng.uniform(-4.9, 4.9)
            live(e, [(t, ev("plc-01", ts))])
            if e.devices["plc-01"].units > before:
                seen.append((t, ts))
        assert len(seen) > 1 and all(b[k] - a[k] >= 16 - 1e-6 for a, b in zip(seen, seen[1:]) for k in (0, 1))   # by arrival and by the records' own times
    e = engine()
    live(e, [(10, ev("plc-01", 10)), (10.1, ev("plc-01", 5.2)), (20, ev("plc-01", 20))])
    assert e.devices["plc-01"].units == 1 and e.devices["plc-01"].hits == 3      # an older record does not make the silence look longer


def test_second_engine_on_a_log_is_refused(tmp_path):
    log = tmp_path / "d.jsonl"
    a = engine(log_path=log)
    feed(a, [ev("plc-01", 2 * i) for i in range(8)])
    before = log.read_bytes()
    with pytest.raises(ValueError, match="in use by another engine"):
        engine(log_path=log)
    assert a.handle(ev("plc-01", 16))["action"] == "rate_limit" and log.read_bytes().startswith(before)
    code = f"import sys; sys.path.insert(0, {str(ROOT)!r}); from policy.engine import lock_log; lock_log({str(log.resolve())!r})"
    run = lambda: subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert "in use by another engine" in run().stderr                            # another process too
    a.close()
    assert run().returncode == 0                                                 # free after a close, and after a process that just ended
    b = engine(log_path=log)
    assert b.n == 9 and "plc-01" in b.restricted()
    b.close()
    with pytest.raises(ValueError, match="different settings") as kept:
        engine(log_path=log, max_restricted=3)
    engine(log_path=log).close()                                                 # a refused start does not keep the lock
    assert kept


def test_log_is_never_truncated(tmp_path):
    log = tmp_path / "d.jsonl"
    log.write_bytes(b'{"header": tr')                                            # died while writing the header
    e = engine(log_path=log)
    e.handle(ev("plc-01", 0))
    real = e.log
    for room in (0, 1, 7, 13, 40):                                               # also cut inside the mark itself
        e.log, before = Disk(real, room), log.read_bytes()
        assert e.handle(ev("plc-01", 2))["rule"] == "R-LOG-FAILED" and log.read_bytes().startswith(before)
    e.log = real
    assert e.handle(ev("plc-01", 2))["decision_id"] == "d00000002"
    assert log.read_bytes().startswith(b'{"header": tr #incomplete\n')
    e.close()
    e = engine(log_path=log)
    assert e.n == 2 and replay(str(log)) == {"decisions": 2, "mismatches": 0, "by_action": {"log_only": 2}}
    e.close()


def test_live_flag_needs_its_line(tmp_path):
    e = engine(log_path=tmp_path / "d.jsonl")
    real, e.log = e.log, Disk(e.log, 0)
    assert live(e, [(0, ev("plc-01", 0))])[0]["rule"] == "R-LOG-FAILED" and not e.live
    e.log = real
    assert e.handle(ev("plc-01", 2))["rule"] == "R-EVID-1"
    e.close()


def test_unknown_devices_do_not_accumulate():
    e = engine()
    restrict(e, "plc-01")
    for i in range(3000):
        e.handle(abstain(f"cam-{i}", 17))
    assert len(e.devices) <= len(INV) + engine_module.MAX_UNKNOWN and "plc-01" in e.restricted() and "cam-2999" in e.devices


def test_settings_have_limits():
    nan = float("nan")
    for k, values in {"max_restricted": (0, 17, 10 ** 6, 2.0, nan, True), "p_threshold": (0.0, -1, 1.01, nan, "0.9"), "rollback_hold_s": (0, nan, 1e9), "clock_jitter_s": (0, -1, nan, 1e9),
                      "clock_jump_s": (nan, 1e12), "window_s": (nan, 1e9), "evidence_span_s": (0.001, nan), "isolate_units": (2.5, nan), "impaired_after": (0, -1, 101, None, 2.5),
                      "impaired_share": (0, 1, nan), "impaired_window_s": (0, nan, 1e9), "mqtt_connect_rate_max": (0, nan)}.items():
        for v in values:
            with pytest.raises(ValueError):
                engine(**{k: v})
    assert engine_module.RANGES.keys() == {k for k, v in DEFAULTS.items() if isinstance(v, (int, float))}


def test_arrival_clock_set_back_is_reported():
    e = engine()
    live(e, [(2 * i, ev("attacker-01", 2 * i)) for i in range(7)])
    d = live(e, [(6, ev("plc-01", 6, 0.01))])[0]
    assert d["severity"] == "high" and "ARRIVAL CLOCK SET BACK by 6.000 s, all evidence dropped" in d["reason"] and d["action"] == "allow"
    assert e.devices["attacker-01"].units == 0 and live(e, [(8, ev("plc-01", 8, 0.01))])[0]["severity"] == "low"


def test_cap_holds_in_the_kernel_despite_wrong_timestamps():
    e, live, most = engine(), {}, 0
    devs = ["temp-sensor-01", "smart-plug-01", "plc-01", "coap-sensor-01"]
    for i in range(150):
        recs = [ev(d, 2 * i + 0.01 * k) for k, d in enumerate(devs)]
        for r in recs + [abstain("plc-poller-01", 2 * i - 700), abstain("plc-poller-01", 2 * i + 86400), {"ts": 1e308, "device_id": "broker", "abstain": {"reason": "x"}}]:
            d = e.handle(r)
            if d["enforce"] and d["action"] in RESTRICT:
                live[d["src_ip"]] = 2 * i + d["duration_s"]
        most = max(most, sum(end > 2 * i for end in live.values()))
    assert most == DEFAULTS["max_restricted"]                        # reached, never passed


@pytest.mark.parametrize("ip", ["10.10.1.21", "10.10.2.10", "10.10.1.254", "10.10.1.99"])
def test_address_that_contradicts_the_inventory_is_refused(ip):
    e = engine(allowlist=["broker"], impaired_after=100)
    ds = feed(e, [ev("attacker-01", 2 * i, src_ip=ip) for i in range(30)] + [{**proto("attacker-01", 60, modbus_write={"function": 6}), "src_ip": ip}])
    assert {(d["rule"], d["action"], d["src_ip"]) for d in ds} == {("R-ADDRESS", "allow", None)} and not e.devices and ip in ds[0]["reason"]
    assert {d["rule"] for d in feed(e, [{**proto("new", 61, modbus_write={"function": 6}), "src_ip": ip}])} == {"R-UNKNOWN-DEVICE" if ip.endswith(".99") else "R-ADDRESS"}
    assert feed(e, [ev("attacker-01", 62 + 2 * i, src_ip="10.10.1.66") for i in range(9)])[-1]["src_ip"] == "10.10.1.66"   # the true one is fine


BAD_IP = ["10.10.02.10", "10.10.01.254", "010.10.2.10", "10.10.2.10\n", " 10.10.2.10", "10.10.2.10/32", "0x0a.10.2.10", "10.10.2", "168428042", "10.10.2.256", "0.0.0.0", "127.0.0.1",
          "224.0.0.1", "255.255.255.255", "::1", "\u0661\u0660.10.2.10", "10.10.2.10 }; flush ruleset; #", "", 5, ["10.10.2.10"]]


@pytest.mark.parametrize("ip", BAD_IP, ids=range(len(BAD_IP)))
def test_only_canonical_addresses(ip):
    e = engine()
    assert e.handle(ev("attacker-01", 0, src_ip=ip))["rule"] == "R-MALFORMED" and not e.devices
    r = nft_dryrun.apply({"action": "isolate_device", "device_id": "x", "src_ip": ip, "duration_s": 60})
    assert r["error"] and r["commands"] == []
    for bad in ({"inventory": {**INV, "x": ip}}, {"gateway_ip": ip}, {"engineering_hosts": [ip]}) + (() if isinstance(ip, list) else ({"allowlist": [ip]},)):
        with pytest.raises(ValueError):
            engine(**bad)


def test_configuration_errors_stop_the_engine():
    with pytest.raises(ValueError, match="share an address"):
        engine(inventory={**INV, "twin": "10.10.1.21"})
    with pytest.raises(ValueError, match="no such device"):
        engine(allowlist=["brokr"])                                  # a typo would protect nothing


def test_rollback_that_releases_nothing_says_so():
    e = engine()
    e.handle({**proto("camera-07", 0, modbus_write={"function": 6}), "src_ip": "10.10.1.77"})
    d = e.handle(rollback("camera-07", 5))
    assert d["rule"] == "R-ROLLBACK-FAILED" and "FAILED" in d["reason"] and d["severity"] == "high" and "release" not in d and not d["enforce"]
    # for every restriction there is, the release names the address that was restricted, whatever the operator's clock says
    for t in (17, 17 - 7200, 17 + 10 ** 6):
        e = engine()
        limit, block = restrict(e, "plc-01"), e.handle(proto("plc-01", 16.5, modbus_write={"function": 6}))
        now, d = e.now, e.handle(rollback("plc-01", t))
        cmds = nft_dryrun.apply(d)["commands"]
        for x in (limit, block):
            assert x["enforce"] and nft_dryrun.render(x)[0].split(" timeout")[0].replace("add", "delete", 1) + " }" in cmds
        assert not e.restricted() and e.now == now
        assert not RESTRICT & {x["action"] for x in feed(e, [ev("plc-01", 18 + 2 * i) for i in range(60)])}


def test_outage_does_not_use_up_the_rollback_hold():
    e = engine()
    restrict(e, "plc-01")
    e.handle(rollback("plc-01", 17))
    feed(e, [ev("plc-01", 3000 + 2 * i) for i in range(9)])
    assert not e.restricted() and e.devices["plc-01"].hold_until == e.now - 16 + 3600


def test_event_without_window_times_can_only_alert():
    e = engine()
    flows = [{"iface_version": "0.1", "ts": T0 + 16 * i, "device_id": "plc-01", "flow_ids": list(range(8 * i, 8 * i + 32)), "window": {"n": 32, "stride": 8},
              "binary": {"p_attack": .99}} for i in range(20)]
    ds = feed(e, flows[:2] + [{**f, "ts": T0 + 16 + 5 * i} for i, f in enumerate(flows)])
    assert {d["action"] for d in ds} == {"log_only"} and ds[-1]["rule"] == "R-EVID-ALERT" and "without window times" in ds[-1]["reason"]


def test_window_times_shorter_than_16_s_do_not_count_faster():
    e = engine()
    ds = feed(e, [ev("plc-01", 2 * i, window={"start_ts": T0 + 2 * i, "end_ts": T0 + 2 * i}) for i in range(9)])
    assert [d["ts"] - T0 for d in ds if d["action"] == "rate_limit"] == [16]


def test_threshold():
    assert DEFAULTS["p_threshold"] == 0.85
    assert {d["rule"] for d in feed(engine(), [ev("plc-01", 2 * i, 0.849) for i in range(30)])} == {"R-NONE"}
    assert engine().handle(ev("plc-01", 0, 0.85))["rule"] == "R-EVID-1"


HOSTILE = {"huge ts": '{"ts": 1%s, "device_id": "plc-01", "binary": {"p_attack": 0.9}}' % ("0" * 400), "huge p": '{"ts": 1, "device_id": "plc-01", "binary": {"p_attack": 1%s}}' % ("0" * 400),
           "too many digits": '{"ts": 1%s}' % ("0" * 5000), "huge rate": '{"ts": 1, "device_id": "plc-01", "protocol": {"mqtt_connect_rate": 1%s}}' % ("0" * 400),
           "huge start": '{"ts": 1, "device_id": "plc-01", "binary": {"p_attack": 0.9}, "window": {"start_ts": 1%s}}' % ("0" * 400),
           "deep list": "[" * 100000, "deep object": '{"a":' * 100000, "deep but valid": '{"ts": 1, "abstain": {"x": ' + "[" * 900 + "]" * 900 + "}}", "long": '{"ts": 1, "device_id": "%s"}' % ("x" * 10 ** 6),
           "bad bytes": b'\xff\xfe{"ts": 1}'.decode(errors="replace"), "event id": '{"ts": 1, "device_id": "plc-01", "event_id": {"a": 1}, "binary": {"p_attack": 0.9}}'}


@pytest.mark.parametrize("name", HOSTILE)
def test_hostile_line_gives_one_rejection_and_the_engine_carries_on(name, tmp_path):
    log = tmp_path / "d.jsonl"
    e = engine(log_path=log)
    ds = list(e.run([json.dumps(ev("plc-01", 0)), HOSTILE[name], json.dumps(ev("plc-01", 2))]))
    e.close()
    assert [d["rule"] for d in ds] == ["R-EVID-1", "R-MALFORMED", "R-EVID-1"] and e.devices["plc-01"].hits == 2
    assert len(log.read_text().splitlines()) == 4 and log.stat().st_size < 10000 and engine(log_path=log).n == 3


def test_hostile_python_objects_and_internal_faults(tmp_path, monkeypatch):
    log = tmp_path / "d.jsonl"
    e = engine(log_path=log, impaired_after=100)
    loop = []
    loop.append(loop)
    for bad in (loop, {"ts": T0, "x": loop}, {"ts": T0, "x": {1, 2}}, {"ts": T0, "x": b"1"}, 10 ** 5000, None):
        assert e.handle(bad)["rule"] == "R-MALFORMED"
    restrict(e, "plc-01")
    before = e.n, e.now, e.restricted()
    monkeypatch.setattr(PolicyEngine, "_evidence", lambda *a: 1 / 0)
    d = e.handle(ev("plc-01", 20))
    assert d["rule"] == "R-MALFORMED" and "ZeroDivisionError" in d["reason"] and (e.n - 1, e.now, e.restricted()) == before


class Disk:
    """A log file on a disk that fills up after `room` more bytes."""
    def __init__(self, f, room):
        self.f, self.room = f, room

    def write(self, b):
        n = min(len(b), self.room)
        self.room -= n
        if not n:
            raise OSError(28, "No space left on device")
        return self.f.write(b[:n])

    def close(self):
        self.f.close()


@pytest.mark.parametrize("room", [0, 50])
def test_no_restriction_without_an_audit_line(room, tmp_path, capsys):
    log = tmp_path / "d.jsonl"
    e = engine(log_path=log)
    feed(e, [ev("plc-01", 2 * i) for i in range(8)])
    before, real = (e.n, e.now, e.wall, e.restricted(), e.devices["plc-01"].units), e.log
    seen = e.watch
    e.log = Disk(real, room)
    d = e.handle(ev("plc-01", 16))
    assert d["rule"] == "R-LOG-FAILED" and d["action"] == "allow" and not d["enforce"] and "rate_limit by R-EVID-LIMIT was not taken" in d["reason"] and d["severity"] == "high"
    assert "AUDIT LOG NOT WRITTEN" in capsys.readouterr().err and nft_dryrun.apply(d)["commands"] == []
    assert (e.n, e.now, e.wall, e.restricted(), e.devices["plc-01"].units) == before
    assert e.handle("junk")["rule"] == "R-LOG-FAILED" and e.watch == seen   # an unlogged rejection is not counted, so a restart agrees
    e.log = real                                                     # space again: half a line is marked and skipped, ids stay in order
    d = e.handle(ev("plc-01", 16))
    assert d["action"] == "rate_limit" and d["enforce"] and d["decision_id"] == "d00000009"
    e.log = Disk(real, room)
    d = e.handle(rollback("plc-01", 17))
    assert d["rule"] == "R-LOG-FAILED" and "release" not in d and "plc-01" in e.restricted()   # not released, and it says so
    e.log = real
    e.handle(rollback("plc-01", 18))
    e.close()
    e2 = engine(log_path=log)
    assert e2.n == 10 and not e2.restricted()


def test_state_changes_only_after_the_line_is_on_disk(tmp_path):
    e = engine(log_path=tmp_path / "d.jsonl")
    feed(e, [ev("plc-01", 2 * i) for i in range(8)])
    old, flushed = e.devices["plc-01"], []
    real = e.log
    class Watch(Disk):
        def write(self, b):
            n = super().write(b)
            flushed.append((old.sanction, old.units, len((tmp_path / "d.jsonl").read_text().splitlines())))
            return n
    e.log = Watch(real, 10 ** 9)
    assert e.handle(ev("plc-01", 16))["action"] == "rate_limit" and flushed == [(None, 1, 10)] and old.sanction is None
    e.close()


def test_settings_come_from_the_caller_never_from_the_log(tmp_path):
    log = tmp_path / "d.jsonl"
    e = engine(log_path=log, allowlist=["broker"])
    restrict(e, "plc-01")
    e.close()
    head, rest = log.read_text().split("\n", 1)
    for change in ({"allowlist": ["10.10.1.254"]}, {"max_restricted": 99}, {"rollback_hold_s": 0}, {"duration_s": {**DEFAULTS["duration_s"], "isolate_device": 3000}}, {"extra": 1}):
        h = json.loads(head)
        h["config"].update(change)
        log.write_text(json.dumps(h) + "\n" + rest)
        with pytest.raises(ValueError, match=f"different settings: .*{next(iter(change))}"):
            engine(log_path=log, allowlist=["broker"])
    assert not hasattr(PolicyEngine, "resume")
    log.write_text(head.replace(f'"engine_version": "{engine_module.__version__}"', '"engine_version": "0.2.0"') + "\n" + rest)
    with pytest.raises(ValueError, match="engine 0.2.0"):
        engine(log_path=log, allowlist=["broker"])


def test_hard_limit_on_durations():
    for v in (MAX_DURATION_S + 1, 10 ** 9, float("inf"), float("nan"), -1, 0.5):
        with pytest.raises(ValueError):
            engine(duration_s={**DEFAULTS["duration_s"], "isolate_device": v})
    e = engine(duration_s={**DEFAULTS["duration_s"], "block_temp": MAX_DURATION_S})
    restrict(e, "plc-01")
    d = e.handle(proto("plc-01", 17, modbus_write={"function": 6}))
    assert d["action"] == "block_temp" and d["duration_s"] == MAX_DURATION_S          # doubled by model evidence, still capped
    for v in (MAX_DURATION_S + 1, 0, 0.5, True, "60; flush ruleset", float("inf"), None):
        assert nft_dryrun.apply({"action": "rate_limit", "src_ip": "10.10.1.21", "duration_s": v})["error"]


def test_arp_rule_needs_the_gateway_mac_to_isolate():
    arp = {"claimed_ip": "10.10.1.254", "src_mac": "02:42:0a:0a:01:fe"}
    assert engine(gateway_mac=None).handle(proto("plc-01", 0, arp_reply=arp))["action"] == "log_only"
    assert engine(gateway_mac="02:42:0a:0a:01:ff").handle(proto("plc-01", 0, arp_reply=arp))["action"] == "isolate_device"


def test_arp_spoof_isolates_the_sender_and_refuses_malformed_facts():
    ok = {"claimed_ip": "10.10.1.254", "src_mac": "02:42:0a:0a:01:42"}
    d = engine().handle(proto("attacker-01", 0, arp_spoof=ok))
    assert (d["action"], d["rule"], d["src_ip"]) == ("isolate_device", "R-ARP-SPOOF", INV["attacker-01"])
    assert engine().handle(proto("nobody", 0, arp_spoof=ok))["action"] == "log_only"
    d = engine().handle(proto("attacker-01", 0, arp_spoof={**ok, "claimed_ip": INV["plc-01"]}))   # a swapped address looks the same
    assert (d["action"], d["rule"], d["severity"]) == ("log_only", "R-ARP-SPOOF", "medium")
    for bad in (None, {}, [], {"claimed_ip": "10.10.1.254"}, {**ok, "claimed_ip": "x"}, {**ok, "claimed_ip": None}, {**ok, "src_mac": 5}, {**ok, "src_mac": ok["src_mac"] + "\n"}):
        assert engine().handle(proto("attacker-01", 0, arp_spoof=bad))["rule"] == "R-MALFORMED", bad


def test_renderer_checks_on_its_own():
    d = {"action": "isolate_device", "device_id": "broker", "src_ip": "10.10.1.99", "duration_s": 60}
    assert "refused" in nft_dryrun.apply(d, {"broker"})["error"] and "refused" in nft_dryrun.apply(d, {"10.10.1.99"})["error"]
    assert nft_dryrun.apply(d, {"gateway"})["commands"]
    for bad in ({"release": True}, {"enforce": None}, {"enforce": 1}, {"action": ["isolate_device"]}):
        assert nft_dryrun.apply({**d, **bad})["error"]
    b = nft_dryrun.bootstrap()
    first_rule = next(i for i, x in enumerate(b) if x.startswith("add rule"))
    assert b[first_rule - 1] == "flush chain inet iotv2 forward" and b[first_rule - 2].startswith("add chain")
    assert "add rule inet iotv2 forward ip saddr @isolated drop" in b and "add rule inet iotv2 forward ip daddr @isolated drop" in b


def test_renderer_command_line_shows_only_what_is_in_force(tmp_path, capsys):
    def run(*a):
        try:
            nft_dryrun.main([str(x) for x in a])
        except SystemExit as x:
            assert x.code == 2
            return None, capsys.readouterr().err
        return capsys.readouterr().out.splitlines(), ""
    log = tmp_path / "d.jsonl"
    e = engine(log_path=log)
    ds = feed(e, [ev("attacker-01", 2 * i) for i in range(25)])
    limit, isolate = (next(d["decision_id"] for d in ds if d["enforce"] and d["action"] == a) for a in ("rate_limit", "isolate_device"))
    assert "history" in run(log)[1]                                  # a whole log is never a script
    assert "history" in run(log, "--decision", limit)[1] and run(log, "--decision", isolate)[0][-1].endswith("timeout 600s }")
    assert "no decision" in run(log, "--decision", "d9")[1]
    back = e.handle(rollback("attacker-01", 50))["decision_id"]
    assert "history" in run(log, "--decision", isolate)[1] and len(run(log, "--decision", back)[0]) == 8
    late = restrict(e, "plc-01", 60)["decision_id"]
    assert run(log, "--decision", late)[0]
    e.handle(ev("temp-sensor-01", 76 + 60, 0.0))
    assert "ended before" in run(log, "--decision", late)[1]
    e.close()
    plain = tmp_path / "plain.jsonl"
    plain.write_text(json.dumps({"decision": ds[-1], "record": {}}) + "\n")
    assert "protected devices are unknown" in run(plain, "--decision", isolate)[1]
    lines = log.read_text().splitlines()                             # the protected list of the log is applied
    h = json.loads(lines[0])
    h["config"]["allowlist"].append("plc-01")
    log.write_text("\n".join([json.dumps(h)] + lines[1:-1]) + "\n")
    assert "protected" in run(log, "--decision", late)[1]
    out = io.StringIO()
    log.write_text("\n".join(lines) + "\n")
    replay(str(log), render=True, out=out)
    assert out.getvalue() and all(x.startswith("# d") for x in out.getvalue().splitlines())


def test_renderer_uses_arrival_times(tmp_path):
    log = tmp_path / "d.jsonl"
    e = engine(log_path=log)
    d = live(e, [(2 * i + 1, ev("plc-01", 2 * i)) for i in range(9)])[-1]        # limited at arrival second 17, for 60 s
    live(e, [(76, ev("temp-sensor-01", 9000))])                                  # a rejected record still shows that time has passed
    assert nft_dryrun.current(log, d["decision_id"])[0] == {**d, "duration_s": 1}   # what is left, not the full 60 s
    live(e, [(77, ev("temp-sensor-01", 9000))])
    with pytest.raises(ValueError, match="ended before"):
        nft_dryrun.current(log, d["decision_id"])
    e.close()


def test_command_line_needs_a_protected_list(tmp_path, capsys):
    events, log, man = tmp_path / "e.jsonl", tmp_path / "d.jsonl", tmp_path / "m.json"
    events.write_bytes(b"".join(json.dumps(ev("broker", 2 * i)).encode() + b"\n" for i in range(9)) + b"\xff\xfe\n")
    man.write_text(json.dumps({"devices": [{"device_id": "broker", "role": "mqtt_broker", "ip": "10.10.2.10"}]}))
    with pytest.raises(SystemExit):
        engine_module.main([str(events), "--log", str(log)])
    assert "is required" in capsys.readouterr().err and not log.exists()
    engine_module.main([str(events), "--log", str(log), "--manifest", str(man)])
    rules = [json.loads(x)["rule"] for x in capsys.readouterr().out.splitlines()]
    assert rules[-2:] == ["R-ALLOWLIST", "R-MALFORMED"]
    with pytest.raises(SystemExit):                                  # other settings on the same log
        engine_module.main([str(events), "--log", str(log), "--manifest", str(man), "--allow", "10.10.2.5"])
    assert "different settings: ['allowlist']" in capsys.readouterr().err


def test_conflicting_rules():
    e = engine()
    assert e.handle(proto("attacker-01", 0, modbus_write={"function": 6}))["action"] == "block_temp"
    d = e.handle(proto("attacker-01", 1, mqtt_connect_rate=50.0))    # weaker rule: the stronger restriction stays, not extended
    assert d["action"] == "block_temp" and not d["enforce"] and d["duration_s"] == 299
    d = e.handle(proto("attacker-01", 2, arp_reply={"claimed_ip": "10.10.1.254", "src_mac": "de:ad:be:ef:00:01"}))
    assert d["action"] == "isolate_device" and d["enforce"]          # stronger rule wins
    assert e.handle(ev("attacker-01", 3, 0.0))["action"] == "allow" and "attacker-01" in e.restricted()   # a benign window lifts nothing
    d = e.handle(proto("plc-poller-01", 4, modbus_write={"function": 6}))
    assert d["action"] == "allow"                                    # permitted write
    assert restrict(e, "plc-poller-01", 6)["action"] == "rate_limit" # the permission does not cover model evidence
    d = engine(allowlist=["plc-01"]).handle(proto("plc-01", 0, modbus_write={"function": 6}))
    assert d["action"] == "allow" and d["rule"] == "R-ALLOWLIST"     # the allowlist beats every rule
    e = engine()                                                     # model evidence doubles a deterministic restriction
    restrict(e, "attacker-01")
    assert e.handle(proto("attacker-01", 17, modbus_write={"function": 6}))["duration_s"] == 600


def violation(dev, t, operation="subscribe"):
    return proto(dev, t, mqtt_topic_violation={"operation": operation})


def test_topic_violation_blocks_at_once_and_is_not_extended(tmp_path):
    log = tmp_path / "d.jsonl"
    e = engine(log_path=log)
    d = e.handle(violation("attacker-01", 0))
    assert (d["action"], d["rule"], d["duration_s"], d["deterministic_only"], d["enforce"]) == ("block_temp", "R-MQTT-TOPIC", 300, True, True)
    assert "subscribe" in d["reason"]
    d = e.handle(violation("attacker-01", 10, "publish"))
    assert d["action"] == "block_temp" and not d["enforce"] and d["duration_s"] == 290
    assert e.handle(violation("attacker-01", 301))["enforce"]        # expired: a new violation starts a new block
    e.close()
    assert replay(str(log))["mismatches"] == 0


def test_topic_violation_respects_the_safeguards():
    d = engine(allowlist=["broker"]).handle(violation("broker", 0))
    assert d["action"] == "allow" and d["rule"] == "R-ALLOWLIST"
    d = engine().handle(violation("camera-07", 0))
    assert d["action"] == "log_only" and d["rule"] == "R-UNKNOWN-DEVICE"
    e = engine()
    e.handle(proto("attacker-01", 0, arp_reply={"claimed_ip": "10.10.1.254", "src_mac": "de:ad:be:ef:00:01"}))
    d = e.handle(violation("attacker-01", 1))
    assert d["action"] == "isolate_device" and not d["enforce"]      # the stronger live restriction stays
    e = engine()
    feed(e, [violation("temp-sensor-01", 0), violation("smart-plug-01", 1)])
    assert e.handle(violation("attacker-01", 2))["rule"] == "R-CAP"
    # the model naming topic abuse still only alerts; the fact is what restricts
    ds = feed(engine(), [ev("attacker-01", 2 * i, fam="mqtt_topic_abuse") for i in range(40)])
    assert {d["action"] for d in ds} == {"log_only"}


def test_topic_facts_from_mqtt_packets_reach_the_rule():
    sys.path.insert(0, str(ROOT.parent / "feature-extractor/python"))
    import mqttbins as m
    accepted = m.Connection()
    accepted.accepted = True
    up = lambda t, ip, kind, detail: m.Event(T0 + t, ip, 1883, True, kind, detail, accepted)
    packets = [up(0, INV["attacker-01"], m.CONNECT, "plc-01"),                    # claims another device's id
               up(0.1, INV["temp-sensor-01"], m.PUBLISH, "home/temp-sensor-01/t"),
               up(0.2, INV["attacker-01"], m.PUBLISH, "home/plc-01/t"),           # so this must not pass
               up(1.5, INV["temp-sensor-01"], m.SUBSCRIBE, ["home/temp-sensor-01/#"]),
               up(1.6, INV["plc-01"], m.UNREADABLE, "bytes missing in the capture")]
    ds = feed(engine(), m.facts(packets, {ip: d for d, ip in INV.items()}))
    assert [(d["device_id"], d["rule"]) for d in ds if d["action"] != "allow"] == [("attacker-01", "R-MQTT-TOPIC"), ("plc-01", "R-MQTT-UNREADABLE")]


def test_topic_violation_with_other_restrictions_and_evidence():
    e = engine()
    restrict(e, "attacker-01")
    d = e.handle(violation("attacker-01", 17))                       # stronger than the live rate limit, and doubled by model evidence
    assert (d["action"], d["duration_s"], d["enforce"]) == ("block_temp", 600, True)
    d = engine().handle(proto("attacker-01", 0, mqtt_connect_rate=50.0, mqtt_topic_violation={"operation": "publish"}))
    assert d["rule"] == "R-MQTT-TOPIC"                               # several facts in one record: the strongest rule decides


def test_unreadable_connection_only_alerts():
    e = engine()
    ds = feed(e, [proto("attacker-01", i, mqtt_unreadable={"reason": "not MQTT"}) for i in range(50)])
    assert {(d["action"], d["rule"], d["severity"]) for d in ds} == {("log_only", "R-MQTT-UNREADABLE", "medium")} and not e.restricted()
    assert "not MQTT" in ds[0]["reason"]


BAD = [ev("plc-01", 0, float("nan")), ev("plc-01", 0, float("inf")), ev("plc-01", 0, 1.7), *({**ev("plc-01", 0), "binary": {"p_attack": v}} for v in ("0.9", None, True)), ev("plc-01", float("nan")),
       {"ts": T0, "device_id": "plc-01"}, {"device_id": "plc-01"}, {**ev("plc-01", 0), "iface_version": "9"}, {**ev("plc-01", 0), "binary": [1]},
       {**ev("plc-01", 0), "device_id": ["x"]}, {**ev("plc-01", 0), "window": {"start_ts": "x"}}, {**ev("plc-01", 0), "anomaly": {"score": 1}},
       proto("plc-01", 0, mqtt_connect_rate="many"), *(proto("plc-01", 0, mqtt_unreadable=v) for v in (None, {}, {"reason": 5}, {"reason": ""})), *(proto("plc-01", 0, mqtt_topic_violation=v) for v in (None, True, {}, {"operation": "delete"}, {"operation": ["publish"]})), proto("plc-01", 0, arp_reply={"claimed_ip": "10.10.1.254", "src_mac": 5}),
       {**rollback("plc-01", 0), "operator": {"command": "rollback"}}, {**rollback("plc-01", 0), "operator": {"command": "isolate", "by": "x"}}, [1, 2], "not json"]


@pytest.mark.parametrize("bad", BAD, ids=range(len(BAD)))
def test_malformed_records_are_logged_and_change_nothing(bad, tmp_path):
    log = tmp_path / "d.jsonl"
    e = engine(log_path=log)
    restrict(e, "attacker-01")
    state = (e.now, e.wall, e.devices["attacker-01"].units, e.restricted())
    d = e.handle(bad)
    assert d["rule"] == "R-MALFORMED" and d["action"] == "allow" and not d["enforce"]
    assert (e.now, e.wall, e.devices["attacker-01"].units, e.restricted()) == state and "plc-01" not in e.devices
    e.close()
    assert len(log.read_text().splitlines()) == 1 + 10 and replay(str(log))["mismatches"] == 0


def test_audit_log_is_complete(tmp_path):
    log = tmp_path / "d.jsonl"
    e = engine(log_path=log, allowlist=["broker"])
    recs = [json.dumps(r) for i in range(30) for r in (ev("attacker-01", 2 * i), abstain("camera-07", 2 * i + .1), ev("broker", 2 * i + .2), ev("plc-01", 2 * i + .3, 0.01))]
    recs += ["{broken", json.dumps(proto("attacker-01", 61, modbus_write={"function": 6})), json.dumps(rollback("attacker-01", 62))]
    ds = []
    with open(log, encoding="utf-8") as disk:
        disk.readline()
        for d in e.run(recs):
            ds.append(d)
            assert json.loads(disk.readline())["decision"] == d and not disk.readline()   # on disk before it can be enforced
    entries = [json.loads(x) for x in log.read_text().splitlines()][1:]
    assert len(entries) == len(recs) and [x["decision"]["decision_id"] for x in entries] == [f"d{i:08d}" for i in range(1, len(recs) + 1)]
    assert {"R-ABSTAIN", "R-ALLOWLIST", "R-MALFORMED", "R-NONE", "R-EVID-1", "R-EVID-ALERT", "R-EVID-LIMIT", "R-EVID-ISOLATE", "R-OPERATOR-ROLLBACK"} <= {d["rule"] for d in ds}
    assert all(d["reason"] and d["rule"] and (d["evidence"] or d["rule"] == "R-MALFORMED") for d in ds)
    assert next(x for x in entries if x["decision"]["rule"] == "R-ABSTAIN")["record"]["abstain"]["reason"] == "unknown_device"


def test_settings_cannot_switch_the_safeguards_off():
    for bad in ({"limit_units": 1}, {"isolate_units": 2}, {"evidence_span_s": 0}, {"duration_s": {**DEFAULTS["duration_s"], "isolate_device": 0}}):
        with pytest.raises(ValueError):
            engine(**bad)
    with pytest.raises(TypeError):
        engine(p_treshold=0.5)


def test_nothing_can_change_a_real_firewall():
    d = restrict(engine(), "attacker-01")
    r = nft_dryrun.apply(d, dry_run=False)
    assert r["applied"] is False and r["commands"] == [] and "not implemented" in r["error"]
    assert nft_dryrun.apply(d)["applied"] is False
    # no module of the decision path can start a process or open a socket, so approval cannot be bypassed: there is nothing to approve yet
    banned = {"subprocess", "socket", "ctypes", "pty", "nftables", "pyroute2"}
    files = [p for d in ("policy", "enforcement", "inference", "monitoring") for p in (ROOT / d).glob("*.py")]
    assert len(files) >= 5
    for p in files:
        for n in ast.walk(ast.parse(p.read_text(encoding="utf-8"))):
            names = [a.name for a in n.names] if isinstance(n, ast.Import) else [n.module or ""] if isinstance(n, ast.ImportFrom) else []
            assert not banned & {x.split(".")[0] for x in names}, p
            assert not (isinstance(n, ast.Attribute) and re.match(r"(system|popen|exec[lv]|spawn|fork)", n.attr)), (p, n.attr)


# ---- failed MQTT logins (ADR-014) -----------------------------------------------------
def failed(n, t=0.0, dev="attacker-01"):
    return proto(dev, t, mqtt_login_failures=n)


def test_fifth_failed_login_blocks_for_300_s():
    ds = feed(engine(), [failed(n, n) for n in range(1, 8)])
    assert [d["action"] for d in ds[:4]] == ["allow"] * 4
    d = ds[4]
    assert (d["action"], d["rule"], d["duration_s"], d["enforce"]) == ("block_temp", "R-MQTT-LOGIN", 300, True)
    assert not any(d["enforce"] for d in ds[5:])       # not extended while it runs


def test_failed_logins_of_a_protected_or_unknown_device_restrict_nobody():
    e = engine()
    assert not e.handle(failed(50, 0, "nobody-knows-me"))["enforce"]
    assert all(e.handle(failed(50, 1, dev))["action"] in ("allow", "log_only") for dev in e.allowlist & set(e.inventory))


@pytest.mark.parametrize("bad", [None, "5", -1, True, float("nan"), {}])
def test_damaged_login_facts_are_refused(bad):
    assert engine().handle(failed(bad))["rule"] == "R-MALFORMED"
