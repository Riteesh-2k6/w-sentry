"""Controlled predictions: synthetic event streams through the policy engine and the dry-run renderer, no model.
Run: python -m pytest gateway/tests/test_controlled.py. Events arrive every 2 s with 16 s windows, as the time-bin TCN emits them."""
import ast
import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from enforcement import nft_dryrun  # noqa: E402
from monitoring.replay import replay  # noqa: E402
from policy.engine import DEFAULTS, PolicyEngine, protected_from_manifest  # noqa: E402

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
    e.log.close()                                                    # the process dies; no clean shutdown
    with open(log, "a") as fh:
        fh.write('{"decision": {"decision_id": "d000')               # torn last line
    e2 = PolicyEngine.resume(log)
    assert e2.restricted() == left and e2.n == e.n
    again = e2.handle(ev("plc-01", 18))
    assert again["decision_id"] == "d00000010" and not again["enforce"]   # no duplicate id, no second restriction
    assert e2.handle(rollback("plc-01", 19))["release"] and not e2.restricted()
    e2.close()
    assert replay(str(log), out=sys.stderr)["mismatches"] == 0
    with pytest.raises(ValueError, match="new log"):                 # another configuration must not reinterpret the state
        engine(log_path=log, max_restricted=5)
    lines = log.read_text().splitlines()
    log.write_text("\n".join(lines[:3] + ["garbage"] + lines[3:]) + "\n")
    with pytest.raises(ValueError, match="damaged"):
        PolicyEngine.resume(log)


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
    # an alias of a protected address is protected too, and the gateway without any configuration
    assert e.handle({**proto("new-name", 90, modbus_write={"function": 6}), "src_ip": "10.10.2.10"})["action"] == "allow"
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
    assert {d["action"] for d in ds} == {"log_only"} and ds[-1]["rule"] == "R-UNKNOWN-DEVICE"


@pytest.mark.parametrize("jump", [-3600, 3600, -30])
def test_clock_jumps(jump):
    e = engine()
    restrict(e, "attacker-01")
    d = e.handle(ev("attacker-01", 18 + jump))
    if abs(jump) > DEFAULTS["clock_jump_s"] or jump < 0:
        assert "clock jump" in d["reason"] and e.devices["attacker-01"].units == 1
    ds = feed(e, [ev("attacker-01", 20 + jump + 2 * i, 0.01) for i in range(40)])
    assert not e.restricted(), "a clock set back must not hold a device longer than its duration"
    assert not any(d["enforce"] for d in ds)
    before = e.now
    e.handle(ev("temp-sensor-01", 20 + jump + 77, 0.01))             # 1 s late: neither a jump nor time gained
    assert e.now == before
    if jump > 0:
        feed(e, [ev("attacker-01", 100 + 2 * i) for i in range(5)])  # and back: evidence starts again
        assert e.devices["attacker-01"].units == 1 and not e.restricted()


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


BAD = [ev("plc-01", 0, float("nan")), ev("plc-01", 0, float("inf")), ev("plc-01", 0, 1.7), *({**ev("plc-01", 0), "binary": {"p_attack": v}} for v in ("0.9", None, True)), ev("plc-01", float("nan")),
       {"ts": T0, "device_id": "plc-01"}, {"device_id": "plc-01"}, {**ev("plc-01", 0), "iface_version": "9"}, {**ev("plc-01", 0), "binary": [1]},
       {**ev("plc-01", 0), "device_id": ["x"]}, {**ev("plc-01", 0), "window": {"start_ts": "x"}}, {**ev("plc-01", 0), "anomaly": {"score": 1}},
       proto("plc-01", 0, mqtt_connect_rate="many"), proto("plc-01", 0, arp_reply={"claimed_ip": "10.10.1.254", "src_mac": 5}),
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
    for d in e.run(recs):
        ds.append(d)
        assert json.loads(log.read_text().splitlines()[-1])["decision"] == d   # on disk before it can be enforced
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
