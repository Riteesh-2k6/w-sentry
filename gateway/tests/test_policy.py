"""Policy, enforcement dry run and replay, tested with synthetic DetectionEvents and no model.
Escalation, decay, clock and safeguard cases are in test_controlled.py.
Run: python gateway/tests/test_policy.py (or pytest gateway/tests)."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from policy.engine import PolicyEngine  # noqa: E402
from enforcement import nft_dryrun  # noqa: E402
from monitoring.replay import replay  # noqa: E402

INV = {"temp-sensor-01": "10.10.1.11", "plc-01": "10.10.1.21", "attacker-01": "10.10.1.66",
       "plc-poller-01": "10.10.2.22", "gateway": "10.10.1.254"}
T0 = 1766300000.0
NFT_CMD = re.compile(r"^(add element inet iotv2 (logged|limited|blocked|isolated) \{ \d+\.\d+\.\d+\.\d+( timeout \d+s)? \}"
                     r"|delete element inet iotv2 (logged|limited|blocked|isolated) \{ \d+\.\d+\.\d+\.\d+ \})$")


def ev(dev, ts, p, fam="flood_tcp", **extra):
    e = {"iface_version": "0.1", "ts": ts, "device_id": dev, "flow_ids": [1], "window": {"n": 32, "stride": 8, "start_ts": ts - 16},
         "model": {"name": "tcn", "version": "0.1.0", "checkpoint_sha256": "0" * 64},
         "binary": {"p_attack": p}, "multiclass": {fam: p, "benign": 1 - p},
         "uncertainty": {"ece_bucket": 0.9, "calibrated": True}, "latency_ms": {"features": 1.0, "inference": 4.0}}
    e.update(extra)
    return e


def proto(dev, ts, **protocol):
    return {"iface_version": "0.1", "ts": ts, "device_id": dev, "protocol": protocol}


def engine(**kw):
    kw.setdefault("inventory", INV)
    kw.setdefault("engineering_hosts", ["10.10.2.22"])
    kw.setdefault("gateway_mac", "02:42:0a:0a:01:fe")
    return PolicyEngine(**kw)


def test_single_confident_event_never_blocks():
    d = engine().handle(ev("attacker-01", T0, 0.99))
    assert d["action"] == "log_only" and d["rule"] == "R-EVID-1" and d["severity"] == "low", d
    assert d["deterministic_only"] is False and d["src_ip"] == "10.10.1.66"
    assert set(d) >= {"iface_version", "ts", "device_id", "src_ip", "action", "duration_s",
                      "severity", "reason", "evidence", "rule", "deterministic_only"}


def test_flood_escalates_and_recovers():
    e = engine()
    ds = [e.handle(ev("attacker-01", T0 + 2 * i, 0.95)) for i in range(25)]   # one hit per 2 s bin, 16 s windows
    acts = [d["action"] for d in ds]
    assert acts == ["log_only"] * 8 + ["rate_limit"] * 16 + ["isolate_device"], acts
    iso = ds[-1]
    assert iso["duration_s"] == 600 and iso["severity"] == "high" and iso["rule"] == "R-EVID-ISOLATE"
    assert "25 consecutive flood_tcp" in iso["reason"] and "4 disjoint" in iso["reason"] and len(iso["evidence"]) == 10
    # a hit inside duration_s keeps the restriction and does not extend it
    still = e.handle(ev("attacker-01", T0 + 50, 0.95))
    assert still["action"] == "isolate_device" and still["enforce"] is False and still["duration_s"] == 598, still
    # after duration_s the device recovers: a single confident event is log_only again
    after = e.handle(ev("attacker-01", T0 + 48 + 600 + 1, 0.95))
    assert after["action"] == "log_only" and after["rule"] == "R-EVID-1", after
    # benign evidence breaks a run
    e2 = engine()
    e2.handle(ev("attacker-01", T0, 0.95)); e2.handle(ev("attacker-01", T0 + 1, 0.95))
    assert e2.handle(ev("attacker-01", T0 + 2, 0.10))["action"] == "allow"
    assert e2.handle(ev("attacker-01", T0 + 3, 0.95))["action"] == "log_only"
    # hits more than window_s apart do not accumulate
    e3 = engine()
    assert [e3.handle(ev("attacker-01", T0 + 11 * i, 0.95))["action"] for i in range(5)] == ["log_only"] * 5


def test_anomaly_counts_as_evidence():
    e = engine()
    an = {"anomaly": {"model": "dae", "score": 3.4, "threshold": 2.0}}
    ds = [e.handle(ev("temp-sensor-01", T0 + 2 * i, 0.2, **an)) for i in range(40)]
    assert {d["action"] for d in ds} == {"log_only"} and ds[-1]["rule"] == "R-EVID-ALERT", ds[-1]   # the DAE is not validated: alert only


def test_allowlisted_device_is_never_blocked():
    e = engine(allowlist=["plc-01"])
    ds = [e.handle(ev("plc-01", T0 + 2 * i, 0.99)) for i in range(12)]
    assert all(d["action"] in ("allow", "log_only") for d in ds), [d["action"] for d in ds]
    assert any(d["rule"] == "R-ALLOWLIST" and "suppressed" in d["reason"] for d in ds)
    det = e.handle(proto("plc-01", T0 + 20, arp_reply={"claimed_ip": "10.10.1.254", "src_mac": "de:ad:be:ef:00:01"}))
    assert det["action"] == "allow" and det["rule"] == "R-ALLOWLIST"
    # enforcement refuses a protected address even if handed a restrictive decision
    r = nft_dryrun.apply({"decision_id": "x", "action": "block_temp", "src_ip": "10.10.1.254",
                          "device_id": "gateway", "duration_s": 60}, protected={"10.10.1.254"})
    assert r["applied"] is False and r["commands"] == [] and "refused" in r["error"]


def test_deterministic_rules():
    e = engine()
    d = e.handle(proto("plc-poller-01", T0, modbus_write={"function": 6}))
    assert d["action"] == "allow", d                      # engineering host may write
    d = e.handle(proto("attacker-01", T0 + 1, modbus_write={"function": 6}))
    assert d["action"] == "block_temp" and d["rule"] == "R-MODBUS-WRITE-UNAUTH" and d["deterministic_only"]
    d = e.handle(proto("attacker-01", T0 + 2, mqtt_connect_rate=25.0))
    assert d["action"] == "block_temp" and "block_temp active" in d["reason"]   # block still live wins
    d = e.handle(proto("temp-sensor-01", T0 + 2, mqtt_connect_rate=25.0))
    assert d["action"] == "rate_limit" and d["rule"] == "R-MQTT-CONNECT-STORM" and d["duration_s"] == 60
    d = e.handle(proto("temp-sensor-01", T0 + 3, mqtt_connect_rate=2.0))
    assert d["action"] == "allow" and "rate_limit active" in d["reason"]   # benign record, limit still live in nft
    d = e.handle(proto("attacker-01", T0 + 1000, arp_reply={"claimed_ip": "10.10.1.254", "src_mac": "de:ad:be:ef:00:01"}))
    assert d["action"] == "isolate_device" and d["duration_s"] == 600 and d["severity"] == "high"
    d = e.handle(proto("gateway", T0 + 1001, arp_reply={"claimed_ip": "10.10.1.254", "src_mac": "02:42:0A:0A:01:FE"}))
    assert d["action"] == "allow"


def test_dryrun_renders_valid_nft_and_never_executes():
    e = engine()
    ds = [e.handle(ev("attacker-01", T0 + 2 * i, 0.95)) for i in range(25)]
    ds.append(e.handle(proto("temp-sensor-01", T0 + 50, modbus_write={"function": 6})))
    cmds = [c for d in ds for c in nft_dryrun.render(d)]
    assert cmds and all(NFT_CMD.match(c) for c in cmds), cmds
    assert cmds[-1] == "add element inet iotv2 blocked { 10.10.1.11 timeout 300s }"
    assert len(cmds) == 3 * sum(d["enforce"] for d in ds) == 12, cmds   # logged, limited, isolated, blocked; nothing for repeats
    r = nft_dryrun.apply(ds[-1])
    assert r["applied"] is False and r["dry_run"] is True and r["error"] is None and r["rule_handle"] is None
    assert nft_dryrun.render({"action": "allow"}) == []
    for bad in ({"action": "drop_all", "src_ip": "10.10.1.1", "duration_s": 5},
                {"action": "block_temp", "src_ip": None, "duration_s": 5},
                {"action": "block_temp", "src_ip": "10.10.1.1", "duration_s": 0}):
        assert nft_dryrun.apply(bad)["error"]
    script = "\n".join(nft_dryrun.bootstrap() + cmds) + "\n"
    # nft -c changes nothing. WSL only on request: the testbed may be capturing there (IOTV2_NFT_WSL=1)
    nft = shutil.which("nft")
    runner = [nft] if nft else (["wsl", "-d", "Ubuntu", "--", "nft"] if os.environ.get("IOTV2_NFT_WSL") and shutil.which("wsl") else None)
    if runner:
        p = subprocess.run(runner + ["-c", "-f", "-"], input=script.encode(), capture_output=True)
        if p.returncode == 127 or b"not found" in p.stderr:
            print("nft binary not available; syntax validated by regex only")
        else:
            assert p.returncode == 0, p.stderr.decode(errors="replace")
            print("nft -c accepted the rendered script")
    else:
        print("no nft here; syntax validated by regex only")


def test_replay_reproduces_log():
    with tempfile.TemporaryDirectory() as td:
        log = Path(td) / "decisions.jsonl"
        e = engine(allowlist=["plc-01"], log_path=str(log))
        recs = []
        for i in range(10):
            recs.append(ev("attacker-01", T0 + 3 * i, 0.95))
            recs.append(ev("temp-sensor-01", T0 + 3 * i + 0.5, 0.3 if i % 2 else 0.9))
            recs.append(ev("plc-01", T0 + 3 * i + 0.7, 0.99))
        recs.append(proto("attacker-01", T0 + 50, modbus_write={"function": 16}))
        recs.append(ev("attacker-01", T0 + 400, 0.95))
        originals = [e.handle(r) for r in recs]
        e.close()
        lines = log.read_text().splitlines()
        assert json.loads(lines[0])["header"] and len(lines) == len(recs) + 1
        assert [json.loads(l)["decision"] for l in lines[1:]] == originals
        s = replay(str(log))
        assert s["mismatches"] == 0 and s["decisions"] == len(recs), s
        assert {"log_only", "rate_limit", "block_temp", "allow"} <= set(s["by_action"])


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print("ok", name)
