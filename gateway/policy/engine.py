"""Policy engine (L4): turns DetectionEvents and protocol facts into PolicyDecisions.

Stdlib only. Consumes JSON lines (one record per line), keeps per-device evidence and
emits one PolicyDecision per input record, exactly as gateway/INTERFACES.md specifies.
Deterministic rules run first; evidence rules run after. The model never names an
action, a single confident prediction never blocks, and allowlisted devices are never
restricted (ADR-005). Every decision is appended to a JSONL log with the records that
produced it, so `gateway/monitoring/replay.py` can reproduce it without a model.

Evidence ladder (ADR-011): observe -> alert -> rate_limit -> isolate_device. Only hits whose
windows do not overlap count as separate evidence; overlapping hits can raise an alert and no
more. Restrictions have a fixed length and are never extended while they run.

Usage:
    python gateway/policy/engine.py EVENTS.jsonl [--log decisions.jsonl]
        [--manifest dataset/manifests/<exp>.json] [--allow dev1,dev2]
        [--engineering 10.10.2.22] [--gateway-ip 10.10.1.254] [--gateway-mac aa:bb:..] [--resume]

An existing log is resumed: its records rebuild the state, so a restriction can be rolled back
after a restart. --resume takes the configuration from the log header instead of the flags.

Input records (any order, chronological `ts`):
  DetectionEvent          has "binary" (and optionally "multiclass", "anomaly"), or "abstain"
  ProtocolObservation     has "protocol": one of
        {"mqtt_connect_rate": <connects per second from one source>}
        {"modbus_write": {"function": 6}}
        {"arp_reply": {"claimed_ip": "10.10.1.254", "src_mac": "02:..."}}
  OperatorCommand         has "operator": {"command": "rollback", "by": "<name>", "reason": "..."}
"""
import argparse
import json
import math
import sys
from collections import Counter, deque
from pathlib import Path

__version__ = "0.2.0"
IFACE_VERSION = "0.2"
ACCEPTED_IFACE = ("0.1", "0.2")
ACTIONS = ("allow", "log_only", "rate_limit", "block_temp", "isolate_device")
RANK = {a: i for i, a in enumerate(ACTIONS)}
SEVERITY = {"allow": "low", "log_only": "low", "rate_limit": "medium",
            "block_temp": "high", "isolate_device": "high"}
PROTECTED_ROLES = ("gateway", "mqtt_broker", "management")

DEFAULTS = {
    "p_threshold": 0.85,        # p_attack at or above this is a confident hit
    "window_s": 10.0,           # each such stretch without a hit removes one unit of evidence
    "evidence_span_s": 16.0,    # least time one hit is taken to cover (8 bins of 2 s); also used when an event has no window times
    "alert_hits": 3,            # consecutive hits, overlapping or not -> alert
    "limit_units": 2,           # disjoint windows -> rate_limit
    "isolate_units": 4,         # disjoint windows -> isolate_device
    "alert_only_families": ["mqtt_topic_abuse"],  # precision 0.33 to 0.55 on seed 17 (E-M3-TCN-8): never enough to restrict
    "max_restricted": 2,        # devices under restriction at the same time
    "rollback_hold_s": 3600.0,  # after a rollback, model evidence alone cannot restrict the device again
    "clock_jitter_s": 5.0,      # a record this much older than the newest one is late, not a clock change
    "clock_jump_s": 60.0,       # a larger forward step is a jump or an outage: evidence is dropped
    "duration_s": {"log_only": 30, "rate_limit": 60, "block_temp": 300, "isolate_device": 600},
    "mqtt_connect_rate_max": 10.0,
}


class DeviceState:
    __slots__ = ("run", "hits", "units", "unit_end", "ref_ts", "sanction", "logged_until", "hold_until")

    def __init__(self):
        self.sanction = None          # (action, engine time of expiry) while a restriction is live
        self.logged_until = 0.0
        self.hold_until = 0.0         # operator rollback: no restriction on model evidence before this
        self.clear()

    def clear(self):
        self.run = deque(maxlen=10)   # records of the current consecutive-hit run
        self.hits = 0                 # consecutive hits, overlapping windows included
        self.units = 0                # hits with disjoint windows
        self.unit_end = None          # end of the last counted window
        self.ref_ts = None            # last hit, moved forward as evidence decays

    def drop(self, n):
        self.units = max(0, self.units - n)
        self.hits, self.run = 0, deque(maxlen=10)
        if not self.units:
            self.unit_end = None


def event_id(rec):
    return rec.get("event_id") or f"{rec.get('device_id', '?')}@{float(rec.get('ts', 0)):.3f}"


def top_family(rec):
    mc = rec.get("multiclass") or {}
    fams = {k: v for k, v in mc.items() if k != "benign"}
    return max(fams, key=fams.get) if fams else "attack"


def _num(v, what, lo=-math.inf, hi=math.inf):
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or not lo <= v <= hi:
        raise ValueError(f"{what} is {v!r}")
    return float(v)


def check_record(rec):
    """Refuse a record before it can touch any state. Raises ValueError."""
    if "raw" in rec:
        raise ValueError("not a JSON object")
    if rec.get("iface_version", "0.1") not in ACCEPTED_IFACE:
        raise ValueError(f"iface_version {rec['iface_version']!r} not in {ACCEPTED_IFACE}")
    _num(rec.get("ts"), "ts")
    for k in ("device_id", "src_ip"):
        if not isinstance(rec.get(k, ""), (str, type(None))):
            raise ValueError(f"{k} is {rec[k]!r}")
    for k in ("operator", "abstain", "protocol", "binary", "multiclass", "anomaly", "window"):
        if not isinstance(rec.get(k), (dict, type(None))):
            raise ValueError(f"{k} is not an object")
    if rec.get("operator"):
        op = rec["operator"]
        if op.get("command") != "rollback" or not op.get("by") or not rec.get("device_id"):
            raise ValueError("operator record needs command 'rollback', by and device_id")
    elif rec.get("protocol"):
        p = rec["protocol"]
        if "mqtt_connect_rate" in p:
            _num(p["mqtt_connect_rate"], "mqtt_connect_rate", 0)
        for k in ("modbus_write", "arp_reply"):
            if not isinstance(p.get(k), (dict, type(None))):
                raise ValueError(f"{k} is not an object")
        if not isinstance((p.get("arp_reply") or {}).get("src_mac"), (str, type(None))):
            raise ValueError("src_mac is not a string")
    elif not rec.get("abstain"):
        if not rec.get("binary") and not rec.get("anomaly"):
            raise ValueError("no evidence, protocol fact, abstention or operator command")
        if rec.get("binary"):
            _num(rec["binary"].get("p_attack"), "p_attack", 0, 1)
        for k, v in (rec.get("multiclass") or {}).items():
            _num(v, f"multiclass.{k}", 0, 1)
        if rec.get("anomaly"):
            _num(rec["anomaly"].get("score"), "anomaly.score")
            _num(rec["anomaly"].get("threshold"), "anomaly.threshold")
        if (rec.get("window") or {}).get("start_ts") is not None:
            _num(rec["window"]["start_ts"], "window.start_ts")


class PolicyEngine:
    def __init__(self, allowlist=(), engineering_hosts=(), gateway_ip="10.10.1.254",
                 gateway_mac=None, inventory=None, log_path=None, **overrides):
        if set(overrides) - set(DEFAULTS):
            raise TypeError(f"unknown policy settings: {sorted(set(overrides) - set(DEFAULTS))}")
        self.cfg = {**DEFAULTS, **overrides}
        if not 2 <= self.cfg["limit_units"] < self.cfg["isolate_units"] or self.cfg["evidence_span_s"] <= 0:
            raise ValueError("one prediction must never restrict a device: need 2 <= limit_units < isolate_units and evidence_span_s > 0")
        if set(self.cfg["duration_s"]) != set(SEVERITY) - {"allow"} or min(self.cfg["duration_s"].values()) <= 0:
            raise ValueError("every restriction needs a duration above 0")
        self.allowlist = set(allowlist) | {gateway_ip}   # the gateway must never cut itself off
        self.engineering_hosts = set(engineering_hosts)
        self.gateway_ip = gateway_ip
        self.gateway_mac = gateway_mac.lower() if gateway_mac else None
        self.inventory = dict(inventory or {})      # device_id -> ip
        self.devices = {}
        self.n = 0
        self.now = 0.0          # engine time: moves with record time, never backwards
        self.wall = None        # newest record time since the last clock change
        self.log = None
        if log_path:
            self._open_log(Path(log_path))

    def _open_log(self, path):
        """Start a log, or rebuild the state from an existing one (restart).

        ponytail: replays the whole log; rotate logs or add a snapshot if start-up gets slow."""
        good = 0
        if path.exists() and path.stat().st_size:
            with open(path, "rb") as fh:
                header = json.loads(fh.readline())
                if header.get("engine_version") != __version__ or header.get("config") != json.loads(json.dumps(self.config())):
                    raise ValueError(f"{path} was written by another engine version or configuration; start a new log")
                good = fh.tell()
                for line in fh:
                    try:
                        entry = json.loads(line) if line.endswith(b"\n") else None
                    except ValueError:
                        entry = None
                    if entry is None:
                        if fh.read(1):
                            raise ValueError(f"{path} is damaged before its last line; start a new log")
                        break                            # crash while writing: that decision was never returned
                    if self.handle(entry["record"]) != entry["decision"]:
                        raise ValueError(f"{path}: {entry['decision'].get('decision_id')} does not replay; start a new log")
                    good = fh.tell()
            with open(path, "r+b") as fh:
                fh.truncate(good)
        self.log = open(path, "a", encoding="utf-8", newline="\n")
        if not good:
            self._write({"header": True, "engine_version": __version__, "config": self.config()})

    def _write(self, obj):
        # flushed before the decision is returned: nothing is enforced that is not in the log
        # ponytail: flush, not fsync; a power cut can lose the last lines
        self.log.write(json.dumps(obj) + "\n")
        self.log.flush()

    def config(self):
        return {"allowlist": sorted(self.allowlist), "engineering_hosts": sorted(self.engineering_hosts),
                "gateway_ip": self.gateway_ip, "gateway_mac": self.gateway_mac,
                "inventory": self.inventory, **{k: self.cfg[k] for k in DEFAULTS}}

    @classmethod
    def from_config(cls, cfg, log_path=None):
        cfg = dict(cfg)
        return cls(cfg.pop("allowlist"), cfg.pop("engineering_hosts"), cfg.pop("gateway_ip"),
                   cfg.pop("gateway_mac"), cfg.pop("inventory"), log_path, **cfg)

    @classmethod
    def resume(cls, log_path):
        """Engine with the configuration and state of an existing log."""
        with open(log_path, encoding="utf-8") as fh:
            return cls.from_config(json.loads(fh.readline())["config"], log_path)

    def restricted(self):
        """{device_id: (action, seconds left)} for every live restriction."""
        return {d: (s.sanction[0], round(s.sanction[1] - self.now, 3)) for d, s in self.devices.items()
                if s.sanction and s.sanction[1] > self.now}

    def _tick(self, ts):
        """Advance engine time. True after a clock jump or an outage, which drops all evidence.

        A restriction ends after its duration in engine time, so a clock set back cannot hold a
        device longer; one set forward can only release it early here (the kernel timeout still runs)."""
        step = 0.0 if self.wall is None else ts - self.wall
        if -self.cfg["clock_jitter_s"] <= step < 0:
            return False                                 # a late record, not a clock change
        self.wall = ts
        self.now += max(step, 0.0)
        if step < 0 or step > self.cfg["clock_jump_s"]:
            for st in self.devices.values():
                st.clear()
            return True
        return False

    # ---- rules -------------------------------------------------------------------
    def _deterministic(self, rec, src_ip):
        """Hard protocol violations: (action, rule, reason) or None. No model needed."""
        p = rec.get("protocol") or {}
        rate = p.get("mqtt_connect_rate")
        if rate is not None and rate > self.cfg["mqtt_connect_rate_max"]:
            return ("rate_limit", "R-MQTT-CONNECT-STORM",
                    f"MQTT CONNECT storm: {rate:g}/s from {src_ip} exceeds {self.cfg['mqtt_connect_rate_max']:g}/s")
        if "modbus_write" in p and src_ip not in self.engineering_hosts:
            fc = (p["modbus_write"] or {}).get("function", "?")
            return ("block_temp", "R-MODBUS-WRITE-UNAUTH",
                    f"Modbus write (function {fc}) from {src_ip}, not an engineering host")
        arp = p.get("arp_reply")
        if arp and arp.get("claimed_ip") == self.gateway_ip and \
                (arp.get("src_mac") or "").lower() != self.gateway_mac:
            return ("isolate_device", "R-ARP-GW-CLAIM",
                    f"ARP reply claims gateway IP {self.gateway_ip} from MAC {arp.get('src_mac')}")
        return None

    def _evidence(self, rec, st):
        """Evidence ladder: (action, rule, reason, severity)."""
        c, ts = self.cfg, float(rec["ts"])
        p = float((rec.get("binary") or {}).get("p_attack", 0.0))
        an = rec.get("anomaly") or {}
        confident = p >= c["p_threshold"]
        anomalous = bool(an) and float(an["score"]) > float(an["threshold"])
        if st.ref_ts is not None and ts - st.ref_ts > c["window_s"]:
            k = int((ts - st.ref_ts) // c["window_s"])
            st.drop(k)
            st.ref_ts += k * c["window_s"]
        if not (confident or anomalous):
            st.drop(1)                                   # each benign window takes back one unit
            return "allow", "R-NONE", f"p_attack={p:.2f} below {c['p_threshold']}", "low"
        fam = top_family(rec)
        start = min((rec.get("window") or {}).get("start_ts") or ts, ts - c["evidence_span_s"])
        # the anomaly model is not validated (E-AUDIT-6), so alone it can alert and no more
        counts = confident and fam not in c["alert_only_families"]
        if counts and (st.unit_end is None or start >= st.unit_end - 1e-6):
            st.units += 1
            st.unit_end = ts
        st.hits += 1
        st.ref_ts = ts
        st.run.append(rec)
        why = f"{st.hits} consecutive {fam} event(s) with p_attack>={c['p_threshold']}"
        if anomalous:
            why += f" or anomaly score {float(an['score']):g}>{float(an['threshold']):g}"
        why += f"; {st.units} disjoint window(s)"
        if counts and st.units >= c["isolate_units"]:
            return "isolate_device", "R-EVID-ISOLATE", why, "high"
        if counts and st.units >= c["limit_units"]:
            return "rate_limit", "R-EVID-LIMIT", why, "medium"
        if not counts:
            why += f"; {fam if confident else 'anomaly score'} alone can only alert"
        if st.hits >= c["alert_hits"]:
            return "log_only", "R-EVID-ALERT", why, "medium"
        return "log_only", "R-EVID-1", why, "low"

    # ---- main entry ----------------------------------------------------------------
    def handle(self, rec):
        """Return the PolicyDecision for one input record and append it to the log."""
        if not isinstance(rec, dict):
            rec = {"raw": str(rec)[:500]}
        try:
            check_record(rec)
        except ValueError as e:
            dev = rec.get("device_id")
            d = self._decision(self.wall, dev if isinstance(dev, str) else "unknown", None, "allow", 0, "low",
                               f"record refused: {e}", [], "R-MALFORMED", False, False)
        else:
            d = self._decide(rec)
        if self.log:
            # ponytail: only the triggering record is stored; the other evidence ids point at
            # earlier lines of the same log, which is all replay needs
            self._write({"decision": d, "record": rec})
        return d

    def _decision(self, ts, dev, src_ip, action, duration, severity, why, evidence, rule, det, enforce, **extra):
        self.n += 1
        return {"iface_version": IFACE_VERSION, "decision_id": f"d{self.n:08d}", "ts": ts,
                "device_id": dev, "src_ip": src_ip, "action": action, "duration_s": duration,
                "severity": severity, "reason": why, "evidence": evidence, "rule": rule,
                "deterministic_only": det, "enforce": enforce, **extra}

    def _decide(self, rec):
        c, ts = self.cfg, float(rec["ts"])
        dev = rec.get("device_id") or "unknown"
        src_ip = rec.get("src_ip") or self.inventory.get(dev)
        jumped = self._tick(ts)
        st = self.devices.setdefault(dev, DeviceState())
        note = "; clock jump or outage, all evidence dropped" if jumped else ""
        if st.sanction and self.now >= st.sanction[1]:
            note += f"; {st.sanction[0]} expired"
            st.sanction = None                           # restriction expired: recover
            st.clear()

        if rec.get("operator"):
            op, was = rec["operator"], st.sanction
            st.sanction, st.logged_until, st.hold_until = None, 0.0, self.now + c["rollback_hold_s"]
            st.clear()
            why = (f"rollback by {op['by']}: {op.get('reason') or 'no reason given'}; "
                   f"{was[0] if was else 'no restriction'} was active; model evidence cannot restrict it for {c['rollback_hold_s']:g} s")
            return self._decision(ts, dev, src_ip, "allow", 0, "low", why + note, [event_id(rec)],
                                  "R-OPERATOR-ROLLBACK", False, True, release=True)

        allowlisted = dev in self.allowlist or src_ip in self.allowlist
        det = self._deterministic(rec, src_ip)
        evidence, severity = [event_id(rec)], None
        duration_x = 1
        if det:
            action, rule, why = det
            if st.units >= c["limit_units"]:             # model evidence raises severity/duration
                why += f"; device already has {st.units} disjoint windows of model hits"
                duration_x = 2
        elif rec.get("abstain"):
            action, rule, why = "allow", "R-ABSTAIN", f"model abstained: {rec['abstain'].get('reason')}"
        elif rec.get("protocol"):
            action, rule, why = "allow", "R-NONE", "protocol observation within limits"
        else:
            action, rule, why, severity = self._evidence(rec, st)
            evidence = [event_id(e) for e in st.run] or evidence
            if RANK[action] > RANK["log_only"] and dev not in self.inventory:
                why = f"device not in the inventory; {action} suppressed ({why})"
                action, rule, severity = "log_only", "R-UNKNOWN-DEVICE", "medium"
            elif RANK[action] > RANK["log_only"] and self.now < st.hold_until:
                why = f"operator rollback holds for {st.hold_until - self.now:.0f} s; {action} suppressed ({why})"
                action, rule, severity = "log_only", "R-OPERATOR-HOLD", "medium"

        duration = c["duration_s"].get(action, 0) * duration_x
        enforce = False
        if allowlisted and RANK[action] > RANK["log_only"]:
            why = f"device on allowlist; {action} suppressed ({why})"
            action, rule, duration = "allow", "R-ALLOWLIST", 0
        elif st.sanction and action != "allow" and RANK[st.sanction[0]] >= RANK[action]:
            left = st.sanction[1] - self.now             # idempotent: keep the live restriction, do not extend it
            why += f"; {st.sanction[0]} active for {left:.3f} s more, not extended"
            action, duration, severity = st.sanction[0], round(left, 3), None
        elif RANK[action] > RANK["log_only"]:
            if not st.sanction and len(self.restricted()) >= c["max_restricted"]:
                why = f"{c['max_restricted']} devices already restricted; {action} suppressed, operator needed ({why})"
                action, rule, severity, duration = "log_only", "R-CAP", "high", c["duration_s"]["log_only"]
            else:
                st.sanction = (action, self.now + duration)
                enforce = True
        elif st.sanction:
            why += f"; {st.sanction[0]} active for {st.sanction[1] - self.now:.3f} s more"
        if action == "log_only" and self.now >= st.logged_until:
            st.logged_until = self.now + duration
            enforce = True
        if rule not in ("R-NONE", "R-ABSTAIN", "R-ALLOWLIST"):
            why += "; device on allowlist" if allowlisted else "; device not on allowlist"
        return self._decision(ts, dev, src_ip, action, duration, severity if severity and action != "allow" else SEVERITY[action],
                              why + note, evidence, rule, bool(det), enforce)

    def run(self, lines):
        for line in lines:
            line = line.strip()
            if line:
                try:
                    rec = json.loads(line)
                except ValueError:
                    rec = line                           # refused and logged by handle()
                yield self.handle(rec)

    def close(self):
        if self.log:
            self.log.close()


def inventory_from_manifest(path):
    m = json.loads(Path(path).read_text())
    return {d["device_id"]: d["ip"] for d in m.get("devices", [])}


def protected_from_manifest(path):
    """Device ids and addresses that must never be restricted, by inventory role."""
    m = json.loads(Path(path).read_text())
    return {x for d in m.get("devices", []) if d.get("role") in PROTECTED_ROLES for x in (d["device_id"], d["ip"])}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("events", help="JSONL of DetectionEvents / protocol observations ('-' = stdin)")
    ap.add_argument("--log", default=str(Path(__file__).resolve().parent.parent / "monitoring" / "decisions.jsonl"))
    ap.add_argument("--manifest", help="experiment manifest; its devices give device_id -> ip")
    ap.add_argument("--allow", default="", help="comma-separated allowlisted device ids or IPs")
    ap.add_argument("--engineering", default="", help="comma-separated hosts allowed to write Modbus")
    ap.add_argument("--gateway-ip", default="10.10.1.254")
    ap.add_argument("--gateway-mac", default=None)
    ap.add_argument("--resume", action="store_true", help="configuration and state from the existing --log")
    a = ap.parse_args(argv)
    if a.resume:
        eng = PolicyEngine.resume(a.log)
    else:
        inv = inventory_from_manifest(a.manifest) if a.manifest else {}
        allow = {s for s in a.allow.split(",") if s} | (protected_from_manifest(a.manifest) if a.manifest else set())
        eng = PolicyEngine(allow, [s for s in a.engineering.split(",") if s], a.gateway_ip, a.gateway_mac, inv, a.log)
    src = sys.stdin if a.events == "-" else open(a.events, encoding="utf-8")
    counts = Counter()
    for d in eng.run(src):
        counts[d["action"]] += 1
        print(json.dumps(d))
    eng.close()
    print(json.dumps({"decisions": sum(counts.values()), "by_action": dict(counts), "log": a.log}), file=sys.stderr)


if __name__ == "__main__":
    main()
