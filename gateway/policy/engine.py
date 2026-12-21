"""Policy engine (L4): turns DetectionEvents and protocol facts into PolicyDecisions.

Stdlib only. Consumes JSON lines (one record per line), keeps per-device evidence and
emits one PolicyDecision per input record, exactly as gateway/INTERFACES.md specifies.
Deterministic rules run first; evidence rules run after. The model never names an
action, a single confident prediction never blocks, and allowlisted devices are never
restricted (ADR-005). Every decision is appended to a JSONL log with the records that
produced it, so `gateway/monitoring/replay.py` can reproduce it without a model.

Usage:
    python gateway/policy/engine.py EVENTS.jsonl [--log decisions.jsonl]
        [--manifest dataset/manifests/<exp>.json] [--allow dev1,dev2]
        [--engineering 10.10.2.22] [--gateway-ip 10.10.1.254] [--gateway-mac aa:bb:..]

Input records (any order, chronological `ts`):
  DetectionEvent          has "binary" (and optionally "multiclass", "anomaly")
  ProtocolObservation     has "protocol": one of
        {"mqtt_connect_rate": <connects per second from one source>}
        {"modbus_write": {"function": 6}}
        {"arp_reply": {"claimed_ip": "10.10.1.254", "src_mac": "02:..."}}
"""
import argparse
import json
import sys
from collections import Counter, deque
from pathlib import Path

__version__ = "0.1.0"
IFACE_VERSION = "0.1"
ACTIONS = ("allow", "log_only", "rate_limit", "block_temp", "isolate_device")
RANK = {a: i for i, a in enumerate(ACTIONS)}
SEVERITY = {"allow": "low", "log_only": "low", "rate_limit": "medium",
            "block_temp": "high", "isolate_device": "high"}

DEFAULTS = {
    "p_threshold": 0.85,        # p_attack at or above this is a confident hit
    "window_s": 10.0,           # consecutive hits must be this close
    "escalate_every": 3,        # hits per ladder step: 3 -> rate_limit, 6 -> block_temp
    "duration_s": {"log_only": 30, "rate_limit": 60, "block_temp": 300, "isolate_device": 600},
    "mqtt_connect_rate_max": 10.0,
}


class DeviceState:
    __slots__ = ("run", "hits", "last_hit_ts", "families", "scores", "sanction")

    def __init__(self):
        self.run = deque(maxlen=10)   # records of the current consecutive-hit run
        self.hits = 0
        self.last_hit_ts = None
        self.families = Counter()
        self.scores = deque(maxlen=10)
        self.sanction = None          # (action, expires_at) while a restriction is live


def event_id(rec):
    return rec.get("event_id") or f"{rec.get('device_id', '?')}@{float(rec.get('ts', 0)):.3f}"


def top_family(rec):
    mc = rec.get("multiclass") or {}
    fams = {k: v for k, v in mc.items() if k != "benign"}
    return max(fams, key=fams.get) if fams else "attack"


class PolicyEngine:
    def __init__(self, allowlist=(), engineering_hosts=(), gateway_ip="10.10.1.254",
                 gateway_mac=None, inventory=None, log_path=None, **overrides):
        self.cfg = {**DEFAULTS, **overrides}
        self.allowlist = set(allowlist)
        self.engineering_hosts = set(engineering_hosts)
        self.gateway_ip = gateway_ip
        self.gateway_mac = gateway_mac.lower() if gateway_mac else None
        self.inventory = dict(inventory or {})      # device_id -> ip
        self.devices = {}
        self.n = 0
        self.log = open(log_path, "a", encoding="utf-8") if log_path else None
        if self.log and self.log.tell() == 0:
            self.log.write(json.dumps({"header": True, "engine_version": __version__,
                                       "config": self.config()}) + "\n")

    def config(self):
        return {"allowlist": sorted(self.allowlist), "engineering_hosts": sorted(self.engineering_hosts),
                "gateway_ip": self.gateway_ip, "gateway_mac": self.gateway_mac,
                "inventory": self.inventory, **{k: self.cfg[k] for k in DEFAULTS}}

    @classmethod
    def from_config(cls, cfg, log_path=None):
        cfg = dict(cfg)
        return cls(cfg.pop("allowlist"), cfg.pop("engineering_hosts"), cfg.pop("gateway_ip"),
                   cfg.pop("gateway_mac"), cfg.pop("inventory"), log_path, **cfg)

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
        """Evidence ladder: (action, rule, reason, hit)."""
        ts = float(rec["ts"])
        p = float((rec.get("binary") or {}).get("p_attack", 0.0))
        an = rec.get("anomaly") or {}
        anomalous = "score" in an and "threshold" in an and float(an["score"]) > float(an["threshold"])
        hit = p >= self.cfg["p_threshold"] or anomalous
        if st.last_hit_ts is not None and ts - st.last_hit_ts > self.cfg["window_s"]:
            st.hits, st.run = 0, deque(maxlen=10)       # too far apart: run broken
        if not hit:
            st.hits, st.run = 0, deque(maxlen=10)
            return "allow", "R-NONE", f"p_attack={p:.2f} below {self.cfg['p_threshold']}", False
        st.hits += 1
        st.last_hit_ts = ts
        st.run.append(rec)
        fam = top_family(rec)
        st.families[fam] += 1
        if "score" in an:
            st.scores.append(float(an["score"]))
        step = min(st.hits // self.cfg["escalate_every"], 2)
        action = ("log_only", "rate_limit", "block_temp")[step]
        rule = ("R-EVID-1", f"R-EVID-{self.cfg['escalate_every']}IN{self.cfg['window_s']:g}",
                f"R-EVID-{2 * self.cfg['escalate_every']}IN{self.cfg['window_s']:g}")[step]
        why = f"{st.hits} consecutive {fam} event(s) with p_attack>={self.cfg['p_threshold']}"
        if anomalous:
            why += f" or anomaly score {float(an['score']):g}>{float(an['threshold']):g}"
        why += f" within {self.cfg['window_s']:g} s"
        return action, rule, why, True

    # ---- main entry ----------------------------------------------------------------
    def handle(self, rec):
        """Return the PolicyDecision for one input record and append it to the log."""
        ts = float(rec["ts"])
        dev = rec.get("device_id", "unknown")
        src_ip = rec.get("src_ip") or self.inventory.get(dev)
        st = self.devices.setdefault(dev, DeviceState())
        if st.sanction and ts >= st.sanction[1]:
            st.sanction = None                           # restriction expired: recover
            st.hits, st.run = 0, deque(maxlen=10)
        allowlisted = dev in self.allowlist or src_ip in self.allowlist

        det = self._deterministic(rec, src_ip)
        if det:
            action, rule, why = det
            deterministic_only = True
            evidence = [rec]
            if st.hits >= self.cfg["escalate_every"]:    # model evidence raises severity/duration
                why += f"; device already has {st.hits} consecutive model hits"
        else:
            action, rule, why, hit = self._evidence(rec, st)
            deterministic_only = False
            evidence = list(st.run) if hit else [rec]
        if st.sanction and RANK[st.sanction[0]] > RANK[action]:
            why += f"; {st.sanction[0]} active until {st.sanction[1]:.3f}"
            if action != "allow":                        # new evidence keeps the live restriction
                action = st.sanction[0]
        duration = self.cfg["duration_s"].get(action, 0)
        if det and st.hits >= self.cfg["escalate_every"]:
            duration *= 2
        if allowlisted and RANK[action] > RANK["log_only"]:
            why = f"device on allowlist; {action} suppressed ({why})"
            action, rule, duration = "allow", "R-ALLOWLIST", 0
        elif rule != "R-NONE":
            why += "; device on allowlist" if allowlisted else "; device not on allowlist"
        if RANK[action] > RANK["log_only"]:
            st.sanction = (action, ts + duration)

        self.n += 1
        decision = {"iface_version": IFACE_VERSION, "decision_id": f"d{self.n:08d}", "ts": ts,
                    "device_id": dev, "src_ip": src_ip, "action": action, "duration_s": duration,
                    "severity": SEVERITY[action], "reason": why,
                    "evidence": [event_id(e) for e in evidence], "rule": rule,
                    "deterministic_only": deterministic_only}
        if self.log:
            # ponytail: only the triggering record is stored; the other evidence ids point at
            # earlier lines of the same log, which is all replay needs
            self.log.write(json.dumps({"decision": decision, "record": rec}) + "\n")
        return decision

    def run(self, lines):
        for line in lines:
            line = line.strip()
            if line:
                yield self.handle(json.loads(line))

    def close(self):
        if self.log:
            self.log.close()


def inventory_from_manifest(path):
    m = json.loads(Path(path).read_text())
    return {d["device_id"]: d["ip"] for d in m.get("devices", [])}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("events", help="JSONL of DetectionEvents / protocol observations ('-' = stdin)")
    ap.add_argument("--log", default=str(Path(__file__).resolve().parent.parent / "monitoring" / "decisions.jsonl"))
    ap.add_argument("--manifest", help="experiment manifest; its devices give device_id -> ip")
    ap.add_argument("--allow", default="", help="comma-separated allowlisted device ids or IPs")
    ap.add_argument("--engineering", default="", help="comma-separated hosts allowed to write Modbus")
    ap.add_argument("--gateway-ip", default="10.10.1.254")
    ap.add_argument("--gateway-mac", default=None)
    a = ap.parse_args(argv)
    inv = inventory_from_manifest(a.manifest) if a.manifest else {}
    eng = PolicyEngine([s for s in a.allow.split(",") if s], [s for s in a.engineering.split(",") if s],
                       a.gateway_ip, a.gateway_mac, inv, a.log)
    src = sys.stdin if a.events == "-" else open(a.events, encoding="utf-8")
    counts = Counter()
    for d in eng.run(src):
        counts[d["action"]] += 1
        print(json.dumps(d))
    eng.close()
    print(json.dumps({"decisions": sum(counts.values()), "by_action": dict(counts), "log": a.log}), file=sys.stderr)


if __name__ == "__main__":
    main()
