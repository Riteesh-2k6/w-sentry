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
        [--engineering 10.10.2.22] [--gateway-ip 10.10.1.254] [--gateway-mac aa:bb:..]

--manifest or --allow is required. An existing log is resumed: its records rebuild the state, so a
restriction can be rolled back after a restart. The settings always come from the caller; a log
written with other settings is refused.

Addresses come from the inventory only. A record whose src_ip contradicts it is refused, and a
device outside the inventory can only raise an alert.

This command line reads recorded files: engine time comes from the records, so one record dated ahead hides
those after it. Live input must go through handle(record, now=<arrival time from the gateway's own clock>).

Input records, in time order. More than clock_jitter_s late: logged and ignored.
  DetectionEvent          has "binary" (and optionally "multiclass", "anomaly"), or "abstain"
  ProtocolObservation     has "protocol": one of
        {"mqtt_connect_rate": <connects per second from one source>}
        {"mqtt_topic_violation": {"operation": "publish" or "subscribe"}}   (outside the device's own topics)
        {"mqtt_login_failures": <logins of one source refused by the broker in the last 60 s>}
        {"mqtt_unreadable": {"reason": "..."}}   (a connection whose topics cannot be checked)
        {"modbus_write": {"function": 6}}
        {"arp_spoof": {"claimed_ip": "10.10.1.254", "src_mac": "02:..."}}   (an address the sender does not own; device_id is the sender)
        {"ip_mac_mismatch": {"claimed_ip": "10.10.1.12", "src_mac": "02:..."}}   (IP packets with another device's address; device_id owns src_mac)
        {"arp_reply": {"claimed_ip": "10.10.1.254", "src_mac": "02:..."}}
  OperatorCommand         has "operator": {"command": "rollback", "by": "<name>", "reason": "..."}
"""
import argparse
import ipaddress
import json
import math
import os
import re
import sys
from collections import Counter, deque
from pathlib import Path

__version__ = "0.11.0"
IFACE_VERSION = "0.2"
ACCEPTED_IFACE = ("0.1", "0.2")
ACTIONS = ("allow", "log_only", "rate_limit", "block_temp", "isolate_device")
RANK = {a: i for i, a in enumerate(ACTIONS)}
SEVERITY = {"allow": "low", "log_only": "low", "rate_limit": "medium",
            "block_temp": "high", "isolate_device": "high"}
PROTECTED_ROLES = ("gateway", "mqtt_broker", "management")
MAX_DURATION_S = 3600           # no restriction lasts longer, whatever the settings say; the renderer refuses more too
MAX_TS = 4102444800             # 2100-01-01
REJECTED = ("R-MALFORMED", "R-ADDRESS", "R-LATE", "R-CLOCK")   # the record was not used; too many of these give R-IMPAIRED
MAX_DEPTH, MAX_RECORD = 6, 65536   # nesting and characters of one record
MAX_UNKNOWN = 256               # devices outside the inventory with a state of their own; the oldest goes first
TORN = b" #incomplete\n"        # put behind what an interrupted write left, so nothing is ever removed from a log

DEFAULTS = {
    "p_threshold": 0.85,        # p_attack at or above this is a confident hit
    "window_s": 10.0,           # each such stretch without a hit removes one unit of evidence
    "evidence_span_s": 16.0,    # least time one hit is taken to cover (8 bins of 2 s)
    "alert_hits": 3,            # consecutive hits, overlapping or not -> alert
    "limit_units": 2,           # disjoint windows -> rate_limit
    "isolate_units": 4,         # disjoint windows -> isolate_device
    "alert_only_families": ["mqtt_topic_abuse"],  # precision 0.33 to 0.55 on seed 17 (E-M3-TCN-8): never enough to restrict
    "max_restricted": 2,        # devices under restriction at the same time
    "rollback_hold_s": 3600.0,  # after a rollback, model evidence alone cannot restrict the device again
    "clock_jitter_s": 5.0,      # live: largest gap between ts and arrival time, either way; replay: how far a record may be behind the newest
    "clock_jump_s": 60.0,       # a larger forward step is a jump or an outage: evidence is dropped
    "clock_forward_max_s": 3600.0,  # replay only: a still larger one is refused; by then every restriction and hold has ended
    "impaired_after": 5,        # detection is impaired when this many records of one device, or of all input, were refused
    "impaired_share": 0.1,      # and they are this share of its records
    "impaired_window_s": 60.0,  # in such a stretch of time; one warning in each
    "duration_s": {"log_only": 30, "rate_limit": 60, "block_temp": 300, "isolate_device": 600},
    "mqtt_connect_rate_max": 10.0,
    "mqtt_login_failures_max": 4,   # refused logins in 60 s that are still taken for mistakes (ADR-014)
}
# what a caller may set; whole numbers where the limits are whole numbers
RANGES = {"p_threshold": (0.5, 1.0), "window_s": (1.0, 600.0), "evidence_span_s": (1.0, 600.0), "alert_hits": (1, 100), "limit_units": (2, 100), "isolate_units": (3, 100),
          "max_restricted": (1, 16), "rollback_hold_s": (60.0, 86400.0), "clock_jitter_s": (0.1, 30.0), "clock_jump_s": (10.0, 3600.0), "clock_forward_max_s": (60.0, 86400.0),
          "impaired_after": (1, 100), "impaired_share": (0.01, 0.5), "impaired_window_s": (10.0, 600.0), "mqtt_connect_rate_max": (0.1, 1e6), "mqtt_login_failures_max": (1, 100)}


class DeviceState:
    __slots__ = ("run", "hits", "units", "unit_end", "unit_now", "ref_ts", "sanction", "logged_until", "hold_until")

    def __init__(self):
        self.sanction = None          # (action, engine time of expiry) while a restriction is live
        self.logged_until = 0.0
        self.hold_until = 0.0         # operator rollback: no restriction on model evidence before this; inf until the next record sets it
        self.clear()

    def clear(self):
        self.run = deque(maxlen=10)   # event ids of the current consecutive-hit run
        self.hits = 0                 # consecutive hits, overlapping windows included
        self.units = 0                # hits with disjoint windows
        self.unit_end = None          # end of the last counted window
        self.unit_now = 0.0           # engine time when it was counted
        self.ref_ts = None            # last hit, moved forward as evidence decays

    def copy(self):
        new = object.__new__(DeviceState)
        for k in self.__slots__:
            setattr(new, k, getattr(self, k))
        new.run = self.run.copy()
        return new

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
    try:
        ok = not isinstance(v, bool) and isinstance(v, (int, float)) and math.isfinite(v) and lo <= v <= hi
    except OverflowError:                                # an integer too large for a float
        ok = False
    if not ok:
        raise ValueError(f"{what} is {repr(v)[:60]}")
    return float(v)


def host_address(text, what="address"):
    """The text itself if it is the one canonical spelling of an IPv4 host address, else ValueError."""
    try:
        ip = ipaddress.IPv4Address(text) if isinstance(text, str) else None
    except ValueError:
        ip = None
    if ip is None or str(ip) != text or ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip.is_reserved:
        raise ValueError(f"{what} {repr(text)[:60]} is not a canonical IPv4 host address")
    return text


def _too_deep(v, left=MAX_DEPTH):
    if not isinstance(v, (dict, list, tuple)):
        return False
    return left == 0 or any(_too_deep(x, left - 1) for x in (v.values() if isinstance(v, dict) else v))


def clean_record(rec):
    """(record exactly as it is logged and replayed, reason to refuse it or None). Never raises."""
    try:
        if not isinstance(rec, dict):
            rec = {"raw": str(rec)[:500], "refused": "not a JSON object"}
        elif _too_deep(rec):
            rec = {"raw": "", "refused": f"nested deeper than {MAX_DEPTH} levels"}
        else:
            text = json.dumps(rec)
            rec = json.loads(text) if len(text) <= MAX_RECORD else {"raw": text[:500], "refused": f"longer than {MAX_RECORD} characters"}
    except Exception as e:
        rec = {"raw": "", "refused": f"cannot be logged: {type(e).__name__}"}
    try:
        check_record(rec)
    except Exception as e:
        return rec, f"{e}"[:300] if isinstance(e, ValueError) else type(e).__name__
    return rec, None


def check_record(rec):
    """Refuse a record before it can touch any state. Raises ValueError."""
    if "raw" in rec:
        raise ValueError(rec.get("refused") or "not a JSON object")
    if rec.get("iface_version", "0.1") not in ACCEPTED_IFACE:
        raise ValueError(f"iface_version {repr(rec['iface_version'])[:60]} not in {ACCEPTED_IFACE}")
    _num(rec.get("ts"), "ts", 0, MAX_TS)
    for k in ("device_id", "event_id"):
        if not isinstance(rec.get(k), (str, type(None))):
            raise ValueError(f"{k} is {repr(rec[k])[:60]}")
    if rec.get("src_ip") is not None:
        host_address(rec["src_ip"], "src_ip")
    for k in ("operator", "abstain", "protocol", "binary", "multiclass", "anomaly", "window"):
        if not isinstance(rec.get(k), (dict, type(None))):
            raise ValueError(f"{k} is not an object")
    if rec.get("operator"):
        op = rec["operator"]
        if op.get("command") != "rollback" or not op.get("by") or not isinstance(op["by"], str) or not rec.get("device_id"):
            raise ValueError("operator record needs command 'rollback', by and device_id")
    elif rec.get("protocol"):
        p = rec["protocol"]
        if "mqtt_connect_rate" in p:
            _num(p["mqtt_connect_rate"], "mqtt_connect_rate", 0)
        if "mqtt_login_failures" in p:
            _num(p["mqtt_login_failures"], "mqtt_login_failures", 0)
        if "mqtt_topic_violation" in p:
            v = p["mqtt_topic_violation"]
            if not isinstance(v, dict) or v.get("operation") not in ("publish", "subscribe"):
                raise ValueError("mqtt_topic_violation needs operation 'publish' or 'subscribe'")
        if "mqtt_unreadable" in p:
            v = p["mqtt_unreadable"]
            if not isinstance(v, dict) or not isinstance(v.get("reason"), str) or not v["reason"]:
                raise ValueError("mqtt_unreadable needs a reason")
        for k in ("arp_spoof", "ip_mac_mismatch"):
            if k not in p:
                continue
            v = p[k]
            if not isinstance(v, dict) or not isinstance(v.get("src_mac"), str) or not re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", v["src_mac"]):
                raise ValueError(f"{k} needs claimed_ip and src_mac")
            host_address(v.get("claimed_ip"), "claimed_ip")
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


def log_lines(path):
    """(line number, entry) of every complete line, the header first. Raises ValueError at a damaged one."""
    first = True
    with open(path, "rb") as fh:
        for no, line in enumerate(fh, 1):
            if line.endswith(TORN) or not line.endswith(b"\n"):
                continue                                 # an interrupted write: that decision was never returned
            try:
                entry = json.loads(line)
                head = bool(entry.get("header"))
                part, _ = (entry["config"], entry["engine_version"]) if head else (entry["decision"], entry["record"])
                if not isinstance(part, dict) or (head and not first):
                    raise ValueError
            except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
                raise ValueError(f"{path}: line {no} is complete but damaged, so the state is unknown; "
                                 "check the live restrictions by hand and start a new log") from None
            if first and not head:
                raise ValueError(f"{path} has no engine header, so the settings and the protected devices are unknown")
            first = False
            yield no, entry


def lock_log(path):
    """Open LOG.lock and hold it until closed or until the process ends. The file itself stays."""
    fh = open(f"{path}.lock", "ab")
    try:
        if os.name == "nt":
            import msvcrt
            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        fh.close()
        raise ValueError(f"{path} is in use by another engine") from None
    return fh


class PolicyEngine:
    STATE = ("n", "now", "wall", "devices", "watch", "live")   # what a decision may change; kept only once its line is written

    def __init__(self, allowlist=(), engineering_hosts=(), gateway_ip="10.10.1.254",
                 gateway_mac=None, inventory=None, log_path=None, **overrides):
        if set(overrides) - set(DEFAULTS):
            raise TypeError(f"unknown policy settings: {sorted(set(overrides) - set(DEFAULTS))}")
        self.cfg = {**DEFAULTS, **overrides}
        for k, (lo, hi) in RANGES.items():
            _num(self.cfg[k], k, lo, hi)
            if isinstance(lo, int) and not isinstance(self.cfg[k], int):
                raise ValueError(f"{k} must be a whole number")
        if self.cfg["limit_units"] >= self.cfg["isolate_units"]:
            raise ValueError("limit_units must be below isolate_units")
        if set(self.cfg["duration_s"]) != set(SEVERITY) - {"allow"} or not all(1 <= v <= MAX_DURATION_S for v in self.cfg["duration_s"].values()):
            raise ValueError(f"every restriction needs a duration of 1 to {MAX_DURATION_S} s")
        self.gateway_mac = gateway_mac.lower() if gateway_mac else None
        self.inventory = {d: host_address(ip, f"inventory address of {d}") for d, ip in (inventory or {}).items()}
        self.owner = {ip: d for d, ip in self.inventory.items()}
        if len(self.owner) != len(self.inventory):
            raise ValueError("two devices of the inventory share an address: restricting one would restrict the other")
        self.gateway_ip = host_address(gateway_ip, "gateway address")
        self.engineering_hosts = {host_address(x, "engineering host") for x in engineering_hosts}
        # an entry that matches nothing protects nothing, so it is an error; the gateway must never cut itself off
        self.allowlist = {x if x in self.inventory else host_address(x, "allowlist entry (no such device)") for x in allowlist} | {gateway_ip}
        self.devices = {}
        self.n = 0
        self.now = 0.0          # engine time: moves with arrival time (live) or record time (replay), never backwards
        self.wall = None        # the arrival or record time that engine time stands at
        self.watch = {}         # device of the inventory, or None for all input -> (window start, records, refused, warned)
        self.live = False       # an arrival time was given once: never fall back to record time
        self.log = self.lock = None
        if log_path:
            self._open_log(Path(log_path))

    def _open_log(self, path):
        """Start a log, or rebuild the state from an existing one (restart). One engine per log.

        ponytail: replays the whole log; rotate logs or add a snapshot if start-up gets slow."""
        self.path = path = path.resolve()
        self.lock = lock_log(path)
        try:
            header = None
            for no, entry in log_lines(path) if path.exists() else ():
                if header is None:
                    header, mine = entry, json.loads(json.dumps(self.config()))
                    version, cfg = header["engine_version"], header["config"]
                    diff = sorted(k for k in {*mine, *cfg} if mine.get(k) != cfg.get(k))
                    if version != __version__ or diff:
                        raise ValueError(f"{path} was written by engine {version} (this is {__version__}), different settings: {diff}; start a new log")
                elif self.handle(entry["record"], entry.get("now")) != entry["decision"]:
                    raise ValueError(f"{path}: line {no} does not replay; start a new log")
            self.log = open(path, "ab+", buffering=0)
            self.log.seek(max(self.log.seek(0, os.SEEK_END) - 1, 0))
            self.torn = self.log.read(1) not in (b"", b"\n")
            if header is None:
                self._write({"header": True, "engine_version": __version__, "config": self.config()})
        except BaseException:
            self.close()
            raise

    def _write(self, obj):
        """One whole line or OSError. handle() keeps a decision only after this returns. Only ever appends.
        ponytail: no fsync; a power cut can lose the last lines"""
        line = (TORN if self.torn else b"") + (json.dumps(obj) + "\n").encode()
        self.torn = True
        done = self.log.write(line)                      # unbuffered: in the hands of the system when this returns
        if done != len(line):
            raise OSError(f"only {done} of {len(line)} bytes written")
        self.torn = False

    def config(self):
        return {"allowlist": sorted(self.allowlist), "engineering_hosts": sorted(self.engineering_hosts),
                "gateway_ip": self.gateway_ip, "gateway_mac": self.gateway_mac,
                "inventory": self.inventory, **{k: self.cfg[k] for k in DEFAULTS}}

    @classmethod
    def from_config(cls, cfg, log_path=None):
        """For replay.py, which checks a log against its own header. An engine that decides gets its settings from the caller."""
        cfg = dict(cfg)
        return cls(cfg.pop("allowlist"), cfg.pop("engineering_hosts"), cfg.pop("gateway_ip"),
                   cfg.pop("gateway_mac"), cfg.pop("inventory"), log_path, **cfg)

    def restricted(self):
        """{device_id: (action, seconds left)} for every live restriction."""
        return {d: (s.sanction[0], round(s.sanction[1] - self.now, 3)) for d, s in self.devices.items()
                if s.sanction and s.sanction[1] > self.now}

    def _tick(self, ts, now):
        """Advance engine time. Returns (rule, why) if the record is refused and nothing changed,
        else what happened to the clock if all evidence was dropped for it, or None.

        Live (`now` given): only the caller's clock moves the time, and a record has to agree with it. If that clock
        is set back, engine time stands still for the step and goes on from there.
        Replay: the newest record is the clock. A late one never moves it, so it cannot end restrictions, holds or the cap."""
        c, t = self.cfg, ts if now is None else now
        step = 0.0 if self.wall is None else t - self.wall
        if now is not None:
            if abs(ts - now) > c["clock_jitter_s"]:
                return ("R-LATE" if ts < now else "R-CLOCK"), f"record refused: its time is {abs(ts - now):.3f} s {'behind' if ts < now else 'ahead of'} its arrival"
        elif self.live:
            return "R-CLOCK", "record refused: no arrival time, although this engine runs on arrival times"
        elif step < -c["clock_jitter_s"]:
            return "R-LATE", f"{-step:.3f} s older than the newest record, ignored"
        elif step > c["clock_forward_max_s"]:
            return "R-CLOCK", (f"record refused: {step:.0f} s ahead of the last accepted one, more than "
                               f"{c['clock_forward_max_s']:g} s; after a real outage start a new log")
        back = step < -c["clock_jitter_s"]
        if step > 0 or back or self.wall is None:
            self.wall = t
            self.now += max(step, 0.0)
        jump = back or step > c["clock_jump_s"]
        for dev, st in list(self.devices.items()):
            if jump or st.hold_until == math.inf:
                st = self.devices[dev] = st.copy()
                if jump:
                    st.clear()
                if st.hold_until == math.inf:
                    st.hold_until = self.now + self.cfg["rollback_hold_s"]
        return f"ARRIVAL CLOCK SET BACK by {-step:.3f} s, all evidence dropped" if back else "clock jump or outage, all evidence dropped" if jump else None

    # ---- rules -------------------------------------------------------------------
    def _deterministic(self, rec, src_ip):
        """Hard protocol facts: (action, rule, reason) of the strongest rule that fires, or None. No model needed."""
        p, hits = rec.get("protocol") or {}, []
        rate = p.get("mqtt_connect_rate")
        if rate is not None and rate > self.cfg["mqtt_connect_rate_max"]:
            hits.append(("rate_limit", "R-MQTT-CONNECT-STORM",
                         f"MQTT CONNECT storm: {rate:g}/s from {src_ip} exceeds {self.cfg['mqtt_connect_rate_max']:g}/s"))
        if "mqtt_topic_violation" in p:                  # not rate_limit: the abuse seen so far stays under the packet limit (ADR-012)
            hits.append(("block_temp", "R-MQTT-TOPIC",
                         f"MQTT {p['mqtt_topic_violation']['operation']} from {src_ip} outside the device's own topics"))
        failed = p.get("mqtt_login_failures")
        if failed is not None and failed > self.cfg["mqtt_login_failures_max"]:
            hits.append(("block_temp", "R-MQTT-LOGIN",
                         f"{failed:g} MQTT logins from {src_ip} refused by the broker within 60 s"))
        if "mqtt_unreadable" in p:                       # no proof of abuse, but the topic rule is blind on this connection
            hits.append(("log_only", "R-MQTT-UNREADABLE",
                         f"MQTT connection from {src_ip} cannot be followed ({p['mqtt_unreadable']['reason'][:80]}), so its topics are not checked"))
        if "modbus_write" in p and src_ip not in self.engineering_hosts:
            fc = (p["modbus_write"] or {}).get("function", "?")
            hits.append(("block_temp", "R-MODBUS-WRITE-UNAUTH",
                         f"Modbus write (function {fc}) from {src_ip}, not an engineering host"))
        if "arp_spoof" in p:                             # judged by the producer against the listed MAC addresses (ADR-015)
            # another device's address: a swapped or outdated address list looks the same, so alert only
            hits.append(("isolate_device" if p["arp_spoof"]["claimed_ip"] == self.gateway_ip else "log_only", "R-ARP-SPOOF",
                         f"ARP message claims {p['arp_spoof']['claimed_ip']} for MAC {p['arp_spoof']['src_mac']}, which does not own it"))
        if "ip_mac_mismatch" in p:                       # a forwarding device or an outdated address list looks the same: alert only (ADR-015)
            hits.append(("log_only", "R-IP-MAC", f"IP packets with the address {p['ip_mac_mismatch']['claimed_ip']} come from MAC {p['ip_mac_mismatch']['src_mac']}, "
                         "which does not own it: redirected through that device, or forged"))
        arp = p.get("arp_reply")
        if arp and arp.get("claimed_ip") == self.gateway_ip and \
                (arp.get("src_mac") or "").lower() != self.gateway_mac:
            # without the gateway's MAC a genuine reply looks the same: alert only
            hits.append(("isolate_device" if self.gateway_mac else "log_only", "R-ARP-GW-CLAIM",
                         f"ARP reply claims gateway IP {self.gateway_ip} from MAC {arp.get('src_mac')}"))
        return max(hits, key=lambda h: RANK[h[0]], default=None)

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
        start = (rec.get("window") or {}).get("start_ts")
        # Alert only: families of low precision (a binary head names none, so this does not cover it), the anomaly
        # model, which is not validated (E-AUDIT-6), and events that do not say which time they cover.
        weak = (f"{fam} alone" if fam in c["alert_only_families"] else "an event without window times" if start is None else None) if confident else "the anomaly score alone"
        counts = weak is None
        if counts and (st.unit_end is None or min(start, ts - c["evidence_span_s"]) >= st.unit_end - 1e-6
                       and self.now - st.unit_now >= c["evidence_span_s"] - 1e-6):   # a clock that wanders must not make one stretch count twice
            st.units += 1
            st.unit_end, st.unit_now = ts, self.now
        st.hits += 1
        st.ref_ts = ts if st.ref_ts is None else max(st.ref_ts, ts)      # records may come in any order within clock_jitter_s
        st.run.append(event_id(rec))
        why = f"{st.hits} consecutive {fam} event(s) with p_attack>={c['p_threshold']}"
        if anomalous:
            why += f" or anomaly score {float(an['score']):g}>{float(an['threshold']):g}"
        why += f"; {st.units} disjoint window(s)"
        if counts and st.units >= c["isolate_units"]:
            return "isolate_device", "R-EVID-ISOLATE", why, "high"
        if counts and st.units >= c["limit_units"]:
            return "rate_limit", "R-EVID-LIMIT", why, "medium"
        if not counts:
            why += f"; {weak} can only alert"
        if st.hits >= c["alert_hits"]:
            return "log_only", "R-EVID-ALERT", why, "medium"
        return "log_only", "R-EVID-1", why, "low"

    # ---- main entry ----------------------------------------------------------------
    def handle(self, rec, now=None):
        """Return the PolicyDecision for one input record, after it is in the log.

        `now` is the arrival time (Unix seconds) from the caller's own clock. Live input must have it. Without it the
        records are their own clock, which is only right for replaying a recorded file: see _tick.

        A decision is worked out on copies. The engine keeps the new state only when the line is written,
        so memory, log and returned decisions always agree."""
        rec, refused = clean_record(rec)
        if now is not None:
            try:
                now = _num(now, "now", 0, MAX_TS)
            except ValueError:
                now, refused = "invalid", "the arrival time given by the caller is not a valid time"
        saved = {k: getattr(self, k) for k in self.STATE}
        try:
            if refused is None:
                self.devices = dict(self.devices)        # states in it are replaced, never changed in place
                try:
                    d = self._decide(rec, now)
                except Exception as e:                   # a fault here must not stop the engine or leave half a change
                    self.__dict__.update(saved)
                    refused = f"internal error {type(e).__name__}: {e}"[:300]
            if refused is not None:
                d = self._refuse(rec, "R-MALFORMED", f"record refused: {refused}")
            self.live = self.live or now is not None
            self._watch(d, rec, now)
            if self.log:
                # ponytail: only the triggering record is stored; the other evidence ids point at
                # earlier lines of the same log, which is all replay needs
                self._write({"decision": d, "record": rec, **({} if now is None else {"now": now})})
        except OSError as e:
            self.__dict__.update(saved)
            why = f"AUDIT LOG NOT WRITTEN ({e}): {d['action']} by {d['rule']} was not taken, nothing has changed"
            print(f"{self.path}: {why}", file=sys.stderr)
            return {**self._refuse(rec, "R-LOG-FAILED", why, "high", count=False), "decision_id": None}
        except BaseException:
            self.__dict__.update(saved)
            raise
        return d

    def _watch(self, d, rec, now):
        """Warn when too large a share of the records in the current window was refused, over all input and per device of the
        inventory, so that one bad clock among good ones shows too. The refused record that shows it carries the warning, once
        per window, so it comes again while the condition lasts. A window also needs impaired_after records, for slow devices.

        Replay without arrival times: engine time stands still while everything is refused, so there it warns once."""
        if d["rule"] not in REJECTED and (rec.get("operator") or d["rule"] == "R-ROLLBACK-FAILED"):
            return                                       # an operator's command says nothing about the input
        c, full = self.cfg, []
        refused = d["rule"] in REJECTED or (d["rule"] == "R-ABSTAIN" and rec["abstain"].get("reason") == "malformed_input")
        t = now if isinstance(now, float) else self.wall or 0.0
        self.watch = dict(self.watch)
        for k in (None, d["device_id"]):
            if k is not None and k not in self.inventory:
                continue
            start, total, bad, warned = self.watch.get(k, (t, 0, 0, False))
            if total >= c["impaired_after"] and not 0 <= t - start < c["impaired_window_s"]:
                start, total, bad, warned = t, 0, 0, False
            total, bad = total + 1, bad + refused
            if refused and not warned and bad >= c["impaired_after"] and bad >= c["impaired_share"] * total:
                warned = True
                full.append(f"{k or 'all input'} ({bad} of {total} records refused)")
            self.watch[k] = start, total, bad, warned
        if full:
            d.update(rule="R-IMPAIRED", severity="high", reason=f"DETECTION IMPAIRED for {' and '.join(full)}, so no alert does not mean no attack; "
                     f"check clocks and input. Last one, {d['rule']}: {d['reason']}")

    def _refuse(self, rec, rule, why, severity="low", count=True):
        """A decision that changes nothing."""
        dev, ts = rec.get("device_id"), rec.get("ts")
        try:
            ts = _num(ts, "ts", 0, MAX_TS)
        except ValueError:
            ts = self.wall
        d = self._decision(ts, dev if isinstance(dev, str) else "unknown", None, "allow", 0, severity, why, [], rule, False, False)
        self.n -= not count
        return d

    def _decision(self, ts, dev, src_ip, action, duration, severity, why, evidence, rule, det, enforce, **extra):
        self.n += 1
        return {"iface_version": IFACE_VERSION, "decision_id": f"d{self.n:08d}", "ts": ts,
                "device_id": dev, "src_ip": src_ip, "action": action, "duration_s": duration,
                "severity": severity, "reason": why, "evidence": evidence, "rule": rule,
                "deterministic_only": det, "enforce": enforce, **extra}

    def _decide(self, rec, now=None):
        c, ts = self.cfg, float(rec["ts"])
        dev = rec.get("device_id") or "unknown"
        src_ip, given = self.inventory.get(dev), rec.get("src_ip")
        if given is not None and given != src_ip and (src_ip or given in self.owner or given in self.allowlist):
            return self._refuse(rec, "R-ADDRESS", f"record refused: src_ip {given} does not belong to {dev} "
                                f"(inventory: {src_ip or 'device unknown'}; {given} is {self.owner.get(given, 'nobody')})", "medium")

        if rec.get("operator"):                          # at engine time: an operator's clock moves nothing and blocks nothing
            op, old = rec["operator"], self.devices.get(dev)
            who = f"by {op['by']}: {op.get('reason') or 'no reason given'}"
            if src_ip is None:
                return self._refuse(rec, "R-ROLLBACK-FAILED", f"rollback FAILED {who}; {dev} is not in the inventory, so it has no address and nothing was released", "high")
            was = old.sanction[0] if old and dev in self.restricted() else "no restriction"
            st = self.devices[dev] = DeviceState()
            st.hold_until = math.inf                     # the hold starts with the next record, so an outage does not use it up
            return self._decision(ts, dev, src_ip, "allow", 0, "low", f"rollback {who}; {was} was active; "
                                  f"model evidence cannot restrict it for {c['rollback_hold_s']:g} s", [event_id(rec)],
                                  "R-OPERATOR-ROLLBACK", False, True, release=True)

        moved = self._tick(ts, now)
        if isinstance(moved, tuple):
            return self._refuse(rec, *moved, "medium" if moved[0] == "R-CLOCK" else "low")
        st = self.devices[dev] = self.devices[dev].copy() if dev in self.devices else DeviceState()
        if len(self.devices) > len(self.inventory) + MAX_UNKNOWN:
            del self.devices[next(k for k in self.devices if k not in self.inventory)]
        note = f"; {moved}" if moved else ""
        if st.sanction and self.now >= st.sanction[1]:
            note += f"; {st.sanction[0]} expired"
            st.sanction = None                           # restriction expired: recover
            st.clear()

        allowlisted = dev in self.allowlist or src_ip in self.allowlist
        det = self._deterministic(rec, src_ip)
        evidence, severity = [event_id(rec)], None
        duration_x = 1
        if det:
            action, rule, why = det
            severity = "medium" if rule in ("R-MQTT-UNREADABLE", "R-IP-MAC") or (rule, action) == ("R-ARP-SPOOF", "log_only") else None
            if st.units >= c["limit_units"]:             # model evidence raises severity/duration
                why += f"; device already has {st.units} disjoint windows of model hits"
                duration_x = 2
        elif rec.get("abstain"):
            action, rule, why = "allow", "R-ABSTAIN", f"model abstained: {rec['abstain'].get('reason')}"
        elif rec.get("protocol"):
            action, rule, why = "allow", "R-NONE", "protocol observation within limits"
        else:
            action, rule, why, severity = self._evidence(rec, st)
            evidence = list(st.run) or evidence
            if RANK[action] > RANK["log_only"] and self.now < st.hold_until:
                why = f"operator rollback holds for {st.hold_until - self.now:.0f} s; {action} suppressed ({why})"
                action, rule, severity = "log_only", "R-OPERATOR-HOLD", "medium"
        if RANK[action] > RANK["log_only"] and src_ip is None:
            why = f"device not in the inventory; {action} suppressed ({why})"
            action, rule, severity = "log_only", "R-UNKNOWN-DEVICE", "medium"

        duration = min(c["duration_s"].get(action, 0) * duration_x, MAX_DURATION_S)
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
        if action == "log_only" and self.now >= st.logged_until and src_ip and not allowlisted:   # else there is no element to add
            st.logged_until = self.now + duration
            enforce = True
        if rule not in ("R-NONE", "R-ABSTAIN", "R-ALLOWLIST", "R-LATE"):
            why += "; device on allowlist" if allowlisted else "; device not on allowlist"
        if note.startswith("; ARRIVAL"):
            severity = "high"
        elif not severity or action == "allow":
            severity = SEVERITY[action]
        return self._decision(ts, dev, src_ip, action, duration, severity,
                              why + note, evidence, rule, bool(det), enforce)

    def run(self, lines):
        """Recorded lines only: no arrival times."""
        for line in lines:
            line = line.strip()
            if line:
                try:
                    rec = json.loads(line)
                except (ValueError, RecursionError):
                    rec = line                           # refused and logged by handle()
                yield self.handle(rec)

    def close(self):
        for fh in (self.log, self.lock):
            if fh:
                fh.close()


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
    a = ap.parse_args(argv)
    allow = {s for s in a.allow.split(",") if s} | (protected_from_manifest(a.manifest) if a.manifest else set())
    if not allow:
        ap.error("--manifest (with the gateway, broker and management roles) or --allow is required: otherwise only the gateway is protected")
    try:
        eng = PolicyEngine(allow, [s for s in a.engineering.split(",") if s], a.gateway_ip, a.gateway_mac,
                           inventory_from_manifest(a.manifest) if a.manifest else {}, a.log)
    except ValueError as e:
        ap.error(str(e))
    src = open(0 if a.events == "-" else a.events, encoding="utf-8", errors="replace")   # bad bytes end as one refused record
    counts = Counter()
    for d in eng.run(src):
        counts[d["action"]] += 1
        print(json.dumps(d))
    eng.close()
    print(json.dumps({"decisions": sum(counts.values()), "by_action": dict(counts), "log": a.log}), file=sys.stderr)


if __name__ == "__main__":
    main()
