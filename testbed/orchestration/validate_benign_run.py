"""Broker / pure-benign run validation (approved decision 5, registry rows E-BV-*).

    python testbed/orchestration/validate_benign_run.py dataset/manifests/<exp>.json

Four groups of checks, every number read from the run's own files:
  traffic   each device log's event counts; broker CONNECT / PUBLISH per client id; zero
            connect failures and zero broker denials (ACL or auth) for benign clients.
  capture   pcap sha256 = manifest = .sha256 file; packets, first/last packet from a record walk
            that also proves no truncated trailing record; tcpdump's own exit statistics in
            gateway.log (captured = pcap packets, 0 dropped by kernel); gateway exit code 0.
  labels    label_join yields only benign, no attack family, and the manifest has no label window.
  manifest  required keys present, capture.first_packet_ts set, extraction summary = flows.csv rows.
Prints one JSON report; exit status 1 if any check fails.
"""
import csv
import hashlib
import json
import re
import struct
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "feature-extractor" / "python"))
import label_join  # noqa: E402

REQUIRED = ["exp_id", "scenario_id", "attack_family", "label_default", "label_windows", "devices", "capture",
            "generator_config", "compose_sha256", "git", "pcap", "logs", "extraction", "processed", "services"]
FAILURE_EVENTS = ("connect_failed", "read_error", "write_error", "benign_error", "error", "cmd_malformed", "get_error", "observe_error")


def walk_pcap(path):
    """(packets, first_ts, last_ts, trailing_bytes): trailing_bytes > 0 means a truncated last record."""
    data = Path(path).read_bytes()
    magic = struct.unpack("<I", data[:4])[0]
    e = "<" if magic in (0xA1B2C3D4, 0xA1B23C4D) else ">"
    div = 1e9 if magic in (0xA1B23C4D, 0x4D3CB2A1) else 1e6
    off, n, first, last = 24, 0, None, None
    while off + 16 <= len(data):
        sec, frac, caplen, _ = struct.unpack(e + "IIII", data[off:off + 16])
        if off + 16 + caplen > len(data):
            break
        ts = sec + frac / div
        first = ts if first is None else first
        last, n, off = ts, n + 1, off + 16 + caplen
    return n, first, last, len(data) - off


def events(log):
    """(events, lines holding more than one event, lines whose JSON does not parse). Every object on
    a line is decoded, so two events a thread race wrote onto one line are counted, not lost."""
    out, multi, bad = [], 0, 0
    dec = json.JSONDecoder()
    for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
        i, k = line.find("{"), 0
        while i != -1:
            try:
                ev, end = dec.raw_decode(line, i)
            except ValueError:
                bad += 1
                break
            out.append(ev); k += 1
            i = line.find("{", end)
        multi += k > 1
    return out, multi, bad


def broker_counts(log):
    text = log.read_text(encoding="utf-8", errors="replace")
    per = lambda pat: dict(Counter(re.findall(pat, text)))
    return {"connect": per(r"New client connected from \S+ as (\S+) "),
            "publish": per(r"Received PUBLISH from (\S+) "),
            "denied": per(r"Denied \w+ from (\S+)"),
            "not_authorised": len(re.findall(r"not authori[sz]ed", text)),
            "listeners": sorted(set(re.findall(r"Opening ipv4 listen socket on port (\d+)", text)))}


def validate(manifest_path):
    mp = Path(manifest_path)
    man = json.loads(mp.read_text())
    raw = ROOT / "dataset" / "raw" / man["exp_id"]
    checks, info = {}, {}

    # traffic
    dev_events, failures, log_defects = {}, {}, {}
    for log in sorted((raw / "logs").glob("*.log")):
        if log.stem in ("broker", "gateway"):
            continue
        evs, multi, bad = events(log)
        c = Counter(ev.get("event") for ev in evs)
        dev_events[log.stem] = dict(c)
        failures[log.stem] = {k: c[k] for k in FAILURE_EVENTS if c.get(k)}
        if multi or bad:
            log_defects[log.stem] = {"lines_with_several_events": multi, "unparsable_lines": bad}
    broker = broker_counts(raw / "logs" / "broker.log")
    mqtt_clients = [d["device_id"] for d in man["devices"] if "mqtt" in d.get("protocols", []) and d["role"] != "mqtt_broker"]
    info["device_events"], info["broker"] = dev_events, broker
    checks["every_device_logged_activity"] = all(sum(v.values()) > 1 for v in dev_events.values()) and bool(dev_events)
    checks["zero_device_failures"] = not any(failures.values())
    checks["mqtt_clients_connected_and_published"] = all(broker["connect"].get(c, 0) >= 1 and broker["publish"].get(c, 0) >= 1 for c in mqtt_clients)
    checks["zero_broker_denials"] = not broker["denied"] and broker["not_authorised"] == 0
    info["device_failures"], info["log_defects"] = failures, log_defects
    checks["one_event_per_log_line"] = not log_defects

    # capture
    pcap = ROOT / man["pcap"]["path"]
    digest = hashlib.sha256(pcap.read_bytes()).hexdigest()
    side = (raw / f"{man['exp_id']}.pcap.sha256").read_text().split()[0]
    n, first, last, trailing = walk_pcap(pcap)
    gw = (raw / "logs" / "gateway.log").read_text(errors="replace")
    cap = re.search(r"(\d+) packets captured", gw)
    drop = re.search(r"(\d+) packets dropped by kernel", gw)
    gexit = man.get("services", {}).get("gateway", {}).get("exit_code")
    info["capture"] = {"sha256": digest, "packets": n, "first_ts": first, "last_ts": last, "trailing_bytes": trailing,
                       "tcpdump_captured": int(cap.group(1)) if cap else None,
                       "tcpdump_dropped_by_kernel": int(drop.group(1)) if drop else None, "gateway_exit_code": gexit}
    checks["sha256_matches"] = digest == man["pcap"]["sha256"] == side
    checks["no_truncation"] = trailing == 0 and n > 0
    checks["first_last_match_manifest"] = first == man["capture"]["first_packet_ts"] and last == man["capture"]["last_packet_ts"]
    checks["packets_match_extraction"] = n == man["extraction"]["packets"]
    checks["tcpdump_stats_consistent"] = cap is not None and int(cap.group(1)) == n and drop is not None and int(drop.group(1)) == 0
    checks["tcpdump_exit_0"] = gexit == 0

    # labels
    lab = label_join.join(mp)
    info["labels"] = lab["counts"]["label"]
    checks["no_label_windows"] = man["label_windows"] == [] and lab["windows"] == []
    checks["only_benign_flows"] = set(lab["counts"]["label"]) == {"benign"} and set(lab["counts"]["attack_family"]) == {"none"}

    # manifest
    rows = list(csv.DictReader((ROOT / man["processed"]).open(newline="")))
    checks["manifest_keys_present"] = all(k in man for k in REQUIRED)
    checks["first_packet_ts_set"] = man["capture"]["first_packet_ts"] is not None
    checks["extraction_matches_flows_csv"] = man["extraction"]["flows"] == len(rows) == lab["flows"]
    info["flows"] = len(rows)
    return {"exp_id": man["exp_id"], "pass": all(checks.values()), "checks": checks, "info": info}


if __name__ == "__main__":
    rep = validate(sys.argv[1])
    print(json.dumps(rep, indent=1))
    sys.exit(0 if rep["pass"] else 1)
