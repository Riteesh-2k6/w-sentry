"""Label join: manifest + flows.csv -> flows_labelled.csv. Stdlib only.

Adds five columns to every flow: device_id, label, attack_family, exp_id, scenario_id.

Rule (v0.1): a flow is `attack` when BOTH ends of its 5-tuple are the window's attacker_ip
and target_ip (either direction) AND its [start_ts, end_ts] overlaps the window's
[start, end] (closed intervals: a flow that starts before the window and ends inside it,
or starts inside and ends after it, is attack, because it carried attack packets). Every
other flow gets label_default. label is binary (benign | attack); attack_family is the
window label (flood_tcp, scan_port, ...) or none. A window may also carry attacker_port_range
[lo, hi] (the source ports the attack tool was confined to); then a flow whose attacker-side port is
outside it stays default (TCP and UDP only: ICMP and ARP have no ports, so the pair rule decides), so a device that floods a host it also has a benign session with does not
get that session labelled attack. A window with claimed_ip (arp_spoof) labels no flow: the flow table does not show who
sent an ARP message. Its ground truth is forged_arp(), by the attacker's MAC address. device_id is the inventory device whose
ip equals ip_a (the forward source, i.e. the initiator); unknown IPs get `unknown`.

Window source: label_windows offsets are relative to capture start (first flow start_ts).
The attacker container starts ~2.4 s after the gateway (E002/E003), so by default the
attacker's own log (dataset/raw/<exp>/logs/<attacker device_id>.log, events *_begin/*_end)
replaces the declared offsets when present; --windows manifest forces the offsets. The
manifest records which source was used under `labels`.

Usage: python label_join.py MANIFEST.json [--flows F.csv] [--out F.csv] [--windows auto|manifest|log]
"""
import csv
import hashlib
import json
import re
import sys
from ipaddress import ip_address, ip_network
from collections import Counter
from pathlib import Path

__version__ = "0.1.1"
LABEL_FIELDS = ["device_id", "label", "attack_family", "exp_id", "scenario_id"]
ROOT = Path(__file__).resolve().parents[2]


# What attack.py logs around an attack. Any other event of a device, "firmware_begin" for example, never moves a window.
ATTACK_BEGIN = ("flood_begin", "scan_begin", "sweep_begin", "auth_abuse_begin", "topic_abuse_begin", "arpspoof_begin", "bruteforce_begin")
ATTACK_END = tuple(n.replace("_begin", "_end") for n in ATTACK_BEGIN)


def attack_window(lines):
    """(begin_ts, end_ts) of the attack in a device's JSON log: first begin, last end; None where one is missing."""
    begin = end = None
    for line in lines:
        if not (m := re.search(r"\{.*\}", line)):
            continue
        ev = json.loads(m.group(0))
        if ev.get("event") in ATTACK_BEGIN and begin is None:
            begin = ev["ts"]
        elif ev.get("event") in ATTACK_END:
            end = ev["ts"]
    return begin, end


def log_window(exp_id, attacker_device, root=ROOT):
    """Absolute (begin_ts, end_ts) from the attacker's JSON log, or None."""
    log = root / "dataset" / "raw" / exp_id / "logs" / f"{attacker_device}.log"
    if not log.exists():
        return None
    begin, end = attack_window(log.read_text(encoding="utf-8", errors="replace").splitlines())
    return (begin, end) if begin is not None and end is not None else None


def ports(w):
    return {k: w[k] for k in ("attacker_port_range", "claimed_ip") if w.get(k)}


def forged_arp(packets, begin, end):
    """Times of the attacker's forged ARP messages, mode-aware (arpfacts.forged_ts): framed and two-way claims count too,
    not only a plain claim to the gateway under the attacker's own MAC. begin, end: its arpspoof_begin/arpspoof_end events."""
    from arpfacts import forged_ts
    return forged_ts(packets, begin, end)


def resolve_windows(manifest, capture_start, source="auto", root=ROOT):
    ip2dev = {d["ip"]: d["device_id"] for d in manifest["devices"]}
    out = []
    for w in manifest.get("label_windows", []):
        if "start_ts" in w and "end_ts" in w:  # orchestrator already resolved it (absolute, from the attacker log)
            out.append({**{k: w[k] for k in ("label", "attacker_ip", "target_ip", "start_ts", "end_ts")}, **ports(w),
                        "source": "manifest:" + w.get("source", "absolute"),
                        "declared_offset_s": w.get("declared_offset_s"), "flows": 0})
            continue
        start, end = capture_start + w["start_offset_s"], capture_start + w["end_offset_s"]
        used = "manifest"
        if source in ("auto", "log"):
            lw = log_window(manifest["exp_id"], ip2dev.get(w["attacker_ip"], ""), root)
            if lw:
                start, end, used = lw[0], lw[1], "attacker_log"
            elif source == "log":
                raise SystemExit(f"no attacker log window for {manifest['exp_id']}")
        out.append({"label": w["label"], "attacker_ip": w["attacker_ip"], "target_ip": w["target_ip"], **ports(w),
                    "start_ts": round(start, 6), "end_ts": round(end, 6), "source": used,
                    "declared_offset_s": [w["start_offset_s"], w["end_offset_s"]], "flows": 0})
    return out


def pair_matches(ends, w):
    """attacker_ip plus one target. target_ip is one address, or comma-separated CIDRs (scan_host sweeps)."""
    if w.get("claimed_ip") or w["attacker_ip"] not in ends:   # arp_spoof: no flow shows who sent it
        return False
    if "/" not in w["target_ip"] and "," not in w["target_ip"]:
        return ends == {w["attacker_ip"], w["target_ip"]}
    other = (ends - {w["attacker_ip"]}) or {w["attacker_ip"]}
    return any(ip_address(o) in ip_network(c.strip(), strict=False) for o in other for c in w["target_ip"].split(","))


def port_matches(row, w):
    """Attacker-side port inside the window's attacker_port_range; True when the window has none or the
    flow has no ports (ICMP unreachables answering a UDP flood belong to the flood)."""
    if not w.get("attacker_port_range") or int(row["proto"]) not in (6, 17):
        return True
    lo, hi = w["attacker_port_range"]
    return lo <= int(row["port_a"] if row["ip_a"] == w["attacker_ip"] else row["port_b"]) <= hi


def label_flow(row, windows, default):
    ends = {row["ip_a"], row["ip_b"]}
    s, e = float(row["start_ts"]), float(row["end_ts"])
    for w in windows:
        if pair_matches(ends, w) and port_matches(row, w) and s <= w["end_ts"] and e >= w["start_ts"]:
            w["flows"] += 1
            return "attack", w["label"]
    return default, "none"


def join(manifest_path, flows_path=None, out_path=None, source="auto", update_manifest=True, root=ROOT):
    manifest_path = Path(manifest_path)
    manifest = json.loads(manifest_path.read_text())
    flows_path = Path(flows_path or root / manifest["processed"])
    out_path = Path(out_path or flows_path.with_name("flows_labelled.csv"))
    rows = list(csv.DictReader(flows_path.open(newline="")))
    if not rows:
        raise SystemExit(f"{flows_path} has no flows")
    capture_start = min(float(r["start_ts"]) for r in rows)
    windows = resolve_windows(manifest, capture_start, source, root)
    ip2dev = {d["ip"]: d["device_id"] for d in manifest["devices"]}
    default = manifest.get("label_default", "benign")
    for r in rows:
        r["device_id"] = ip2dev.get(r["ip_a"], "unknown")
        r["label"], r["attack_family"] = label_flow(r, windows, default)
        r["exp_id"], r["scenario_id"] = manifest["exp_id"], manifest["scenario_id"]
    fields = list(rows[0].keys())
    with out_path.open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=fields, lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    counts = {k: dict(sorted(Counter(r[k] for r in rows).items())) for k in ("label", "attack_family", "device_id")}
    labels = {"label_join_version": __version__,  # no timestamp: re-running must leave the manifest byte-identical
              "rule": "attack iff {ip_a, ip_b} == {attacker_ip, target_ip} and [start_ts, end_ts] overlaps the window (closed)",
              "capture_start_ts": round(capture_start, 6), "windows": windows, "counts": counts,
              "labelled": str(out_path.relative_to(root)).replace("\\", "/") if out_path.is_relative_to(root) else str(out_path),
              "labelled_sha256": hashlib.sha256(out_path.read_bytes()).hexdigest(), "flows": len(rows)}
    if update_manifest:
        manifest["labels"] = labels
        text = manifest_path.read_text()
        manifest_path.write_text(json.dumps(manifest, indent=2) + ("\n" if text.endswith("\n") else ""))
    return labels


if __name__ == "__main__":
    a = sys.argv[1:]
    if not a:
        sys.exit(__doc__)
    def opt(name, default=None):
        return a[a.index(name) + 1] if name in a else default
    res = join(a[0], opt("--flows"), opt("--out"), opt("--windows", "auto"), "--no-manifest-update" not in a)
    print(json.dumps({k: res[k] for k in ("flows", "counts", "windows", "labelled", "labelled_sha256")}, indent=2))
