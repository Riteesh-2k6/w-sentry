"""Time-binned device-level observations, built per split (ADR-008). Stdlib only.

For each experiment and device of a split manifest (experiments/splits/<name>.json, the
format sequences.py reads), the capture is cut into fixed bins of bin_s seconds from the
manifest's capture.first_packet_ts to capture.last_packet_ts. Each (device, bin) becomes one
row of ../schema/timebin_schema_v0.1.0.json; a device's rows are its full, contiguous
sequence, empty bins included (active = 0, features 0). Windowing into model inputs is the
loader's job (models/common/data.py, representation "timebins").

Why the PCAP and not only flows.csv: flows.csv holds per-flow totals, so a long-lived flow
(one MQTT session per capture) could only be smeared over its lifetime. The builder re-reads
the capture through flowmeter's own FlowTable (same timeout), so every packet lands in the
bin it was seen in and carries the flow_id of flows_labelled.csv (device and flow label come
from there). Per-flow packet totals are asserted equal to flows_labelled.csv.

Device: the initiator of the flow (ip_a, label_join's rule); both directions count for it.
Bin label: 1 with the window's family iff the device's inventory ip is a window's
attacker_ip and [bin_start, bin_start + bin_s) overlaps [start_ts, end_ts]; else 0, none.
Windows come from label_join.resolve_windows (absolute manifest windows first).

Self-check (always run): PCAP packets per flow == flows_labelled.csv; every (exp, device)
sequence has exactly n_bins contiguous bins; packets and attack packets are conserved;
label counts sum to the row count; no (exp, device) appears in two splits. --check also
builds twice and compares the content digest (determinism).

Usage:
  python timebins.py SPLIT.json [--bin 1.0] [--out DIR] [--check]
  python timebins.py SPLIT.json --ablate 0.5,1,2,5,10 --out experiments/results/E-TB-1
"""
import csv
import hashlib
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import flowmeter  # noqa: E402
import label_join  # noqa: E402
import sequences  # noqa: E402

__version__ = "0.1.0"
ROOT = Path(__file__).resolve().parents[2]
SCHEMA = json.loads((Path(__file__).resolve().parent.parent / "schema" / "timebin_schema_v0.1.0.json").read_text())
FEATURES = [f["name"] for f in SCHEMA["fields"] if f["role"] == "feature"]
META = ["exp_id", "device_id", "bin_index", "bin_start_ts", "active", "label", "attack_family", "attack_pkts"]
FLAGS = (("syn_cnt", flowmeter.TCP_SYN), ("ack_cnt", flowmeter.TCP_ACK), ("fin_cnt", flowmeter.TCP_FIN),
         ("rst_cnt", flowmeter.TCP_RST), ("psh_cnt", flowmeter.TCP_PSH))
PROTO = {6: "tcp_pkts", 17: "udp_pkts", 1: "icmp_pkts", 2054: "arp_pkts"}


class _Table(flowmeter.FlowTable):
    """FlowTable that remembers the flow_id each Flow object was emitted with."""

    def __init__(self, timeout, icmp_keying=True):
        super().__init__(timeout, icmp_keying)
        self.ids, self.last = {}, None

    def _emit(self, key, reason):
        self.last = self.active[key]
        self.ids[self.last] = self.next_id
        super()._emit(key, reason)


def packets(pcap_path, timeout=120.0, icmp_keying=True):
    """[ts, flow_id, direction, frame_len, payload, flags, proto] per modelled packet, capture order."""
    table, out = _Table(timeout, icmp_keying), []
    for ts, linktype, data, origlen in flowmeter.read_pcap(pcap_path):
        p = flowmeter.parse_packet(linktype, data)
        if p is None:
            continue
        key = table.key_of(p)
        table.add(ts, p, origlen)
        flow = table.active.get(key) or table.last  # a flow ended by RST is emitted at once
        out.append([ts, flow, flow.dirs[-1], origlen, p["payload"], p["flags"], p["proto"]])
    table.flush()
    for rec in out:
        rec[1] = table.ids[rec[1]]
    return out


def exp_bins(exp_id, bin_s, device_ids=None, root=ROOT):
    """Rows for every (device, bin) of one capture, plus the effective attack windows."""
    root = Path(root)
    m = json.loads((root / "dataset" / "manifests" / f"{exp_id}.json").read_text())
    flows = {int(r["flow_id"]): r for r in sequences.load_flows(exp_id, root)}
    ext = m.get("extraction", {})  # 0.1.x flows.csv: ICMP keyed by IP pair only (flowmeter.FlowTable.icmp_keying)
    pk = packets(root / m["pcap"]["path"], ext.get("flow_timeout_s", 120.0),
                 icmp_keying=tuple(map(int, ext.get("schema_version", "0.1.1").split("."))) >= (0, 2, 0))
    want = {fid: int(r["fwd_pkts"]) + int(r["bwd_pkts"]) for fid, r in flows.items()}
    assert Counter(p[1] for p in pk) == want, f"{exp_id}: PCAP packets per flow differ from flows_labelled.csv"
    cap = m.get("capture", {})
    first, last = cap.get("first_packet_ts", pk[0][0]), cap.get("last_packet_ts", pk[-1][0])
    assert first <= pk[0][0] + 1e-6 and last >= pk[-1][0] - 1e-6, f"{exp_id}: packets outside capture span"
    n_bins = int((last - first) // bin_s) + 1
    windows = label_join.resolve_windows(m, min(float(r["start_ts"]) for r in flows.values()), "auto", root)
    ip = {d["device_id"]: d["ip"] for d in m["devices"]}
    devs = sorted({r["device_id"] for r in flows.values()} - {"unknown"})
    if device_ids is not None:
        devs = [d for d in devs if d in device_ids]

    acc, seen, left = {}, set(), dict(want)
    for ts, fid, d, ln, pay, fl, proto in pk:
        r = flows[fid]
        left[fid] -= 1
        if r["device_id"] not in devs:
            continue
        a = acc.setdefault((r["device_id"], int((ts - first) // bin_s)),
                           {"n": [0, 0], "b": [0, 0], "p": [0, 0], "lens": [], "ts": [], "flows": set(), "peers": set(),
                            "ports": set(), "new": 0, "closed": 0, "attack": 0, "c": Counter()})
        a["n"][d] += 1; a["b"][d] += ln; a["p"][d] += pay
        a["lens"].append(ln); a["ts"].append(ts)
        a["flows"].add(fid); a["peers"].add(r["ip_b"]); a["ports"].add(r["port_b"])
        if fid not in seen:
            seen.add(fid); a["new"] += 1
        if left[fid] == 0 and r["expiry_reason"] in ("fin", "rst"):
            a["closed"] += 1  # close observed now; idle/eof expiry is only known later, so not counted
        a["attack"] += r["label"] == "attack"
        a["c"].update(k for k, bit in FLAGS if fl & bit)
        a["c"][PROTO.get(proto, "other")] += 1

    rows = []
    for dev in devs:
        for b in range(n_bins):
            b0 = first + b * bin_s
            w = next((w for w in windows if ip.get(dev) == w["attacker_ip"] and b0 <= w["end_ts"] and b0 + bin_s > w["start_ts"]), None)
            row = {"exp_id": exp_id, "device_id": dev, "bin_index": b, "bin_start_ts": round(b0, 6),
                   "label": int(w is not None), "attack_family": w["label"] if w else "none"}
            a = acc.get((dev, b))
            if a is None:
                row.update({f: 0 for f in FEATURES}, active=0, attack_pkts=0)
            else:
                gaps = [y - x for x, y in zip(a["ts"], a["ts"][1:])]
                row.update(fwd_pkts=a["n"][0], bwd_pkts=a["n"][1], fwd_bytes=a["b"][0], bwd_bytes=a["b"][1],
                           fwd_payload_bytes=a["p"][0], bwd_payload_bytes=a["p"][1],
                           pkt_len_mean=round(sum(a["lens"]) / len(a["lens"]), 6), pkt_len_max=max(a["lens"]),
                           iat_mean=round(sum(gaps) / len(gaps), 6) if gaps else 0.0,
                           flows_seen=len(a["flows"]), new_flows=a["new"], closed_flows=a["closed"],
                           distinct_peers=len(a["peers"]), distinct_dst_ports=len(a["ports"]),
                           **{k: a["c"][k] for k, _ in FLAGS}, **{k: a["c"][k] for k in PROTO.values()},
                           active=1, attack_pkts=a["attack"])
            rows.append(row)

    # conservation: every packet of an included device is in exactly one bin, attack packets too
    mine = [fid for fid, r in flows.items() if r["device_id"] in devs]
    assert sum(r["fwd_pkts"] + r["bwd_pkts"] for r in rows) == sum(want[f] for f in mine), f"{exp_id}: packets lost"
    assert sum(r["attack_pkts"] for r in rows) == sum(want[f] for f in mine if flows[f]["label"] == "attack"), f"{exp_id}: attack packets lost"
    return rows, {"n_bins": n_bins, "first_packet_ts": first, "last_packet_ts": last, "devices": devs,
                  "attacker_ips": sorted({w["attacker_ip"] for w in windows}), "ip": {d: ip.get(d) for d in devs},
                  "windows": [{k: w[k] for k in ("label", "attacker_ip", "target_ip", "start_ts", "end_ts", "source")} for w in windows]}


def digest(rows):
    return hashlib.sha256(json.dumps([[r[c] for c in META + FEATURES] for r in rows]).encode()).hexdigest()


def build(split, bin_s=1.0, root=ROOT):
    out, where = {}, defaultdict(set)
    for name, spec in split["splits"].items():
        rows, exps = [], {}
        for exp_id in spec["exp_ids"]:
            r, info = exp_bins(exp_id, bin_s, spec.get("device_ids"), root)
            rows += r; exps[exp_id] = info
            for dev in info["devices"]:
                where[(exp_id, dev)].add(name)
                seq = [x["bin_index"] for x in r if x["device_id"] == dev]
                assert seq == list(range(info["n_bins"])), f"{exp_id}/{dev}: bins not contiguous"
        labels = Counter(r["label"] for r in rows)
        assert sum(labels.values()) == len(rows) and set(labels) <= {0, 1}
        out[name] = {"rows": rows, "exps": exps, "digest": digest(rows)}
    leaks = {k: sorted(v) for k, v in where.items() if len(v) > 1}
    assert not leaks, f"(exp, device) in more than one split: {leaks}"  # bins span the whole capture, so any repeat overlaps
    return {"bin_s": bin_s, "features": FEATURES, "schema_version": SCHEMA["version"], "builder_version": __version__,
            "split_name": split.get("name"), "splits": out}


def stats(result):
    """Dataset statistics per split for the bin-duration ablation."""
    bin_s, out = result["bin_s"], {}
    for name, s in result["splits"].items():
        rows = s["rows"]
        n = len(rows)
        attacker = {(e, d) for e, info in s["exps"].items() for d in info["devices"] if info["ip"][d] in info["attacker_ips"]}
        ben = [r for r in rows if (r["exp_id"], r["device_id"]) not in attacker]
        att = [r for r in rows if r["label"]]
        cover = []
        for e, info in s["exps"].items():
            for w in info["windows"]:
                dur = w["end_ts"] - w["start_ts"]
                bins = [r for r in att if r["exp_id"] == e and r["attack_family"] == w["label"]
                        and info["ip"][r["device_id"]] == w["attacker_ip"]]
                inside = sum(max(0.0, min(r["bin_start_ts"] + bin_s, w["end_ts"]) - max(r["bin_start_ts"], w["start_ts"])) for r in bins)
                cover.append({"exp_id": e, "label": w["label"], "window_s": round(dur, 3), "attack_bins": len(bins),
                              "coverage": round(inside / dur, 4) if dur > 0 else None,
                              "label_inflation": round(len(bins) * bin_s / dur, 4) if dur > 0 else None})
        out[name] = {
            "bins": n, "sequences": len({(r["exp_id"], r["device_id"]) for r in rows}),
            "frac_active": round(sum(r["active"] for r in rows) / n, 4) if n else None,
            "frac_attack": round(len(att) / n, 4) if n else None,
            "attack_bins": len(att),
            "attack_bins_without_attack_pkts": sum(1 for r in att if r["attack_pkts"] == 0),
            "attack_pkts_in_benign_bins": sum(r["attack_pkts"] for r in rows if not r["label"]),
            "benign_device_bins": len(ben),
            "benign_device_frac_active": round(sum(r["active"] for r in ben) / len(ben), 4) if ben else None,
            "device_frac_active": {d: round(sum(r["active"] for r in rows if r["device_id"] == d) / sum(1 for r in rows if r["device_id"] == d), 4)
                                   for d in sorted({r["device_id"] for r in rows})},
            "windows": cover, "digest": s["digest"]}
    return out


def write(result, out_dir=None, root=ROOT):
    out_dir = Path(out_dir or root / "dataset" / "processed" / "timebins" / f"{result['split_name']}_bin{result['bin_s']:g}")
    out_dir.mkdir(parents=True, exist_ok=True)
    try:
        import numpy as np
    except ImportError:  # JSON fallback keeps the builder stdlib-only on the gateway
        np = None
    for name, s in result["splits"].items():
        cols = {c: [r[c] for r in s["rows"]] for c in META}
        X = [[r[f] for f in FEATURES] for r in s["rows"]]
        if np:  # npz zip entries carry a write time, so byte identity is checked on summary.json's content digest
            np.savez_compressed(out_dir / f"{name}.npz", X=np.asarray(X, dtype=np.float32).reshape(-1, len(FEATURES)),
                                feature_names=np.asarray(FEATURES), **{k: np.asarray(v) for k, v in cols.items()})
        else:
            (out_dir / f"{name}.json").write_text(json.dumps({"X": X, "feature_names": FEATURES, **cols}))
    summary = {"timebins_version": __version__, "schema_version": result["schema_version"], "bin_s": result["bin_s"],
               "split": result["split_name"], "features": FEATURES, "format": "npz" if np else "json",
               "stats": stats(result)}
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    return summary, out_dir


def ablate(split, bins, out_dir, root=ROOT):
    """Dataset statistics per bin duration, plus the eight-flow baseline's window counts for comparison."""
    flow8 = sequences.build(split, n=8, stride=4, root=root)
    base = {name: {"windows": len(s["meta"]), "attack_windows": sum(m["label"] for m in s["meta"]),
                   "benign_windows": sum(1 for m in s["meta"] if not m["label"]),
                   "sequences_with_a_window": len({(m["exp_id"], m["device_id"]) for m in s["meta"]}),
                   "sequences_without_a_window": len(s["short_devices"])} for name, s in flow8["splits"].items()}
    res = {"timebins_version": __version__, "schema_version": SCHEMA["version"], "split": split.get("name"),
           "exp_ids": {k: v["exp_ids"] for k, v in split["splits"].items()},
           "flow8_baseline": {"n": 8, "stride": 4, "splits": base}, "bins": {}}
    for b in bins:
        r1, r2 = build(split, b, root), build(split, b, root)
        assert all(r1["splits"][k]["digest"] == r2["splits"][k]["digest"] for k in r1["splits"]), f"bin {b}: not deterministic"
        res["bins"][f"{b:g}"] = stats(r1)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "ablation.json").write_text(json.dumps(res, indent=2) + "\n")
    return res


def table(res):
    lines = ["| bin_s | split | bins | active | attack | coverage | inflation | attack bins w/o attack pkts | benign-device active |",
             "|---|---|---|---|---|---|---|---|---|"]
    for b, per in res["bins"].items():
        for name, s in per.items():
            cov = ", ".join(f"{w['coverage']}" for w in s["windows"]) or "-"
            inf = ", ".join(f"{w['label_inflation']}" for w in s["windows"]) or "-"
            lines.append(f"| {b} | {name} | {s['bins']} | {s['frac_active']} | {s['frac_attack']} | {cov} | {inf} | "
                         f"{s['attack_bins_without_attack_pkts']}/{s['attack_bins']} | {s['benign_device_frac_active']} |")
    return "\n".join(lines)


if __name__ == "__main__":
    a = sys.argv[1:]
    if not a:
        sys.exit(__doc__)
    split = json.loads(Path(a[0]).read_text())
    opt = lambda k, d=None: a[a.index(k) + 1] if k in a else d
    if "--ablate" in a:
        res = ablate(split, [float(x) for x in opt("--ablate").split(",")], opt("--out", ROOT / "experiments" / "results" / "E-TB-1"))
        print(table(res))
        print(json.dumps(res["flow8_baseline"], indent=2))
        sys.exit(0)
    bin_s = float(opt("--bin", 1.0))
    res = build(split, bin_s)
    if "--check" in a:
        again = build(split, bin_s)
        assert all(res["splits"][k]["digest"] == again["splits"][k]["digest"] for k in res["splits"]), "not deterministic"
        print(json.dumps({k: len(v["rows"]) for k, v in res["splits"].items()}), "self-check passed (incl. determinism)")
    else:
        summary, out_dir = write(res, opt("--out"))
        print(json.dumps({"out_dir": str(out_dir), "bin_s": bin_s, "format": summary["format"],
                          "splits": {k: {x: v[x] for x in ("bins", "frac_active", "frac_attack", "attack_bins")}
                                     for k, v in summary["stats"].items()}}, indent=2), "\nself-check passed")
