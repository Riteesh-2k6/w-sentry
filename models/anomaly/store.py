"""Units of 2 s of every device in the captures of E-AN-1 (experiments/configs/an1_rules.md), as one array.

python -m models.anomaly.store --roots DIR... --cache FILE.npz     reads PCAPs and labelled flows, never writes to the roots

A capture appears once as recorded and, if a device attacks in it, once more with a tenth of the attack ("weak").
"""
import argparse
import hashlib
import json
import re
import zlib
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from functools import partial
from pathlib import Path

import numpy as np

from models.common import data as D  # noqa: F401  puts feature-extractor/python on the path
from models.common.config import REPO_ROOT
from models.novelty.profile import FEATURES

import sequences  # noqa: E402
import timebins  # noqa: E402

UNIT_S, ECHO_S, OBSERVE, LONG_S = 2.0, 16, 150, 400
PACKETS, FLOWS = timebins.packets, sequences.load_flows
KINDS = {"plug": ("smart-plug-01", "smart-plug-02", "smart-plug-03"), "attacker": ("attacker-01", "attacker-02"), "camera": ("camera-01",),  # media-sink-01 starts no flow, so it has no units
         "thermostat": ("thermostat-01",), "sensor": ("temp-sensor-01",), "plc": ("plc-01",), "poller": ("plc-poller-01",), "coap-sensor": ("coap-sensor-01",), "coap-client": ("coap-client-01",)}
KIND = {d: k for k, ds in KINDS.items() for d in ds}


def capture_set(exp_id, m):
    if m.get("capture_set"):
        return m["capture_set"]
    s = re.search(r"_s(\d+)(_|$)", exp_id)
    return f"3b-{s.group(1) if s else 7}"


def chosen():
    """exp_id -> set, in time order."""
    out = {}
    for p in sorted((REPO_ROOT / "dataset/manifests").glob("*.json")):
        m, e = json.loads(p.read_text(encoding="utf-8")), p.stem
        if m.get("smoke") or "smoke" in e or "unseen_inside" in e:
            continue
        if re.match(r"([ABCD](19|23)|P4DEV\d+|P[45]-\d+)$", m.get("capture_set") or "") or (not m.get("capture_set") and ("_v3" in e or "from_p" in e)):
            out[e] = capture_set(e, m)
    return out


def select(rows, pk, mode, rng):
    """Packets and flow rows of one capture: "full", "weak" (a tenth of the attack flows; for ICMP, one flow, of its packets) or "attack" (nothing else)."""
    attack = {int(r["flow_id"]): int(r["proto"]) == 1 for r in rows if r["label"] == "attack"}
    kept = {f for f in attack if rng.random() < 0.1}
    if mode == "weak":
        pk = [p for p in pk if p[1] not in attack or (rng.random() < 0.1 if attack[p[1]] else p[1] in kept)]
    elif mode == "attack":
        pk = [p for p in pk if p[1] in attack]
    n = Counter((p[1], p[2]) for p in pk)
    ways = sorted({p[2] for p in pk}) or [0, 1]
    assert set(ways) <= {0, 1}, ways
    rows = [{**r, "fwd_pkts": n[int(r["flow_id"]), 0], "bwd_pkts": n[int(r["flow_id"]), 1]} for r in rows]
    return [r for r in rows if r["fwd_pkts"] + r["bwd_pkts"]], pk


def build(job, roots):
    e, mode = job
    ours = json.loads((REPO_ROOT / f"dataset/manifests/{e}.json").read_text(encoding="utf-8"))
    root = next(r for r in roots if (r / ours["pcap"]["path"]).exists() and (r / "dataset/processed" / e / "flows_labelled.csv").exists())
    theirs = json.loads((root / f"dataset/manifests/{e}.json").read_text(encoding="utf-8"))
    if theirs["label_windows"] != ours["label_windows"] or theirs["devices"] != ours["devices"]:
        raise ValueError(f"{e}: the manifest beside the capture differs from the repository's")
    if hashlib.sha256((root / ours["pcap"]["path"]).read_bytes()).hexdigest() != ours["pcap"]["sha256"]:
        raise ValueError(f"{e}: PCAP hash differs")
    if mode != "full":
        pk = PACKETS(root / ours["pcap"]["path"], ours["extraction"].get("flow_timeout_s", 120.0), icmp_keying=tuple(map(int, ours["extraction"].get("schema_version", "0.1.1").split("."))) >= (0, 2, 0))
        rows, pk = select(FLOWS(e, root), pk, mode, np.random.default_rng(zlib.crc32(e.encode())))  # its own draw per capture
        sequences.load_flows, timebins.packets = (lambda *a, **k: rows), (lambda *a, **k: pk)
    try:
        bins, info = timebins.exp_bins(e, UNIT_S, root=root)
    finally:
        sequences.load_flows, timebins.packets = FLOWS, PACKETS
    T, devs, cap = info["n_bins"], info["devices"], ours["capture"]
    raw = np.array([[float(r[f]) for f in FEATURES] for r in bins], np.float32).reshape(len(devs), T, -1)
    get = lambda k, t: np.array([r[k] for r in bins], t).reshape(len(devs), T)
    ts = get("bin_start_ts", float)[0]
    stop = cap.get("containers_stop_ts") or cap["first_packet_ts"] + ours["requested_duration_s"]
    clean = np.ones(T, bool)
    for w in info["windows"]:
        clean &= ~((ts + UNIT_S > w["start_ts"]) & (ts < w["end_ts"] + ECHO_S))
    return {"exp": e, "mode": mode, "devs": devs, "raw": raw, "family": get("attack_family", object), "holds": get("attack_pkts", int) > 0, "clean": clean, "valid": ts + UNIT_S <= stop, "long": cap["duration_s"] > LONG_S}


def thin(a, p, rng):
    """One unit of an attack at share p of its rate."""
    i = {f: k for k, f in enumerate(FEATURES)}
    out, counts = np.zeros_like(a), [i[f] for f in FEATURES if f.endswith(("_pkts", "_cnt", "_flows")) or f == "flows_seen"]
    out[counts] = rng.binomial(np.round(a[counts]).astype(int), p)
    for s in ("fwd", "bwd"):
        n = a[i[f"{s}_pkts"]]
        for k in (f"{s}_bytes", f"{s}_payload_bytes"):
            out[i[k]] = a[i[k]] * out[i[f"{s}_pkts"]] / n if n else 0
    if not out[i["fwd_pkts"]] + out[i["bwd_pkts"]]:
        return np.zeros_like(a)
    out[i["pkt_len_max"]] = a[i["pkt_len_max"]]
    for k in ("flows_seen", "distinct_peers", "distinct_dst_ports"):
        out[i[k]] = max(1, rng.binomial(int(a[i[k]]), p)) if a[i[k]] else 0
    return out


def grow(raw, attack, start, length, rng):
    """raw (T, F) of one device with a recorded attack mixed in, its share growing linearly from 0 to 1."""
    out, m = raw.copy(), FEATURES.index("pkt_len_max")
    for j in range(length):
        a = thin(attack[rng.integers(len(attack))], (j + 1) / length, rng)
        top = max(out[start + j, m], a[m])
        out[start + j] += a
        out[start + j, m] = top
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--roots", nargs="+", type=Path, required=True)
    ap.add_argument("--cache", type=Path, required=True)
    a = ap.parse_args()
    sets = chosen()
    attacks = [e for e in sets if json.loads((REPO_ROOT / f"dataset/manifests/{e}.json").read_text(encoding="utf-8"))["label_windows"]]
    jobs = [(e, "full") for e in sets] + [(e, m) for e in attacks for m in ("weak", "attack")]
    with ProcessPoolExecutor(6) as ex:
        caps = list(ex.map(partial(build, roots=a.roots), jobs, chunksize=4))
    for c in caps:
        c["set"] = sets[c["exp"]]
    np.savez_compressed(a.cache, caps=np.array(caps, object))
    print(len(sets), "captures,", len(attacks), "with an attack;", dict(Counter(sets.values())))


if __name__ == "__main__":
    main()
