"""Per-bin rates of a host sweep against benign host discovery (registry E-TB-3). Data only, no model.

    python testbed/orchestration/scan_vs_discovery.py <scan exp_id> <benign exp_id> --out <file.json>

Bins come from feature-extractor/python/timebins.py (2 s). A bin belongs to a phase only when it lies
entirely inside it: the attack window (manifest) or the discovery phase (discovery_start/_stop in the
device's log). "other" is the same device outside both, in the same capture.
"""
import json
import statistics as st
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "feature-extractor" / "python"))
import timebins  # noqa: E402

BIN_S = 2.0
COLS = ("new_flows", "distinct_peers", "arp_pkts")


def discovery_span(exp_id, device):
    ts = {}
    for line in (ROOT / "dataset/raw" / exp_id / "logs" / f"{device}.log").read_text(errors="replace").splitlines():
        if '"discovery_' in line:
            ev = json.loads(line[line.index("{"):])
            ts[ev["event"]] = ev["ts"]
    return (ts["discovery_start"], ts["discovery_stop"]) if len(ts) == 2 else None


def phases(exp_id):
    rows, info = timebins.exp_bins(exp_id, BIN_S)
    out = []
    for dev in ("attacker-01", "smart-plug-01"):
        spans = {"attack_window": (w["start_ts"], w["end_ts"]) for w in info["windows"] if w["attacker_ip"] == info["ip"][dev]}
        if disc := discovery_span(exp_id, dev):
            spans["benign_discovery"] = disc
        mine, used = [r for r in rows if r["device_id"] == dev], set()
        overlap = lambda r, s: r["bin_start_ts"] < s[1] and r["bin_start_ts"] + BIN_S > s[0]
        for name, s in spans.items():
            sel = [r for r in mine if r["bin_start_ts"] >= s[0] and r["bin_start_ts"] + BIN_S <= s[1]]
            used |= {r["bin_index"] for r in mine if overlap(r, s)}
            out.append((dev, name, sel, round(s[1] - s[0], 2)))
        out.append((dev, "other", [r for r in mine if r["bin_index"] not in used], None))
    return [{"exp_id": exp_id, "device_id": d, "phase": p, "phase_s": dur, "bins": len(sel),
             **{c: {"median": st.median(v), "min": min(v), "max": max(v), "per_bin": v} for c in COLS if (v := [r[c] for r in sel])}}
            for d, p, sel, dur in out]


if __name__ == "__main__":
    res = {"bin_s": BIN_S, "rule": "bins entirely inside the phase", "phases": [x for e in sys.argv[1:3] for x in phases(e)]}
    Path(sys.argv[sys.argv.index("--out") + 1]).write_text(json.dumps(res) + "\n")
    for p in res["phases"]:
        print(p["exp_id"][21:], p["device_id"], p["phase"], p["phase_s"], "bins", p["bins"],
              {c: (p[c]["median"], p[c]["min"], p[c]["max"]) for c in COLS if c in p})
