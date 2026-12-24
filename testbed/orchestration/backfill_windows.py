"""Backfill `capture` and absolute `label_windows` into manifests written before the
orchestrator recorded them (runs up to 2026-12-21). Reads the saved logs from the repo and
the PCAP from --raw-dir (default: this repo's dataset/raw). Idempotent and byte-stable.

    python testbed/orchestration/backfill_windows.py [--raw-dir DIR] [MANIFEST.json ...]
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run_experiment import ROOT, capture_span, resolve_label_windows  # noqa: E402


def backfill(manifest_path, raw_root):
    m = json.loads(manifest_path.read_text(encoding="utf-8"))
    exp_id = m["exp_id"]
    pcap = Path(raw_root) / exp_id / f"{exp_id}.pcap"
    first_ts, last_ts, _ = capture_span(pcap)
    m["clock_note"] = "start_utc/end_utc are the orchestrator's wall clock; use capture.first_packet_ts for anything measured against packets"
    m["capture"] = {"first_packet_ts": first_ts, "last_packet_ts": last_ts,
                    "duration_s": None if first_ts is None else round(last_ts - first_ts, 6)}
    scenario = {"devices": m["devices"],
                "label_windows": [{k: w[k] for k in ("attacker_ip", "target_ip", "label", "attacker_port_range", "claimed_ip") if k in w}
                                  | {"start_offset_s": w.get("declared_offset_s", [w.get("start_offset_s")])[0],
                                     "end_offset_s": w.get("declared_offset_s", [None, w.get("end_offset_s")])[-1]}
                                  for w in m.get("label_windows", [])]}
    m["label_windows"] = resolve_label_windows(scenario, ROOT / "dataset" / "raw" / exp_id / "logs", first_ts)
    text = json.dumps(m, indent=2)
    for out in (manifest_path, ROOT / "dataset" / "raw" / exp_id / "manifest.json"):
        if out.exists() or out == manifest_path:
            out.write_text(text, encoding="utf-8", newline="\n")
    return exp_id, m["capture"], m["label_windows"]


if __name__ == "__main__":
    args = sys.argv[1:]
    raw_root = ROOT / "dataset" / "raw"
    if "--raw-dir" in args:
        i = args.index("--raw-dir"); raw_root = Path(args[i + 1]); del args[i:i + 2]
    paths = [Path(a) for a in args] or sorted((ROOT / "dataset" / "manifests").glob("*.json"))
    for p in paths:
        exp_id, cap, wins = backfill(p, raw_root)
        print(exp_id, "first_packet", cap["first_packet_ts"], "windows",
              [(w["label"], w["source"], round(w["start_ts"] - cap["first_packet_ts"], 1), round(w["end_ts"] - cap["first_packet_ts"], 1)) for w in wins])
