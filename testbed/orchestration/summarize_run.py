"""Label-join a manifest and print the counts used in EXPERIMENT_REGISTRY rows.

    python testbed/orchestration/summarize_run.py dataset/manifests/<exp>.json

Prints attack/benign flow counts, benign flows of the attacker identity (by ip_a or ip_b), the
window, and the closing summary events of the attacker log. Numbers come only from files.
"""
import csv, json, sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "feature-extractor" / "python"))
import label_join  # noqa: E402

m = Path(sys.argv[1])
res = label_join.join(m)
man = json.loads(m.read_text())
rows = list(csv.DictReader((ROOT / res["labelled"]).open()))
w = man["label_windows"][0]
print("exp", man["exp_id"], "pcap_sha256", man["pcap"]["sha256"][:12], "capture_s", man["capture"]["duration_s"])
print("window", w["source"], "len_s", round(w["end_ts"] - w["start_ts"], 2), "start_after_first_pkt_s", round(w["start_ts"] - man["capture"]["first_packet_ts"], 2))
print("flows", len(rows), dict(Counter(r["label"] for r in rows)))
print("attack by proto", dict(Counter(r["proto"] for r in rows if r["label"] == "attack")))
atk = w["attacker_ip"]
print("attacker-ip flows by label/proto", dict(Counter((r["label"], r["proto"], r["port_b"] if r["ip_a"] == atk else r["port_a"]) for r in rows if atk in (r["ip_a"], r["ip_b"]))))
print("benign flows by device", dict(Counter(r["device_id"] for r in rows if r["label"] == "benign")))
log = ROOT / "dataset" / "raw" / man["exp_id"] / "logs" / (next(d["device_id"] for d in man["devices"] if d["ip"] == atk) + ".log")
for line in log.read_text(errors="replace").splitlines():
    if "{" in line:
        ev = json.loads(line[line.index("{"):])
        if ev["event"].endswith(("_begin", "_end", "_start", "_stop")) and not ev["event"].startswith("reconnect"):
            print("  log", {k: v for k, v in ev.items() if k not in ("ts", "device_id")})
