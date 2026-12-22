"""Confirmatory run of H1a' and H1b' (E-M3-TCN-8, protocol experiments/configs/m3_tcn_h1a_protocol.md).

python -m models.tcn.h1a [--manifests DIR] [--exclude EXP_ID ...] [--resolve-only]

Fills the eight seed-17 placeholders of the split from the manifests, extracts and labels those captures if needed,
trains the six registered runs (a finished run is never repeated), then writes summary.json and verdicts.json.
--exclude is only for captures that failed Member 1's integrity check; record the reason in the registry.
"""
import argparse
import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path

from models.common import data as D
from models.common.config import REPO_ROOT, load_config
from models.common.results import sha256
from models.tcn import m3, train
from models.tcn.m3_verdicts import ms, verdict

CONFIG = "experiments/configs/m3_tcn_h1a.json"
FAMILIES = ["none", "flood_tcp", "flood_udp", "flood_icmp", "scan_port", "scan_host", "mqtt_auth_abuse", "mqtt_topic_abuse"]
SEED, ATTACKER_IP = "17", "10.10.1.66"
REGISTERED = "2026-12-22T11:26:06+00:00"  # commit 9784181
BOUNDS = {"H1a'": ("binary", 0.90), "H1b'": ("multiclass", 0.80)}


def resolve(split, folder, exclude=()):
    """Exactly one manifest with ATTACK_SEED 17 per family, attacking identity attacker-01; anything else is refused."""
    found = {f: [] for f in FAMILIES}
    for p in sorted(Path(folder).glob("*.json")):
        m = json.loads(p.read_text())
        if str(m.get("generator_config", {}).get("ATTACK_SEED")) == SEED and m["exp_id"] not in exclude and m["attack_family"] in found:
            if any(w["attacker_ip"] != ATTACKER_IP for w in m["label_windows"]):
                raise ValueError(f"{m['exp_id']}: the attacker is not attacker-01")
            found[m["attack_family"]].append(m["exp_id"])
    bad = {f: e for f, e in found.items() if len(e) != 1}
    if bad:
        raise ValueError(f"need exactly one seed-{SEED} capture per family, got {bad}")
    test = {**split["splits"]["test"], "exp_ids": [found[e.split(":")[1]][0] for e in split["splits"]["test"]["exp_ids"]]}
    return {**split, "splits": {**split["splits"], "test": test}}


def extract(exp_id):
    """PCAP hash against the manifest, then flows and labels with the repo's own tools if they are not there yet."""
    m = D.load_manifest(exp_id)
    pcap = REPO_ROOT / m["pcap"]["path"]
    if sha256(pcap) != m["pcap"]["sha256"]:
        raise ValueError(f"{exp_id}: PCAP does not match the manifest hash")
    out = REPO_ROOT / "dataset/processed" / exp_id
    if not (out / "flows_labelled.csv").exists():
        out.mkdir(parents=True, exist_ok=True)
        tools = REPO_ROOT / "feature-extractor/python"
        subprocess.run([sys.executable, tools / "flowmeter.py", pcap, out / "flows.csv"], check=True)
        subprocess.run([sys.executable, tools / "label_join.py", REPO_ROOT / "dataset/manifests" / f"{exp_id}.json"], check=True)
    want = m.get("labels", {}).get("labelled_sha256")
    if want and sha256(out / "flows_labelled.csv") != want:
        raise ValueError(f"{exp_id}: flows_labelled.csv does not reproduce the manifest hash")
    return m["capture"]["first_packet_ts"]


def verdicts(cfg, first_ts):
    res = REPO_ROOT / "experiments/results"
    out = {"test_captures_recorded_after_registration": min(first_ts.values()) > datetime.fromisoformat(REGISTERED).timestamp(),
           "registered": REGISTERED, "first_packet_ts": first_ts}
    for h, (task, bound) in BOUNDS.items():
        names = [f"h1a_{task}_s{s}/metrics.json" for s in cfg["seeds"]]
        recs = [json.loads((res / cfg["exp_id"] / n).read_text()) for n in names]
        v = [r["metrics"]["test"]["macro_f1_present"] for r in recs]
        pilot = [res / f"{cfg['exp_id']}-pilot" / n for n in names]
        out[h] = {**ms(v), "bound": bound, "verdict": verdict(v, lambda x: x >= bound), "at_ceiling": min(v) >= 0.999,
                  "best_epoch": [r["best_epoch"] for r in recs], "training_rule_failed": min(r["best_epoch"] for r in recs) <= 1,
                  # same train and val parts and seeds as the pilot, so the training history must be the same
                  "history_equals_pilot": [json.loads(p.read_text())["history"] == r["history"] if p.exists() else None for p, r in zip(pilot, recs)]}
    (res / cfg["exp_id"] / "verdicts.json").write_text(json.dumps(out, indent=1))
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--manifests", default=REPO_ROOT / "dataset/manifests")
    ap.add_argument("--exclude", nargs="*", default=[])
    ap.add_argument("--resolve-only", action="store_true")
    a = ap.parse_args()
    cfg = load_config(REPO_ROOT / CONFIG)
    path = REPO_ROOT / cfg["data"]["split"]
    split = json.loads(path.read_text())
    if any(map(D.is_placeholder, split["splits"]["test"]["exp_ids"])):
        split = resolve(split, a.manifests, a.exclude)
        path.write_bytes((json.dumps(split, indent=2) + "\n").encode())
    print("test captures:", *split["splits"]["test"]["exp_ids"], sep="\n  ")
    if a.resolve_only:
        return
    first_ts = {e: extract(e) for e in split["splits"]["test"]["exp_ids"]}
    data = None
    for _, name, c in m3.runs(cfg):
        if (REPO_ROOT / "experiments/results" / cfg["exp_id"] / name / "metrics.json").exists():
            print(name, "already scored, not repeated")
            continue
        data = data or m3.prepare(c)
        train.main(c, data, name)
    m3.summarise(cfg)
    print(json.dumps(verdicts(cfg, first_ts), indent=1))


if __name__ == "__main__":
    main()
