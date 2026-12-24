"""Recorded captures -> MQTT protocol facts -> policy engine -> dry-run nftables text. No model, nothing is enforced.

Only captures that are already scored (check_allowed): exploratory, no real-time claim.

    python gateway/monitoring/replay_mqtt_facts.py E-MQTT-4 [--data-root DIR]      writes experiments/results/E-MQTT-4/summary.json

DIR: as for replay_captures.py. Results that exist are not overwritten.
"""
import argparse
import json
import sys
import tempfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "gateway"), str(ROOT / "feature-extractor/python")]
import mqttbins  # noqa: E402
from enforcement.nft_dryrun import apply  # noqa: E402
from monitoring.replay import replay  # noqa: E402
from monitoring.replay_captures import ENGINEERING, GATEWAY_UPSTREAM, load_rows, manifest_path  # noqa: E402
from policy.engine import PolicyEngine, __version__, inventory_from_manifest, protected_from_manifest  # noqa: E402

RESTRICT = ("rate_limit", "block_temp", "isolate_device")


def run(exp_id, data_root):
    _, attack = load_rows(exp_id, data_root)             # refuses unscored captures, checks the PCAP hash
    _, pcap, inventory = mqttbins.load(exp_id, ROOT)      # the manifest that was checked
    pcap = Path(data_root) / pcap.relative_to(ROOT)
    man, rules, started, by_device = manifest_path(exp_id), Counter(), [], {}
    with tempfile.TemporaryDirectory() as td:
        log = str(Path(td) / "decisions.jsonl")
        eng = PolicyEngine(protected_from_manifest(man) | {GATEWAY_UPSTREAM}, ENGINEERING, inventory=inventory_from_manifest(man), log_path=log)
        for rec in mqttbins.facts(mqttbins.events(pcap), inventory):
            d = eng.handle(rec)
            rules[d["rule"]] += 1
            if d["rule"].startswith("R-MQTT"):
                by_device.setdefault(d["rule"], Counter())[d["device_id"]] += 1
            r = apply(d, eng.allowlist)
            assert not r["error"] and not r["applied"], r
            if d["enforce"] and d["action"] in RESTRICT:
                inside = bool(attack) and d["device_id"] == attack["device"] and attack["start"] <= d["ts"] <= attack["end"]
                started.append({"device": d["device_id"], "rule": d["rule"], "action": d["action"], "duration_s": d["duration_s"], "in_attack": inside,
                                "s_after_attack_start": round(d["ts"] - attack["start"], 3) if attack else None})
        eng.close()
        assert replay(log)["mismatches"] == 0
    return {"family": attack and attack["family"], "attack_s": attack and round(attack["end"] - attack["start"], 1), "rules": dict(rules), "mqtt_rules_by_device": by_device, "restrictions": started}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("exp_id")
    ap.add_argument("--data-root", type=Path, default=ROOT)
    a = ap.parse_args()
    dst = ROOT / "experiments/results" / a.exp_id
    if dst.exists():
        ap.error(f"{dst} exists")
    split = json.loads((ROOT / "experiments/splits/identity_phase3b_h1a.json").read_text())["splits"]
    parts = {n: split[n]["exp_ids"] for n in ("train", "val", "test")}
    out = {}
    for n, exps in parts.items():
        out[n] = {}
        for e in exps:
            out[n][e] = r = run(e, a.data_root)
            print(n, e, r["family"], r["rules"], r["restrictions"], flush=True)
    dst.mkdir(parents=True)
    (dst / "summary.json").write_text(json.dumps({"exp_id": a.exp_id, "engine_version": __version__, "mqttbins_version": mqttbins.__version__,
        "note": "dry run on captures already scored; exploratory; packet time as clock; no real-time claim", "captures": out}, indent=1) + "\n", newline="\n")


if __name__ == "__main__":
    main()
