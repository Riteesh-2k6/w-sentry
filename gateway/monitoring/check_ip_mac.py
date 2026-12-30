"""Do R-IP-MAC and R-ARP-SPOOF stay silent in recordings without ARP spoofing? Exploratory, on used recordings; nothing is enforced.

    python gateway/monitoring/check_ip_mac.py E-ARP-2 --data-root DIR      writes experiments/results/E-ARP-2/summary.json

Uses the recordings listed in CAPTURES: those with a MAC list taken from Docker that were already scored or are smoke runs.
Counts what was judged as well, because silence about nothing would prove nothing.
"""
import argparse
import hashlib
import json
import sys
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from functools import partial
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "gateway"), str(ROOT / "feature-extractor/python")]
import arpfacts  # noqa: E402
import flowmeter  # noqa: E402
from policy.engine import PolicyEngine, __version__, inventory_from_manifest, protected_from_manifest  # noqa: E402

CAPTURES = ("*_smoke_p6_*", "*_p6_s43_*", "*_p6_s47_*", "exp_20261226T05*_attack_login_bruteforce*", "exp_20261226T06*_attack_login_bruteforce*",
            "exp_20261226T113143Z_attack_arp_spoof", "exp_20261226T113533Z_attack_arp_spoof_victim")


def run(path, data_root):
    m = json.loads(path.read_text(encoding="utf-8"))
    pcap = Path(data_root) / m["pcap"]["path"]
    if hashlib.sha256(pcap.read_bytes()).hexdigest() != m["pcap"]["sha256"]:
        raise ValueError(f"{pcap}: not the recorded file")
    ips = {d["ip"]: d["device_id"] for d in m["devices"]}
    gw = next(d["ip"] for d in m["devices"] if d["role"] == "gateway")
    macs = {ip: m["macs"][ip] for ip in ips}
    packets = list(flowmeter.read_pcap(pcap))
    judged = Counter(ips.get(".".join(map(str, d[26:30]))) for _, _, d, _ in packets if d[12:14] == b"\x08\x00" and d[6:12].hex(":") != macs[gw])
    others = judged.pop(None, 0)
    eng = PolicyEngine(protected_from_manifest(path), inventory=inventory_from_manifest(path), gateway_ip=gw)
    seen = Counter()
    for r in sorted([*arpfacts.facts(packets, ips, macs, gw), *arpfacts.ip_facts(packets, ips, macs, gw)], key=lambda r: r["ts"]):
        (kind, v), d = next(iter(r["protocol"].items())), eng.handle(r)
        seen[f"{kind} of {v['claimed_ip']}: {d['device_id']}, {d['rule']}, {d['action']}"] += 1
    return {"arp_messages": sum(1 for _ in arpfacts.claims(packets)), "ip_packets_judged": dict(sorted(judged.items())), "ip_packets_unlisted_address": others,
            "reports": dict(sorted(seen.items()))}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("exp_id")
    ap.add_argument("--data-root", type=Path, default=ROOT)
    a = ap.parse_args()
    dst = ROOT / "experiments/results" / a.exp_id
    if dst.exists():
        ap.error(f"{dst} exists")
    paths = sorted({p for c in CAPTURES for p in (ROOT / "dataset/manifests").glob(c + ".json")})
    with ProcessPoolExecutor(4) as ex:
        out = dict(zip([p.stem for p in paths], ex.map(partial(run, data_root=a.data_root), paths)))
    dst.mkdir(parents=True)
    (dst / "summary.json").write_text(json.dumps({"exp_id": a.exp_id, "engine_version": __version__, "arpfacts_version": arpfacts.__version__,
        "note": "used recordings; exploratory; MAC list from Docker", "captures": out}, indent=1) + "\n", newline="\n")
    quiet = {k: v for k, v in out.items() if "arp_spoof" not in k}
    print(len(quiet), "recordings without spoofing:", sum(v["arp_messages"] for v in quiet.values()), "ARP messages,",
          sum(sum(v["ip_packets_judged"].values()) for v in quiet.values()), "IP packets judged,", sum(map(len, (v["reports"] for v in quiet.values()))), "reports")
    for k, v in out.items():
        if v["reports"] or v["ip_packets_unlisted_address"]:
            print(k, v["reports"], "unlisted", v["ip_packets_unlisted_address"])


if __name__ == "__main__":
    main()
