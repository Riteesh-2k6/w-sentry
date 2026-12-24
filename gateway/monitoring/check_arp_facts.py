"""Does ordinary ARP traffic trigger R-ARP-SPOOF? On captures already scored; exploratory, nothing is enforced.

    python gateway/monitoring/check_arp_facts.py E-ARP-1 [--data-root DIR]      writes experiments/results/E-ARP-1/summary.json

These captures were recorded without a list of MAC addresses, so it is taken from their IP packets (one MAC per address, or
the capture fails the check). That is no way to do it live. As a positive control one forged message, made up here and never
sent, is judged per capture: the smart plug claims the gateway. It shows that the path works, not how well attacks are found.
"""
import argparse
import json
import sys
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from functools import partial
from ipaddress import IPv4Address
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "gateway"), str(ROOT / "feature-extractor/python")]
import arpfacts  # noqa: E402
import flowmeter  # noqa: E402
import mqttbins  # noqa: E402
from monitoring.replay_captures import GATEWAY_UPSTREAM, load_rows, manifest_path  # noqa: E402
from policy.engine import PolicyEngine, __version__, inventory_from_manifest, protected_from_manifest  # noqa: E402

GATEWAY, PLUG = "10.10.1.254", "10.10.1.12"


def run(exp_id, data_root):
    load_rows(exp_id, data_root)                         # refuses unscored captures, checks the PCAP hash
    _, pcap, inventory = mqttbins.load(exp_id, ROOT)
    packets, seen = list(flowmeter.read_pcap(Path(data_root) / pcap.relative_to(ROOT))), defaultdict(set)
    for _, _, d, _ in packets:
        if d[12:14] == b"\x08\x00":
            seen[str(IPv4Address(d[26:30]))].add(d[6:12].hex(":"))
    gw = {p[2][:6].hex(":") for p in packets if p[2][12:14] == b"\x08\x00" and str(IPv4Address(p[2][30:34])).startswith("10.10.2.")}
    macs = {ip: m for ip, m in seen.items() if ip in inventory and ip.startswith("10.10.1.")} | {GATEWAY: gw}
    assert all(len(m) == 1 for m in macs.values()), macs
    macs = {ip: next(iter(m)) for ip, m in macs.items()}
    unlisted = {ip for _, ip, _, _ in arpfacts.claims(packets) if ip in inventory and ip not in macs}
    assert not unlisted, unlisted                        # else silence would prove nothing
    raw = lambda ip: bytes.fromhex(macs[ip].replace(":", ""))
    forged = b"\xff" * 6 + raw(PLUG) + b"\x08\x06" + arpfacts.ARP_IPV4 + b"\0\2" + raw(PLUG) + IPv4Address(GATEWAY).packed + b"\xff" * 6 + IPv4Address(GATEWAY).packed
    man, out = manifest_path(exp_id), {"arp_messages": sum(1 for _ in arpfacts.claims(packets)), "listed_addresses": len(macs)}
    for name, frames in (("recorded", packets), ("with_one_forged", packets + [(packets[-1][0], 1, forged, len(forged))])):
        eng = PolicyEngine(protected_from_manifest(man) | {GATEWAY_UPSTREAM}, inventory=inventory_from_manifest(man))
        out[name] = [[d["device_id"], d["rule"], d["action"]] for d in map(eng.handle, arpfacts.facts(frames, inventory, macs, GATEWAY))]
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("exp_id")
    ap.add_argument("--data-root", type=Path, default=ROOT)
    a = ap.parse_args()
    dst = ROOT / "experiments/results" / a.exp_id
    if dst.exists():
        ap.error(f"{dst} exists")
    split = json.loads((ROOT / "experiments/splits/identity_phase3b_h1a.json").read_text())["splits"]
    exps = [e for n in ("train", "val", "test") for e in split[n]["exp_ids"]]
    with ProcessPoolExecutor(4) as ex:
        out = dict(zip(exps, ex.map(partial(run, data_root=a.data_root), exps)))
    dst.mkdir(parents=True)
    (dst / "summary.json").write_text(json.dumps({"exp_id": a.exp_id, "engine_version": __version__, "arpfacts_version": arpfacts.__version__,
        "note": "captures already scored; exploratory; MAC list taken from IP packets; the forged message is synthetic", "captures": out}, indent=1) + "\n", newline="\n")
    print(len(out), "captures,", sum(r["arp_messages"] for r in out.values()), "ARP messages; recorded:", Counter(map(str, (r["recorded"] for r in out.values()))),
          "with one forged:", Counter(map(str, (r["with_one_forged"] for r in out.values()))), "addresses:", Counter(r["listed_addresses"] for r in out.values()))


if __name__ == "__main__":
    main()
