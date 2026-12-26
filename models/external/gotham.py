"""Gotham 2025 -> the 2 s units of our own pipeline (EXT-1, docs/external/plan.md). No model and no profile in this file.

python -m models.external.gotham build [REGEX]   captures under HOME/raw -> HOME/store/units/<capture>.csv.gz, one row per unit
python -m models.external.gotham labels          our labels against the authors' tables, for the devices whose table is on disk

The flow table and the features are flowmeter.py and timebins.py, unchanged. The truth is counted per packet, apart from the flows: the authors' address
rules (othmbela/gotham-network-packet-labeller, commit cad1575), first match wins, the traffic with the device's own servers first. Their last infection
rule matches any two 192.168 addresses; what only that rule matches is called "unclear" here.
"""
import csv
import gzip
import hashlib
import json
import os
import re
import sys
from array import array
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import pandas as pd

from models.common import data as D  # noqa: F401  puts feature-extractor/python on the path

import flowmeter  # noqa: E402
import label_join  # noqa: E402
import timebins  # noqa: E402

HOME = Path(os.environ.get("GOTHAM_HOME", Path.home() / "Programming/datasets/gotham-2025"))
UNIT_S = 2.0
FEATURES = timebins.FEATURES
RULE_FILE = {"benign": None, "merlin": "merlin", "mirai-dos": "mirai-dos", "mirai-infection": "mirai-infection", "network-scanning": "masscan", "coap-amplificator": "coap-amplificator"}
RULE_SHA = {"benign": "3b960b5e", "coap-amplificator": "eda24c27", "masscan": "b9f99239", "merlin": "2afa6fb4", "mirai-dos": "fee6cbd1", "mirai-infection": "dc252412"}
CLASS = {"Benign": "benign", "Unknown": "unknown", "unclear TCP Scan": "unclear", "TCP Scan": "scan", "UDP Scan": "scan_udp", "Telnet Brute Force": "login", "CoAP Amplification": "amplification",
         "Merlin ICMP Flooding": "flood_icmp", "Merlin UDP Flooding": "flood_udp", "Merlin TCP Flooding": "flood_tcp", "Mirai UDP Flooding": "flood_udp", "Mirai TCP Flooding": "flood_tcp",
         "Mirai GRE Flooding": "flood_gre", "Merlin C&C Communication": "control", "Mirai C&C Communication": "control", "Reporting": "control", "Ingress Tool Transfer": "control", "File Download": "control"}
COLUMNS = [f"{way} {k}" for way in ("sent", "received") for k in sorted(set(CLASS.values()))]  # packets per unit


def device(name):
    kind, n = re.match(r"iotsim-([a-z\-]+)-(\d+)[_.]", name).groups()
    return kind, int(n)


def load_rules(scenario):
    def read(name):
        text = (HOME / "rules" / f"metadata-{name}.json").read_bytes()
        if not hashlib.sha256(text).hexdigest().startswith(RULE_SHA[name]):
            raise ValueError(f"metadata-{name}.json is not the pinned file")
        return json.loads(text)
    return read("benign"), read(RULE_FILE[scenario]) if RULE_FILE[scenario] else []


class Rules:
    """(src, dst, proto, sport, dport) -> the authors' label."""

    def __init__(self, info, ip, rules):
        self.ip, self.servers, self.seen = ip, set(info["server_ip"]), {}
        self.rules = [(re.compile(r["source_ip"].replace("x.x", ".*")), re.compile(r["destination_ip"].replace("x.x", ".*")), r.get("source_port"), r.get("destination_port"),
                       int(r["protocol"]) if "protocol" in r else None, ("unclear " if r["source_ip"] == r["destination_ip"] else "") + r["label"]) for r in rules]

    def __call__(self, src, dst, proto, sport, dport):
        if (src == self.ip and dst in self.servers) or (dst == self.ip and src in self.servers):
            return "Benign"
        if (src, dst) not in self.seen:
            self.seen[src, dst] = [r[2:] for r in self.rules if r[0].match(src) and r[1].match(dst)]
        for sp, dp, pr, label in self.seen[src, dst]:
            if (sp is None or (proto == 6 and (sp, dp) == (sport, dport))) and pr in (None, proto):
                return label
        return "Unknown"


def units(pcap, scenario, benign, rules, store):
    """One row per 2 s of the capture: the features of the captured device and, per class, the packets it sent and received."""
    pcap, store = Path(pcap), Path(store)
    kind, n = device(pcap.name)
    info, exp, dev = benign[f"iotsim-{kind}"], f"gotham_{scenario}_{kind}-{n}", f"{kind}-{n}"
    ip = info["device_ip"][n - 1]
    rule, when, what, first, last, other = Rules(info, ip, rules), array("d"), bytearray(), None, None, 0
    for ts, linktype, data, _ in flowmeter.read_pcap(pcap):
        p = flowmeter.parse_packet(linktype, data)
        if p is None:
            other += 1
            continue
        first, last = ts if first is None else min(first, ts), ts if last is None else max(last, ts)
        if p["proto"] != 2054 and ip in (p["src"], p["dst"]):
            when.append(ts)
            what.append(COLUMNS.index(("sent " if p["src"] == ip else "received ") + CLASS[rule(p["src"], p["dst"], p["proto"], p["sport"], p["dport"])]))
    folder = store / "dataset/processed" / exp
    folder.mkdir(parents=True, exist_ok=True)
    (store / "dataset/manifests").mkdir(parents=True, exist_ok=True)
    ext = flowmeter.extract(pcap, folder / "flows.csv")
    manifest = store / "dataset/manifests" / f"{exp}.json"
    manifest.write_text(json.dumps({"exp_id": exp, "scenario_id": scenario, "pcap": {"path": str(pcap.resolve())}, "processed": str((folder / "flows.csv").relative_to(store)), "extraction": ext,
                                    "capture": {"first_packet_ts": first, "last_packet_ts": last}, "devices": [{"device_id": dev, "ip": ip}], "label_windows": [], "frames_not_modelled": other}, indent=1))
    label_join.join(manifest, root=store)
    rows, _ = timebins.exp_bins(exp, UNIT_S, [dev], store)
    count = int((last - first) // UNIT_S) + 1
    t = pd.DataFrame(rows).set_index("bin_index") if rows else pd.DataFrame(index=pd.Index([], name="bin_index"), columns=[*FEATURES, "active"])
    t = t.reindex(range(count))[[*FEATURES, "active"]].astype(float).fillna(0.0)  # a device that starts no flow has silent units, not none
    per = Counter((int((ts - first) // UNIT_S), c) for ts, c in zip(when, what))
    for i, c in enumerate(COLUMNS):
        t[c] = [per[k, i] for k in range(count)]
    t.insert(0, "k", range(count))
    for name, value in (("ts", [first + k * UNIT_S for k in range(count)]), ("kind", kind), ("device_id", dev), ("scenario", scenario), ("exp_id", exp)):
        t.insert(0, name, value)
    return t.reset_index(drop=True)


def build_one(pcap):
    scenario = Path(pcap).parent.name
    out = HOME / "store/units" / f"gotham_{scenario}_{'-'.join(map(str, device(Path(pcap).name)))}.csv.gz"
    if not out.exists():
        out.parent.mkdir(parents=True, exist_ok=True)
        t = units(pcap, scenario, *load_rules(scenario), HOME / "store")
        t.to_csv(out.with_suffix(".part"), index=False, compression="gzip")
        out.with_suffix(".part").rename(out)
    return out.name


def build(pattern=""):
    files = [p for p in sorted((HOME / "raw").rglob("*.pcap"), key=lambda p: -p.stat().st_size) if re.search(pattern, p.as_posix())]
    with ProcessPoolExecutor(3) as ex:
        for n, name in enumerate(ex.map(build_one, files), 1):
            print(n, name, flush=True)


def load():
    return {p.name[:-7]: pd.read_csv(p) for p in sorted((HOME / "store/units").glob("*.csv.gz"))}


def labels():
    """Per capture folder our label counts, and the counts in the authors' table of the same device."""
    for table in sorted((HOME / "processed").glob("*.csv.gz")):
        kind, n = device(table.name)
        with gzip.open(table, "rt", newline="", encoding="utf-8") as f:
            r = csv.DictReader(f)
            theirs = Counter(row["label"] for row in r)
        print(f"{kind}-{n}", "authors:", dict(theirs.most_common()))


if __name__ == "__main__":
    {"build": build, "labels": labels}[sys.argv[1]](*sys.argv[2:])
