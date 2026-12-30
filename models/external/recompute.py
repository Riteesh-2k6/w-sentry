"""Recomputes every value with a limit of E-EXT-1 to -3 from the unit files and the stored flags of network and forest, without the scorer's code.

python -m models.external.recompute
"""
import csv
import gzip
import json
import math
from collections import defaultdict
from pathlib import Path

from models.external.gotham import HOME, UNITS

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "experiments/results/E-EXT-1"
DEVICES, TYPES = ("combined-cycle-1", "building-monitor-1"), ("icmp", "udp", "tcp")


def read(path):
    with gzip.open(path, "rt", newline="") as f:
        return list(csv.DictReader(f))


def log(row, features):
    return [math.log(1 + float(row[f])) for f in features]


def learn(rows, features):
    """First unit with a packet in a flow of the device, and the 149 after it: maximum and spread per feature."""
    start = next((i for i, r in enumerate(rows) if float(r["fwd_pkts"]) or float(r["bwd_pkts"])), None)
    if start is None:
        return None, None
    seen = [log(r, features) for r in rows[start:start + 150]]
    out = []
    for column in zip(*seen):
        mean = math.fsum(column) / len(column)
        out.append((max(column), max(math.sqrt(math.fsum((x - mean) ** 2 for x in column) / len(column)), 0.3)))
    return out, start + 151


def alarm(profile, row, features):
    return any((x - top) / spread > 0.5 for x, (top, spread) in zip(log(row, features), profile))


def main(units=None, stored=None):
    features = json.loads((ROOT / "experiments/configs/p4_frozen.json").read_text())["features"]
    captures = units or {p.name[:-7]: read(p) for p in sorted((HOME / "store" / UNITS).glob("*.csv.gz"))}
    stored = stored or {(r["exp_id"], r["k"]): r for r in read(OUT / "units.csv.gz")}
    vote = lambda name, r: sum(stored[r["exp_id"], r["k"]][f"{name}_s{s}"] == "True" for s in range(3)) / 3  # noqa: E731
    known, false = {}, {n: defaultdict(list) for n in ("profile", "network", "forest")}
    for rows in captures.values():
        if rows[0]["scenario"] != "benign":
            continue
        known[rows[0]["device_id"]], begin = learn(rows, features)
        for r in rows[begin:] if begin is not None else []:
            if float(r["fwd_pkts"]) + float(r["bwd_pkts"]) > 0:
                false["profile"][r["kind"]].append(alarm(known[r["device_id"]], r, features))
                for n in ("network", "forest"):
                    false[n][r["kind"]].append(vote(n, r))
    fpr = {n: {k: math.fsum(v) / len(v) for k, v in x.items()} for n, x in false.items()}
    recall = {n: {} for n in fpr}
    for d in DEVICES:
        rows = next(x for x in captures.values() if x[0]["scenario"] == "merlin" and x[0]["device_id"] == d)
        for f in TYPES:
            hit = [r for r in rows if int(r[f"sent flood_{f}"]) > 0]
            for n in recall:
                recall[n][d, f] = math.fsum(alarm(known[d], r, features) if n == "profile" else vote(n, r) for r in hit) / len(hit)
    ba = {n: sum((sum(recall[n][d, f] for f in TYPES) / 3 + 1 - fpr[n][d.rsplit("-", 1)[0]]) / 2 for d in DEVICES) / 2 for n in fpr}
    return {"E-EXT-1": {k: v for k, v in fpr["profile"].items() if len(false["profile"][k]) >= 200}, "E-EXT-2": sum(recall["profile"].values()) / 6,
            "E-EXT-3": {n: ba["profile"] - ba[n] for n in ("network", "forest")}}


if __name__ == "__main__":
    mine, theirs = main(), json.loads((OUT / "summary.json").read_text())["hypotheses"]
    pairs = [(mine["E-EXT-2"], theirs["E-EXT-2"]["value"])] + [(mine[h].get(k), v) for h in ("E-EXT-1", "E-EXT-3") for k, v in theirs[h]["values"].items()]
    assert set(mine["E-EXT-1"]) == set(theirs["E-EXT-1"]["values"])
    print(json.dumps(mine, indent=1))
    worst = max(abs(a - b) for a, b in pairs)
    print("largest difference:", worst, "over", len(pairs), "values")
    if worst > 1e-9:
        raise SystemExit("the recomputation DISAGREES with the scorer")
