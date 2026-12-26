"""E-EXT-1, E-EXT-2 and E-EXT-3: the frozen detectors on Gotham 2025. Protocol: experiments/configs/ext_protocol.md.

python -m models.external.score gate     counts and labels only: is there enough data? No model, no profile
python -m models.external.score score    once -> experiments/results/E-EXT-1/

Nothing is trained or tuned. Profile settings: p4_frozen.json. Network and forest: m3_frozen_models.json, binary, seeds 0, 1, 2.
"""
import argparse
import json

import numpy as np
import pandas as pd
import torch

from models.common import data as D
from models.common.config import REPO_ROOT
from models.compare import heldout as H
from models.compare import m3
from models.external import gotham as G
from models.novelty import p4, p6
from models.novelty import profile as P

OUT = m3.RESULTS / "E-EXT-1"
REGISTERED = "2026-12-26T15:41:10+00:00"  # the commit that adds this line registers the protocol
FLOODERS = ("combined-cycle-1", "building-monitor-1")
FLOODS = ("flood_icmp", "flood_udp", "flood_tcp")
MAX_FPR, MIN_RECALL, MARGIN, MIN_UNITS, MIN_KINDS, MIN_ATTACK_UNITS = 0.02, 0.80, 0.10, 200, 5, 3
WAIT = 8  # units, 16 s: the classifiers' window
METHODS = ("profile", "network", "forest", "one_feature", "own_profile")


# ---- decisions

def rows_of(t):
    return [{**r, "bin_index": r["k"], "label": 0, "attack_family": "none"} for r in t.to_dict("records")]


def profiles(t):
    """Profile of the first 300 s -> (all features, packets sent only), or None if the device never starts a flow."""
    X = P.matrix(rows_of(t))
    watch, judged = p4.observed(rows_of(t))
    if not watch.any():
        return None, None, judged
    one = [P.FEATURES.index("fwd_pkts")]
    return P.fit(X[watch]), P.fit(X[watch][:, one]), judged


def classifiers():
    spec = H.all_models()["models"]
    return {n: [(m3.Frozen(p, "binary"), spec[p6.MODELS[n]]) for p in paths] for n, paths in p6.model_paths().items()}


def flags(t, benign_profile, one_profile, nets, threshold):
    """{method: [flags per training seed]} for every unit of one capture."""
    rows = rows_of(t)
    X, none = P.matrix(rows), np.zeros(len(t), bool)
    own, _, later = profiles(t)
    out = {"profile": [none if benign_profile is None else P.score(benign_profile, X) > threshold],
           "one_feature": [none if one_profile is None else P.score(one_profile, X[:, [P.FEATURES.index("fwd_pkts")]]) > threshold],
           "own_profile": [none if own is None else later & (P.score(own, X) > threshold)]}
    for name, models in nets.items():
        out[name] = []
        for z, d in models:
            x = D.bin_windows(rows, G.FEATURES, z.scaler, d["data"]["window_n"], 1)[0]
            p = z.predict(x if d["model"]["family"] == "tcn" else x.reshape(len(x), -1))
            out[name].append(p[:, 1] >= 0.5)
    return out


def table(captures, nets, threshold):
    """All units of all captures with truth, masks and flags. captures: {name: units of gotham.py}."""
    prof = {t.device_id[0]: profiles(t) for t in captures.values() if t.scenario[0] == "benign"}
    parts = []
    for t in captures.values():
        full, one, judged = prof[t.device_id[0]]
        f = flags(t, full, one, nets, threshold)
        sent = t[[c for c in t if c.startswith("sent ") and c != "sent benign"]].sum(axis=1)
        got = t[[c for c in t if c.startswith("received ") and c != "received benign"]].sum(axis=1)
        parts.append(t.assign(judged=judged if t.scenario[0] == "benign" else full is not None, has_profile=full is not None, clean=(sent + got) == 0,
                              **{f"{m}_s{i}": x for m, v in f.items() for i, x in enumerate(v)}))
    return pd.concat(parts, ignore_index=True)


# ---- rates

def rate(t, method, mask):
    cols = [c for c in t if c.startswith(f"{method}_s") and c[len(method) + 2:].isdigit()]
    return float(np.mean([t[c][mask].mean() for c in cols])) if mask.any() else None


def counted(t):
    """The benign units that count for a false alarm rate."""
    return (t.scenario == "benign") & t.judged & (t.active > 0)


def bursts(k):
    """Runs of units with flood packets; a gap of more than the classifiers' window starts a new attack."""
    k = np.sort(np.asarray(k))
    return np.split(k, np.where(np.diff(k) > WAIT)[0] + 1) if len(k) else []


def rates(t, scenarios):
    good = counted(t)
    units = {k: int((good & (t.kind == k)).sum()) for k in sorted(set(t.kind))}
    pairs = {(v, s, f): (t.device_id == v) & (t.scenario == s) & (t[f"sent {f}"] > 0) for v in FLOODERS for s in scenarios for f in FLOODS if f != "flood_icmp" or s == "merlin"}
    out = {"counted_benign_units": units, "attack_units": {"/".join(p): int(m.sum()) for p, m in pairs.items()}, "methods": {}}
    any_flood = pd.concat(list(pairs.values()), axis=1).any(axis=1)
    for m in METHODS:
        fpr = {k: rate(t, m, good & (t.kind == k)) for k in units}
        rec = {p: rate(t, m, mask) for p, mask in pairs.items()}
        kind = {v: t.kind[t.device_id == v].iloc[0] for v in FLOODERS}
        ba = [None if fpr[kind[v]] is None or None in (r := [x for p, x in rec.items() if p[0] == v]) else (np.mean(r) + 1 - fpr[kind[v]]) / 2 for v in FLOODERS]
        out["methods"][m] = {"fpr": fpr, "fpr_by_copy": {v: rate(t, m, good & (t.device_id == v)) for v in sorted(set(t.device_id))},
                             "alarms_per_hour": {k: None if fpr[k] is None else fpr[k] * units[k] / (((t.scenario == "benign") & t.judged & (t.kind == k)).sum() * G.UNIT_S / 3600) for k in units},
                             "recall_by_pair": {"/".join(p): x for p, x in rec.items()}, "recall": p6.mean(list(rec.values())), "balanced_accuracy": p6.mean(ba),
                             "macro_f1": macro_f1(t, m, good, any_flood), "floods": floods(t, m, pairs), "other_traffic": other(t, m), "telnet_scan_sent": scans(t, m)}
    return out


def macro_f1(t, m, good, attack):
    cols, y = [c for c in t if c.startswith(f"{m}_s") and c[len(m) + 2:].isdigit()], attack[good | attack].values
    f = []
    for c in cols:
        p = t[c][good | attack].values
        tp, fp, fn, tn = (p & y).sum(), (p & ~y).sum(), (~p & y).sum(), (~p & ~y).sum()
        f.append((2 * tp / max(2 * tp + fp + fn, 1) + 2 * tn / max(2 * tn + fp + fn, 1)) / 2)
    return float(np.mean(f))


def floods(t, m, pairs):
    """Single floods: flagged in a unit with flood packets, and flagged up to 16 s after the first one."""
    out = {}
    for p, mask in pairs.items():
        g = t[(t.device_id == p[0]) & (t.scenario == p[1])].set_index("k")
        cols, runs = [c for c in t if c.startswith(f"{m}_s") and c[len(m) + 2:].isdigit()], bursts(t.k[mask])
        out["/".join(p)] = {"floods": len(runs), "units_each": [len(r) for r in runs], "flagged": float(np.mean([sum(bool(g[c].loc[r].any()) for r in runs) for c in cols])) if runs else None,
                            "flagged_within_16s": float(np.mean([sum(bool(g[c].reindex(range(r[0], r[0] + WAIT + 1)).fillna(False).astype(bool).any()) for r in runs) for c in cols])) if runs else None}
    return out


def other(t, m):
    """Units and share flagged per attack capture, no limit: attack captures without any attack packet, control traffic sent, and everything the other classes hold."""
    act, out = t.active > 0, {}
    for s, v in sorted(set(zip(t.scenario, t.device_id))):
        if s == "benign":
            continue
        here = (t.scenario == s) & (t.device_id == v) & t.has_profile
        out[f"{s}/{v}/clean active"] = [int((here & act & t.clean).sum()), rate(t, m, here & act & t.clean)]
        flood = t[[f"sent {f}" for f in (*FLOODS, "flood_gre")]].sum(axis=1) > 0
        for c in [c for c in t if c.startswith(("sent ", "received ")) and not c.endswith(" benign")]:
            mask = here & (t[c] > 0) & (~flood if c == "sent control" else True)
            if mask.any():
                out[f"{s}/{v}/{c}"] = [int(mask.sum()), rate(t, m, mask)]
    return out


def scans(t, m):
    """Per infected device: units in which it sent telnet connection attempts, share flagged."""
    hit = (t["sent scan_telnet"] > 0) & t.has_profile
    return {v: [int((hit & (t.device_id == v)).sum()), rate(t, m, hit & (t.device_id == v))] for v in sorted(set(t.device_id[hit]))}


def verdict(r):
    """The three rows of the protocol, each judged alone."""
    m, enough = r["methods"], [k for k, n in r["counted_benign_units"].items() if n >= MIN_UNITS]
    fpr = {k: m["profile"]["fpr"][k] for k in enough}
    gain = {n: None if None in ((a := m["profile"]["balanced_accuracy"]), (b := m[n]["balanced_accuracy"])) else a - b for n in ("network", "forest")}
    ok = lambda x, bound, sign: x is not None and bool(m3.meets(x, bound, sign))  # noqa: E731
    word = lambda x: "supported" if x else "not supported"  # noqa: E731
    return {"E-EXT-1": {"limit": MAX_FPR, "values": fpr, "not_judged": sorted(set(r["counted_benign_units"]) - set(enough)), "verdict": word(len(fpr) >= MIN_KINDS and all(ok(x, MAX_FPR, -1) for x in fpr.values()))},
            "E-EXT-2": {"limit": MIN_RECALL, "value": m["profile"]["recall"], "verdict": word(ok(m["profile"]["recall"], MIN_RECALL, 1))},
            "E-EXT-3": {"limit": MARGIN, "values": gain, "verdict": word(all(ok(x, MARGIN, 1) for x in gain.values()))}}


# ---- steps

def gate():
    rows, c = [], G.load()
    for t in c.values():
        if t.scenario[0] == "benign":
            _, judged = p4.observed(rows_of(t))
            rows.append((t.kind[0], int((judged & (t.active > 0)).sum())))
    kinds = pd.DataFrame(rows, columns=["kind", "counted"]).groupby("kind").counted.agg(["count", "sum"])
    print(kinds.to_string())
    att = {f"{t.scenario[0]}/{t.device_id[0]}": {k: int((t[k] > 0).sum()) for k in t if k.startswith(("sent ", "received ")) and (t[k] > 0).any()} for t in c.values() if t.scenario[0] != "benign"}
    for k, v in att.items():
        print(k, v)
    enough = {v: {f: att.get(f"merlin/{v}", {}).get(f"sent {f}", 0) for f in FLOODS} for v in FLOODERS}
    print(enough)
    print("go" if (kinds["sum"] >= MIN_UNITS).sum() >= MIN_KINDS and all(n >= MIN_ATTACK_UNITS for v in enough.values() for n in v.values()) else "stop")


def score():
    if REGISTERED is None:
        raise SystemExit("the protocol is not registered")
    m3.refuse_second_scoring(OUT)
    torch.set_num_threads(1)
    fz = json.loads(p4.FROZEN.read_text())
    if (fz["features"], fz["observe_bins"], fz["min_spread"], fz["unseen_threshold"]) != (P.FEATURES, p4.OBSERVE, P.MIN_SPREAD, 0.5):
        raise ValueError("the code and p4_frozen.json disagree")
    about = p4.committed(["models/external", "models/tcn", "models/baselines"])
    listed = json.loads((REPO_ROOT / "experiments/configs/ext_units.json").read_text())
    if {p.name: m3.sha256(p) for p in sorted((G.HOME / "store" / G.UNITS).glob("*.csv.gz"))} != listed:
        raise ValueError("the unit files are not the registered ones")
    t = table(G.load(), classifiers(), fz["unseen_threshold"])
    r = rates(t, ("merlin",))
    v = verdict(r)

    def write(folder):
        m3.write_json(folder / "summary.json", {"commit": about["commit"], "registered": REGISTERED, "hypotheses": v})
        m3.write_json(folder / "rates.json", r)
        t.to_csv(folder / "units.csv.gz", index=False)
    m3.publish(OUT, write)
    print(json.dumps(v, indent=1))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("step", choices=["gate", "score"])
    {"gate": gate, "score": score}[ap.parse_args().step]()
