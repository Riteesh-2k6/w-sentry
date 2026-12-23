"""E-P4-1 and E-P4-2. Protocol: experiments/configs/p4_protocol.md, method in p4_method_addendum.md.

python -m models.novelty.p4 dev          300 s profiles on the long development captures -> experiments/results/E-P4-DEV-2/summary.json
python -m models.novelty.p4 freeze       profiles, thresholds and checkpoint hashes, development captures only -> experiments/configs/p4_frozen.json
python -m models.novelty.p4 preflight    every check on the evaluation captures, no model and no profile
python -m models.novelty.p4 score        once, both sets -> experiments/results/E-P4-1/ and E-P4-2/

Known device: the frozen M3 classifier decides. Unseen device: silent for OBSERVE bins from its first packet, then only its own range profile decides.
Attack family left out: the classifier fitted without the family, or the profile fitted without it.
"""
import argparse
import json
from concurrent.futures import ProcessPoolExecutor

import numpy as np
import torch

from models.common import data as D
from models.common.config import REPO_ROOT, load_config
from models.compare import heldout as H
from models.compare import m3
from models.novelty import dev
from models.novelty import profile as P

SETS = REPO_ROOT / "experiments/configs/p4_sets.json"  # {"P4-29": [exp_ids], "P4-31": [exp_ids]}
FROZEN = REPO_ROOT / "experiments/configs/p4_frozen.json"
REGISTERED = "2026-12-23T04:17:18+00:00"  # commit 2f1baf7
UNSEEN = ("smart-plug-02", "camera-01", "thermostat-01")
SHAPE = {"known_attacker": 21, "same_device": 9, "benign": 1, "unseen_after": 3, "unseen_inside": 3}
OBSERVE = 150  # bins of 2 s
GRID = (0.0, 0.5, 1.0, 2.0)
DEV_FPR = 0.01  # a fifth of the registered 5 %: other devices may be less regular than the ones developed on
MODEL = "tcn_2s"
SEEDS = (0, 1, 2)


# ---- decisions

def observed(rows, n=OBSERVE):
    """Rows of one device in one capture, in time order -> (observation bins, judged bins) as masks. Bins before the first packet belong to neither."""
    active = np.array([float(r["fwd_pkts"]) + float(r["bwd_pkts"]) > 0 for r in rows])
    first = int(active.argmax()) if active.any() else len(rows)
    i = np.arange(len(rows))
    return (i >= first) & (i < first + n), i >= first + n


def judge_unseen(X, watch, judged):
    """Score per bin against the profile of the device's own observation time; nan where nothing is judged."""
    s = np.full(len(X), np.nan)
    if watch.any():
        s[judged] = P.score(P.fit(X[watch]), X[judged])
    return s


def rate(flags, mask):
    return float(np.mean(flags[mask])) if mask.any() else None


# ---- development

def dev_captures():
    out = sorted(p.stem for p in (REPO_ROOT / "dataset/manifests").glob("exp_*_p4dev_*.json"))
    for e in out:
        if str(D.load_manifest(e).get("capture_set")) not in {f"P4DEV{s}" for s in dev.SEEDS_ALLOWED}:
            raise ValueError(f"{e} is not a development capture")
    if len(out) != 12:
        raise ValueError(f"need the 12 development captures, found {len(out)}")
    return out


def dev_one(e):
    """Every device of the capture treated as unseen."""
    u, X, _ = dev.table([e])
    rows, out = m3.bins(e, m3.UNIT_S)[0], []
    for v in sorted(set(u.device_id)):
        ix = np.where(u.device_id == v)[0]
        watch, judged = observed([rows[i] for i in ix])
        s, attack = judge_unseen(X[ix], watch, judged), (u.family.values[ix] != D.BENIGN)
        out.append({"exp_id": e, "device_id": v, "judged_benign": int((judged & ~attack).sum()), "attack_units": int((judged & attack).sum()),
                    "fpr": {str(t): rate(s > t, judged & ~attack) for t in GRID}, "recall": {str(t): rate(s > t, judged & attack) for t in GRID}})
    return out


def dev_run():
    with ProcessPoolExecutor(3) as ex:
        rows = [r for x in ex.map(dev_one, dev_captures()) for r in x]

    def pooled(v, key, n, t):
        x = [(r[key][str(t)], r[n]) for r in rows if (v is None or r["device_id"] == v) and r[n]]
        return round(sum(a * b for a, b in x) / sum(b for _, b in x), 4) if x else None

    devices = sorted({r["device_id"] for r in rows})
    # attacker-01 alternates phases of different traffic by design and is no candidate for "a new benign device"; it is reported, not used
    worst = {t: max(pooled(v, "fpr", "judged_benign", t) or 0 for v in devices if v != "attacker-01") for t in GRID}
    chosen = next((t for t in GRID if worst[t] <= DEV_FPR), None)
    return {"status": "exploratory, development captures only", "observe_bins": OBSERVE, "rule": f"smallest threshold of {GRID} with a pooled FPR of at most {DEV_FPR} on every device but attacker-01",
            "chosen_threshold": chosen, "worst_fpr": {str(t): w for t, w in worst.items()},
            "fpr_by_device": {v: {str(t): pooled(v, "fpr", "judged_benign", t) for t in GRID} for v in devices},
            "recall": {str(t): pooled(None, "recall", "attack_units", t) for t in GRID},
            "recall_by_capture": {r["exp_id"]: {"device_id": r["device_id"], "attack_units": r["attack_units"], **r["recall"]} for r in rows if r["attack_units"]}, "rows": rows}


def freeze():
    """Everything the scoring uses, from development captures only."""
    b, ids = dev.captures()
    u, X, _ = dev.table(ids)
    cap_family = np.array([H.family(e) for e in u.exp_id])
    benign, train, val = (u.family == D.BENIGN).values, u.exp_id.isin(b["train"]).values, u.exp_id.isin(b["val"]).values
    out = {"observe_bins": OBSERVE, "features": P.FEATURES, "min_spread": P.MIN_SPREAD, "families": {}, "checkpoints": {}}
    out["unseen_threshold"] = json.loads((m3.RESULTS / "E-P4-DEV-2/summary.json").read_text())["chosen_threshold"]
    out["known_devices"] = sorted(set(u.device_id[benign & train]) - {"unknown"})
    for f in H.FAMILIES:
        fit, choose = benign & train & (cap_family != f), benign & val & (cap_family != f)
        prof = {v: [a.tolist() for a in P.fit(X[fit & (u.device_id == v).values])] for v in sorted(set(u.device_id[fit]))}
        s = dev.novelty(u, X, fit)
        out["families"][f] = {"profiles": prof, "threshold": P.threshold(np.nan_to_num(s[choose]), dev.BUDGET)}
    top, spread = P.fit(X[benign & train])
    out["global_profile"] = {"profile": [top.tolist(), spread.tolist()], "threshold": P.threshold(P.score((top, spread), X[benign & val]), DEV_FPR)}
    paths, data_cfg = model_paths(), load_config(m3.CONFIG)["models"][MODEL]["data"]
    vi = sorted(set(u.exp_id[benign & val]))
    vu = m3.units(vi)
    out["softmax_threshold"] = {str(s): P.threshold((1 - classifier(paths[f"m3/multiclass/s{s}"], "multiclass", vi, vu, data_cfg).max(1))[(vu.family == D.BENIGN).values], DEV_FPR) for s in SEEDS}
    for name, path in paths.items():
        out["checkpoints"][name] = m3.sha256(path)
    m3.write_json(FROZEN, out)
    print("frozen:", len(out["checkpoints"]), "checkpoints, unseen threshold", out["unseen_threshold"], {f: v["threshold"] for f, v in out["families"].items()})


def model_paths():
    base = load_config(m3.CONFIG)
    out = {f"m3/{t}/s{s}": m3.ckpt_path(base, MODEL, t, s) for t in ("binary", "multiclass") for s in SEEDS}
    for f in H.FAMILIES:
        c = H.split_cfg(H.all_models(), "family_" + f)
        out.update({f"{f}/{t}/s{s}": m3.ckpt_path(c, MODEL, t, s) for t in ("binary", "multiclass") for s in SEEDS})
    return out


# ---- evaluation

def sets():
    s = json.loads(SETS.read_text())
    if set(s) != {"P4-29", "P4-31"}:
        raise ValueError(f"need both sets, got {sorted(s)}")
    m3.no_repeats(e for v in s.values() for e in v)
    for name, ids in s.items():
        ms = [D.load_manifest(e) for e in ids]
        got = {r: sum(m.get("p4_row") == r for m in ms) for r in SHAPE}
        if got != SHAPE or len(ids) != sum(SHAPE.values()):
            raise ValueError(f"{name}: {got}, the protocol says {SHAPE}")
        fams = [m["attack_family"] for m in ms if m["p4_row"] == "known_attacker"]
        if any(fams.count(f) != 3 for f in H.FAMILIES):
            raise ValueError(f"{name}: need three captures per family")
        for m in ms:
            if m.get("capture_set") != name or m.get("smoke") or m["exp_id"] in m3.rejected_captures():
                raise ValueError(f"{m['exp_id']} does not belong in {name}")
            here = {d["device_id"] for d in m["devices"]}
            if (m["p4_row"] in ("benign", "unseen_after", "unseen_inside")) != bool(here & set(UNSEEN)):
                raise ValueError(f"{m['exp_id']}: wrong devices for {m['p4_row']}")
    return s


def check_one(e):
    cfg = load_config(m3.CONFIG)
    return e, m3.check_capture({**cfg, "models": {MODEL: cfg["models"][MODEL]}}, e, REGISTERED)


def preflight():
    ids = [e for v in sets().values() for e in v]
    with ProcessPoolExecutor(3) as ex:
        out = dict(ex.map(check_one, ids))
    print(len(out), "captures passed the preflight")
    return out


def classifier(path, task, ids, u, data_cfg):
    z = m3.Frozen(path, task)
    x, unit, order = m3.inputs(data_cfg, "tcn", z.scaler, ids, u)
    p = m3.decide(len(u), unit, order, z.predict(x))
    return p[:, 1] if task == "binary" else p


def verdict(values, limit, sign):
    ok = [v is not None and sign * (v - limit) >= -1e-9 for v in values]
    return "met" if all(ok) else "mixed" if any(ok) else "not met"


def score_devices(ids, fz):
    """E-P4-1 on one set."""
    torch.set_num_threads(1)
    paths, data_cfg = model_paths(), load_config(m3.CONFIG)["models"][MODEL]["data"]
    u, X, _ = dev.table(ids)
    rows = [r for e in ids for r in m3.bins(e, m3.UNIT_S)[0]]
    kind = u.exp_id.map({e: D.load_manifest(e)["p4_row"] for e in ids}).values
    dv, attack = u.device_id.values, (u.family != D.BENIGN).values
    base = np.array([classifier(paths[f"m3/binary/s{s}"], "binary", ids, u, data_cfg) >= 0.5 for s in SEEDS])
    s, watch, judged = np.full(len(u), np.nan), np.zeros(len(u), bool), np.zeros(len(u), bool)
    for e in ids:
        for v in UNSEEN:
            ix = np.where((u.exp_id == e).values & (dv == v))[0]
            if len(ix):
                w, j = observed([rows[i] for i in ix])
                watch[ix], judged[ix], s[ix] = w, j, judge_unseen(X[ix], w, j)
    new, flagged = np.isin(dv, UNSEEN), np.nan_to_num(s, nan=-1) > fz["unseen_threshold"]
    hosts = {(e, d) for e, d in zip(u.exp_id[attack], dv[attack])}
    hosting = np.array([(e, d) in hosts for e, d in zip(u.exp_id, dv)])

    known = sorted(set(fz["known_devices"]) & set(dv))
    other = sorted(set(dv) - set(known) - set(UNSEEN))  # the camera's sink: neither known nor registered as unseen; reported
    clean = ~((kind == "unseen_inside") & hosting)  # a device attacked from inside its own observation time: its rates are reported apart
    soft = np.array([1 - classifier(paths[f"m3/multiclass/s{s}"], "multiclass", ids, u, data_cfg).max(1) > fz["softmax_threshold"][str(s)] for s in SEEDS])
    one = P.score([np.array(a) for a in fz["global_profile"]["profile"]], X) > fz["global_profile"]["threshold"]

    def mean(mask, flags=base):
        return float(np.mean([b[mask].mean() for b in flags])) if mask.any() else None

    def baseline(flags):
        return {"unseen_fpr": {v: mean(clean & (dv == v) & judged & ~attack, flags) for v in UNSEEN}, "unseen_recall": mean((kind == "unseen_after") & attack, flags),
                "known_idle_fpr": {v: mean((dv == v) & ~hosting, flags) for v in known if ((dv == v) & ~hosting).any()},
                "recall_condition_a": mean((kind == "known_attacker") & attack, flags), "recall_condition_d": mean((kind == "same_device") & attack, flags)}

    r = {"unseen_fpr": {v: rate(flagged, clean & (dv == v) & judged & ~attack) for v in UNSEEN},
         "known_idle_fpr": {v: mean((dv == v) & ~hosting) for v in known if ((dv == v) & ~hosting).any()},
         "attacking_device_fpr": mean(np.isin(dv, known) & hosting & ~attack),
         "recall_condition_a": mean((kind == "known_attacker") & attack), "recall_condition_d": mean((kind == "same_device") & attack),
         "recall_condition_a_by_seed": [float(b[(kind == "known_attacker") & attack].mean()) for b in base],
         "unseen_recall": rate(flagged, (kind == "unseen_after") & attack),
         "unseen_recall_by_device": {v: rate(flagged, (kind == "unseen_after") & attack & (dv == v)) for v in UNSEEN},
         "units": {"unseen_attack": int(((kind == "unseen_after") & attack).sum()), "unseen_attack_not_judged": int(((kind == "unseen_after") & attack & ~judged).sum()),
                   "unseen_benign": {v: int((clean & (dv == v) & judged & ~attack).sum()) for v in UNSEEN}}}
    inside = kind == "unseen_inside"
    r["reported"] = {"attack_inside_observation": {v: {"classifier_recall": mean(inside & attack & (dv == v)), "profile_recall": 0.0, "fpr_afterwards": rate(flagged, inside & (dv == v) & judged & ~attack)}
                                                  for v in UNSEEN if (inside & attack & (dv == v)).any()},
                     "other_devices_fpr": {v: mean((dv == v) & ~attack) for v in other},
                     "benign_share_inside_observation": {v: rate(watch, clean & (dv == v) & ~attack) for v in UNSEEN},
                     "observation_time_fpr_of_the_classifier": {v: mean(clean & (dv == v) & watch & ~attack) for v in UNSEEN},
                     "baselines": {"classifier": baseline(base), "max_softmax": baseline(soft), "global_profile": baseline(one[None]), "policy_rule_no_evidence_for_unknown_devices": baseline(base & ~new)},
                     "unseen_recall_at_fpr_1": None}
    pool = clean & new & judged & ~attack
    if pool.any():
        t = P.threshold(s[pool], 0.01)
        r["reported"]["unseen_recall_at_fpr_1"] = {"threshold": t, "recall": rate(np.nan_to_num(s, nan=-1) > t, (kind == "unseen_after") & attack)}
    return r


def score_family(job):
    """E-P4-2, one held-out family on one set."""
    ids, f, fz = job
    torch.set_num_threads(1)
    ids = [e for e in ids if D.load_manifest(e)["p4_row"] == "known_attacker"]
    paths, data_cfg = model_paths(), load_config(m3.CONFIG)["models"][MODEL]["data"]
    u, X, _ = dev.table(ids)
    benign, target, dv = (u.family == D.BENIGN).values, (u.family == f).values, u.device_id.values
    s = np.full(len(u), np.nan)
    for v, (top, spread) in fz["families"][f]["profiles"].items():
        if (dv == v).any():
            s[dv == v] = P.score((np.array(top), np.array(spread)), X[dv == v])
    s = np.nan_to_num(s)  # a known device without a benign bin in training has no profile
    out = {"attack_units": int(target.sum()), "benign_units": int(benign.sum()), "seeds": []}
    for seed in SEEDS:
        called = classifier(paths[f"{f}/binary/s{seed}"], "binary", ids, u, data_cfg) >= 0.5
        soft = 1 - classifier(paths[f"{f}/multiclass/s{seed}"], "multiclass", ids, u, data_cfg).max(1)
        flag = called | (s > fz["families"][f]["threshold"])
        # at 1 % on these benign units: the classifier's calls stay, the profile takes the rest of the budget
        left = 0.01 * benign.sum() - (called & benign).sum()
        t = P.threshold(s[benign & ~called], max(left, 0) / max((benign & ~called).sum(), 1))
        both = called | (s > t) if left >= 0 else np.zeros(len(u), bool)
        out["seeds"].append({"recall": rate(flag, target), "fpr": rate(flag, benign), "recall_at_fpr_1": rate(both, target), "fpr_at_fpr_1": rate(both, benign),
                             "softmax_recall_at_fpr_1": rate(soft > P.threshold(soft[benign], 0.01), target), "classifier_recall": rate(called, target), "profile_recall": rate(s > fz["families"][f]["threshold"], target)})
    out["mean"] = {k: float(np.mean([x[k] for x in out["seeds"]])) for k in out["seeds"][0]}
    return out


def verdicts(devices, families):
    """The rows of the protocol: {row: (values per set, limit, verdict)}."""
    d, f = [devices[k] for k in sorted(devices)], [families[k] for k in sorted(families)]
    mean = [{k: float(np.mean([x["mean"][k] for x in s.values()])) for k in next(iter(s.values()))["mean"]} for s in f]
    row = lambda values, limit, sign: {"values": values, "limit": limit, "verdict": verdict(values, limit, sign)}  # noqa: E731
    one = {**{f"L unseen FPR {v}": row([x["unseen_fpr"][v] for x in d], 0.05, -1) for v in UNSEEN},
           "L worst known idle device FPR": row([max(x["known_idle_fpr"].values()) for x in d], 0.005, -1),
           "L attacking device FPR": {"values": [x["attacking_device_fpr"] for x in d], "limit": "the frozen M3 model, which decides here", "verdict": "met by construction"},
           "G recall condition A": row([x["recall_condition_a"] for x in d], 0.90, 1),
           "G recall condition D": {"values": [x["recall_condition_d"] for x in d], "limit": "the frozen M3 model, which decides here", "verdict": "met by construction"},
           "G recall unseen devices": row([x["unseen_recall"] for x in d], 0.70, 1)}
    two = {"L mean family recall": row([m["recall"] for m in mean], 0.70, 1), "L benign FPR": row([m["fpr"] for m in mean], 0.01, -1),
           "L gain over maximum softmax": row([m["recall_at_fpr_1"] - m["softmax_recall_at_fpr_1"] for m in mean], 0.10, 1)}
    return {n: {"rows": r, "supported": all(x["verdict"].startswith("met") for x in r.values())} for n, r in (("E-P4-1", one), ("E-P4-2", two))}


def score():
    out = [m3.RESULTS / "E-P4-1", m3.RESULTS / "E-P4-2"]
    for p in out:
        m3.refuse_second_scoring(p)
    s, fz = sets(), json.loads(FROZEN.read_text())
    for name, path in model_paths().items():
        if m3.sha256(path) != fz["checkpoints"][name]:
            raise ValueError(f"{path} is not the frozen file")
    if (fz["features"], fz["observe_bins"], fz["min_spread"]) != (P.FEATURES, OBSERVE, P.MIN_SPREAD) or fz["unseen_threshold"] is None:
        raise ValueError("the code and p4_frozen.json disagree")
    checked = preflight()
    with ProcessPoolExecutor(3) as ex:
        dv = {k: ex.submit(score_devices, v, fz) for k, v in s.items()}
        fam = {k: dict(zip(H.FAMILIES, ex.map(score_family, [(v, f, fz) for f in H.FAMILIES]))) for k, v in s.items()}
        dv = {k: x.result() for k, x in dv.items()}
    res = verdicts(dv, fam)
    m3.publish(out[0], lambda p: (m3.write_json(p / "summary.json", res["E-P4-1"]), m3.write_json(p / "sets.json", dv), m3.write_json(p / "captures.json", checked)))
    m3.publish(out[1], lambda p: (m3.write_json(p / "summary.json", res["E-P4-2"]), m3.write_json(p / "sets.json", fam)))
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("step", choices=["dev", "freeze", "preflight", "score"])
    a = ap.parse_args().step
    if a == "dev":
        r = dev_run()
        m3.write_json(m3.RESULTS / "E-P4-DEV-2/summary.json", r)
        print(json.dumps({k: v for k, v in r.items() if k != "rows"}, indent=1))
    else:
        {"freeze": freeze, "preflight": preflight, "score": score}[a]()
