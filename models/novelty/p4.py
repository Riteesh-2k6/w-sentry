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
import subprocess
from concurrent.futures import ProcessPoolExecutor

import numpy as np
import pandas as pd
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
MAX_OVERRUN_S = 120  # M3 allows 60; a 900 s capture with more containers takes longer to stop. The tail is ordinary traffic and is scored


# ---- decisions

def observed(rows, n=OBSERVE):
    """Rows of one device in one capture, in time order -> (observation bins, judged bins) as masks. Bins before the first packet belong to neither,
    nor does the bin in which the observation time ends (it began up to 2 s late, inside the first packet's bin)."""
    active = np.array([float(r["fwd_pkts"]) + float(r["bwd_pkts"]) > 0 for r in rows])
    first = int(active.argmax()) if active.any() else len(rows)
    i = np.arange(len(rows))
    return (i >= first) & (i < first + n), i > first + n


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
    trained, listed = json.loads((m3.RESULTS / H.EXP / "training.json").read_text()), json.loads(m3.FROZEN.read_text())
    want = {f"m3/{t}/s{s}": listed[f"{MODEL}/{t}/s{s}"]["sha256"] for t in ("binary", "multiclass") for s in SEEDS}
    want.update({f"{f}/{t}/s{s}": trained[f"family_{f}/{MODEL}/{t}/s{s}"]["sha256"] for f in H.FAMILIES for t in ("binary", "multiclass") for s in SEEDS})
    wrong = [n for n, path in paths.items() if m3.sha256(path) != want[n]]
    if wrong:
        raise ValueError(f"not the trained files: {wrong}")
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
            span = m["capture"]["last_packet_ts"] - m["capture"]["first_packet_ts"]
            if not m["requested_duration_s"] - 5 <= span <= m["requested_duration_s"] + MAX_OVERRUN_S or (m["p4_row"] == "benign" and span < 900):
                raise ValueError(f"{m['exp_id']} spans {span:.1f} s, requested {m['requested_duration_s']} s")
            if any(not m["capture"]["first_packet_ts"] <= w["start_ts"] < w["end_ts"] <= m["capture"]["last_packet_ts"] for w in m["label_windows"]):
                raise ValueError(f"{m['exp_id']}: an attack window lies outside the capture")
            here = {d["device_id"] for d in m["devices"]}
            if (m["p4_row"] in ("benign", "unseen_after", "unseen_inside")) != bool(here & set(UNSEEN)):
                raise ValueError(f"{m['exp_id']}: wrong devices for {m['p4_row']}")
        for row in ("unseen_after", "unseen_inside"):
            if sorted(m["pair"]["device_id"] for m in ms if m["p4_row"] == row) != sorted(UNSEEN):
                raise ValueError(f"{name}: {row} needs one attack by each unseen device")
        if len({(m["pair"]["device_id"], m["attack_family"]) for m in ms if m["p4_row"] == "same_device"}) != SHAPE["same_device"]:
            raise ValueError(f"{name}: a condition-D pair is missing or twice")
    return s


def check_timing(e):
    """Labels and activity only: does the attack of an unseen device fall where the capture says, and is every unseen device judged at all?"""
    m, u, rows = D.load_manifest(e), m3.units([e]), m3.bins(e, m3.UNIT_S)[0]
    for v in UNSEEN if m["p4_row"] in ("benign", "unseen_after", "unseen_inside") else ():
        ix = np.where(u.device_id == v)[0]
        watch, judged = observed([rows[i] for i in ix])
        attack = (u.family.values[ix] != D.BENIGN)
        place = judged if m["p4_row"] == "unseen_after" else watch
        if not (judged & ~attack).any() or (attack & ~place).any() or attack.any() != (m["p4_row"] != "benign" and m["pair"]["device_id"] == v):
            raise ValueError(f"{e}: {v} has {int((judged & ~attack).sum())} judged benign bins, {int((attack & watch).sum())} attack bins inside and {int((attack & judged).sum())} after its observation time; row {m['p4_row']}")


def check_one(e):
    cfg = load_config(m3.CONFIG)
    check_timing(e)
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


def verdict(values, limits, sign):
    limits = limits if isinstance(limits, list) else [limits] * len(values)
    ok = [v is not None and x is not None and sign * (v - x) >= -1e-9 for v, x in zip(values, limits)]
    return "met" if all(ok) else "mixed" if any(ok) else "not met"


def score_devices(ids, fz):
    """E-P4-1 on one set -> (rates, one row per unit). The method and every baseline go through the same rates()."""
    torch.set_num_threads(1)
    paths, data_cfg = model_paths(), load_config(m3.CONFIG)["models"][MODEL]["data"]
    u, X, _ = dev.table(ids)
    rows = [r for e in ids for r in m3.bins(e, m3.UNIT_S)[0]]
    kind = u.exp_id.map({e: D.load_manifest(e)["p4_row"] for e in ids}).values
    dv, attack = u.device_id.values, (u.family != D.BENIGN).values
    known = sorted(set(fz["known_devices"]) & set(dv))
    new, isknown = np.isin(dv, UNSEEN), np.isin(dv, known)
    other = sorted(set(dv) - set(known) - set(UNSEEN))  # the camera's sink: absent from development too, but not registered as unseen; reported
    prob = np.array([classifier(paths[f"m3/binary/s{s}"], "binary", ids, u, data_cfg) for s in SEEDS])
    soft = np.array([1 - classifier(paths[f"m3/multiclass/s{s}"], "multiclass", ids, u, data_cfg).max(1) for s in SEEDS])
    one = P.score([np.array(a) for a in fz["global_profile"]["profile"]], X)
    s, watch, judged, profiles = np.full(len(u), np.nan), np.zeros(len(u), bool), isknown.copy(), []
    for e in ids:
        for v in [*UNSEEN, *other]:
            ix = np.where((u.exp_id == e).values & (dv == v))[0]
            if len(ix):
                w, j = observed([rows[i] for i in ix])
                watch[ix], judged[ix], s[ix] = w, j, judge_unseen(X[ix], w, j)
                if w.any():
                    top, spread = P.fit(X[ix][w])
                    quiet = s[ix][j & ~attack[ix]]
                    profiles.append({"exp_id": e, "device_id": v, "bins": int(w.sum()), "attack_bins_inside": int((w & attack[ix]).sum()), "top": top.tolist(), "spread": spread.tolist(),
                                     "benign_score_quantiles_50_90_99_100": np.quantile(quiet, [.5, .9, .99, 1]).tolist() if len(quiet) else None})
    hosts = {(e, d) for e, d in zip(u.exp_id[attack], dv[attack])}
    hosting = np.array([(e, d) in hosts for e, d in zip(u.exp_id, dv)])
    clean = ~((kind == "unseen_inside") & hosting)  # a device that attacks inside its own observation time: its rates are reported apart
    base, flagged = prob >= 0.5, np.nan_to_num(s, nan=-1) > fz["unseen_threshold"]
    method = np.where(isknown, base, flagged)  # one row per training seed

    def mean(mask, flags):
        by = [float(b[mask].mean()) for b in flags] if mask.any() else None
        return {"mean": float(np.mean(by)) if by else None, "by_seed": by}

    def rates(flags):
        return {"unseen_fpr": {v: mean(clean & (dv == v) & judged & ~attack, flags) for v in UNSEEN},
                "known_idle_fpr": {v: mean((dv == v) & ~hosting, flags) for v in known if ((dv == v) & ~hosting).any()},
                "attacking_device_fpr": mean((isknown | new) & hosting & clean & judged & ~attack, flags),
                "recall_condition_a": mean((kind == "known_attacker") & attack, flags), "recall_condition_d": mean((kind == "same_device") & attack, flags),
                "unseen_recall": mean((kind == "unseen_after") & attack, flags),
                "unseen_recall_by_device": {v: mean((kind == "unseen_after") & attack & (dv == v), flags) for v in UNSEEN}}

    inside, late = kind == "unseen_inside", (kind == "unseen_after") & attack
    pool = clean & new & judged & ~attack
    t = P.threshold(s[pool], 0.01) if pool.any() else None
    r = {"method": rates(method), "baselines": {"frozen_classifier": rates(base), "max_softmax": rates(soft > np.array([[fz["softmax_threshold"][str(s)]] for s in SEEDS])),
                                                "global_profile": rates((one > fz["global_profile"]["threshold"])[None]), "policy_rule_no_evidence_for_unknown_devices": rates(base & isknown)},
         "reported": {"attack_inside_observation": {v: {"recall": rate(flagged, inside & attack & (dv == v)), "recall_of_the_frozen_classifier": mean(inside & attack & (dv == v), base),
                                                        "fpr_afterwards": rate(flagged, inside & hosting & (dv == v) & judged & ~attack), "attack_units_afterwards": int((inside & attack & judged & (dv == v)).sum())} for v in UNSEEN},
                      "benign_share_not_judged": {v: rate(~judged, clean & (dv == v) & ~attack) for v in UNSEEN},
                      "observation_time_fpr_of_the_frozen_classifier": {v: mean(clean & (dv == v) & watch & ~attack, base) for v in UNSEEN},
                      "unseen_recall_at_fpr_1": {"threshold": t, "recall": rate(np.nan_to_num(s, nan=-1) > t, late) if t is not None else None},
                      "other_devices_fpr": {v: {"profile": rate(flagged, (dv == v) & judged & ~attack), "frozen_classifier": mean((dv == v) & judged & ~attack, base)} for v in other}, "profiles": profiles},
         "units": {"unseen_attack": int(late.sum()), "unseen_attack_not_judged": int((late & ~judged).sum()), "unseen_benign": {v: int((clean & (dv == v) & judged & ~attack).sum()) for v in UNSEEN},
                   "attacking_device_benign": int(((isknown | new) & hosting & clean & judged & ~attack).sum())}}
    cols = {"kind": kind, "watch": watch, "judged": judged, "profile_score": s, "global_score": one, **{f"p_s{k}": prob[k] for k in SEEDS}, **{f"softmax_s{k}": soft[k] for k in SEEDS}}
    return r, u.assign(**cols)


def score_family(job):
    """E-P4-2, one held-out family on one set -> (rates, columns per unit)."""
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
    found = s > fz["families"][f]["threshold"]
    out, cols = {"attack_units": int(target.sum()), "benign_units": int(benign.sum()), "seeds": []}, {f"{f}/profile": s}
    for seed in SEEDS:
        p = classifier(paths[f"{f}/binary/s{seed}"], "binary", ids, u, data_cfg)
        soft = 1 - classifier(paths[f"{f}/multiclass/s{seed}"], "multiclass", ids, u, data_cfg).max(1)
        cols.update({f"{f}/p_s{seed}": p, f"{f}/softmax_s{seed}": soft})
        called = p >= 0.5
        # at 1 % on these benign units: the classifier's calls stay, the profile takes the rest of the budget
        left, rest = 0.01 * benign.sum() - (called & benign).sum(), benign & ~called
        both = called | (s > P.threshold(s[rest], left / rest.sum())) if left >= 0 else np.zeros(len(u), bool)
        out["seeds"].append({"recall": rate(called | found, target), "fpr": rate(called | found, benign), "recall_at_fpr_1": rate(both, target), "fpr_at_fpr_1": rate(both, benign),
                             "softmax_recall_at_fpr_1": rate(soft > P.threshold(soft[benign], 0.01), target), "classifier_recall": rate(called, target), "profile_recall": rate(found, target)})
    out["mean"] = {k: float(np.mean([x[k] for x in out["seeds"]])) for k in out["seeds"][0]}
    return out, u.assign(**cols)


def verdicts(devices, families):
    """The L and G rows of the protocol. devices, families: {set: result}."""
    d, base = [devices[k]["method"] for k in sorted(devices)], [devices[k]["baselines"]["frozen_classifier"] for k in sorted(devices)]
    f = [families[k] for k in sorted(families)]
    names = sorted(devices)

    def row(cells, limit, sign):
        """cells: per set {mean, by_seed}; limit: a number, or one {mean, by_seed} per set."""
        fixed = not isinstance(limit, list)
        lim = [limit] * len(cells) if fixed else [x["mean"] for x in limit]
        bad = [f"{n}/s{k}" for i, (n, c) in enumerate(zip(names, cells)) for k, v in enumerate(c["by_seed"] or []) if sign * (v - (limit if fixed else limit[i]["by_seed"][k])) < -1e-9]
        return {"values": [c["mean"] for c in cells], "limit": lim, "verdict": verdict([c["mean"] for c in cells], lim, sign), "seeds_on_the_wrong_side": bad}

    def over(key, take=np.mean):
        """One value per training seed over the 7 families, then the mean over seeds."""
        by = [[float(take([x["seeds"][k][key] for x in s.values()])) for k in range(len(SEEDS))] for s in f]
        return [{"mean": float(np.mean(b)), "by_seed": b} for b in by]

    gain = [{"mean": a["mean"] - b["mean"], "by_seed": [x - y for x, y in zip(a["by_seed"], b["by_seed"])]} for a, b in zip(over("recall_at_fpr_1"), over("softmax_recall_at_fpr_1"))]
    worst = [max(s.values(), key=lambda x: x["mean"]["fpr"]) for s in f]
    one = {**{f"L unseen FPR {v}": row([x["unseen_fpr"][v] for x in d], 0.05, -1) for v in UNSEEN},
           **{f"L known idle FPR {v}": row([x["known_idle_fpr"].get(v, {"mean": None, "by_seed": None}) for x in d], 0.005, -1) for v in sorted({v for x in d for v in x["known_idle_fpr"]})},
           "L attacking device FPR against the frozen model": row([x["attacking_device_fpr"] for x in d], [x["attacking_device_fpr"] for x in base], -1),
           "G recall condition A": row([x["recall_condition_a"] for x in d], 0.90, 1),
           "G recall condition D against the frozen model": row([x["recall_condition_d"] for x in d], [x["recall_condition_d"] for x in base], 1),
           "G recall unseen devices": row([x["unseen_recall"] for x in d], 0.70, 1)}
    two = {"L mean family recall": row(over("recall"), 0.70, 1), "L gain over maximum softmax at 1 % FPR": row(gain, 0.10, 1),
           "L benign FPR, worst of the 7 family models": row([{"mean": w["mean"]["fpr"], "by_seed": [x["fpr"] for x in w["seeds"]]} for w in worst], 0.01, -1)}
    return {n: {"rows": r, "supported": all(x["verdict"] == "met" for x in r.values())} for n, r in (("E-P4-1", one), ("E-P4-2", two))}


def committed(more=()):
    """Method, thresholds and capture list must be in git, unchanged, before the scoring. Returns what the result has to name."""
    files = ["models/novelty", "models/compare", "models/common", "feature-extractor/python", "experiments/configs", *more]
    git = lambda *a: subprocess.run(["git", *a], cwd=REPO_ROOT, capture_output=True, text=True, check=True).stdout.strip()  # noqa: E731
    if git("status", "--porcelain", "--", *files):
        raise SystemExit("commit these first:\n" + git("status", "--porcelain", "--", *files))
    return {"commit": git("rev-parse", "HEAD"), "registered": REGISTERED, "p4_frozen_sha256": m3.sha256(FROZEN), "p4_sets_sha256": m3.sha256(SETS)}


def score():
    out = [m3.RESULTS / "E-P4-1", m3.RESULTS / "E-P4-2"]
    for p in out:
        m3.refuse_second_scoring(p)
    about, s, fz = committed(), sets(), json.loads(FROZEN.read_text())
    for name, path in model_paths().items():
        if m3.sha256(path) != fz["checkpoints"][name]:
            raise ValueError(f"{path} is not the frozen file")
    if (fz["features"], fz["observe_bins"], fz["min_spread"]) != (P.FEATURES, OBSERVE, P.MIN_SPREAD) or fz["unseen_threshold"] is None:
        raise ValueError("the code and p4_frozen.json disagree")
    checked = preflight()
    with ProcessPoolExecutor(3) as ex:
        a = {k: ex.submit(score_devices, v, fz) for k, v in s.items()}
        b = {k: ex.map(score_family, [(v, f, fz) for f in H.FAMILIES]) for k, v in s.items()}
        a, b = {k: x.result() for k, x in a.items()}, {k: dict(zip(H.FAMILIES, x)) for k, x in b.items()}
    dv, fam = {k: x[0] for k, x in a.items()}, {k: {f: y[0] for f, y in x.items()} for k, x in b.items()}
    res, key = verdicts(dv, fam), ["exp_id", "device_id", "k", "family"]
    write_both(out, about, res, checked, dv, fam, {k: x[1] for k, x in a.items()},
               {k: pd.concat([next(iter(x.values()))[1][key], *[y[1].drop(columns=key) for y in x.values()]], axis=1) for k, x in b.items()})
    print(json.dumps(res, indent=1))


def write_both(out, about, res, checked, dv, fam, units1, units2):
    """Both staging folders are complete before the first rename, so that one experiment is never published without the other."""
    for p, detail, units in ((out[0], dv, units1), (out[1], fam, units2)):
        m3.staging(p).mkdir(parents=True)
        m3.write_json(m3.staging(p) / "summary.json", {**about, **res[p.name]})
        m3.write_json(m3.staging(p) / "sets.json", detail)
        m3.write_json(m3.staging(p) / "captures.json", checked)
        for k, t in units.items():
            t.to_csv(m3.staging(p) / f"units_{k}.csv.gz", index=False)
    for p in out:
        m3.staging(p).rename(p)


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
