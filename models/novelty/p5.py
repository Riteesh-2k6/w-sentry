"""E-P5-1: a 300 s profile instead of a classifier that condemns an unseen plug. Protocol: experiments/configs/p5_protocol.md.

python -m models.novelty.p5 preflight    every check on the evaluation captures; shows no model output and no score
python -m models.novelty.p5 score        once, both sets -> experiments/results/E-P5-1/

Nothing is trained or tuned here: the models are those of E-M3-CMP-3 without a plug in training, the profile settings those of p4_frozen.json.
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
from models.novelty import dev, p4
from models.novelty import profile as P
from models.novelty.p4_explore import attacks, binary, digest

SETS = REPO_ROOT / "experiments/configs/p5_sets.json"  # {"P5-37": [exp_ids], "P5-41": [exp_ids]}
OUT = m3.RESULTS / "E-P5-1"
REGISTERED = "2026-12-24T10:28:32+05:30"  # commit a5362ca
SPLIT = "device_smart-plug-01"
TARGET, OTHERS = "smart-plug-01", ("smart-plug-02", "smart-plug-03")
PLUGS = (TARGET, *OTHERS)
FAMILIES = ("flood_tcp", "flood_udp", "scan_port", "mqtt_auth_abuse", "mqtt_topic_abuse")
CODE = ("testbed/orchestration", "testbed/devices", "testbed/attackers", "testbed/network", "gateway", "feature-extractor")
PREMISE, MAX_FPR, MIN_RECALL = 0.20, 0.05, 0.70
MODELS = {"classifier": "tcn_2s", "forest": "rf_bin2s"}


def recorded_with(commit):
    """Hashes of the code that makes a capture. Manifests are committed while recording goes on, so the commit itself may differ."""
    return subprocess.run(["git", "rev-parse", *(f"{commit}:{d}" for d in CODE)], cwd=REPO_ROOT, capture_output=True, text=True, check=True).stdout


def sets():
    s = json.loads(SETS.read_text())
    if set(s) != {"P5-37", "P5-41"}:
        raise ValueError(f"need both sets, got {sorted(s)}")
    m3.no_repeats(e for v in s.values() for e in v)
    every = [D.load_manifest(e) for v in s.values() for e in v]
    if len({json.dumps(m["generator_config"], sort_keys=True) for m in every}) != len(every) or len({(m["compose_sha256"], m["compose_override_sha256"], recorded_with(m["git"]["commit"])) for m in every}) != 1:
        raise ValueError("two captures share all their seeds, or not all were recorded with the same code and compose files")
    for name, ids in s.items():
        ms = [D.load_manifest(e) for e in ids]
        want = {"none": 2, **{f: 2 for f in FAMILIES}}
        got = pd.Series([m["attack_family"] for m in ms]).value_counts().to_dict()
        if got != want:
            raise ValueError(f"{name}: {got}, the protocol says {want}")
        for m in ms:
            check_manifest(m, name)
            check_scenario(m)
    return s


def check_scenario(m):
    """The capture is what its committed scenario file says: devices, seeds and attack. The recorder ran committed code."""
    sc = json.loads((REPO_ROOT / "testbed/scenarios" / f"{m['scenario_id']}.json").read_text())
    if (sc["devices"], sc["env"], sc["attack_family"], sc["capture_set"]) != (m["devices"], m["generator_config"], m["attack_family"], m["capture_set"]):
        raise ValueError(f"{m['exp_id']} differs from its scenario file")
    if m["git"]["dirty"]:
        raise ValueError(f"{m['exp_id']} was recorded with uncommitted code")
    seed = m["generator_config"].get("ATTACK_SEED")
    if m["attack_family"] != "none" and int(seed) % 100 != int(m["capture_set"][3:]):
        raise ValueError(f"{m['exp_id']}: attack seed {seed} is not one of {m['capture_set']}")


def check_manifest(m, name):
    e, cap, asked = m["exp_id"], m["capture"], 900 if m["attack_family"] == "none" else 450
    first, last, stop = cap["first_packet_ts"], cap["last_packet_ts"], cap.get("containers_stop_ts")
    if m.get("capture_set") != name or m.get("smoke") or e in m3.rejected_captures():
        raise ValueError(f"{e} does not belong in {name}")
    if stop is None:
        raise ValueError(f"{e}: no containers_stop_ts")
    if m["requested_duration_s"] != asked or not asked - 5 <= stop - first <= asked + p4.MAX_OVERRUN_S or last - first > asked + p4.MAX_OVERRUN_S or last < stop - 5:
        raise ValueError(f"{e}: stopped {stop - first:.1f} s and ended {last - first:.1f} s after its first packet, requested {asked} s")
    if any(not first <= w["start_ts"] < w["end_ts"] <= min(last, stop) for w in m["label_windows"]) or len(m["label_windows"]) != (m["attack_family"] != "none"):
        raise ValueError(f"{e}: attack window missing or outside the scored time")
    if any(w["source"] != "attacker_log" or list(w["declared_offset_s"]) != [340, 360] or w["end_ts"] - w["start_ts"] > 25 for w in m["label_windows"]):
        raise ValueError(f"{e}: the attack window does not come from the attacker's log, or is not the registered 20 s from 340 s")
    devices = {d["device_id"]: d["ip"] for d in m["devices"]}
    if not set(PLUGS) <= set(devices) or {"attacker-01", "camera-01", "thermostat-01"} & set(devices):
        raise ValueError(f"{e}: wrong devices {sorted(devices)}")
    if any(w["attacker_ip"] != devices[TARGET] for w in m["label_windows"]):
        raise ValueError(f"{e}: the attack is not by {TARGET}")


def table(ids):
    """One row per plug and unit: truth, watch, judged, after_stop, profile score. No model output."""
    u, X, ts = dev.table(ids)
    rows = [r for e in ids for r in m3.bins(e, m3.UNIT_S)[0]]
    stop = u.exp_id.map({e: D.load_manifest(e)["capture"]["containers_stop_ts"] for e in ids}).values
    u = u.assign(ts=ts, capture_family=u.exp_id.map({e: D.load_manifest(e)["attack_family"] for e in ids}), after_stop=ts + m3.UNIT_S > stop, watch=False, judged=False, profile_score=np.nan)
    for (_, v), g in u.groupby(["exp_id", "device_id"], sort=False):
        if v in PLUGS:
            ix = g.index.values
            w, j = p4.observed([rows[i] for i in ix])
            u.loc[ix, "watch"], u.loc[ix, "judged"], u.loc[ix, "profile_score"] = w, j, p4.judge_unseen(X[ix], w, j)
    return u


def check_one(e):
    cfg = load_config(m3.CONFIG)
    t = table([e])
    for v in PLUGS:
        g = t[t.device_id == v]
        attack, m = g.family != D.BENIGN, D.load_manifest(e)
        if attack.any() != (v == TARGET and m["attack_family"] != "none") or (attack & (~g.judged | g.after_stop)).any() or not (g.judged & ~attack & ~g.after_stop).any():
            raise ValueError(f"{e}: {v} has {int(attack.sum())} attack bins, {int((attack & ~g.judged).sum())} of them not judged, and {int((g.judged & ~attack & ~g.after_stop).sum())} scored benign bins")
    rec = m3.check_capture({**cfg, "models": {m: H.all_models()["models"][m] for m in MODELS.values()}}, e, REGISTERED)
    if any(n != sum(rec["units"].values()) for n in rec["units_with_output"].values()):
        raise ValueError(f"{e}: units without a model output: {rec['units_with_output']} of {sum(rec['units'].values())}")
    return rec


def try_one(e):
    try:
        return e, check_one(e), None
    except Exception as x:  # all problems are reported at once
        return e, None, f"{type(x).__name__}: {x}"


def preflight():
    model_paths()
    ids = [e for v in sets().values() for e in v]
    with ProcessPoolExecutor(3) as ex:
        done = list(ex.map(try_one, ids))
    if bad := [x for *_, x in done if x]:
        raise ValueError("preflight failed, nothing scored:\n  " + "\n  ".join(bad))
    print(len(done), "captures passed the preflight")
    return {e: rec for e, rec, _ in done}


def model_paths():
    """{method: [checkpoint per seed]}, every file checked against the hash stored when it was trained."""
    cfg, trained = H.split_cfg(H.all_models(), SPLIT), json.loads((m3.RESULTS / H.EXP / "training.json").read_text())
    out = {n: [m3.ckpt_path(cfg, m, "binary", s) for s in p4.SEEDS] for n, m in MODELS.items()}
    for n, m in MODELS.items():
        for s, path in zip(p4.SEEDS, out[n]):
            if m3.sha256(path) != trained[f"{SPLIT}/{m}/binary/s{s}"]["sha256"]:
                raise ValueError(f"{path} is not the trained file")
    return out


def attack_probability(path, model, ids, u):
    z, spec = m3.Frozen(path, "binary"), H.all_models()["models"][model]
    x, unit, order = m3.inputs(spec["data"], spec["model"]["family"], z.scaler, ids, u)
    return m3.decide(len(u), unit, order, z.predict(x))[:, 1]


def methods(t, threshold):
    """{method: [flags per training seed]}; the profile has no seed. A unit without a decision is not flagged."""
    prof = t.profile_score.fillna(-1) > threshold
    out = {"profile": [prof], **{n: [t[f"{n}_s{s}"] >= 0.5 for s in p4.SEEDS] for n in MODELS}}
    return {**out, "both": [c & prof for c in out["classifier"]]}


def mean(flags, mask):
    by = [float(f[mask].mean()) for f in flags] if mask.any() else None
    return {"mean": float(np.mean(by)) if by else None, "by_seed": by, "units": int(mask.sum())}


def rates(t, threshold):
    """Everything the protocol asks for on one set. t: rows of the plugs with the model outputs."""
    attack, plug, scored = t.family != D.BENIGN, t.device_id == TARGET, t.judged & ~t.after_stop
    f = methods(t, threshold)
    start = {e: D.load_manifest(e)["label_windows"][0]["start_ts"] for e in t.exp_id[attack].unique()}
    r = {n: {"fpr": mean(x, plug & scored & ~attack), "recall": mean(x, plug & attack & ~t.after_stop), "binary": binary(t, x, plug & (scored | (attack & ~t.after_stop))),
             "binary_with_tail": binary(t, x, plug & (t.judged | attack)), "fpr_with_tail": mean(x, plug & t.judged & ~attack), "recall_with_tail": mean(x, plug & attack),
             "recall_by_family": {k: mean(x, plug & ~t.after_stop & (t.family == k)) for k in FAMILIES},
             "fpr_by_capture": {e: mean(x, plug & scored & ~attack & (t.exp_id == e)) for e in t.exp_id.unique()},
             "fpr_by_capture_with_tail": {e: mean(x, plug & t.judged & ~attack & (t.exp_id == e)) for e in t.exp_id.unique()},
             "fpr_by_family": {k: mean(x, plug & scored & ~attack & (t.capture_family == k)) for k in ("none", *FAMILIES)},
             "fpr_other_plugs": {v: mean(x, (t.device_id == v) & scored) for v in OTHERS}, "fpr_other_plugs_with_tail": {v: mean(x, (t.device_id == v) & t.judged) for v in OTHERS}} for n, x in f.items()}
    for n, x in f.items():
        a = attacks(t[plug & ~t.after_stop], x, start)
        r[n]["attacks"] = {**digest(a), "list": a}
    for n in MODELS:
        r[n]["fpr_inside_observation"] = {v: mean(f[n], (t.device_id == v) & t.watch & ~attack) for v in PLUGS}
    r["benign_share_not_judged"] = {v: float((~t.judged)[(t.device_id == v) & ~attack & ~t.after_stop].mean()) for v in PLUGS}
    r["benign_share_not_judged_with_tail"] = {v: float((~t.judged)[(t.device_id == v) & ~attack].mean()) for v in PLUGS}
    return r


def verdict(by_set):
    """The three rows of the protocol. by_set: {set: rates}."""
    names = sorted(by_set)
    get = lambda method, key: [by_set[n][method][key]["mean"] for n in names]  # noqa: E731
    rows = {n: {"values": v, "limit": x, "verdict": p4.verdict(v, x, sign)} for n, v, x, sign in (
        ("premise: benign FPR of the classifier", get("classifier", "fpr"), PREMISE, 1),
        ("L benign FPR of the profile", get("profile", "fpr"), MAX_FPR, -1),
        ("L recall of the profile", get("profile", "recall"), MIN_RECALL, 1))}
    premise, *limits = [r["verdict"] for r in rows.values()]
    out = "inconclusive" if premise != "met" else "supported" if set(limits) == {"met"} else "not supported" if "not met" in limits else "mixed, not supported"
    return {"sets": names, "rows": rows, "verdict": out}


def score_set(ids, threshold):
    torch.set_num_threads(1)
    t = table(ids)
    u = t[["exp_id", "device_id", "k", "family"]]
    t = t.assign(**{f"{n}_s{s}": attack_probability(path, MODELS[n], ids, u) for n, paths in model_paths().items() for s, path in zip(p4.SEEDS, paths)})
    t = t[t.device_id.isin(PLUGS)].reset_index(drop=True).assign(set="")
    return rates(t, threshold), t.drop(columns="set")


def score():
    m3.refuse_second_scoring(OUT)
    fz = json.loads(p4.FROZEN.read_text())
    if (fz["features"], fz["observe_bins"], fz["min_spread"]) != (P.FEATURES, p4.OBSERVE, P.MIN_SPREAD) or fz["unseen_threshold"] != 0.5:
        raise ValueError("the code and p4_frozen.json disagree")
    about = {**{k: v for k, v in p4.committed(["models/tcn", "models/baselines", "experiments/splits", "experiments/results/E-M3-CMP-3", "testbed/scenarios"]).items() if k in ("commit", "p4_frozen_sha256")}, "registered": REGISTERED, "p5_sets_sha256": m3.sha256(SETS), "profile_threshold": fz["unseen_threshold"],
             "models": {n: [m3.sha256(q) for q in v] for n, v in model_paths().items()}}
    s, checked = sets(), preflight()
    with ProcessPoolExecutor(2) as ex:
        res = dict(zip(s, ex.map(score_set, s.values(), [fz["unseen_threshold"]] * 2)))
    v = verdict({k: x[0] for k, x in res.items()})

    def write(folder):
        m3.write_json(folder / "summary.json", {**about, **v})
        m3.write_json(folder / "sets.json", {k: x[0] for k, x in res.items()})
        m3.write_json(folder / "captures.json", checked)
        for k, x in res.items():
            x[1].to_csv(folder / f"units_{k}.csv.gz", index=False)
    m3.publish(OUT, write)
    print(json.dumps(v, indent=1))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("step", choices=["preflight", "score"])
    {"preflight": preflight, "score": score}[ap.parse_args().step]()
