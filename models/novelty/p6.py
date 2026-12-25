"""E-P6-1, E-P6-2 and E-P6-3: the 300 s profile on four device kinds written blind. Protocol: experiments/configs/p6_protocol.md.

python -m models.novelty.p6 preflight    every check on the evaluation captures; shows no model output and no score
python -m models.novelty.p6 score        once, both sets -> experiments/results/E-P6-1/

Nothing is trained or tuned here: the models are those of m3_frozen_models.json, the profile settings those of p4_frozen.json.
"""
import argparse
import json
import re
from concurrent.futures import ProcessPoolExecutor

import numpy as np
import pandas as pd
import torch

from models.common import data as D
from models.common.config import REPO_ROOT, load_config
from models.compare import heldout as H
from models.compare import m3
from models.novelty import dev, p4, p5
from models.novelty import profile as P
from models.novelty.p4_explore import binary

from label_join import ATTACK_END  # noqa: E402  (models.common.data puts feature-extractor/python on the path)

SETS = REPO_ROOT / "experiments/configs/p6_sets.json"  # {"P6-43": [exp_ids], "P6-47": [exp_ids]}
OUT = m3.RESULTS / "E-P6-1"
REGISTERED = "2026-12-25T13:40:46+00:00"  # the commit that adds this line registers the protocol
NEW = ("door-sensor-01", "voice-assistant-01", "energy-meter-01", "lamp-01")
LEVELS = ("usual", "tenth")
MODELS = {"network": "tcn_2s", "forest": "rf_bin2s"}
MAX_FPR, MIN_RECALL, MARGIN, MIN_UNITS = 0.02, {"usual": 0.80, "tenth": 0.60}, 0.10, 200
CONDEMNED = 0.20
ECHO_S, RARE_MARGIN_S, OVERRUN_S, RARE_LENGTH_S = 16, 4, 6, (8, 40)  # the classifiers' window; around the logged rare activity; an attack's last operation; integrity bounds for 10 to 30 s


# ---- captures

def sets():
    s = json.loads(SETS.read_text())
    if set(s) != {"P6-43", "P6-47"}:
        raise ValueError(f"need both sets, got {sorted(s)}")
    m3.no_repeats(e for v in s.values() for e in v)
    every = {e: D.load_manifest(e) for v in s.values() for e in v}
    if len({(m["compose_sha256"], m["compose_override_sha256"], p5.recorded_with(m["git"]["commit"])) for m in every.values()}) != 1:
        raise ValueError("not all captures were recorded with the same code and compose files")
    for name, ids in s.items():
        want = [f"p6_s{name[3:]}_{n:02d}" for n in range(1, 17)]
        if sorted(every[e]["scenario_id"] for e in ids) != want:
            raise ValueError(f"{name}: not one capture of each of the 16 scenarios")
        for e in ids:
            check_manifest(every[e], name)
    return s


def check_manifest(m, name):
    """The capture is what its committed scenario file says, was recorded by committed code, and holds its attacks inside the scored time."""
    e, cap = m["exp_id"], m["capture"]
    sc = json.loads((REPO_ROOT / "testbed/scenarios" / f"{m['scenario_id']}.json").read_text())
    if any(sc[k] != m[j] for k, j in (("devices", "devices"), ("env", "generator_config"), ("attack_family", "attack_family"), ("capture_set", "capture_set"), ("attacks", "attacks"))):
        raise ValueError(f"{e} differs from its scenario file")
    if m["git"]["dirty"] or m["capture_set"] != name or m.get("smoke") or e in m3.rejected_captures():
        raise ValueError(f"{e} does not belong in {name}")
    first, last, stop, asked = cap["first_packet_ts"], cap["last_packet_ts"], cap.get("containers_stop_ts"), 960 if m["attacks"] else 1800
    if stop is None or m["requested_duration_s"] != asked or not asked - 5 <= stop - first <= asked + p4.MAX_OVERRUN_S or not stop - 5 <= last <= first + asked + p4.MAX_OVERRUN_S:
        raise ValueError(f"{e}: first packet {first}, stop {stop}, last packet {last}, requested {asked} s")
    ip = {d["device_id"]: d["ip"] for d in m["devices"]}
    if [(w["attacker_ip"], w["label"]) for w in m["label_windows"]] != [(ip[a["device_id"]], a["family"]) for a in m["attacks"]]:
        raise ValueError(f"{e}: the attack windows are not the planned attacks")
    for w in m["label_windows"]:
        lo, hi = w["declared_offset_s"]
        if w["source"] != "attacker_log" or not first <= w["start_ts"] < w["end_ts"] <= min(last, stop) or not 1 <= w["end_ts"] - w["start_ts"] <= hi - lo + OVERRUN_S:
            raise ValueError(f"{e}: the window of {w['label']} does not come from the attacker's log, or is not the planned one")


def activities(exp_id, device):
    """[(kind, rare, start_ts, stop_ts)] from the device's own log. An activity still open at the end has stop_ts inf."""
    out, still = [], {}
    for line in (REPO_ROOT / "dataset/raw" / exp_id / "logs" / f"{device}.log").read_text(encoding="utf-8", errors="replace").splitlines():
        if not (x := re.search(r"\{.*\}", line)):
            continue
        ev = json.loads(x.group(0))
        if ev.get("event") == "activity_start":
            still.setdefault(ev["kind"], []).append(len(out))
            out.append([ev["kind"], bool(ev["rare"]), ev["ts"], np.inf])
        elif ev.get("event") == "activity_stop" and still.get(ev["kind"]):
            out[still[ev["kind"]].pop(0)][3] = ev["ts"]
    return [tuple(a) for a in out]


def ran_to_the_end(m):
    """The four devices and their cloud were stopped by the recorder and did not crash before."""
    for v in (*NEW, "cloud-01"):
        log = (REPO_ROOT / "dataset/raw" / m["exp_id"] / "logs" / f"{v}.log").read_text(encoding="utf-8", errors="replace")
        if m["services"][v]["exit_code"] != 0 or "Traceback" in log:
            raise ValueError(f"{m['exp_id']}: {v} ended with exit code {m['services'][v]['exit_code']}{', a traceback in its log' if 'Traceback' in log else ''}")


def achieved(m):
    """What each attack really did: the counts of the last event of the attack program, beside the planned setting."""
    out = []
    for a in m["attacks"]:
        ends = [x for line in (REPO_ROOT / "dataset/raw" / m["exp_id"] / "logs" / f"{a['device_id']}.log").read_text(encoding="utf-8", errors="replace").splitlines()
                if '_end"' in line and (x := json.loads(line[line.index("{"):]))["event"] in ATTACK_END]
        out.append({**a, **{k: v for k, v in ends[-1].items() if k in ("sent", "tried", "refused", "rounds", "arp_probes", "icmp_probes", "elapsed_s")}})
    return out


def rare_one(exp_id, device):
    a = [x for x in activities(exp_id, device) if x[1]]
    if len(a) != 1 or not RARE_LENGTH_S[0] <= a[0][3] - a[0][2] <= RARE_LENGTH_S[1]:
        raise ValueError(f"{exp_id}: {device} logged {len(a)} rare activities {[round(x[3] - x[2], 1) for x in a]} s, expected one of 10 to 30 s")
    return a[0]


# ---- units

def table(ids):
    """One row per device and unit: truth, masks, profile scores. No model output."""
    u, X, ts = dev.table(ids)
    rows = [r for e in ids for r in m3.bins(e, m3.UNIT_S)[0]]
    man = {e: D.load_manifest(e) for e in ids}
    pk = np.array([float(r["fwd_pkts"]) + float(r["bwd_pkts"]) for r in rows])
    u = u.assign(ts=ts, active=pk > 0, holds=np.array([int(r["attack_pkts"]) > 0 for r in rows]), level="none", watch=False, judged=False, echo=False, rare=False, rare_echo=False, seen_kind="none",
                 after_stop=ts + m3.UNIT_S > u.exp_id.map({e: m["capture"]["containers_stop_ts"] for e, m in man.items()}).values, profile_score=np.nan)
    lofo = np.full((len(u), len(P.FEATURES)), np.nan)  # the score without each single feature
    for (e, v), g in u.groupby(["exp_id", "device_id"], sort=False):
        ix, t = g.index.values, ts[g.index.values]
        w, j = p4.observed([rows[i] for i in ix])
        u.loc[ix, "watch"], u.loc[ix, "judged"], u.loc[ix, "profile_score"] = w, j, p4.judge_unseen(X[ix], w, j)
        if w.any():
            top, spread = P.fit(X[ix][w])
            z = np.maximum(X[ix] - top, 0) / spread
            for n in range(z.shape[1]):
                lofo[ix, n] = np.where(j, np.delete(z, n, 1).max(1), np.nan)
        if v not in NEW:
            continue
        attack = (g.family != D.BENIGN).values
        if attack.any():
            u.loc[ix[attack], "level"] = next(a["level"] for a in man[e]["attacks"] if a["device_id"] == v)
            end = t[attack].max() + m3.UNIT_S
            u.loc[ix, "echo"] = ~attack & (t >= end) & (t < end + ECHO_S)
        _, _, a, b = rare_one(e, v)
        u.loc[ix, "rare"] = overlaps(t, a - RARE_MARGIN_S, b + RARE_MARGIN_S)
        u.loc[ix, "rare_echo"] = overlaps(t, b, b + m3.UNIT_S + ECHO_S)
        u.loc[ix, "seen_kind"] = kinds(t, w, activities(e, v))
    return u.assign(**{f"without_{f}": lofo[:, n] for n, f in enumerate(P.FEATURES)})


def overlaps(t, a, b):
    return (t < b) & (t + m3.UNIT_S > a)


def kinds(t, watch, acts):
    """Per unit: "new" if an ordinary activity runs whose kind did not occur in the observation time, "seen" if only known kinds run, else "none"."""
    out = np.full(len(t), "none", dtype=object)
    ordinary = [a for a in acts if not a[1]]
    known = {k for k, _, a, b in ordinary if (watch & overlaps(t, a, b)).any()}
    for only in (True, False):  # "new" is written last and wins
        for k, _, a, b in ordinary:
            if (k in known) == only:
                out[overlaps(t, a, b)] = "seen" if only else "new"
    return out


def check_one(e):
    """Everything that would fail or bend the scoring fails here. No model output, no profile score is shown."""
    cfg, m = load_config(m3.CONFIG), D.load_manifest(e)
    ran_to_the_end(m)
    t = table([e])
    for v in NEW:
        g = t[t.device_id == v]
        attack, planned = g[g.family != D.BENIGN], [a["family"] for a in m["attacks"] if a["device_id"] == v]
        if sorted(set(attack.family)) != planned or (planned and not (attack.judged & ~attack.after_stop & ~attack.rare).all()) or (planned and not attack.holds.any()):
            raise ValueError(f"{e}: {v} has attack units {attack.family.value_counts().to_dict()}, planned {planned}; not judged, after the stop or in the rare activity: {int((~attack.judged | attack.after_stop | attack.rare).sum())}")
        if not scored(g).any():
            raise ValueError(f"{e}: no scored benign unit of {v}")
    rec = m3.check_capture({**cfg, "models": {n: H.all_models()["models"][n] for n in MODELS.values()}}, e, REGISTERED)
    if any(n != sum(rec["units"].values()) for n in rec["units_with_output"].values()):
        raise ValueError(f"{e}: units without a model output: {rec['units_with_output']} of {sum(rec['units'].values())}")
    return {**rec, "attacks": achieved(m)}


def try_one(e):
    try:
        return e, check_one(e), None
    except Exception as x:  # all problems are reported at once
        return e, None, f"{type(x).__name__}: {x}"


def preflight():
    if REGISTERED is None:
        raise SystemExit("the protocol is not registered")
    model_paths()
    ids = [e for v in sets().values() for e in v]
    with ProcessPoolExecutor(3) as ex:
        done = list(ex.map(try_one, ids))
    if bad := [x for *_, x in done if x]:
        raise ValueError("preflight failed, nothing scored:\n  " + "\n  ".join(bad))
    print(len(done), "captures passed the preflight")
    return {e: rec for e, rec, _ in done}


def model_paths():
    """{method: [checkpoint per seed]}, every file checked against the frozen list."""
    f, out = json.loads(m3.FROZEN.read_text()), {}
    for n, model in MODELS.items():
        rows = [f[f"{model}/binary/s{s}"] for s in p4.SEEDS]
        if any(m3.sha256(REPO_ROOT / r["path"]) != r["sha256"] for r in rows):
            raise ValueError(f"{model} is not the frozen model")
        out[n] = [REPO_ROOT / r["path"] for r in rows]
    return out


# ---- rates

def scored(t):
    """The benign units that count for a false alarm rate."""
    return t.judged & t.active & (t.family == D.BENIGN) & ~t.after_stop & ~t.echo & ~t.rare


def methods(t, threshold):
    """{method: [flags per training seed]}; the profile has no seed. A unit without a decision is not flagged."""
    over = lambda c: t[c].fillna(-1).values > threshold  # noqa: E731
    prof = over("profile_score")
    out = {"profile": [prof], **{n: [t[f"{n}_s{s}"].values >= 0.5 for s in p4.SEEDS] for n in MODELS}}
    for n in MODELS:
        out[f"{n}_or_profile"], out[f"{n}_and_profile"] = [c | prof for c in out[n]], [c & prof for c in out[n]]
    return out, {f"profile_without_{f}": [over(f"without_{f}")] for f in P.FEATURES}


def rate(flags, mask):
    return float(np.mean([f[mask].mean() for f in flags])) if mask.any() else None


def rates(t, threshold):
    """Everything the protocol asks for on one set. t: units of all devices with the model outputs."""
    t = t.reset_index(drop=True)
    benign, good = (t.family == D.BENIGN).values, scored(t).values
    in_window = ~benign & ~t.after_stop.values
    hit, new = in_window & t.holds.values, t.device_id.isin(NEW).values
    active, echo, rare = t.active.values, t.echo.values, t.rare.values
    own = {v: (t.device_id == v).values for v in sorted(set(t.device_id) - {"unknown"} | set(NEW))}
    base = t.judged.values & benign & ~t.after_stop.values
    families = sorted(set(t.family) - {D.BENIGN})
    pairs = {l: {v: {f: own[v] & (t.family == f).values & (t.level == l).values for f in families} for v in NEW} for l in LEVELS}
    capture, kind = {e: (t.exp_id == e).values for e in t.exp_id.unique()}, {k: (t.seen_kind == k).values for k in ("seen", "new", "none")}
    others_attack = np.zeros(len(t), bool)  # units of a new device while another new device attacks
    for _, g in t[new].groupby("exp_id", sort=False):
        others_attack[g.index] = g.ts.isin(set(g.ts[g.family != D.BENIGN])) & (g.family == D.BENIGN)
    groups = lambda mask: [g for _, g in t[mask].groupby(["exp_id", "device_id"], sort=False)]  # noqa: E731
    rare_events, attacks = groups(rare & new), groups(new & in_window)

    def short(x, good=good):
        fpr = {v: rate(x, good & own[v]) for v in NEW}
        rec = {l: {v: {f: rate(x, hit & m) for f, m in c.items()} for v, c in pairs[l].items()} for l in LEVELS}
        per_device = {l: {v: mean(list(c.values())) for v, c in rec[l].items()} for l in LEVELS}
        return {"fpr": fpr, "recall_by_pair": rec, "recall": {l: mean([c for v in rec[l].values() for c in v.values()]) for l in LEVELS},
                "balanced_accuracy": {l: mean([None if fpr[v] is None or per_device[l][v] is None else (per_device[l][v] + 1 - fpr[v]) / 2 for v in NEW]) for l in LEVELS}}

    def full(x):
        r = short(x)
        hours = {v: (base & ~echo & ~rare & own[v]).sum() * m3.UNIT_S / 3600 for v in NEW}
        after_rare = short(x, good & ~t.rare_echo.values)  # the classifiers' window still holds the rare activity for 16 s
        return {**r, "without_16s_after_rare": {k: after_rare[k] for k in ("fpr", "balanced_accuracy")}, "condemned": [v for v in NEW if (r["fpr"][v] or 0) > CONDEMNED],
                "recall_whole_window": {l: mean([rate(x, in_window & m) for c in pairs[l].values() for m in c.values()]) for l in LEVELS},
                "alarms_per_hour": {v: float(np.mean([f[good & own[v]].sum() for f in x])) / hours[v] if hours[v] else None for v in NEW},
                "fpr_all_units": {v: rate(x, base & ~echo & ~rare & own[v]) for v in NEW}, "fpr_with_rare": {v: rate(x, base & active & ~echo & own[v]) for v in NEW},
                "fpr_echo": {v: rate(x, base & active & echo & own[v]) for v in NEW}, "fpr_by_activity": {k: {v: rate(x, good & m & own[v]) for v in NEW} for k, m in kind.items()},
                "fpr_while_another_attacks": rate(x, good & others_attack), "fpr_by_capture": {v: {e: rate(x, good & own[v] & m) for e, m in capture.items()} for v in NEW},
                "fpr_other_devices": {v: rate(x, good & m) for v, m in own.items() if v not in NEW}, "binary": binary(t, [pd.Series(f) for f in x], pd.Series(new & (good | hit))),
                "rare": [{"exp_id": g.exp_id.iloc[0], "device_id": g.device_id.iloc[0], "inside_observation": bool(g.watch.any()), "judged_units": int((g.judged & g.active).sum()),
                          "flagged_share": rate([f[g.index] for f in x], (g.judged & g.active).values)} for g in rare_events],
                "attacks": [first_flag(g, x) for g in attacks]}

    main, without = methods(t, threshold)
    return {"units": {v: int((good & own[v]).sum()) for v in NEW}, "methods": {**{n: full(x) for n, x in main.items()}, **{n: short(x) for n, x in without.items()}},
            "kinds_share": {v: {k: float(m[good & own[v]].mean()) if (good & own[v]).any() else None for k, m in kind.items()} for v in NEW}}


def mean(x):
    return None if not x or any(v is None for v in x) else float(np.mean(x))


def first_flag(g, flags):
    """One attack: seconds from the first unit that holds an attack packet to the END of the first flagged one, per training seed; None if none is flagged."""
    at, ts = g.index.values[g.holds.values], g.ts.values[g.holds.values]
    got = [ts[f[at]] for f in flags]
    return {"exp_id": g.exp_id.iloc[0], "device_id": g.device_id.iloc[0], "family": g.family.iloc[0], "level": g.level.iloc[0], "units": len(g), "units_with_packets": len(at),
            "recall": float(np.mean([f[at].mean() for f in flags])) if len(at) else None, "seconds_to_first_flag": [round(float(x[0] + m3.UNIT_S - ts[0]), 1) if len(x) else None for x in got]}


def verdict(by_set):
    """The rows of the protocol. by_set: {set: rates}. Each hypothesis is judged alone."""
    names, ok = sorted(by_set), lambda x, bound, sign: x is not None and bool(m3.meets(x, bound, sign))
    get = lambda n, m: by_set[n]["methods"][m]  # noqa: E731
    word = lambda rows: "supported" if all(rows.values()) else "not supported"  # noqa: E731
    fpr = {f"{n}/{v}": get(n, "profile")["fpr"][v] for n in names for v in NEW}
    few = sorted(f"{n}/{v}" for n in names for v in NEW if by_set[n]["units"][v] < MIN_UNITS)
    missed = {k for k, x in fpr.items() if not ok(x, MAX_FPR, -1)}
    one = "supported" if not missed and not few else "not supported" if not few or any(missed - {k} for k in few) else "inconclusive"
    two = {f"{n}/{l}": get(n, "profile")["recall"][l] for n in names for l in LEVELS}
    three = {}
    for n in names:
        p = get(n, "profile")["balanced_accuracy"]["usual"]
        for m in MODELS:
            c = get(n, m)["balanced_accuracy"]["usual"]
            three[f"{n}/{m}"] = None if p is None or c is None else p - c
    return {"E-P6-1": {"limit": MAX_FPR, "values": fpr, "too_few_units": few, "verdict": one},
            "E-P6-2": {"limit": MIN_RECALL, "values": two, "verdict": word({k: ok(x, MIN_RECALL[k.split("/")[1]], 1) for k, x in two.items()})},
            "E-P6-3": {"limit": MARGIN, "values": three, "verdict": word({k: ok(x, MARGIN, 1) for k, x in three.items()})}}


# ---- scoring

def score_set(ids, threshold):
    torch.set_num_threads(1)
    t = table(ids)
    u, spec = t[["exp_id", "device_id", "k", "family"]], H.all_models()["models"]
    prob = {}
    for n, paths in model_paths().items():
        for s, path in zip(p4.SEEDS, paths):
            z, d = m3.Frozen(path, "binary"), spec[MODELS[n]]
            x, unit, order = m3.inputs(d["data"], d["model"]["family"], z.scaler, ids, u)
            prob[f"{n}_s{s}"] = m3.decide(len(u), unit, order, z.predict(x))[:, 1]
    t = t.assign(**prob)
    return rates(t, threshold), t


def score():
    m3.refuse_second_scoring(OUT)
    fz = json.loads(p4.FROZEN.read_text())
    if (fz["features"], fz["observe_bins"], fz["min_spread"]) != (P.FEATURES, p4.OBSERVE, P.MIN_SPREAD) or fz["unseen_threshold"] != 0.5:
        raise ValueError("the code and p4_frozen.json disagree")
    about = {**{k: v for k, v in p4.committed(["models/tcn", "models/baselines", "testbed/scenarios"]).items() if k in ("commit", "p4_frozen_sha256")}, "registered": REGISTERED, "p6_sets_sha256": m3.sha256(SETS),
             "profile_threshold": fz["unseen_threshold"], "models": {n: [m3.sha256(q) for q in v] for n, v in model_paths().items()}}
    s, checked = sets(), preflight()
    with ProcessPoolExecutor(2) as ex:
        res = dict(zip(s, ex.map(score_set, s.values(), [fz["unseen_threshold"]] * 2)))
    v = verdict({k: x[0] for k, x in res.items()})

    def write(folder):
        m3.write_json(folder / "summary.json", {**about, "hypotheses": v})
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
