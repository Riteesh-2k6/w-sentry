"""Capture-, device- and family-held-out evaluation on matched units (E-M3-CMP-3, exploratory). Protocol: experiments/configs/m3_heldout_protocol.md.

python -m models.compare.heldout splits   write experiments/splits/heldout_*.json
python -m models.compare.heldout train    648 fits, at most 6 processes; a finished fit is not repeated
python -m models.compare.heldout score SPLIT    one split, single process, into experiments/results/E-M3-CMP-3/; without SPLIT: join the ten into summary.json
"""
import argparse
import json
from concurrent.futures import ProcessPoolExecutor

import numpy as np
import torch

from models.common import data as D
from models.common.config import REPO_ROOT, load_config
from models.compare import logreg, m3
from models.tcn.m3_verdicts import ms

EXP = "E-M3-CMP-3"
SPLITS = REPO_ROOT / "experiments/splits"
FAMILIES = ["flood_tcp", "flood_udp", "flood_icmp", "scan_port", "scan_host", "mqtt_auth_abuse", "mqtt_topic_abuse"]
PORT_SCAN_S7 = "exp_20261222T042651Z_attack_port_scan_v3"  # attacker-01, seed 7, in no part of the base split
OWN_ATTACKS = {"smart-plug-01": ["exp_20261222T041209Z_attack_from_plug_to_broker", "exp_20261222T044708Z_attack_from_plug_to_broker_s11",
                                 "exp_20261222T045023Z_attack_from_plug_to_broker_s13"],
               "plc-poller-01": ["exp_20261222T042225Z_attack_from_poller_scan"], "attacker-01": []}
TOO_FEW = 10


def base():
    s = json.loads((SPLITS / "identity_phase3b_h1a.json").read_text())["splits"]
    return {k: list(v["exp_ids"]) for k, v in s.items()}


def family(e):
    return D.load_manifest(e)["attack_family"]


def build_splits():
    """{name: split file}. `held_out` says what the test must not share with train and validation."""
    b, out = base(), {}
    devices = sorted({d["device_id"] for e in b["train"] + b["val"] + b["test"] for d in D.load_manifest(e)["devices"]} | {"unknown"})

    def split(name, train, val, test, held, why, drop=None):
        keep = [d for d in devices if d != drop] if drop else None
        only = [held["device"]] if "device" in held else None
        out[name] = {"name": f"heldout_{name}", "description": f"{why} Protocol: experiments/configs/m3_heldout_protocol.md (E-M3-CMP-3, exploratory).", "schema_version": "0.2.0",
                     "window": {"n": 32, "stride": 8}, "held_out": held,
                     "splits": {"train": {"exp_ids": train, "device_ids": keep}, "val": {"exp_ids": val, "device_ids": keep}, "test": {"exp_ids": test, "device_ids": only}}}

    everything = b["train"] + b["val"] + b["test"] + [PORT_SCAN_S7]
    for f in FAMILIES:
        rest = [e for e in everything if family(e) == f and e not in b["test"]]
        split(f"family_{f}", [e for e in b["train"] if family(e) != f], [e for e in b["val"] if family(e) != f], b["test"] + rest, {"family": f},
              f"{f} is absent from train and validation. Test: the seed-17 captures, then every other phase-3 capture of the family.")
    for d, own in OWN_ATTACKS.items():
        train, val = [e for e in b["train"] if e not in own], [e for e in b["val"] if e not in own]
        if d == "plc-poller-01":
            train.append(PORT_SCAN_S7)
        split(f"device_{d}", train, val, b["test"] + own, {"device": d}, f"{d} has no row in train or validation, and no test capture is in either.", drop=d)
        if d != "attacker-01":  # its reference is the frozen capture-held-out model
            split(f"device_{d}_ref", train, val, b["test"] + own, {"device": d, "reference": True}, f"Reference for heldout_device_{d}: same captures, the rows of {d} kept in train and validation.")
    return out


def assert_leak_free(spec):
    """Rule 1: no test capture in train or validation. Rule 2: no held-out family capture there, and the held-out device not selected."""
    s, held = spec["splits"], spec["held_out"]
    seen = set(s["train"]["exp_ids"]) | set(s["val"]["exp_ids"])
    shared = seen & set(s["test"]["exp_ids"])
    if shared or set(s["train"]["exp_ids"]) & set(s["val"]["exp_ids"]):
        raise ValueError(f"{spec['name']}: captures in two parts: {sorted(shared)}")
    if "family" in held and any(family(e) == held["family"] for e in seen):
        raise ValueError(f"{spec['name']}: {held['family']} is in train or validation")
    if "device" in held and not held.get("reference"):
        for part in ("train", "val"):
            if s[part]["device_ids"] is None or held["device"] in s[part]["device_ids"]:
                raise ValueError(f"{spec['name']}: {held['device']} is in {part}")


def assert_rows_leak_free(spec, data):
    """The same two rules on the rows that the loader really hands to the model."""
    test, held = set(spec["splits"]["test"]["exp_ids"]), spec["held_out"]
    for part in ("train", "val"):
        p = data["splits"][part]
        exps, devs, labels = set(p["exp"]), set(p["device"]), {data["labels"][i] for i in p["y"]}
        if "flows" in p:
            exps, devs, labels = exps | set(p["flows"].exp_id), devs | set(p["flows"].device_id), labels | set(p["flows"].label)
        if exps & test or held.get("family") in labels or (not held.get("reference") and held.get("device") in devs):
            raise ValueError(f"{spec['name']}/{part}: held-out rows reached the model")


def split_cfg(cfg, name):
    """The registered configuration on another split; no model points at the E-M3-TCN-8 checkpoints."""
    models = {m: {k: v for k, v in s.items() if k != "checkpoints"} for m, s in cfg["models"].items()}
    return {**cfg, "models": models, "exp_id": f"{EXP}/runs/{name}", "split": f"experiments/splits/heldout_{name}.json",
            "note": "Held-out evaluation, exploratory. Protocol: experiments/configs/m3_heldout_protocol.md"}


def fit(job):
    cfg, model, task, seed = job
    spec = json.loads((REPO_ROOT / cfg["split"]).read_text())
    assert_leak_free(spec)
    data = m3.prepared(json.dumps(m3.run_cfg(cfg, model, task, seed)["data"], sort_keys=True))  # the object m3.fit trains on
    assert_rows_leak_free(spec, data)
    return f"{spec['name']} {m3.fit(job)}"


def all_models():
    a, b = load_config(m3.CONFIG), load_config(logreg.CONFIG)
    return {**a, "models": {**a["models"], **b["models"]}}


def train(workers):
    cfg = all_models()
    jobs = [(split_cfg(cfg, n), m, t, s) for n in build_splits() for m in cfg["models"] for t in cfg["tasks"] for s in cfg["seeds"]]
    captures = sorted({e for spec in build_splits().values() for p in spec["splits"].values() for e in p["exp_ids"]})
    m3.preflight(cfg, captures)
    print(len(captures), "captures passed the preflight;", len(jobs), "fits", flush=True)
    with ProcessPoolExecutor(workers) as ex:
        for i, r in enumerate(ex.map(fit, jobs, chunksize=6)):
            if i % 54 == 53:
                print(i + 1, r, flush=True)
    runs = {}
    for c, m, t, s in jobs:
        r = json.loads((m3.RESULTS / c["exp_id"] / f"{m}_{t}_s{s}/metrics.json").read_text())
        runs[f"{c['exp_id'].split('/')[-1]}/{m}/{t}/s{s}"] = {
            "sha256": r["checkpoint"]["sha256"], "split_sha256": m3.sha256(REPO_ROOT / c["split"]), "best_epoch": r.get("best_epoch"), "epochs_run": r.get("epochs_run"),
            "train_macro_f1": r["metrics"]["train"]["macro_f1_present"], "val_macro_f1": r["metrics"]["val"]["macro_f1_present"]}
    m3.write_json(m3.RESULTS / EXP / "training.json", runs)


def reading(recall, fpr, n):
    if n < TOO_FEW:
        return "too few units"
    word = "found" if recall >= 0.8 else "missed" if recall <= 0.2 else "partly"
    return "flagged with everything else" if word == "found" and fpr > 0.05 else word


def measure(pred, fam, mask, target, labels, task):
    """Per seed: detection recall on the units in `target`, benign FPR and macro-F1 on all units in `mask`."""
    y = (fam > 0).astype(int) if task == "binary" else fam
    out = []
    for p in pred:
        s = m3.scores(y[mask], p[mask], m3.names(labels, task))
        out.append({"recall": float((p[mask & target] > 0).mean()) if (mask & target).any() else None, "fpr": s["fpr_benign"], "macro_f1": s["macro_f1_present"]})
    return {k: ms([r[k] for r in out]) if out[0][k] is not None else None for k in ("recall", "fpr", "macro_f1")}


def predictions(cfg, frozen, exp_ids, labels):
    """evaluate_set with every model's classes mapped to the full label list (a held-out model knows fewer)."""
    u, pred, _ = m3.evaluate_set(cfg, frozen, exp_ids)
    for (m, t, s), p in pred.items():
        if t == "multiclass":
            to = np.array([labels.index(x) for x in frozen[m, t, s].labels])
            pred[m, t, s] = np.where(p >= 0, to[p], -1)
    return u, pred


def score(name):
    cfg, frozen, _ = logreg.nine()
    labels, runs = next(iter(frozen.values())).labels, json.loads((m3.RESULTS / EXP / "training.json").read_text())
    torch.set_num_threads(1)
    specs, s17, folder = build_splits(), base()["test"], m3.RESULTS / EXP
    scored = [n for n, x in specs.items() if not x["held_out"].get("reference")]
    if name is None:
        result = {"status": "exploratory: every capture has been scored before", "reading_rule": f"binary recall over all units of all test captures, >= {TOO_FEW} attack units; FPR on the identical units",
                  "splits": {n: json.loads((folder / f"split_{n}.json").read_text()) for n in scored}}
        m3.write_json(folder / "summary.json", result)
        return
    if name not in scored:
        raise SystemExit(f"one of {scored}")
    m3.preflight(cfg, specs[name]["splits"]["test"]["exp_ids"])

    def trained(name):
        c, out = split_cfg(cfg, name), {}
        for m in c["models"]:
            for t in c["tasks"]:
                for s in c["seeds"]:
                    p = m3.ckpt_path(c, m, t, s)
                    if m3.sha256(p) != runs[f"{name}/{m}/{t}/s{s}"]["sha256"]:
                        raise ValueError(f"{p} is not the trained file")
                    out[m, t, s] = m3.Frozen(p, t)
        return out

    spec = specs[name]
    exp_ids, held = spec["splits"]["test"]["exp_ids"], spec["held_out"]
    u, pred = predictions(cfg, trained(name), exp_ids, labels)
    ref_models = trained(name + "_ref") if name + "_ref" in specs else frozen
    same = np.isin(u.exp_id, s17) if "family" in held or ref_models is frozen else np.ones(len(u), bool)  # units the reference never trained on
    ur, ref = predictions(cfg, ref_models, exp_ids, labels)
    assert ur.equals(u)
    fam = u.family.map(labels.index).values
    rows = np.ones(len(u), bool) if "family" in held else (u.device_id == held["device"]).values
    target = (u.family == held["family"]).values if "family" in held else (fam > 0)
    common = np.logical_and.reduce([pred[m, "binary", 0] >= 0 for m in cfg["models"]])
    r = {"held_out": held, "units": {"identical": {k: int(v) for k, v in u.family[rows & same].value_counts().sort_index().items()},
                                     "all_test_captures": {k: int(v) for k, v in u.family[rows].value_counts().sort_index().items()}}, "models": {}}
    for m in cfg["models"]:
        for t in cfg["tasks"]:
            P, R = [pred[m, t, s] for s in cfg["seeds"]], [ref[m, t, s] for s in cfg["seeds"]]
            e = r["models"].setdefault(m, {})[t] = {}
            for view, vis in (("all", np.ones(len(u), bool)), ("common", common)):
                mask = rows & same & vis
                a, b = measure(P, fam, mask, target, labels, t), measure(R, fam, mask, target, labels, t)
                e[view] = {"attack_units": int((mask & target).sum()), "benign_units": int((mask & (fam == 0)).sum()), "held_out": a, "reference": b,
                           "macro_f1_difference": ms(np.array(a["macro_f1"]["values"]) - np.array(b["macro_f1"]["values"])),
                           "fpr_difference": ms(np.array(a["fpr"]["values"]) - np.array(b["fpr"]["values"]))}
            wide = rows & target
            per = {x: float(np.mean([(p[wide & (u.exp_id == x).values] > 0).mean() for p in P])) for x in sorted(set(u.exp_id[wide]))}
            e["all_test_captures"] = {"attack_units": int(wide.sum()), "recall": ms([float((p[wide] > 0).mean()) for p in P]), "recall_by_capture": per,
                                      "capture_range": [min(per.values()), max(per.values())]}
            if held.get("device") == "attacker-01":
                e["recall_by_family"] = {f: {"n": int((rows & (u.family == f).values).sum()), "known_family": f in ("flood_tcp", "scan_port"),
                                             "recall": ms([float((p[rows & (u.family == f).values] > 0).mean()) for p in P])} for f in FAMILIES}
            e["reading"] = reading(e["all_test_captures"]["recall"]["mean"], e["all"]["held_out"]["fpr"]["mean"], int(wide.sum())) if t == "binary" else None
    m3.write_json(folder / f"split_{name}.json", r)
    m3.dump_set(folder / "units", name, {"units": r["units"]}, u, pred)
    print(name, r["units"], *(f"\n  {m:12s} recall {v['binary']['all_test_captures']['recall']['mean']:.2f} (identical {v['binary']['all']['held_out']['recall']['mean']:.2f}, ref {v['binary']['all']['reference']['recall']['mean']:.2f})"
                              f"  FPR {v['binary']['all']['held_out']['fpr']['mean']:.4f} (ref {v['binary']['all']['reference']['fpr']['mean']:.4f})  macro-F1 {v['binary']['all']['held_out']['macro_f1']['mean']:.3f}"
                              f" (ref {v['binary']['all']['reference']['macro_f1']['mean']:.3f})  {v['binary']['reading']}" for m, v in r["models"].items()), flush=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("step", choices=["splits", "train", "score"])
    ap.add_argument("split", nargs="?", help="score only")
    ap.add_argument("--workers", type=int, default=6)
    a = ap.parse_args()
    if a.step == "splits":
        for n, s in build_splits().items():
            assert_leak_free(s)
            m3.write_json(SPLITS / f"heldout_{n}.json", s)
    elif a.step == "train":
        train(a.workers)
    else:
        score(a.split)
