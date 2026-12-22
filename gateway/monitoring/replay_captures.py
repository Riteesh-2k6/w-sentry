"""Recorded captures -> time bins -> TCN adapter -> policy engine -> dry-run nftables text, on a simulated clock.

Dry run on captures that are already scored: exploratory policy results, not a detection result and
not a real-time measurement. The clock is the end time of each bin.

    python gateway/monitoring/replay_captures.py [--data-root DIR] [--jobs 4]

DIR (this checkout by default) holds dataset/manifests/<exp>.json, dataset/raw/<exp>/<exp>.pcap and dataset/processed/<exp>/flows_labelled.csv; both are hash-checked.
Writes experiments/results/E-M4-1 (E-M3-TCN-8, three training seeds), E-M4-2 (smart plug absent from training,
with and without the unknown-device rule) and E-M4-3 (sensitivity; nothing was chosen from it).
"""
import argparse
import json
import re
import sys
import tempfile
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for _p in (ROOT, ROOT / "gateway", ROOT / "feature-extractor/python"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))
from enforcement.nft_dryrun import apply  # noqa: E402
from monitoring.replay import replay  # noqa: E402
from policy.engine import PolicyEngine, inventory_from_manifest, protected_from_manifest  # noqa: E402

LAST_ALLOWED = "20261222T124000Z"  # later captures belong to a registered test that has not been scored
GATEWAY_UPSTREAM = "10.10.2.254"   # testbed/network/docker-compose.yml; not in the manifests
ENGINEERING = ["10.10.2.22"]
EXTRA = ["exp_20261222T042651Z_attack_port_scan_v3"]  # in no part of the E-M3-TCN-8 split
BIN_S = 2.0
# Each safeguard on its own. "none" is close to engine 0.1.0: every hit counts, 3 hits restrict, 6 isolate.
OLD = {"every_bin": True, "evidence_span_s": BIN_S, "limit_units": 3, "isolate_units": 6, "alert_only_families": []}
SAFEGUARDS = {"none": (False, OLD), "abstain on empty last bin": (True, OLD),
              "topic abuse can only alert": (False, {**OLD, "alert_only_families": ["mqtt_topic_abuse"]}),
              "disjoint windows, 2 and 4": (False, {"alert_only_families": []}), "all (default)": (True, {})}
GRID = [(p, span, limit, isolate) for p in (0.5, 0.85, 0.95) for span in (2.0, 8.0, 16.0) for limit, isolate in ((2, 3), (2, 4), (3, 6))]


def check_allowed(exp_id):
    m = re.fullmatch(r"exp_(\d{8}T\d{6}Z)_(.+)", exp_id)
    if not m or m[1] > LAST_ALLOWED or re.search(r"_s(19|23)|_[abc]$", m[2]):
        raise PermissionError(f"{exp_id}: not a phase-3 or seed-17 capture; it may belong to an unscored registered test")
    return exp_id


def manifest_path(exp_id):
    return ROOT / "dataset/manifests" / f"{exp_id}.json"


def load_rows(exp_id, data_root):
    """Time-bin rows of one capture in the order a gateway would see them, plus its attack (or None)."""
    import timebins
    from models.common.results import sha256
    check_allowed(exp_id)
    m = json.loads(manifest_path(exp_id).read_text())
    if sha256(Path(data_root) / m["pcap"]["path"]) != m["pcap"]["sha256"]:
        raise ValueError(f"{exp_id}: PCAP hash differs from the manifest")
    if sha256(Path(data_root) / m["labels"]["labelled"]) != m["labels"]["labelled_sha256"]:
        raise ValueError(f"{exp_id}: flows_labelled.csv hash differs from the manifest")
    rows, info = timebins.exp_bins(exp_id, BIN_S, None, data_root)
    attack = None
    if info["windows"]:
        w = info["windows"][0]
        attack = {"family": w["label"], "device": next(d["device_id"] for d in m["devices"] if d["ip"] == w["attacker_ip"]),
                  "start": w["start_ts"], "end": max(x["end_ts"] for x in info["windows"])}
    return rows, attack


def events_of(adapter, rows):
    """[(row label, DetectionEvent)] in time order, the same with a prediction instead of the abstention on empty bins,
    and confusion counts. Checks the stream against the batch windows the model was scored on."""
    import numpy as np
    import torch
    from models.common.data import bin_windows
    adapter.history.clear()
    order = sorted(rows, key=lambda r: (r["bin_index"], r["device_id"]))
    out = [(r["label"], adapter.push(r)) for r in order]
    X, _, _, devs, _, last = bin_windows(rows, adapter_features(), adapter.scaler, adapter.n, 1)
    with torch.no_grad():
        z = adapter.net(torch.from_numpy(X))
        soft = torch.softmax(z.double(), 1)
        P = 1 - soft[:, 0] if adapter.task == "multiclass" else torch.sigmoid(z[:, 0])
        cls = z.argmax(1) if adapter.task == "multiclass" else (P >= 0.5).int()
    ref = {(d, int(b)): i for i, (d, b) in enumerate(zip(devs, last))}
    forced = []
    for r, (label, ev) in zip(order, out):
        i = ref[(r["device_id"], r["bin_index"])]
        if "binary" in ev:
            assert np.isclose(ev["binary"]["p_attack"], float(P[i]), atol=1e-5), "stream differs from batch"
        elif ev["abstain"]["reason"] == "no_active_bin_at_end":
            ev = {**{k: v for k, v in ev.items() if k != "abstain"}, "binary": {"p_attack": min(1.0, max(0.0, float(P[i])))}}
            if adapter.task == "multiclass":
                ev["multiclass"] = dict(zip(adapter.labels, soft[i].tolist()))
        forced.append((label, ev))
    names = adapter.labels if adapter.task == "multiclass" else ["benign", "attack"]
    truth = {(r["device_id"], r["bin_index"]): ("attack" if adapter.task == "binary" else r["attack_family"]) if r["label"] else "benign" for r in rows}
    conf = defaultdict(Counter)
    for d, b, c in zip(devs, last, cls.tolist()):
        conf[d][f"{truth[(d, int(b))]}>{names[c]}"] += 1
    return out, forced, {d: dict(c) for d, c in conf.items()}


def adapter_features():
    import timebins
    return timebins.FEATURES


def run_policy(exp_id, events, attack, log=None, every_bin=False, **cfg):
    """One capture through a fresh engine. every_bin shrinks each window to its end, so evidence_span_s alone sets what counts as disjoint."""
    man = manifest_path(exp_id)
    eng = PolicyEngine(protected_from_manifest(man) | {GATEWAY_UPSTREAM}, ENGINEERING, inventory=inventory_from_manifest(man), log_path=log, **cfg)
    acts, rules, abst, commands = Counter(), Counter(), Counter(), 0
    first, benign, held = {}, defaultdict(Counter), Counter()
    false_restrictions = []
    for label, ev in events:
        if every_bin:
            ev = {**ev, "window": {**ev["window"], "start_ts": ev["ts"]}}
        d = eng.handle(ev)
        dev = d["device_id"]
        acts[d["action"]] += 1
        rules[d["rule"]] += 1
        if ev.get("abstain"):
            abst[ev["abstain"]["reason"]] += 1
        r = apply(d, eng.allowlist)
        assert not r["error"] and not r["applied"], r
        commands += len(r["commands"])
        restricts = d["enforce"] and d["action"] in ("rate_limit", "block_temp", "isolate_device")
        if label:
            stage = {"R-EVID-1": "observe", "R-EVID-ALERT": "alert", "R-EVID-LIMIT": "rate_limit", "R-EVID-ISOLATE": "isolate_device"}.get(d["rule"])
            if stage:
                t = round(d["ts"] - attack["start"], 2)
                first.setdefault("observe", t)
                first.setdefault(stage, t)
        else:
            benign[dev]["bins"] += 1
            benign[dev]["hits"] += d["rule"] in ("R-EVID-1", "R-EVID-ALERT", "R-EVID-LIMIT", "R-EVID-ISOLATE")
            benign[dev]["alerts"] += d["rule"] == "R-EVID-ALERT"
            if restricts:
                false_restrictions.append({"device": dev, "action": d["action"], "s_after_attack_end": round(d["ts"] - attack["end"], 2)
                                           if attack and dev == attack["device"] else None, "reason": d["reason"]})
            if dev in eng.restricted():
                held[dev] += BIN_S
    eng.close()
    return {"attack": attack and {"family": attack["family"], "device": attack["device"], "length_s": round(attack["end"] - attack["start"], 1),
                                  "s_from_start_to": {k: first.get(k) for k in ("observe", "alert", "rate_limit", "isolate_device")}},
            "decisions": dict(acts), "rules": dict(rules), "abstained": dict(abst), "nft_commands": commands,
            "benign_bins": {d: dict(c) for d, c in benign.items()}, "restrictions_triggered_by_benign_bins": false_restrictions,
            "benign_bin_seconds_under_restriction": dict(held)}


def summarise(per_capture):
    """Totals over captures of one model and one split part."""
    att = [r["attack"] for r in per_capture.values() if r["attack"]]
    ben = Counter()
    for r in per_capture.values():
        for d, c in r["benign_bins"].items():
            who = "attack_device_benign_bins" if r["attack"] and d == r["attack"]["device"] else "benign_device_bins"
            for k, v in c.items():
                ben[f"{who}_{k}"] += v
    fr = [(r["attack"] and f["device"] == r["attack"]["device"], f) for r in per_capture.values() for f in r["restrictions_triggered_by_benign_bins"]]
    held = [(r["attack"] and d == r["attack"]["device"], s) for r in per_capture.values() for d, s in r["benign_bin_seconds_under_restriction"].items()]
    return {"captures": len(per_capture), "attacks": len(att),
            "attacks_reaching": {k: sum(a["s_from_start_to"][k] is not None for a in att) for k in ("observe", "alert", "rate_limit", "isolate_device")},
            "s_from_start_to": {k: sorted(a["s_from_start_to"][k] for a in att if a["s_from_start_to"][k] is not None) for k in ("observe", "alert", "rate_limit", "isolate_device")},
            **ben, "false_restrictions_benign_devices": sum(not a for a, _ in fr), "false_restrictions_attack_device": sum(bool(a) for a, _ in fr),
            "restricted_s_benign_devices": sum(s for a, s in held if not a), "restricted_s_attack_device_in_benign_bins": sum(s for a, s in held if a)}


def model_job(args):
    """All captures for one checkpoint."""
    import torch
    from inference.tcn_adapter import TcnAdapter
    torch.set_num_threads(1)
    exp, run, data, parts, assume_known, grid = args
    metrics = ROOT / "experiments/results" / exp / run / "metrics.json"
    adapter = TcnAdapter(metrics, ROOT / "models/tcn/checkpoints" / exp / f"{run}.pt")
    trained = set(adapter.known_devices)
    adapter.known_devices |= set(assume_known)
    scored = json.loads(metrics.read_text())["metrics"]["test"]["by_exp_device"]
    out, sens, matched = {}, {}, 0
    events, forced = {}, {}
    for e, (rows, attack) in data.items():
        events[e], forced[e], conf = events_of(adapter, rows)
        for d, c in conf.items():
            key = f"{e}|{d if d in trained else 'unseen'}"
            if key in scored:
                assert scored[key] == c, f"{run} {key}: does not reproduce the saved confusion counts"
                matched += 1
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / "decisions.jsonl"
            out[e] = run_policy(e, events[e], attack, str(log))
            rep = replay(str(log))
            assert rep["mismatches"] == 0 and rep["decisions"] == len(rows), rep
    for p, span, limit, isolate in grid:
        per = {e: run_policy(e, ev, data[e][1], every_bin=span < 16, p_threshold=p, evidence_span_s=span, limit_units=limit, isolate_units=isolate)
               for e, ev in events.items()}
        sens[f"p>={p:g} span={span:g}s limit={limit} isolate={isolate}"] = {n: summarise({e: per[e] for e in es}) for n, es in parts.items()}
    for name, (abstain, cfg) in SAFEGUARDS.items() if grid else ():
        per = {e: run_policy(e, (events if abstain else forced)[e], data[e][1], **cfg) for e in data}
        sens[f"safeguard: {name}"] = {n: summarise({e: per[e] for e in es}) for n, es in parts.items()}
    return run, {"checkpoint_sha256": adapter.sha256, "confusions_reproduced": matched, "summary": {n: summarise({e: out[e] for e in es}) for n, es in parts.items()},
                 "captures": out}, sens


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data-root", default=ROOT)
    ap.add_argument("--jobs", type=int, default=4)
    a = ap.parse_args()
    split = lambda n: json.loads((ROOT / f"experiments/splits/identity_phase3b_{n}.json").read_text())["splits"]
    h1a, dho = split("h1a"), split("device_held_out")
    parts1 = {**{n: h1a[n]["exp_ids"] for n in ("train", "val", "test")}, "in_no_part": EXTRA}
    parts2 = {"test": dho["test"]["exp_ids"]}
    exps = sorted({e for p in (parts1, parts2) for es in p.values() for e in es})
    runs = lambda v: [f"{v}_{t}_s{s}" for t in ("binary", "multiclass") for s in (0, 1, 2)]
    with ProcessPoolExecutor(a.jobs) as ex:
        data = dict(zip(exps, ex.map(load_rows, exps, [a.data_root] * len(exps))))
        pick = lambda parts: {e: data[e] for es in parts.values() for e in es}
        jobs = [("E-M3-TCN-8", r, pick(parts1), parts1, [], GRID) for r in runs("h1a")]
        plug = ["smart-plug-01"]
        jobs += [("E-M3-TCN-2", r, pick(parts2), parts2, k, []) for k in ([], plug) for r in runs("device_held_out")]
        res = list(ex.map(model_job, jobs))
    note = "dry run on captures already scored; exploratory; simulated clock (end of each 2 s bin); no real-time claim"
    write = lambda name, obj: ((ROOT / "experiments/results" / name).mkdir(parents=True, exist_ok=True),
                               (ROOT / "experiments/results" / name / "summary.json").write_text(json.dumps({"exp_id": name, "note": note, **obj}, indent=1) + "\n", newline="\n"))
    write("E-M4-1", {"parts": parts1, "runs": {r: o for r, o, _ in res[:6]}})
    write("E-M4-2", {"parts": parts2, "runs": {r: o for r, o, _ in res[6:12]}, "unknown_device_rule_removed": {r: o for r, o, _ in res[12:]}})
    write("E-M4-3", {"parts": parts1, "runs": {r: s for r, _, s in res[:6]}})


if __name__ == "__main__":
    main()
