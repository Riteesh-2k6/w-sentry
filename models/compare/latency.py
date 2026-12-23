"""Cost of the frozen models on this machine: size, operations, single-thread CPU latency. Under a minute.

python -m models.compare.latency [--out experiments/results/E-M3-CMP-1/latency.json]

Laptop CPU numbers. They are not edge-device numbers and support no real-time claim. Inputs are the rows of two seed-17 captures
(benign and SYN flood), already scaled in memory; extraction from the PCAP is timed apart and is in no model's number.
"""
import argparse
import json
import os
import platform
import tempfile
import time

os.environ.setdefault("OMP_NUM_THREADS", "1")

import numpy as np  # noqa: E402
import torch  # noqa: E402
from torch import nn  # noqa: E402

from models.common import data as D  # noqa: E402
from models.common.config import REPO_ROOT, load_config  # noqa: E402
from models.compare import m3  # noqa: E402
import timebins  # noqa: E402

EXPS = ["exp_20261222T112716Z_benign_all_devices_v3_s17", "exp_20261222T113031Z_attack_syn_flood_v3_s17"]
WARMUP, REPEATS = 20, 200


def macs(net, X):
    """Multiply-accumulates of one input (convolutions and the linear head; bias, activation and masking not counted)."""
    n, hooks = [0], []

    def hook(mod, _, out):
        n[0] += (out.shape[-1] * mod.in_channels * mod.out_channels * mod.kernel_size[0]) if isinstance(mod, nn.Conv1d) else mod.in_features * mod.out_features
    for mod in net.modules():
        if isinstance(mod, (nn.Conv1d, nn.Linear)):
            hooks.append(mod.register_forward_hook(hook))
    with torch.no_grad():
        net(torch.from_numpy(X[:1]))
    for h in hooks:
        h.remove()
    return n[0]


def nodes_visited(clf, X):
    """Mean nodes on the decision path per input, summed over trees (leaves included), and the total node count."""
    if hasattr(clf, "estimators_"):
        return float(clf.decision_path(X)[0].sum() / len(X)), int(sum(t.tree_.node_count for t in clf.estimators_))
    df = clf.booster_.trees_to_dataframe()
    depth = dict(zip(df.node_index, df.node_depth))
    leaves = clf.predict(X, pred_leaf=True)
    return float(np.mean([sum(depth[f"{t}-L{l}"] for t, l in enumerate(row)) for row in leaves])), len(df)


def timed(fn, warmup=WARMUP, repeats=REPEATS):
    ms = []
    for i in range(warmup + repeats):
        t = time.perf_counter_ns()
        fn(i)
        ms.append((time.perf_counter_ns() - t) / 1e6)
    return {"median_ms": round(float(np.median(ms[warmup:])), 4), "p95_ms": round(float(np.percentile(ms[warmup:], 95)), 4)}


def main(out):
    start = time.time()
    torch.set_num_threads(1)
    cfg = load_config(m3.CONFIG)
    frozen = m3.load_frozen(cfg)
    sizes = json.loads(m3.FROZEN.read_text())
    rec = {"machine": {"cpu": platform.processor(), "system": platform.platform(), "python": platform.python_version(), "torch": torch.__version__, "threads": 1},
           "note": "laptop CPU, not an edge device; seed-0 models; warm-up discarded", "warmup": WARMUP, "repeats": REPEATS, "models": {}}
    # extraction first: the bins cache would hide it
    span = sum(D.load_manifest(e)["capture"]["duration_s"] for e in EXPS)
    ext = {}
    tmp = tempfile.mkdtemp()
    for label, fn in (("bins_2s", lambda e: timebins.exp_bins(e, 2.0)), ("bins_1s", lambda e: timebins.exp_bins(e, 1.0)),
                      ("flows", lambda e: timebins.flowmeter.extract(REPO_ROOT / D.load_manifest(e)["pcap"]["path"], os.path.join(tmp, "f.csv")))):
        t = time.perf_counter()
        for e in EXPS:
            fn(e)
        ext[label] = {"seconds": round(time.perf_counter() - t, 3), "ms_per_captured_second": round((time.perf_counter() - t) / span * 1000, 3)}
    rec["feature_extraction"] = {"captured_seconds": round(span, 1), **ext, "note": "offline Python reference extractor over whole captures, PCAP parsing included; bins also read "
                                 "flows_labelled.csv, flows also writes the CSV. Not part of any model latency below"}
    u = m3.units(EXPS)
    ticks = u.groupby("exp_id").k.max().add(1).sum()
    for m, spec in cfg["models"].items():
        fz = frozen[m, "binary", 0]
        X, unit, _ = m3.inputs(spec["data"], spec["model"]["family"], fz.scaler, EXPS, u)
        # realistic batch: everything one 2 s tick of the whole network needs, at the 95th percentile over ticks
        tick = u.exp_id.values[unit[unit >= 0]] + "|" + u.k.values[unit[unit >= 0]].astype(str)
        per_tick = np.concatenate([np.unique(tick, return_counts=True)[1], np.zeros(max(0, ticks - len(set(tick))), int)])
        batch = int(np.ceil(np.percentile(per_tick, 95)))
        r = rec["models"][m] = {"input_shape": list(X.shape[1:]), "outputs_per_2s_tick": {"mean": round(float(per_tick.mean()), 2), "p95": batch, "max": int(per_tick.max())}}
        for t in cfg["tasks"]:
            f = frozen[m, t, 0]
            q = r[t] = {"bytes": sizes[f"{m}/{t}/s0"]["bytes"]}
            if hasattr(f, "net"):
                q["params"], q["macs_per_input"] = sum(p.numel() for p in f.net.parameters()), macs(f.net, X)
            else:
                f.clf.set_params(n_jobs=1)
                q["nodes_visited_per_input"], q["nodes_total"] = nodes_visited(f.clf, X[::7])
            rng = np.random.default_rng(0)
            one, many = rng.integers(0, len(X), WARMUP + REPEATS), rng.integers(0, len(X) - batch, WARMUP + REPEATS)
            q["batch_1"] = timed(lambda i: f.predict(X[one[i]:one[i] + 1]))
            q[f"batch_{batch}"] = timed(lambda i: f.predict(X[many[i]:many[i] + batch]))
    rec["wall_seconds"] = round(time.time() - start, 1)
    m3.write_json(out, rec)
    print(f"{'model':11s} {'head':10s} {'bytes':>9s} {'params/nodes':>12s} {'MACs/visits':>11s}  batch 1 median/p95 ms   tick batch median/p95 ms")
    for m, r in rec["models"].items():
        for t in cfg["tasks"]:
            q, b = r[t], r["outputs_per_2s_tick"]["p95"]
            one, tick = q["batch_1"], q[f"batch_{b}"]
            print(f"{m:11s} {t:10s} {q['bytes']:9d} {q.get('params', q.get('nodes_total')):12d} {q.get('macs_per_input', q.get('nodes_visited_per_input')):11.0f}  "
                  f"{one['median_ms']:.3f} / {one['p95_ms']:.3f}          {tick['median_ms']:.3f} / {tick['p95_ms']:.3f} (n={b})")
    print(json.dumps(rec["feature_extraction"]), f"\nwall {rec['wall_seconds']} s")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default=REPO_ROOT / "experiments/results/E-M3-CMP-1/latency.json")
    main(ap.parse_args().out)
