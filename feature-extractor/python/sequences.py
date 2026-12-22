"""Device-level chronological sequences from labelled flows, built per split (ADR-004).

A split manifest (experiments/splits/<name>.json) lists exp_ids (and optionally device_ids)
per split. For each split, each experiment and each device, flows are ordered by
(start_ts, flow_id) and cut into windows of N flows with stride S. A window never crosses
an experiment, a device or a split. Only schema `feature` columns go into the feature
tensor; identifiers travel in a separate array. Output: one .npz per split when numpy
is importable, else one .json, under dataset/processed/sequences/<split name>/.

Window label: any flow attack -> 1, and the majority attack_family among its attack flows
(benign windows get family none).

Self-check (always run; --check only skips writing): every window has one exp_id and one
device_id, and no (exp_id, device_id) time interval appears in two splits.

Usage: python sequences.py SPLIT.json [--n 32] [--stride 8] [--out DIR] [--check]
"""
import csv
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

__version__ = "0.1.0"
ROOT = Path(__file__).resolve().parents[2]
SCHEMA_DIR = Path(__file__).resolve().parent.parent / "schema"


def feature_names(schema_version):
    # icmp_* columns are missing from 0.1.x flows.csv and read as -1 (the 0.2.0 value for non-ICMP flows)
    schema = json.loads((SCHEMA_DIR / f"flow_schema_v{schema_version}.json").read_text())
    return [f["name"] for f in schema["fields"] if f["role"] == "feature"]


def load_flows(exp_id, root=ROOT):
    path = root / "dataset" / "processed" / exp_id / "flows_labelled.csv"
    if not path.exists():
        raise SystemExit(f"{path} missing: run flowmeter.py then label_join.py for {exp_id}")
    return list(csv.DictReader(path.open(newline="")))


def windows_for(flows, n, stride, feats):
    """Yield (X rows, meta) for one device's chronological flows."""
    flows = sorted(flows, key=lambda r: (float(r["start_ts"]), int(r["flow_id"])))
    for i in range(0, len(flows) - n + 1, stride):
        chunk = flows[i:i + n]
        assert len({r["exp_id"] for r in chunk}) == 1 and len({r["device_id"] for r in chunk}) == 1, "window straddles exp/device"
        fams = Counter(r["attack_family"] for r in chunk if r["label"] == "attack")
        ids = [int(r["flow_id"]) for r in chunk]  # emission order != chronological order, so keep min/max
        yield ([[float(r.get(f) or -1) if f.startswith("icmp_") else float(r[f]) for f in feats] for r in chunk],
               {"device_id": chunk[0]["device_id"], "exp_id": chunk[0]["exp_id"],
                "flow_id_min": min(ids), "flow_id_max": max(ids),
                "start_ts": float(chunk[0]["start_ts"]), "end_ts": max(float(r["end_ts"]) for r in chunk),
                "label": int(bool(fams)), "family": fams.most_common(1)[0][0] if fams else "none"})


def build(split, n=None, stride=None, root=ROOT):
    n = n or split.get("window", {}).get("n", 32)
    stride = stride or split.get("window", {}).get("stride", 8)
    feats = feature_names(split.get("schema_version", "0.1.1"))
    out, intervals = {}, defaultdict(dict)  # intervals[(exp, dev)][split] = (start, end)
    for name, spec in split["splits"].items():
        X, meta, short = [], [], []
        for exp_id in spec["exp_ids"]:
            by_dev = defaultdict(list)
            for r in load_flows(exp_id, root):
                if spec.get("device_ids") is None or r["device_id"] in spec["device_ids"]:
                    by_dev[r["device_id"]].append(r)
            for dev, flows in sorted(by_dev.items()):
                ts = [float(r["start_ts"]) for r in flows] + [float(r["end_ts"]) for r in flows]
                intervals[(exp_id, dev)][name] = (min(ts), max(ts))
                if len(flows) < n:
                    short.append({"exp_id": exp_id, "device_id": dev, "flows": len(flows)})
                for x, m in windows_for(flows, n, stride, feats):
                    X.append(x); meta.append(m)
        out[name] = {"X": X, "meta": meta, "short_devices": short}
    self_check(out, intervals)
    return {"n": n, "stride": stride, "features": feats, "splits": out}


def self_check(out, intervals):
    # one exp_id and one device_id per window is asserted in windows_for; here: no (exp, device)
    # time interval may appear in two splits
    for key, per_split in intervals.items():
        names = sorted(per_split)
        for i, a in enumerate(names):
            for b in names[i + 1:]:
                (s1, e1), (s2, e2) = per_split[a], per_split[b]
                assert s1 > e2 or s2 > e1, f"{key} time interval appears in splits {a} and {b}"


def write(result, split_name, out_dir=None, root=ROOT):
    out_dir = Path(out_dir or root / "dataset" / "processed" / "sequences" / split_name)
    out_dir.mkdir(parents=True, exist_ok=True)
    try:
        import numpy as np
    except ImportError:  # ponytail: JSON fallback keeps the builder stdlib-only on the gateway
        np = None
    summary = {"sequences_version": __version__, "n": result["n"], "stride": result["stride"],
               "features": result["features"], "format": "npz" if np else "json", "splits": {}}
    for name, s in result["splits"].items():
        meta_cols = {k: [m[k] for m in s["meta"]] for k in
                     ("device_id", "exp_id", "flow_id_min", "flow_id_max", "start_ts", "end_ts", "label", "family")}
        if np:
            np.savez_compressed(out_dir / f"{name}.npz", X=np.asarray(s["X"], dtype=np.float32).reshape(-1, result["n"], len(result["features"])),
                                feature_names=np.asarray(result["features"]), **{k: np.asarray(v) for k, v in meta_cols.items()})
        else:
            (out_dir / f"{name}.json").write_text(json.dumps({"X": s["X"], "feature_names": result["features"], **meta_cols}))
        fam = Counter(m["family"] for m in s["meta"])
        summary["splits"][name] = {"windows": len(s["X"]), "attack_windows": sum(m["label"] for m in s["meta"]),
                                   "families": dict(sorted(fam.items())), "devices_with_fewer_than_n_flows": s["short_devices"]}
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    return summary, out_dir


if __name__ == "__main__":
    a = sys.argv[1:]
    if not a:
        sys.exit(__doc__)
    split = json.loads(Path(a[0]).read_text())
    opt = lambda k, d=None: a[a.index(k) + 1] if k in a else d
    res = build(split, int(opt("--n", 0)) or None, int(opt("--stride", 0)) or None)
    if "--check" in a:
        print(json.dumps({k: len(v["X"]) for k, v in res["splits"].items()}), "self-check passed")
    else:
        summary, out_dir = write(res, split["name"], opt("--out"))
        brief = {k: {"windows": v["windows"], "attack_windows": v["attack_windows"], "families": v["families"],
                     "devices_with_fewer_than_n_flows": len(v["devices_with_fewer_than_n_flows"])}
                 for k, v in summary["splits"].items()}
        print(json.dumps({"out_dir": str(out_dir), "n": res["n"], "stride": res["stride"], "format": summary["format"],
                          "splits": brief}, indent=2), "\nself-check passed; full summary in", out_dir / "summary.json")
