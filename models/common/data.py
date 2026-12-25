"""Minimal dataset loader: manifests + flows.csv -> labelled flows -> per-device chronological windows.

Interface follows docs/architecture/overview.md section 5 so Member 2's label join and
sequence builder (v2-ws2-features) can replace it: a window is N chronological flows of
one device, stride S, feature-role columns only; device id is passed separately.

Labelling (same rule as feature-extractor/python/label_join.py): a flow is an attack when it
overlaps an attack window and its endpoints are the window's attacker_ip and a target_ip (one
address or a CIDR list). The window comes from the attacker log's absolute *_begin/*_end events
(authoritative, see WS1 note); if the log is absent, from the
manifest offsets relative to the first captured packet, widened by label_slack_s.
Manifest start_utc is the orchestrator wall clock, not the first packet, so it is not used.

Splits: experiments/splits/<name>.json lists, per split, entries of the form
"exp_id" or {"exp_id": ..., "from_frac": 0.0, "to_frac": 0.7} (time slice of the
capture by flow start_ts, fractions of the capture span). Windows are cut per split
after the split (ADR-004), so none straddles a boundary.
"""
import json
import functools
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.preprocessing import StandardScaler

from .config import REPO_ROOT

sys.path.insert(0, str(REPO_ROOT / "feature-extractor/python"))
from label_join import ATTACK_BEGIN, ATTACK_END, pair_matches, port_matches  # noqa: E402

def load_schema(version="0.1.0"):
    return json.loads((REPO_ROOT / f"feature-extractor/schema/flow_schema_v{version}.json").read_text())


def feature_names(schema):
    return [f["name"] for f in schema["fields"] if f["role"] == "feature"]


SCHEMA = load_schema()
FEATURES = feature_names(SCHEMA)  # the 0.1.0 default; prepare() takes data.flow_schema (or a top-level schema_version)
BENIGN = "benign"


def load_manifest(exp_id, root=REPO_ROOT):
    return json.loads((Path(root) / "dataset/manifests" / f"{exp_id}.json").read_text())


def attack_windows(manifest, root=REPO_ROOT, first_ts=None, slack_s=3.0):
    """Absolute [t_begin, t_end] attack windows with attacker/target ip and label."""
    out = []
    exp_id = manifest["exp_id"]
    log = Path(root) / "dataset/raw" / exp_id / "logs/attacker-01.log"
    events = {}
    if log.exists():
        for line in log.read_text().splitlines():
            if "{" not in line:
                continue
            ev = json.loads(line[line.index("{"):])
            if ev.get("event") in ATTACK_BEGIN + ATTACK_END:
                kind, edge = ev["event"].rsplit("_", 1)
                events.setdefault(kind, {})[edge] = ev["ts"]
    for w in manifest.get("label_windows", []):
        rec = {"label": w["label"], "attacker_ip": w["attacker_ip"], "target_ip": w["target_ip"],
               "attacker_port_range": w.get("attacker_port_range"), "claimed_ip": w.get("claimed_ip")}
        if "start_ts" in w and "end_ts" in w:  # orchestrator-resolved absolute window (manifest is canonical)
            rec.update(t_begin=w["start_ts"], t_end=w["end_ts"], source="manifest:" + w.get("source", "absolute"))
            out.append(rec)
            continue
        pair = next((v for v in events.values() if "begin" in v and "end" in v), None)
        if pair:
            rec.update(t_begin=pair["begin"], t_end=pair["end"], source="attacker_log")
        else:
            if first_ts is None:
                raise ValueError(f"{exp_id}: no attacker log and no first_ts for offset fallback")
            rec.update(t_begin=first_ts + w["start_offset_s"] - slack_s,
                       t_end=first_ts + w["end_offset_s"] + slack_s, source="manifest_offsets_from_first_packet")
        out.append(rec)
    return out


def resolve_device(ip_a, ip_b, inventory, lan_prefix):
    """Device that owns the flow: the inventory endpoint on the IoT LAN, gateway last."""
    cands = [ip for ip in (ip_a, ip_b) if ip in inventory]
    if not cands:
        return "unknown"
    cands.sort(key=lambda ip: (inventory[ip]["role"] == "gateway", not ip.startswith(lan_prefix)))
    return inventory[cands[0]]["device_id"]


@functools.lru_cache(maxsize=None)
def load_flows(exp_id, root=REPO_ROOT, lan_prefix="10.10.1.", slack_s=3.0, device_rule="lan_endpoint"):
    """flows.csv + manifest -> DataFrame with exp_id, device_id, label columns.
    device_rule "initiator": the device is ip_a's, as in label_join.py and timebins.py, whatever the subnets are (E-M3-CMP)."""
    root = Path(root)
    m = load_manifest(exp_id, root)
    df = pd.read_csv(root / "dataset/processed" / exp_id / "flows.csv")
    df[FEATURES] = df[FEATURES].fillna(0.0)
    inventory = {d["ip"]: d for d in m["devices"]}
    df["exp_id"] = exp_id
    df["device_id"] = ([inventory[a]["device_id"] if a in inventory else "unknown" for a in df.ip_a] if device_rule == "initiator"
                       else [resolve_device(a, b, inventory, lan_prefix) for a, b in zip(df.ip_a, df.ip_b)])
    df["label"] = m.get("label_default", BENIGN)
    for w in attack_windows(m, root, first_ts=float(df.start_ts.min()), slack_s=slack_s):
        # label_join's rule: pair match (target_ip may be comma-separated CIDRs, scan_host) and the flow overlaps the window
        pair = np.array([pair_matches({a, b}, w) for a, b in zip(df.ip_a, df.ip_b)], bool)
        if w["attacker_port_range"]:
            pair &= np.array([port_matches(r, w) for r in df[["ip_a", "port_a", "port_b", "proto"]].to_dict("records")], bool)
        hit = (df.start_ts <= w["t_end"]) & (df.end_ts >= w["t_begin"]) & pair
        df.loc[hit, "label"] = w["label"]
    return df.sort_values(["device_id", "start_ts", "flow_id"]).reset_index(drop=True)


PLACEHOLDER = "UNRESOLVED:"  # UNRESOLVED:<attack_family>:s<seed>, a registered capture that does not exist yet


def is_placeholder(exp_id):
    return isinstance(exp_id, str) and exp_id.startswith(PLACEHOLDER)


def read_split(path, parts=None):
    """Split file as written, limited to `parts` (data.parts, e.g. a pilot without test); refuses placeholder captures."""
    spec = json.loads(Path(path).read_text())
    if "splits" in spec:
        if parts:
            spec["splits"] = {k: v for k, v in spec["splits"].items() if k in parts}
        bad = {k: [e for e in v["exp_ids"] if is_placeholder(e)] for k, v in spec["splits"].items()}
        if any(bad.values()):
            raise ValueError(f"{path}: unresolved captures, refusing to train: {({k: v for k, v in bad.items() if v})}")
    return spec


def load_split(path, parts=None):
    """Split file -> {train, val, test: [entry]}, entry = {exp_id, from_frac?, to_frac?, device_ids?}.

    Two file formats: the smoke format (top-level train/val/test lists of exp_id or
    {exp_id, from_frac, to_frac}) and the builder format of experiments/splits/README.md
    ({"splits": {name: {"exp_ids", "device_ids"}}}, used by the identity splits).
    """
    spec = read_split(path, parts)
    if "splits" in spec:
        return {name: [{"exp_id": e, "device_ids": s.get("device_ids", [])} for e in s["exp_ids"]]
                for name, s in ((n, spec["splits"].get(n, {"exp_ids": []})) for n in ("train", "val", "test"))}
    return {name: [e if isinstance(e, dict) else {"exp_id": e} for e in spec.get(name, [])] for name in ("train", "val", "test")}


def check_disjoint(pairs):
    """{split: [(exp_id, device_id)]}: a pair spans its whole capture, so it may appear in one split only (ADR-004)."""
    names = list(pairs)
    bad = sorted({p for i, a in enumerate(names) for b in names[i + 1:] for p in set(pairs[a]) & set(pairs[b])})
    if bad:
        raise ValueError(f"(capture, device) in more than one split: {bad}")


def select_entry(df, entry):
    """Rows of one capture inside the entry's time slice (fractions of the capture span), and of its devices if listed."""
    sub = df[df.exp_id == entry["exp_id"]]
    if entry.get("device_ids"):
        sub = sub[sub.device_id.isin(entry["device_ids"])]
    lo, hi = entry.get("from_frac", 0.0), entry.get("to_frac", 1.0)
    if (lo, hi) == (0.0, 1.0):
        return sub
    t0, t1 = sub.start_ts.min(), sub.start_ts.max()
    span = max(t1 - t0, 1e-9)
    t_lo, t_hi = t0 + lo * span, t0 + hi * span
    keep = (sub.start_ts >= t_lo) & ((sub.start_ts < t_hi) if hi < 1.0 else (sub.start_ts <= t_hi))
    return sub[keep]


def build_windows(df, X_scaled, n, stride, pad_short=True, label_mode="last"):
    """Per (exp_id, device_id) chronological windows of n flows, stride s.

    Returns X (W, n, F), labels (W,), device ids (W,), exp ids (W,), flow id lists.
    A device stream shorter than n yields one left-zero-padded window when pad_short.
    """
    Xs, labels, devs, exps, fids = [], [], [], [], []
    for (exp, dev), idx in df.groupby(["exp_id", "device_id"], sort=True).indices.items():
        idx = idx[np.argsort(df.start_ts.values[idx], kind="stable")]
        lab = df.label.values[idx]
        fid = df.flow_id.values[idx]
        starts = list(range(0, len(idx) - n + 1, stride))
        if not starts and pad_short:
            starts = [len(idx) - n]  # negative start = left padding
        for s in starts:
            lo = max(s, 0)
            block = X_scaled[idx[lo:s + n]]
            if s < 0:
                block = np.vstack([np.zeros((-s, block.shape[1]), block.dtype), block])
            win_lab = lab[lo:s + n]
            if label_mode == "last":
                y = win_lab[-1]
            else:  # any attack flow marks the window with the most common attack label
                att = [l for l in win_lab if l != BENIGN]
                y = max(set(att), key=att.count) if att else BENIGN
            Xs.append(block); labels.append(y); devs.append(dev); exps.append(exp); fids.append(fid[lo:s + n].tolist())
    if not Xs:
        return np.zeros((0, n, X_scaled.shape[1]), np.float32), np.array([], str), np.array([], str), np.array([], str), []
    return np.stack(Xs).astype(np.float32), np.array(labels), np.array(devs), np.array(exps), fids


def window_aggregate(X):
    """Window -> flat vector: mean, std, min, max per feature plus the last flow."""
    return np.concatenate([X.mean(1), X.std(1), X.min(1), X.max(1), X[:, -1, :]], axis=1)


def prepare(cfg):
    """Config -> dict of splits with scaled flows, windows, binary and multi-class targets."""
    d = cfg["data"]
    if d.get("representation", "flows") == "timebins":
        return prepare_timebins(cfg)
    root = REPO_ROOT / d.get("dataset_root", ".")
    split = load_split(REPO_ROOT / d["split"], d.get("parts"))
    exp_ids = sorted({e["exp_id"] for entries in split.values() for e in entries})
    flows = pd.concat([load_flows(e, root, d.get("lan_prefix", "10.10.1."), d.get("label_slack_s", 3.0),
                                  d.get("device_rule", "lan_endpoint")) for e in exp_ids],
                      ignore_index=True)
    parts = {name: pd.concat([select_entry(flows, e) for e in entries], ignore_index=True) if entries
             else flows.iloc[0:0] for name, entries in split.items()}
    if not any("from_frac" in e or "to_frac" in e for entries in split.values() for e in entries):  # whole captures only
        check_disjoint({name: set(zip(df.exp_id, df.device_id)) for name, df in parts.items()})
    schema = load_schema(d.get("flow_schema", cfg.get("schema_version", SCHEMA["version"])))
    drop = d.get("exclude_features", [])  # feature ablation (E-PORT-3, E-M3-*-4)
    if set(drop) - set(feature_names(schema)):
        raise ValueError(f"exclude_features not in schema {schema['version']}: {sorted(set(drop) - set(feature_names(schema)))}")
    feats = [f for f in feature_names(schema) if f not in drop]
    if any(df[feats].isna().any().any() for df in parts.values()):
        raise ValueError("NaN in the feature matrix")
    scaler = StandardScaler().fit(parts["train"][feats].values.astype(np.float64))  # train only
    labels = [BENIGN] + sorted({l for df in parts.values() for l in df.label} - {BENIGN})
    devices = {dev: i + 1 for i, dev in enumerate(sorted(set(parts["train"].device_id)))}  # 0 = unseen
    out = {"features": feats, "labels": labels, "devices": devices, "scaler": scaler, "split": split,
           "window": {"n": d["window_n"], "stride": d["window_stride"]},
           "schema_version": schema["version"], "splits": {}}  # the file feats are derived from
    for name, df in parts.items():
        F = scaler.transform(df[feats].values.astype(np.float64)).astype(np.float32) if len(df) else np.zeros((0, len(feats)), np.float32)
        X, y, dev, exp, fids = build_windows(df, F, d["window_n"], d["window_stride"], d.get("pad_short", True), d.get("label_mode", "last"))
        out["splits"][name] = {
            "flows": df, "F": F,
            "flow_y": np.array([labels.index(l) for l in df.label]), "flow_bin": (df.label.values != BENIGN).astype(int),
            "X": X, "y": np.array([labels.index(l) for l in y], int), "bin": (y != BENIGN).astype(int),
            "dev": np.array([devices.get(v, 0) for v in dev], int), "device": np.asarray(dev), "exp": exp, "flow_ids": fids,
            "counts": {"flows": {k: int(v) for k, v in df.label.value_counts().items()},
                       "windows": {str(k): int(v) for k, v in zip(*np.unique(y, return_counts=True))} if len(y) else {}},
        }
    return out


def bin_windows(rows, feats, scaler, n, stride, label_mode="last"):
    """Per (exp_id, device_id) bin sequence -> windows of n bins ending at every stride-th bin, last bin always.

    Features are scaled with the train scaler, then empty bins are zeroed again and the mask is
    appended as the last channel, so a masked zero is distinguishable from a scaled zero.
    The first n-1 windows of a sequence are left-padded with masked zeros.
    Returns X (W, n, F+1), mask (W, n), family label per window, device ids, exp ids, last bin index.
    """
    Xs, masks, labs, devs, exps, last = [], [], [], [], [], []
    seqs = {}
    for r in rows:  # builder order: exp, device, bin_index
        seqs.setdefault((r["exp_id"], r["device_id"]), []).append(r)
    for (exp, dev), seq in seqs.items():
        m = np.array([r["active"] for r in seq], np.float32)
        F = scaler.transform(np.array([[r[f] for f in feats] for r in seq], np.float64)).astype(np.float32) * m[:, None]
        Z = np.vstack([np.zeros((n - 1, F.shape[1] + 1), np.float32), np.hstack([F, m[:, None]])])
        fam = [r["attack_family"] if r["label"] else BENIGN for r in seq]
        for end in sorted(range(len(seq) - 1, -1, -stride)):
            Xs.append(Z[end:end + n]); masks.append(Z[end:end + n, -1])
            win = fam[max(0, end - n + 1):end + 1]
            att = [f for f in win if f != BENIGN]
            labs.append(fam[end] if label_mode == "last" else (max(set(att), key=att.count) if att else BENIGN))
            devs.append(dev); exps.append(exp); last.append(seq[end]["bin_index"])
    if not Xs:
        return np.zeros((0, n, len(feats) + 1), np.float32), np.zeros((0, n), np.float32), np.array([], str), np.array([], str), np.array([], str), np.array([], int)
    return np.stack(Xs), np.stack(masks), np.array(labs), np.array(devs), np.array(exps), np.array(last)


def prepare_timebins(cfg):
    """Time-bin representation (ADR-008): same split-dict contract as prepare(), windows of n bins.

    Reads a builder-format split manifest (experiments/splits/README.md) and calls
    feature-extractor/python/timebins.py; the scaler is fit on active train bins only.
    X has the timebin feature columns plus a trailing `active` mask channel.
    """
    import sys
    sys.path.insert(0, str(REPO_ROOT / "feature-extractor/python"))
    import timebins

    d = cfg["data"]
    split = read_split(REPO_ROOT / d["split"], d.get("parts"))
    res = timebins.build(split, d["bin_s"], root=REPO_ROOT / d.get("dataset_root", "."))
    feats = timebins.FEATURES
    parts = {name: res["splits"][name]["rows"] if name in res["splits"] else [] for name in ("train", "val", "test")}
    active = [[r[f] for f in feats] for r in parts["train"] if r["active"]]
    scaler = StandardScaler().fit(np.array(active, np.float64))  # train, observed bins only
    labels = [BENIGN] + sorted({r["attack_family"] for rows in parts.values() for r in rows if r["label"]})
    devices = {dev: i + 1 for i, dev in enumerate(sorted({r["device_id"] for r in parts["train"]}))}  # 0 = unseen
    n, stride = d["window_n"], d.get("window_stride", 1)
    out = {"features": feats + ["active"], "labels": labels, "devices": devices, "scaler": scaler, "split": split,
           "window": {"n": n, "stride": stride, "bin_s": d["bin_s"], "unit": "bins"}, "representation": "timebins",
           "schema_version": f"timebin {res['schema_version']}", "splits": {}}
    for name, rows in parts.items():
        X, mask, y, dev, exp, last = bin_windows(rows, feats, scaler, n, stride, d.get("label_mode", "last"))
        out["splits"][name] = {
            "X": X, "mask": mask, "y": np.array([labels.index(l) for l in y], int), "bin": (y != BENIGN).astype(int),
            "dev": np.array([devices.get(v, 0) for v in dev], int), "device": np.asarray(dev), "exp": exp, "last_bin": last,
            "digest": res["splits"][name]["digest"] if name in res["splits"] else None,
            "counts": {"bins": {str(k): int(v) for k, v in zip(*np.unique([r["attack_family"] if r["label"] else BENIGN for r in rows], return_counts=True))} if rows else {},
                       "active_bins": int(sum(r["active"] for r in rows)),
                       "windows": {str(k): int(v) for k, v in zip(*np.unique(y, return_counts=True))} if len(y) else {}},
        }
    return out


def describe(data):
    lines = [f"features={len(data['features'])} labels={data['labels']} devices_in_train={len(data['devices'])} window n={data['window']['n']} stride={data['window']['stride']}"]
    for name, s in data["splits"].items():
        unit = "flows" if "flows" in s["counts"] else "bins"
        lines.append(f"  {name}: {unit}={s['counts'][unit]} windows={s['counts']['windows']}")
    return "\n".join(lines)
