"""Inference adapter (L3): time bins of one device in, one DetectionEvent (iface 0.2) per bin out.

The adapter emits evidence or says why it abstains. It names no action (ADR-005).

    adapter = TcnAdapter("experiments/results/E-M3-TCN-8/h1a_multiclass_s0/metrics.json",
                         "models/tcn/checkpoints/E-M3-TCN-8/h1a_multiclass_s0.pt")
    event = adapter.push(row)      # row: one timebins.py row, bins of a device in order

It refuses to start (CheckpointMismatch) unless the checkpoint is the one recorded in the committed
metrics.json: same sha256, feature list in the same order as today's time-bin schema, same window.
Windows, scaling and padding come from models/common/data.bin_windows, the code that built the training windows.
"""
import hashlib
import io
import json
import math
import sys
from collections import deque
from pathlib import Path
from types import SimpleNamespace

import numpy as np
import torch

ROOT = Path(__file__).resolve().parents[2]
for _p in (ROOT, ROOT / "feature-extractor/python"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))
import timebins  # noqa: E402
from models.common.data import bin_windows  # noqa: E402
from models.tcn.model import TCN  # noqa: E402

IFACE_VERSION = "0.2"
SCHEMA_VERSION = f"timebin {timebins.SCHEMA['version']}"


class CheckpointMismatch(ValueError):
    """The checkpoint is not the registered one, or does not fit the current feature schema."""


def _require(ok, what):
    if not ok:
        raise CheckpointMismatch(what)


class TcnAdapter:
    def __init__(self, metrics_path, checkpoint_path):
        reg = json.loads(Path(metrics_path).read_text())
        raw = Path(checkpoint_path).read_bytes()
        self.sha256 = hashlib.sha256(raw).hexdigest()
        _require(self.sha256 == reg["checkpoint"]["sha256"], f"checkpoint sha256 {self.sha256} is not the registered {reg['checkpoint']['sha256']}")
        ck = torch.load(io.BytesIO(raw), map_location="cpu", weights_only=True)
        _require(reg["schema_version"] == SCHEMA_VERSION, f"trained on {reg['schema_version']}, this code builds {SCHEMA_VERSION}")
        want = timebins.FEATURES + ["active"]
        _require(ck["features"] == want == reg["data"]["features"], "feature list or order differs from the time-bin schema")
        mean, scale = np.array(ck["scaler_mean"], np.float64), np.array(ck["scaler_scale"], np.float64)
        _require(mean.shape == scale.shape == (len(timebins.FEATURES),) and np.isfinite(mean).all() and np.isfinite(scale).all() and (scale > 0).all(),
                 "scaler does not fit the feature list")
        w, mc = reg["data"]["window"], ck["config"]["model"]
        d = ck["config"]["data"]
        _require(d.get("representation") == "timebins" and (d["window_n"], d["bin_s"]) == (w["n"], w["bin_s"]), "window differs from the registered one")
        _require(not mc.get("device_dim"), "device-conditioned model")
        _require(ck["labels"] == reg["data"]["labels"] and ck["labels"][0] == "benign", "labels or their order differ from the registered ones")
        self.task, self.labels, self.n, self.bin_s = mc["task"], ck["labels"], w["n"], float(w["bin_s"])
        self.known_devices = set(ck["devices"])          # devices in the training data
        self.scaler = SimpleNamespace(transform=lambda F: (F - mean) / scale)
        self.net = TCN(len(want), mc["channels"], mc["kernel_size"], mc["dropout"], 1 if self.task == "binary" else len(self.labels))
        self.net.load_state_dict(ck["state_dict"])       # strict: every weight, no extra one
        self.net.eval()
        self.model = {"name": "tcn", "version": reg["exp_id"], "id": f"{reg['exp_id']}/{reg['model']}",
                      "checkpoint_sha256": self.sha256, "schema_version": SCHEMA_VERSION, "task": self.task}
        self.history = {}                                # device -> last n bins

    def push(self, row):
        """One DetectionEvent for one new bin."""
        row = row if isinstance(row, dict) else {}
        dev = row.get("device_id")
        if not isinstance(dev, str):
            dev, row = "unknown", {**row, "device_id": "unknown"}
        try:
            t0 = float(row["bin_start_ts"])
            if not math.isfinite(t0):
                raise ValueError("bin_start_ts is not finite")
        except (KeyError, TypeError, ValueError, OverflowError) as e:   # without a time there is no event the engine could place
            self.history.pop(dev, None)
            return self._event(row, None, [], abstain=("malformed_input", f"bin_start_ts: {e}"))
        if dev not in self.known_devices:
            return self._event(row, t0, [], abstain=("unknown_device", f"{dev} is not in the training data"))
        seq = self.history.setdefault(dev, deque(maxlen=self.n))
        try:
            idx, active = int(row["bin_index"]), row["active"]
            vals = [float(row[f]) for f in timebins.FEATURES]
            if active not in (0, 1) or not all(map(math.isfinite, vals)) or (not active and any(vals)):
                raise ValueError("non-finite value, bad active flag, or features in an empty bin")
        except (KeyError, TypeError, ValueError, OverflowError) as e:
            seq.clear()                                  # this bin would sit in the next n - 1 windows
            return self._event(row, t0, [], abstain=("malformed_input", f"{type(e).__name__}: {e}"))
        if seq and (idx != seq[-1]["bin_index"] + 1 or abs(t0 - float(seq[-1]["bin_start_ts"]) - self.bin_s) > 0.01):
            last = seq[-1]["bin_index"]
            if idx > last:                               # start again after the hole; a late or repeated bin changes nothing
                seq.clear()
                seq.append(row)
            return self._event(row, t0, [], abstain=("bin_gap", f"bin {idx} at {t0} after bin {last}"))
        seq.append(row)
        if not active:
            return self._event(row, t0, seq, abstain=("no_active_bin_at_end", "no traffic in the last bin"))
        rows = [{**r, "exp_id": "", "label": 0, "attack_family": "none"} for r in seq]
        with np.errstate(over="ignore", invalid="ignore"):
            X = bin_windows(rows, timebins.FEATURES, self.scaler, self.n, self.n)[0][-1:]
        with torch.no_grad():
            z = self.net(torch.from_numpy(X))
            p = (torch.sigmoid(z) if self.task == "binary" else torch.softmax(z, 1))[0].double().tolist()
        if not np.isfinite(X).all() or not all(map(math.isfinite, p)):
            seq.clear()
            return self._event(row, t0, [], abstain=("non_finite_output", "value out of range after scaling"))
        return self._event(row, t0, seq, p=p)

    def _event(self, row, t0, seq, p=None, abstain=None):
        end = None if t0 is None else round(t0 + self.bin_s, 6)
        ev = {"iface_version": IFACE_VERSION, "ts": end, "device_id": row.get("device_id"), "flow_ids": [],
              "window": {"n": self.n, "stride": 1, "unit": "bins", "bin_s": self.bin_s, "start_ts": None if end is None else round(end - self.n * self.bin_s, 6),
                         "end_ts": end, "bins_seen": len(seq), "active_bins": sum(r["active"] for r in seq)},
              "model": self.model, "uncertainty": {"calibrated": False}}
        if abstain:
            ev["abstain"] = {"reason": abstain[0], "detail": abstain[1]}
        elif self.task == "binary":
            ev["binary"] = {"p_attack": p[0]}
        else:
            ev["multiclass"] = dict(zip(self.labels, p))
            ev["binary"] = {"p_attack": min(1.0, max(0.0, 1.0 - p[0]))}
        return ev
