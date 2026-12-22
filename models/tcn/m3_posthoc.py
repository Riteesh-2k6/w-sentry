"""Post hoc, not pre-registered: which input makes the device-held-out TCN flag the unseen plug's benign bins?
python -m models.tcn.m3_posthoc   -> experiments/results/E-M3-TCN-7/plug_substitution.json

For each saved E-M3-TCN-2 binary checkpoint, one feature of every observed test bin is replaced by the median of
the benign training bins and the test part is scored again. Substitution shows sensitivity, not cause: features are correlated."""
import json

import numpy as np
import torch

from models.common.config import REPO_ROOT, load_config
from models.common.results import sha256
from models.tcn import m3
from models.tcn.m3_verdicts import binary_scores, load, ms, pooled
from models.tcn.model import TCN
from models.tcn.train import predict


def rates(model, X, y):
    _, pred = predict(model, X, np.zeros(len(X), int), "binary")
    return {"fpr": float(pred[y == 0].mean()), "recall": float(pred[y == 1].mean())}


def substitute(X, i, value):
    Z = X.copy()
    Z[..., i] = np.where(Z[..., -1] == 1, value, 0.0)  # masked bins stay zero
    return Z


def matched_plug():
    """H2's matched rows again, with the fixed-epoch capture model (E-M3-TCN-7 bin2) as the familiar model."""
    cap, dev = load(7, "bin2", "binary"), load(2, "device_held_out", "binary")
    exps = {k.split("|")[0] for k in cap[0]["test"]["by_exp_device"]}
    rows = lambda m: binary_scores(pooled(m["test"]["by_exp_device"], lambda e, d: e in exps and d in ("smart-plug-01", "unseen")))
    a, b = [rows(m) for m in cap], [rows(m) for m in dev]
    assert len({sum(x["counts"].values()) for x in a + b}) == 1
    out = {"familiar_model": a, "held_out_model": b, "macro_f1_drop": ms([x["macro_f1"] - y["macro_f1"] for x, y in zip(a, b)]),
           "familiar_fpr": ms([x["fpr"] for x in a]), "held_out_fpr": ms([x["fpr"] for x in b])}
    (REPO_ROOT / "experiments/results/E-M3-TCN-7/matched_plug.json").write_text(json.dumps(out, indent=1))
    print({k: out[k] for k in ("macro_f1_drop", "familiar_fpr", "held_out_fpr")})


def main():
    matched_plug()
    cfg = load_config("experiments/configs/m3_tcn_2_device_held_out.json")
    _, _, c = next(m3.runs(cfg))
    data = m3.prepare(c)
    tr, te, feats = data["splits"]["train"], data["splits"]["test"], data["features"][:-1]
    last = tr["X"][tr["bin"] == 0][:, -1]
    seen = last[last[:, -1] == 1]
    plug = te["X"][te["bin"] == 0][:, -1]
    plug = plug[plug[:, -1] == 1]
    med, sc = np.median(seen, 0), data["scaler"]
    raw = lambda x, i, q: float(np.percentile(x[:, i], q) * sc.scale_[i] + sc.mean_[i])
    out = {"note": __doc__.split("\n")[0], "benign_active_bins": {"train_devices": len(seen), "held_out_plug": len(plug)},
           "feature_quantiles": {f: {"train_median": raw(seen, i, 50), "train_p99": raw(seen, i, 99), "plug_median": raw(plug, i, 50), "plug_p95": raw(plug, i, 95)}
                                 for i, f in enumerate(feats)}, "seeds": {}}
    for s in cfg["seeds"]:
        p = REPO_ROOT / "models/tcn/checkpoints/E-M3-TCN-2" / f"device_held_out_binary_s{s}.pt"
        ck = torch.load(p)
        assert ck["features"] == data["features"]
        mc = ck["config"]["model"]
        model = TCN(len(data["features"]), mc["channels"], mc["kernel_size"], mc["dropout"], 1)
        model.load_state_dict(ck["state_dict"])
        out["seeds"][s] = {"checkpoint_sha256": sha256(p), "unchanged": rates(model, te["X"], te["bin"]),
                           "substituted": {f: rates(model, substitute(te["X"], i, med[i]), te["bin"]) for i, f in enumerate(feats)}}
        top = sorted(out["seeds"][s]["substituted"].items(), key=lambda kv: kv[1]["fpr"])[:3]
        print(s, out["seeds"][s]["unchanged"], top)
    path = REPO_ROOT / "experiments/results/E-M3-TCN-7/plug_substitution.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
