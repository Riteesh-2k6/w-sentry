"""Train the DAE on benign windows, pick a threshold on benign validation windows, score every split.
python -m models.autoencoder.train --config experiments/configs/<name>.json"""
import argparse
import json

import numpy as np
import torch
from torch import nn

from models.common.config import load_config, set_seed
from models.common.data import describe, prepare
from models.common.metrics import compute_metrics
from models.common.results import checkpoint_dir, write_results
from models.autoencoder.model import DAE


def scores(model, X):
    x = torch.from_numpy(X.reshape(len(X), -1))
    pf = model.per_feature_error(x, X.shape[1]).numpy()
    return pf.mean(1), pf


def evaluate(model, split, thr, features):
    if len(split["X"]) == 0:
        return {"n": 0}
    s, pf = scores(model, split["X"])
    pred = (s > thr).astype(int)
    p = s / (s + thr)  # monotone map to (0, 1), 0.5 at the threshold; ECE and Brier are computed on this
    m = compute_metrics(split["bin"], pred, p, ["benign", "attack"])
    m["score"] = {"threshold": float(thr), "benign_mean": float(s[split["bin"] == 0].mean()) if (split["bin"] == 0).any() else None,
                  "attack_mean": float(s[split["bin"] == 1].mean()) if (split["bin"] == 1).any() else None}
    m["per_feature_error"] = {"benign": dict(zip(features, pf[split["bin"] == 0].mean(0).round(4).tolist())) if (split["bin"] == 0).any() else None,
                              "attack": dict(zip(features, pf[split["bin"] == 1].mean(0).round(4).tolist())) if (split["bin"] == 1).any() else None}
    m["by_exp"] = {e: compute_metrics(split["bin"][split["exp"] == e], pred[split["exp"] == e], p[split["exp"] == e], ["benign", "attack"])
                   for e in sorted(set(split["exp"]))}
    return m


def fit(Xb, mc, tc, seed):
    """Train a DAE on benign windows Xb (W, N, F); any feature subset works, F is read from Xb."""
    x = torch.from_numpy(Xb.reshape(len(Xb), -1))
    model = DAE(x.shape[1], mc["hidden"], mc.get("dropout", 0.0))
    opt = torch.optim.Adam(model.parameters(), lr=tc["lr"], weight_decay=tc.get("weight_decay", 0.0))
    g = torch.Generator().manual_seed(seed)
    loss_fn, history = nn.MSELoss(), []
    for epoch in range(tc["epochs"]):
        model.train()
        perm, tot = torch.randperm(len(x), generator=g), 0.0
        for i in range(0, len(x), tc["batch_size"]):
            b = perm[i:i + tc["batch_size"]]
            noisy = DAE.corrupt(x[b], mc["noise_std"], mc.get("mask_prob", 0.0), g)
            loss = loss_fn(model(noisy), x[b])
            opt.zero_grad(); loss.backward(); opt.step()
            tot += loss.item() * len(b)
        history.append({"epoch": epoch, "train_loss": tot / len(x)})
        if tc.get("verbose", True) and (epoch % 20 == 0 or epoch == tc["epochs"] - 1):
            print(json.dumps(history[-1]))
    return model.eval(), history


def pick_threshold(model, val_benign, train_benign, q):
    if len(val_benign):
        return float(np.quantile(scores(model, val_benign)[0], q)), f"quantile {q} of {len(val_benign)} benign validation windows"
    return (float(np.quantile(scores(model, train_benign)[0], q)),
            f"no benign validation windows; quantile {q} of training scores (optimistic)")


def main(cfg):
    set_seed(cfg["seed"])
    data = prepare(cfg)
    print(describe(data))
    mc, tc = cfg["model"], cfg["train"]
    tr, va = data["splits"]["train"], data["splits"]["val"]
    Xb = tr["X"][tr["bin"] == 0]
    print(f"benign training windows: {len(Xb)} (attack windows in train ignored: {int(tr['bin'].sum())})")
    model, history = fit(Xb, mc, tc, cfg["seed"])
    val_benign = va["X"][va["bin"] == 0] if len(va["X"]) else np.zeros((0,) + Xb.shape[1:], np.float32)
    thr, thr_src = pick_threshold(model, val_benign, Xb, mc["threshold_quantile"])
    print(f"threshold = {thr:.4f} ({thr_src})")
    ckpt = checkpoint_dir(cfg, "autoencoder") / "dae.pt"
    torch.save({"state_dict": model.state_dict(), "threshold": thr, "config": {k: v for k, v in cfg.items() if not k.startswith("_")},
                "features": data["features"], "scaler_mean": data["scaler"].mean_.tolist(), "scaler_scale": data["scaler"].scale_.tolist()}, ckpt)
    metrics = {name: evaluate(model, data["splits"][name], thr, data["features"]) for name in ("train", "val", "test")}
    path = write_results(cfg, data, "dae", metrics, ckpt, {"threshold": thr, "threshold_source": thr_src, "history": history,
                                                           "params": sum(p.numel() for p in model.parameters())})
    t = metrics["test"]
    print(f"test: macro_f1={t.get('macro_f1')} per_class_f1={t.get('per_class_f1')} pr_auc={t.get('pr_auc')} ece={t.get('ece')}")
    print("wrote", path)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    main(load_config(ap.parse_args().config))
