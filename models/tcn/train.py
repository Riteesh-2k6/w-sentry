"""Train and evaluate the TCN from a config. python -m models.tcn.train --config experiments/configs/<name>.json"""
import argparse
import json

import numpy as np
import torch
from torch import nn

from models.common.config import load_config, set_seed
from models.common.data import describe, prepare
from models.common.metrics import compute_metrics
from models.common.results import checkpoint_dir, write_results
from models.tcn.model import TCN


def predict(model, X, dev, task):
    model.eval()
    with torch.no_grad():
        logits = model(torch.from_numpy(X), torch.from_numpy(dev))
    if task == "binary":
        p = torch.sigmoid(logits[:, 0]).numpy()
        return p, (p >= 0.5).astype(int)
    p = torch.softmax(logits, 1).numpy()
    return p, p.argmax(1)


def evaluate(model, split, task, labels):
    if len(split["X"]) == 0:
        return {"n": 0}
    y = split["bin"] if task == "binary" else split["y"]
    p, pred = predict(model, split["X"], split["dev"], task)
    names = ["benign", "attack"] if task == "binary" else labels
    m = compute_metrics(y, pred, p, names)
    m["by_exp"] = {e: compute_metrics(y[split["exp"] == e], pred[split["exp"] == e], p[split["exp"] == e], names)
                   for e in sorted(set(split["exp"]))}
    return m


def main(cfg):
    set_seed(cfg["seed"])
    data = prepare(cfg)
    print(describe(data))
    mc, task = cfg["model"], cfg["model"].get("task", "binary")
    n_out = 1 if task == "binary" else len(data["labels"])
    model = TCN(len(data["features"]), mc["channels"], mc["kernel_size"], mc["dropout"], n_out,
                n_devices=len(data["devices"]), device_dim=mc.get("device_dim", 0))
    rf = model.receptive_field()
    print(f"TCN receptive field = {rf} flows (window n = {data['window']['n']}; dilations {model.dilations}, kernel {mc['kernel_size']}); "
          f"params = {sum(p.numel() for p in model.parameters())}")
    if rf < data["window"]["n"]:
        print("  note: receptive field is shorter than the window; the earliest flows cannot influence the output")
    tr, va = data["splits"]["train"], data["splits"]["val"]
    X, dev = torch.from_numpy(tr["X"]), torch.from_numpy(tr["dev"])
    if task == "binary":
        y = torch.from_numpy(tr["bin"]).float()
        pos = max(float(y.sum()), 1.0)
        loss_fn = nn.BCEWithLogitsLoss(pos_weight=torch.tensor((len(y) - pos) / pos)) if mc.get("class_weight", True) else nn.BCEWithLogitsLoss()
    else:
        y = torch.from_numpy(tr["y"]).long()
        w = torch.tensor([1.0 / max((y == k).sum().item(), 1) for k in range(n_out)])
        loss_fn = nn.CrossEntropyLoss(weight=w / w.sum() * n_out if mc.get("class_weight", True) else None)
    opt = torch.optim.Adam(model.parameters(), lr=cfg["train"]["lr"], weight_decay=cfg["train"].get("weight_decay", 0.0))
    bs, best, best_state, bad = cfg["train"]["batch_size"], float("inf"), None, 0
    g = torch.Generator().manual_seed(cfg["seed"])
    history = []
    for epoch in range(cfg["train"]["epochs"]):
        model.train()
        perm, tot = torch.randperm(len(X), generator=g), 0.0
        for i in range(0, len(X), bs):
            b = perm[i:i + bs]
            out = model(X[b], dev[b])
            loss = loss_fn(out[:, 0], y[b]) if task == "binary" else loss_fn(out, y[b])
            opt.zero_grad(); loss.backward(); opt.step()
            tot += loss.item() * len(b)
        rec = {"epoch": epoch, "train_loss": tot / len(X)}
        if len(va["X"]):
            model.eval()
            with torch.no_grad():
                vo = model(torch.from_numpy(va["X"]), torch.from_numpy(va["dev"]))
                vy = torch.from_numpy(va["bin"]).float() if task == "binary" else torch.from_numpy(va["y"]).long()
                rec["val_loss"] = (loss_fn(vo[:, 0], vy) if task == "binary" else loss_fn(vo, vy)).item()
            if rec["val_loss"] < best - 1e-6:
                best, best_state, bad = rec["val_loss"], {k: v.clone() for k, v in model.state_dict().items()}, 0
            else:
                bad += 1
        history.append(rec)
        if epoch % 10 == 0 or epoch == cfg["train"]["epochs"] - 1:
            print(json.dumps(rec))
        if bad >= cfg["train"].get("patience", 10**9):
            print(f"early stop at epoch {epoch}")
            break
    if best_state:
        model.load_state_dict(best_state)
    ckpt = checkpoint_dir(cfg, "tcn") / "tcn.pt"
    torch.save({"state_dict": model.state_dict(), "config": {k: v for k, v in cfg.items() if not k.startswith("_")},
                "features": data["features"], "labels": data["labels"], "devices": data["devices"],
                "scaler_mean": data["scaler"].mean_.tolist(), "scaler_scale": data["scaler"].scale_.tolist()}, ckpt)
    metrics = {name: evaluate(model, data["splits"][name], task, data["labels"]) for name in ("val", "test")}
    metrics["train"] = evaluate(model, tr, task, data["labels"])  # training performance is never generalisation
    path = write_results(cfg, data, "tcn", metrics, ckpt, {"receptive_field": rf, "history": history,
                                                           "params": sum(p.numel() for p in model.parameters())})
    t = metrics["test"]
    print(f"test: macro_f1={t.get('macro_f1')} per_class_f1={t.get('per_class_f1')} pr_auc={t.get('pr_auc')} ece={t.get('ece')}")
    print("wrote", path)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    main(load_config(ap.parse_args().config))
