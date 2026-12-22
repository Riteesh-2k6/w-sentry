"""Do the class weights of the loss cause the topic-abuse false positives of E-M3-TCN-8? Train and validation bins only.

The loss weights each class by n / (classes x n_class). Dividing the softmax output by those weights undoes that shift of the
decision boundary. This is a diagnosis: nothing is trained, no model or threshold is changed, no test capture is read.

python -m models.audit.mqtt_topic_prior      writes experiments/results/E-M3-ERR-2/prior.json
"""
import json

import numpy as np
import torch

from models.audit.mqtt_topic_errors import CLS, RUN
from models.common.config import REPO_ROOT
from models.tcn import m3
from models.tcn.model import TCN
from models.tcn.train import predict


def score(y, pred, k):
    f1 = [2 * ((pred == i) & (y == i)).sum() / ((pred == i).sum() + (y == i).sum()) for i in np.unique(y)]
    return {"true": int((y == k).sum()), "found": int(((pred == k) & (y == k)).sum()), "false_positives": int(((pred == k) & (y != k)).sum()),
            "macro_f1_present": round(float(np.mean(f1)), 4)}


def analyse():
    out, data = {"class": CLS, "seeds": {}}, None
    for s in (0, 1, 2):
        cfg = json.loads((RUN / f"h1a_multiclass_s{s}/config.json").read_text())
        data = data or m3.prepare(cfg)
        labels, mc = data["labels"], cfg["model"]
        n = np.bincount(data["splits"]["train"]["y"], minlength=len(labels))
        w = n.sum() / (len(labels) * np.maximum(n, 1))
        out.update(train_bins=dict(zip(labels, n.tolist())), weights=dict(zip(labels, w.round(3).tolist())))
        model = TCN(len(data["features"]), mc["channels"], mc["kernel_size"], mc["dropout"], len(labels))
        ck = REPO_ROOT / f"models/tcn/checkpoints/E-M3-TCN-8/h1a_multiclass_s{s}.pt"
        model.load_state_dict(torch.load(ck, map_location="cpu", weights_only=False)["state_dict"])
        for part in ("train", "val"):
            sp = data["splits"][part]
            p, _ = predict(model, sp["X"], sp["dev"], "multiclass")
            out["seeds"].setdefault(str(s), {})[part] = {name: score(sp["y"], q.argmax(1), labels.index(CLS)) for name, q in (("as_trained", p), ("weights_removed", p / w))}
    return out


if __name__ == "__main__":
    res = analyse()
    d = REPO_ROOT / "experiments/results/E-M3-ERR-2"
    d.mkdir(parents=True, exist_ok=True)
    (d / "prior.json").write_text(json.dumps(res, indent=1))
    print(json.dumps(res["seeds"], indent=1))
