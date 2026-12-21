"""Classification metrics in one call. Binary: p is (n,) P(attack). Multi-class: p is (n, K)."""
import numpy as np
from sklearn.metrics import (accuracy_score, average_precision_score, brier_score_loss, confusion_matrix,
                             f1_score, precision_score, recall_score, roc_auc_score)


def ece(conf, correct, n_bins=10):
    """Expected calibration error: |accuracy - confidence| weighted by bin mass."""
    conf, correct = np.asarray(conf, float), np.asarray(correct, float)
    edges = np.linspace(0.0, 1.0, n_bins + 1)
    total = 0.0
    for lo, hi in zip(edges[:-1], edges[1:]):
        m = (conf > lo) & (conf <= hi) if lo > 0 else (conf >= lo) & (conf <= hi)
        if m.any():
            total += m.mean() * abs(correct[m].mean() - conf[m].mean())
    return float(total)


def _safe(fn, *a, **k):
    try:
        return float(fn(*a, **k))
    except ValueError:
        return None


def compute_metrics(y_true, y_pred, p=None, class_names=None, n_bins=10):
    y_true, y_pred = np.asarray(y_true, int), np.asarray(y_pred, int)
    labels = list(range(len(class_names))) if class_names else sorted(set(y_true) | set(y_pred))
    names = class_names or [str(l) for l in labels]
    out = {
        "n": int(len(y_true)),
        "accuracy": float(accuracy_score(y_true, y_pred)) if len(y_true) else None,
        "precision_macro": float(precision_score(y_true, y_pred, labels=labels, average="macro", zero_division=0)),
        "recall_macro": float(recall_score(y_true, y_pred, labels=labels, average="macro", zero_division=0)),
        "macro_f1": float(f1_score(y_true, y_pred, labels=labels, average="macro", zero_division=0)),
        "weighted_f1": float(f1_score(y_true, y_pred, labels=labels, average="weighted", zero_division=0)),
        "per_class_f1": dict(zip(names, map(float, f1_score(y_true, y_pred, labels=labels, average=None, zero_division=0)))),
        "support": {n: int((y_true == l).sum()) for n, l in zip(names, labels)},
        "confusion_matrix": {"labels": names, "rows_true_cols_pred": confusion_matrix(y_true, y_pred, labels=labels).tolist()},
    }
    if p is None or len(y_true) == 0:
        return out
    p = np.asarray(p, float)
    if p.ndim == 1:  # binary
        one_class = len(set(y_true)) < 2
        out["pr_auc"] = None if one_class else _safe(average_precision_score, y_true, p)
        out["roc_auc"] = None if one_class else _safe(roc_auc_score, y_true, p)
        out["brier"] = float(brier_score_loss(y_true, p))
        conf = np.where(p >= 0.5, p, 1 - p)
        out["ece"] = ece(conf, (y_pred == y_true), n_bins)
    else:
        K = p.shape[1]
        onehot = np.eye(K)[y_true]
        present = [k for k in range(K) if (y_true == k).any()]
        out["pr_auc"] = float(np.mean([average_precision_score(onehot[:, k], p[:, k]) for k in present])) if present else None
        out["roc_auc"] = None if len(present) < 2 else _safe(roc_auc_score, y_true, p, multi_class="ovr", labels=labels)
        out["brier"] = float(np.mean(((p - onehot) ** 2).sum(1)))
        out["ece"] = ece(p.max(1), (p.argmax(1) == y_true), n_bins)
    out["ece_bins"] = n_bins
    return out
