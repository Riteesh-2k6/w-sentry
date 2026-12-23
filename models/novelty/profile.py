"""Range profile of one device: how far does a 2 s bin rise above everything the device did while it was observed?

profile = per feature the maximum and the spread of log1p(value) over the device's benign bins. score = the largest exceedance of a maximum, in units of that spread (0 = nothing above its range).

Only upward, and without iat_mean, pkt_len_mean and active: they can rise when a device becomes quieter. In this testbed the attacker's normal traffic stops while it attacks, so iat_mean marks the
recording procedure (E-P4-DEV-1 reports what that shortcut would have added). pkt_len_mean added nothing in development; it is left out for the same reason, without evidence of its own. No address, name or port number is used. A silent bin always scores 0.
"""
import numpy as np

from models.common import data as D  # noqa: F401  puts feature-extractor/python on the path

import timebins  # noqa: E402

LEFT_OUT = ("iat_mean", "pkt_len_mean", "active")
FEATURES = [f for f in timebins.FEATURES if f not in LEFT_OUT]
MIN_SPREAD = 0.3  # log units; a feature that never moved would otherwise make any first packet an extreme


def matrix(rows, features=FEATURES):
    return np.log1p(np.array([[float(r[f]) for f in features] for r in rows]))


def fit(X):
    if len(X) == 0:
        raise ValueError("a profile needs at least one bin")
    return X.max(0), np.maximum(X.std(0), MIN_SPREAD)


def score(profile, X):
    top, spread = profile
    return (np.maximum(X - top, 0) / spread).max(1)


def threshold(benign_scores, fpr):
    """The smallest threshold t with share(score > t) <= fpr on these scores."""
    s = np.sort(np.asarray(benign_scores))
    return float(s[len(s) - 1 - int(np.floor(fpr * len(s) + 1e-9))])
