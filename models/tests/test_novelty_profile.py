import numpy as np
import pytest

from models.common import data as D  # noqa: F401  puts the extractor on the path
from models.novelty import profile as P


def rows(**kw):
    n = max(len(v) for v in kw.values())
    return [{f: 0 for f in P.timebins.FEATURES} | {k: v[i] for k, v in kw.items()} for i in range(n)]


def test_inside_the_range_or_silent_scores_zero():
    p = P.fit(P.matrix(rows(fwd_pkts=[2, 10, 5])))
    assert P.score(p, P.matrix(rows(fwd_pkts=[10, 3, 0]))).tolist() == [0, 0, 0]


def test_more_than_ever_seen_scores_and_grows():
    p = P.fit(P.matrix(rows(udp_pkts=[0, 0, 0])))
    a, b = P.score(p, P.matrix(rows(udp_pkts=[5, 50])))
    assert 0 < a < b


def test_silence_features_are_not_used():
    p = P.fit(P.matrix(rows(fwd_pkts=[5, 6], iat_mean=[0.01, 0.02])))
    assert P.score(p, P.matrix(rows(fwd_pkts=[1], iat_mean=[1.9])))[0] == 0
    assert not set(P.LEFT_OUT) & set(P.FEATURES)


@pytest.mark.parametrize("fpr", [0, 0.005, 0.01, 0.05])
def test_threshold_keeps_the_rate(fpr):
    s = np.random.default_rng(0).exponential(size=997)
    t = P.threshold(s, fpr)
    assert (s > t).mean() <= fpr
    below = s[s < t].max()
    assert (s > below).mean() > fpr  # no smaller threshold would do


def test_empty_profile_is_refused():
    with pytest.raises(ValueError):
        P.fit(np.zeros((0, len(P.FEATURES))))
