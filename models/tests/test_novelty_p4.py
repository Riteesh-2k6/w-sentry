import numpy as np
import pytest

from models.novelty import p4


def bins(*pkts):
    return [{f: 0 for f in p4.P.timebins.FEATURES} | {"fwd_pkts": n} for n in pkts]


def test_observation_starts_at_the_first_packet():
    watch, judged = p4.observed(bins(0, 0, 3, 0, 1, 9, 2), n=3)
    assert watch.tolist() == [False, False, True, True, True, False, False]
    assert judged.tolist() == [False] * 5 + [True, True]


def test_a_device_that_never_sends_is_never_judged():
    watch, judged = p4.observed(bins(0, 0, 0), n=2)
    assert not watch.any() and not judged.any()


def test_only_judged_bins_get_a_score():
    rows = bins(0, 5, 6, 6, 60)
    X = p4.P.matrix(rows)
    s = p4.judge_unseen(X, *p4.observed(rows, n=2))
    assert np.isnan(s[:3]).all() and s[3] == 0 and s[4] > 0


@pytest.mark.parametrize("values, limit, sign, want", [([0.05, 0.05], 0.05, -1, "met"), ([0.05, 0.051], 0.05, -1, "mixed"), ([0.6, 0.6], 0.7, 1, "not met"), ([0.7, None], 0.7, 1, "mixed")])
def test_verdict_needs_both_sets(values, limit, sign, want):
    assert p4.verdict(values, limit, sign) == want


def result(fpr=0.01, recall=0.9):
    d = {"unseen_fpr": {v: fpr for v in p4.UNSEEN}, "known_idle_fpr": {"a": 0.0}, "attacking_device_fpr": 0.01, "recall_condition_a": 0.95, "recall_condition_d": 0.6, "unseen_recall": recall}
    f = {"x": {"mean": {"recall": 0.8, "fpr": 0.004, "recall_at_fpr_1": 0.8, "softmax_recall_at_fpr_1": 0.1}}}
    return d, f


def test_never_flagging_a_new_device_does_not_pass():
    d, f = result(fpr=0.0, recall=0.0)
    r = p4.verdicts({"P4-29": d, "P4-31": d}, {"P4-29": f, "P4-31": f})
    assert not r["E-P4-1"]["supported"] and r["E-P4-2"]["supported"]


def test_one_bad_device_in_one_set_is_enough_to_fail():
    good, f = result()
    bad = {**good, "unseen_fpr": {**good["unseen_fpr"], "camera-01": 0.06}}
    assert p4.verdicts({"P4-29": good, "P4-31": good}, {"P4-29": f, "P4-31": f})["E-P4-1"]["supported"]
    assert not p4.verdicts({"P4-29": good, "P4-31": bad}, {"P4-29": f, "P4-31": f})["E-P4-1"]["supported"]
