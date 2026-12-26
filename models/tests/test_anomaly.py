"""E-AN-1: what would silently spoil the comparison."""
import numpy as np
import pytest
import torch

from models.anomaly import an1 as A
from models.anomaly import net as N
from models.anomaly import store as S
from models.novelty import profile as P

F = len(P.FEATURES)


def cap(exp, devs, T, seed=0, attack=None, long=False, set_="s", mode="full"):
    raw = np.random.default_rng(seed).poisson(5, (len(devs), T, F)).astype(np.float32) + 1
    fam, holds, clean = np.full((len(devs), T), "none", object), np.zeros((len(devs), T), bool), np.ones(T, bool)
    if attack:
        d, a, b = attack
        fam[d, a:b], holds[d, a:b], clean[a:b + 8] = "flood_tcp", True, False
        raw[d, a:b] *= 50
    return {"exp": exp, "mode": mode, "set": set_, "devs": devs, "raw": raw, "family": fam, "holds": holds, "clean": clean, "valid": np.arange(T) < T - 2, "long": long}


@pytest.fixture(scope="module")
def u():
    d = ["smart-plug-01", "temp-sensor-01", "gateway"]
    return A.Units([cap("a", d, 200, 1, (0, 180, 190), True), cap("b", d, 80, 2, (0, 30, 40)), cap("b0", d, 80, 12, (0, 5, 15)), *(cap(f"c{i}", d, 80, 3 + i) for i in range(3)), cap("other", d, 80, 9, set_="t"), cap("b", d, 80, 2, (0, 30, 40), mode="weak")])


def row(u, exp, dev, mode="full"):
    return next(r for r in u.rows if (r["exp"], r["dev"], r["mode"]) == (exp, dev, mode))


def test_rows_point_to_their_own_units(u):
    for r in u.rows:
        assert (u.of[r["start"]:r["start"] + r["T"]] == u.of[r["start"]]).all() and u.rows[u.of[r["start"]]] is r
    assert len(u.X) == sum(r["T"] for r in u.rows)


def test_history_never_reaches_into_another_capture_or_the_unit_itself(u):
    r = row(u, "b", "temp-sensor-01")
    h = u.history(np.array([r["start"], r["start"] + 3, r["start"] + 20]))
    assert not h[0].any() and not h[1][:5].any() and np.array_equal(h[1][5:], u.X[r["start"]:r["start"] + 3])
    assert np.array_equal(h[2], u.X[r["start"] + 12:r["start"] + 20])


def test_the_standard_holds_no_judged_unit_and_no_attack(u):
    r = row(u, "a", "smart-plug-01")
    mem, judged = u.standard(r)
    assert np.array_equal(mem, r["start"] + np.arange(150)) and judged.min() > mem.max() + 0 and judged.max() < r["start"] + 198
    for mode in ("full", "weak"):
        r = row(u, "b", "smart-plug-01", mode)
        mem, judged = u.standard(r)
        rows = [u.rows[i] for i in set(u.of[mem])]
        assert not set(mem) & set(judged) and {x["set"] for x in rows} == {"s"} and {x["dev"] for x in rows} == {"smart-plug-01"} and {x["mode"] for x in rows} == {"full"}
        assert "b" not in {x["exp"] for x in rows}                       # nor the same capture under another mode
        assert all(u.rows[u.of[i]]["clean"][i - u.rows[u.of[i]]["start"]] for i in mem)
    assert u.standard(row(u, "other", "smart-plug-01")) is None            # no other capture of its set


def test_other_devices_are_seen_at_the_same_time_and_a_left_out_kind_never(u):
    r, plug = row(u, "a", "temp-sensor-01"), u.rows.index(row(u, "a", "smart-plug-01"))
    o, hidden = u.others(np.array([r["start"] + 50]))
    assert (~hidden).sum() == 2 and any(np.array_equal(x, u.X[u.rows[plug]["start"] + 42:u.rows[plug]["start"] + 50]) for x in o[0])
    o, hidden = u.others(np.array([r["start"] + 50]), [plug])
    assert (~hidden).sum() == 1 and not o[0][hidden[0]].any()


def test_training_reads_no_unit_of_the_left_out_kind(u, monkeypatch):
    hide = [i for i, r in enumerate(u.rows) if r["dev"] == "smart-plug-01"]
    teach = {(r["set"], r["dev"]): u.normal(r) for r in u.rows if r["dev"] == "temp-sensor-01" and r["mode"] == "full"}
    monkeypatch.setattr(A, "STEPS", 3)
    a = A.fit_net(u, teach, hide, True, True, 0)[0].state_dict()
    keep = u.X.copy()
    for i in hide:
        u.X[u.rows[i]["start"]:u.rows[i]["start"] + u.rows[i]["T"]] = 99
    b = A.fit_net(u, teach, hide, True, True, 0)[0].state_dict()
    u.X[:] = keep
    assert all(torch.equal(a[k], b[k]) for k in a)


def test_a_unit_does_not_find_itself_in_the_standard(u):
    ix = np.array([20, 100])
    k = A.looks(u, ix, np.broadcast_to(np.arange(150), (2, 150)), True, False)
    assert np.array_equal(np.flatnonzero(k["mem_hidden"][0]), np.arange(12, 29))


@pytest.mark.parametrize("mem,all_", A.NETS.values())
def test_each_look_changes_the_answer_only_where_it_exists(u, mem, all_):
    torch.manual_seed(0)
    m = N.Net(F, (torch.zeros(F), torch.ones(F)), mem, all_).eval()
    ix = np.array([row(u, "a", "temp-sensor-01")["start"] + 60])
    k = A.looks(u, ix, np.arange(150)[None], mem, all_)
    base = m(torch.tensor(u.history(ix)), **k)[1]
    assert mem == bool(mem and not torch.equal(base, m(torch.tensor(u.history(ix)), **{**k, "mem": k["mem"] + 1})[1]))
    assert all_ == bool(all_ and not torch.equal(base, m(torch.tensor(u.history(ix)), **{**k, "others": k["others"] + 1})[1]))
    if all_:                                                                # a device alone in its capture
        assert torch.isfinite(m(torch.tensor(u.history(ix)), **{**k, "others_hidden": torch.ones_like(k["others_hidden"])})[1]).all()


def test_deviation_counts_what_rises_above_the_nearest_likely_state():
    share, value, spread = torch.tensor([[0.5, 0.48, 0.02]]), torch.tensor([[[0.0, 0.0], [5.0, 5.0], [9.0, 9.0]]]), torch.ones(1, 3, 2)
    f = lambda *y, **k: N.deviation(share, value, spread, torch.tensor([y]), **k)[0].tolist()
    assert f(0.5, 1.0) == [0.5, 1.0] and f(5.0, 6.0) == [0.0, 1.0] and f(9.0, 9.0) == [4.0, 4.0]      # the 2 % state does not excuse it
    assert f(-3.0, 0.0) == [0.0, 0.0] and f(-3.0, 0.0, both=True) == [3.0, 0.0]


def test_threshold_and_event():
    s = [np.arange(100.0), np.zeros(1000)]
    thr = A.threshold(s, 0.005)
    assert np.mean([(v > thr).mean() for v in s]) <= 0.005 and np.mean([(v >= thr).mean() for v in s]) > 0.005
    assert A.event(np.array([1, 0, 0, 1, 0, 1, 1], bool)) == 5 and A.event(np.array([1, 0, 0, 1, 0, 0], bool)) is None


def test_a_growing_attack_starts_at_nothing_and_ends_at_the_recorded_one():
    raw, a = np.ones((300, F), np.float32), np.full((5, F), 1000, np.float32)
    g = S.grow(raw, a, 20, 200, np.random.default_rng(0)) - raw
    n = g[:, P.FEATURES.index("fwd_pkts")]
    assert not g[:20].any() and not g[220:].any() and 0 <= n[20:30].mean() < 60 and n[219] == 1000 and abs(n[119] - 500) < 80


def test_weak_attack_drops_attack_packets_only():
    rows = [{"flow_id": i, "proto": 17 if i else 1, "label": "attack" if i < 201 else "benign"} for i in range(301)]
    pk = [[0.0, i, 0] for i in range(1, 301)] + [[0.0, 0, i % 2] for i in range(1000)]
    r, p = S.select(rows, pk, "weak", np.random.default_rng(1))
    n = {k: sum(k0(x[1]) for x in p) for k, k0 in {"icmp": lambda f: f == 0, "udp": lambda f: 0 < f < 201, "benign": lambda f: f > 200}.items()}
    assert n["benign"] == 100 and 60 < n["icmp"] < 140 and 8 < n["udp"] < 35
    assert sum(x["fwd_pkts"] + x["bwd_pkts"] for x in r) == len(p)
    assert {x["label"] for x in S.select(rows, pk, "attack", np.random.default_rng(1))[0]} == {"attack"}


def test_every_capture_gets_its_own_weak_draw(monkeypatch):
    import json
    import types
    seen = []
    monkeypatch.setattr(S, "PACKETS", lambda *a, **k: [])
    monkeypatch.setattr(S, "FLOWS", lambda *a, **k: [])
    monkeypatch.setattr(S, "hashlib", types.SimpleNamespace(sha256=lambda b: types.SimpleNamespace(hexdigest=lambda: "h")))
    monkeypatch.setattr(S, "select", lambda r, p, m, rng: seen.append(rng.random()) or (_ for _ in ()).throw(StopIteration))
    text = json.dumps({"pcap": {"path": "p", "sha256": "h"}, "label_windows": [], "devices": [], "extraction": {}})

    class Root:
        def __truediv__(self, x): return self
        def exists(self): return True
        def read_text(self, **k): return text
        def read_bytes(self): return b""
    monkeypatch.setattr(S, "REPO_ROOT", Root())
    for e in ("x", "y"):
        with pytest.raises(StopIteration):
            S.build((e, "weak"), [Root()])
    assert seen[0] != seen[1]


def test_a_growing_unit_without_packets_is_empty():
    a, rng = np.full(F, 3, np.float32), np.random.default_rng(0)
    out = np.array([S.thin(a, 0.1, rng) for _ in range(300)])
    empty = out[:, P.FEATURES.index("fwd_pkts")] + out[:, P.FEATURES.index("bwd_pkts")] == 0
    assert empty.any() and not out[empty].any()


def test_raised_history_only_rises_and_more_towards_the_end():
    h = torch.zeros(400, N.HIST, F)
    r = N.raise_history(h, torch.Generator().manual_seed(0))
    share = (r.amax((1, 2)) > 0).float().mean()
    assert (r >= 0).all() and 0.4 < share < 0.6 and (r[:, 1:] >= r[:, :-1]).all() and r.max() <= 2


def test_from_captures_to_verdict(tmp_path, monkeypatch):
    """All jobs of all folds and the report, on made-up captures: loud attacks are found, routine traffic marked attack outside a window is not counted."""
    kinds = {"plug": ("smart-plug-01",), "attacker": S.KINDS["attacker"], "sensor": ("temp-sensor-01",)}
    monkeypatch.setattr(A, "KINDS", kinds); monkeypatch.setattr(A, "KIND", {d: k for k, ds in kinds.items() for d in ds})
    devs = [d for ds in kinds.values() for d in ds]
    caps = []
    for i in range(3):
        c = cap(f"n{i}", devs, 500, i, long=True)
        c["raw"][:, :3] = 0                                                  # devices that start later
        caps.append(c)
    for i, (dev, fam) in enumerate([("attacker-01", "mqtt_topic_abuse"), ("attacker-02", "mqtt_topic_abuse"), ("smart-plug-01", "flood_tcp"), ("temp-sensor-01", "scan_host")]):
        for mode in ("full", "weak", "attack"):
            c = cap(f"a{i}", devs, 260, 20 + i, (devs.index(dev), 200, 220), long=True, mode=mode)
            c["family"][devs.index(dev), 200:220] = fam
            c["holds"][devs.index(dev), 180] = True                          # attack packet outside the window
            caps.append(c)
    np.savez(tmp_path / "u.npz", caps=np.array(caps, object))
    monkeypatch.setattr(A, "STEPS", 2); monkeypatch.setattr(A, "OUT", tmp_path / "out/summary.json"); monkeypatch.setattr(A, "SEEDS", (0,))
    for j in A.jobs():
        A.one(j, tmp_path / "u.npz", tmp_path)
    A.report(tmp_path / "u.npz", tmp_path)
    import json
    r = json.loads((tmp_path / "out/summary.json").read_text())
    p = r["methods"]["profile"]["seeds"][0]
    assert set(p["usual"]["pairs"]) == {"attacker-01/mqtt_topic_abuse", "attacker-02/mqtt_topic_abuse", "smart-plug-01/flood_tcp", "temp-sensor-01/scan_host"}
    assert p["usual"]["mean"] == 1 and p["usual"]["units"] == 80 and p["fpr_mean"] < 0.05 and set(p["fpr"]) == set(devs)
    assert set(p["growing"]["pairs"]) == set(p["usual"]["pairs"]) and p["growing"]["found"] == p["growing"]["runs"]
    assert set(r["verdict"]["conditions"]) == {"1_false_alarms", "2_benefit", "3_no_loss"} and "NaN" not in (tmp_path / "out/summary.json").read_text()


def test_go_needs_all_three_conditions():
    m = lambda **k: {"mean": {"fpr_mean": 0.005, "fpr_worst": 0.01, "usual": 0.9, "weak": 0.7, "topic": 0.5} | k}
    res = {k: m() for k in ("profile_frozen", *A.SIMPLE)}
    go = lambda **k: A.verdict({**res, A.MAIN: m(**k)})["go"]
    assert go(weak=0.76) and go(topic=0.56) and not go(weak=0.74, topic=0.54)
    assert not go(weak=0.76, fpr_worst=0.021) and not go(weak=0.76, fpr_mean=0.011) and not go(weak=0.76, usual=0.87)
