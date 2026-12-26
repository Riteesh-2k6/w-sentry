"""E-AN-1: does a network that predicts normal traffic find anomalies better than simple methods? Rules: experiments/configs/an1_rules.md.

python -m models.anomaly.an1 run    --cache FILE.npz --work DIR [--workers 6]     one file per fold, method and seed; continues where it stopped
python -m models.anomaly.an1 report --cache FILE.npz --work DIR                    writes experiments/results/E-AN-1/summary.json
"""
import argparse
import json
import zlib
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import numpy as np
import torch
from sklearn.linear_model import Ridge
from sklearn.mixture import GaussianMixture

from models.anomaly import net as N
from models.anomaly.store import KIND, KINDS, OBSERVE, grow
from models.autoencoder.model import DAE
from models.common.config import REPO_ROOT
from models.novelty import profile as P

NETS = {"net": (False, False), "net_mem": (True, False), "net_all": (False, True), "net_mem_all": (True, True)}
MAIN, SEEDS, SIMPLE = "net_mem_all", (0, 1, 2), ("profile", "linear", "mixture")
STEPS, BATCH, NEAR, TARGET_FPR, GROW = 1500, 512, 8, 0.005, 240
OUT = REPO_ROOT / "experiments/results/E-AN-1/summary.json"


# ---- data

class Units:
    """All captures as one table. A row is one device in one capture; its units are consecutive, unit t of row r is start[r] + t."""

    def __init__(self, caps):
        self.rows, X, self.length = [], [], {}
        for c, cap in enumerate(caps):
            for d, dev in enumerate(cap["devs"]):
                T = cap["raw"].shape[1]
                self.rows.append({"cap": c, "dev": dev, "exp": cap["exp"], "mode": cap["mode"], "set": cap["set"], "long": bool(cap["long"]), "start": sum(map(len, X[-1:])) + (self.rows[-1]["start"] if X else 0), "T": T,
                                  "family": cap["family"][d], "holds": cap["holds"][d], "clean": cap["clean"], "valid": cap["valid"]})
                X.append(np.log1p(cap["raw"][d]))
        self.X = np.concatenate(X).astype(np.float32)
        self.of = np.repeat(np.arange(len(self.rows)), [r["T"] for r in self.rows])
        self.first = np.array([r["start"] for r in self.rows])
        for r in self.rows:
            act = self.active(r)
            r["on"] = int(act.argmax()) if act.any() else r["T"]
        mates = {}
        for i, r in enumerate(self.rows):
            mates.setdefault(r["cap"], []).append(i)
        width = max(map(len, mates.values())) - 1
        self.mates = np.full((len(self.rows), width), -1)
        for i, r in enumerate(self.rows):
            o = [j for j in mates[r["cap"]] if j != i]
            self.mates[i, :len(o)] = o

    def active(self, r):
        x = self.X[r["start"]:r["start"] + r["T"]]
        return (x[:, P.FEATURES.index("fwd_pkts")] + x[:, P.FEATURES.index("bwd_pkts")]) > 0

    def normal(self, r):
        """Units of a row that may teach or be a standard: from its first packet on, outside attack windows and the time after them."""
        return r["start"] + np.flatnonzero(r["clean"] & r["valid"] & (np.arange(r["T"]) >= r["on"]))

    def standard(self, r):
        """(the 150 units that show the device's normal, the units that are judged by it) or None."""
        t = np.arange(r["T"])
        if r["long"]:
            mem = r["start"] + t[(t >= r["on"]) & (t < r["on"] + OBSERVE)]
            judged = t[(t > r["on"] + OBSERVE) & r["valid"]]
        else:
            other = [self.normal(o) for o in self.rows if (o["set"], o["dev"], o["mode"]) == (r["set"], r["dev"], "full") and o["exp"] != r["exp"]]
            mem, judged = np.concatenate(other)[:OBSERVE] if other else np.empty(0, int), t[(t >= r["on"]) & r["valid"]]
        return (mem, r["start"] + judged) if len(mem) == OBSERVE and len(judged) else None

    def history(self, ix, n=N.HIST):
        """(len(ix), n, F): the units before each, zeros before the start of the capture."""
        at = ix[:, None] + np.arange(-n, 0)
        ok = at >= self.first[self.of[ix]][:, None]
        return self.X[np.where(ok, at, 0)] * ok[..., None]

    def others(self, ix, without=()):
        """The same 8 units of the other devices in the capture, and which places are empty. without: rows never shown."""
        m = self.mates[self.of[ix]]
        hidden = (m < 0) | np.isin(m, without)
        t = ix - self.first[self.of[ix]]
        at = np.where(hidden, 0, self.first[m] + t[:, None])
        h = self.history(at.ravel()).reshape(*at.shape, N.HIST, -1)
        return h * ~hidden[..., None, None], hidden


def add_growing(caps):
    """Copies of long normal captures in which one device's recorded attack grows from 0 to 100 % (simulated)."""
    attacks = {}
    for c in caps:
        if c["mode"] == "attack":
            for d, dev in enumerate(c["devs"]):
                hit = c["holds"][d] & (c["family"][d] != "none")
                if hit.any():
                    attacks.setdefault((dev, c["family"][d][hit][0]), []).append(c["raw"][d][hit])
    out = []
    for c in caps:
        if c["mode"] == "full" and c["long"] and c["clean"].all():
            for (dev, fam), a in sorted(attacks.items()):
                if dev in c["devs"]:
                    d = c["devs"].index(dev)
                    on = int((c["raw"][d][:, 0] + c["raw"][d][:, 1] > 0).argmax())
                    start = on + OBSERVE + 11
                    if start + GROW <= c["valid"].sum():
                        raw = c["raw"].copy()
                        raw[d] = grow(raw[d], np.concatenate(a), start, GROW, np.random.default_rng(zlib.crc32(f"{c['exp']}{dev}{fam}".encode())))
                        f = c["family"].copy()
                        f[d, start:start + GROW] = fam
                        out.append({**c, "raw": raw, "family": f, "mode": "grow", "grow": (dev, fam, start)})
    return out


def load(cache):
    caps = list(np.load(cache, allow_pickle=True)["caps"])
    caps += add_growing(caps)
    return Units([c for c in caps if c["mode"] != "attack"]), [c for c in caps if c["mode"] != "attack"]


# ---- methods: each returns deviations (len(ix), F), upward and two-sided

def batches(ix, n=2048):
    return (ix[i:i + n] for i in range(0, len(ix), n))


def fit_net(u, teach, hide, mem, all_, seed):
    """teach: {(set, device): its normal units}. hide: rows of the device kind left out."""
    torch.manual_seed(seed)
    rng, gen = np.random.default_rng(seed), torch.Generator().manual_seed(seed)
    X = np.concatenate([u.X[v] for v in teach.values()])
    m = N.Net(X.shape[1], (torch.tensor(X.mean(0)), torch.tensor(np.maximum(X.std(0), 0.1))), mem, all_)
    opt = torch.optim.Adam(m.parameters(), 1e-3)
    plan = torch.optim.lr_scheduler.CosineAnnealingLR(opt, STEPS)
    devices = {}
    for s, d in teach:
        devices.setdefault(d, []).append((s, d))
    names, last = sorted(devices), []
    weight = {d: np.array([len(teach[k]) for k in devices[d]], float) for d in names}
    for step in range(STEPS):
        ix, M = np.empty(BATCH, int), np.empty((BATCH, OBSERVE), int)
        for b, d in enumerate(rng.choice(len(names), BATCH)):          # every device counts the same, however long it was recorded
            d = names[d]
            v = teach[devices[d][rng.choice(len(weight[d]), p=weight[d] / weight[d].sum())]]
            ix[b] = v[rng.integers(len(v))]
            at = rng.integers(max(1, len(v) - OBSERVE + 1))
            M[b] = np.resize(v[at:at + OBSERVE], OBSERVE)
        out = m(N.raise_history(torch.tensor(u.history(ix)), gen), **looks(u, ix, M, mem, all_, hide))
        loss = N.surprise(out, torch.tensor(u.X[ix])).mean()
        opt.zero_grad(); loss.backward()
        nn_clip(m); opt.step(); plan.step()
        last.append(float(loss.detach()))
    if not np.isfinite(last).all():
        raise ValueError("training diverged")
    return m.eval(), float(np.mean(last[-100:]))


def nn_clip(m):
    torch.nn.utils.clip_grad_norm_(m.parameters(), 1.0)


def looks(u, ix, M, mem, all_, hide=()):
    """Inputs of the two attentions. A unit never sees itself or its neighbours in the standard."""
    k = {}
    if mem:
        k.update(mem=torch.tensor(u.X[M]), mem_hidden=torch.tensor(np.abs(M - ix[:, None]) <= NEAR))
    if all_:
        o, h = u.others(ix, hide)
        k.update(others=torch.tensor(o), others_hidden=torch.tensor(h))
    return k


def by_net(u, m, mem, all_):
    def f(ix, standard):
        up, both = [], []
        with torch.no_grad():
            for b in batches(ix):
                out, y = m(torch.tensor(u.history(b)), **looks(u, b, np.broadcast_to(standard, (len(b), OBSERVE)), mem, all_)), torch.tensor(u.X[b])
                up.append(N.deviation(*out, y).numpy()); both.append(N.deviation(*out, y, both=True).numpy())
        return np.concatenate(up), np.concatenate(both)
    return f


def both_ways(r):
    return np.maximum(r, 0), np.abs(r)


def sample(teach, n, rng):
    """The same number of units of every device."""
    dev = {}
    for (_, d), v in sorted(teach.items()):
        dev.setdefault(d, []).append(v)
    return np.concatenate([rng.choice(np.concatenate(v), n) for _, v in sorted(dev.items())])


def by_linear(u, teach):
    ix = sample(teach, 5000, np.random.default_rng(0))
    H = lambda i: u.history(i).reshape(len(i), -1)
    m = Ridge(1.0).fit(H(ix), u.X[ix])
    s = np.maximum((u.X[ix] - m.predict(H(ix))).std(0), N.MIN_SPREAD)
    return lambda ix, standard: both_ways((u.X[ix] - m.predict(H(ix))) / s)


def by_mixture(u):
    def f(ix, standard):
        g = min((GaussianMixture(k, covariance_type="diag", reg_covar=N.MIN_SPREAD ** 2, random_state=0).fit(u.X[standard]) for k in (1, 2, 3)), key=lambda g: g.bic(u.X[standard]))
        a = [torch.tensor(np.broadcast_to(v, (len(ix), *v.shape)).copy(), dtype=torch.float32) for v in (g.weights_, g.means_, np.sqrt(g.covariances_))]
        y = torch.tensor(u.X[ix])
        return N.deviation(*a, y).numpy(), N.deviation(*a, y, both=True).numpy()
    return f


def by_autoencoder(u, teach, seed):
    torch.manual_seed(seed)
    ix = sample(teach, 5000, np.random.default_rng(seed))
    W = lambda i: np.concatenate([u.history(i, 7), u.X[i][:, None]], 1).reshape(len(i), -1)
    mean, std = W(ix).mean(0), np.maximum(W(ix).std(0), 0.1)
    Z = torch.tensor((W(ix) - mean) / std)
    m = DAE(Z.shape[1])
    opt, gen = torch.optim.Adam(m.parameters(), 1e-3), torch.Generator().manual_seed(seed)
    for _ in range(STEPS):
        x = Z[torch.randint(len(Z), (BATCH,), generator=gen)]
        loss = ((m(m.corrupt(x, 0.1, 0.1, gen)) - x) ** 2).mean()
        opt.zero_grad(); loss.backward(); opt.step()
    F = u.X.shape[1]

    def error(i):
        with torch.no_grad():
            z = torch.tensor((W(i) - mean) / std)
            return ((z - m(z)).numpy() * std)[:, -F:]
    s = np.maximum(error(ix).std(0), N.MIN_SPREAD)
    return lambda ix, standard: both_ways(error(ix) / s)


def score(dev, standard, floor):
    """The profile's rule on deviations: how far the largest one exceeds what the device showed in its 300 s."""
    top, spread = standard.max(0), np.maximum(standard.std(0), floor)
    return (np.maximum(dev - top, 0) / spread).max(1)


# ---- run

def jobs():
    out = []
    for k in KINDS:
        out += [(k, m, s) for m in (*NETS, "autoencoder") for s in SEEDS] + [(k, m, 0) for m in SIMPLE]
    return out


def one(job, cache, work):
    kind, method, seed = job
    path = Path(work) / f"{kind}_{method}_{seed}.npz"
    if path.exists():
        return path.name
    torch.set_num_threads(1)
    u, _ = load(cache)
    hide = [i for i, r in enumerate(u.rows) if KIND.get(r["dev"]) == kind]
    teach = {}
    for r in u.rows:
        if r["mode"] == "full" and r["dev"] in KIND and KIND[r["dev"]] != kind and len(u.normal(r)):
            teach.setdefault((r["set"], r["dev"]), []).append(u.normal(r))
    teach = {k: np.concatenate(v) for k, v in teach.items()}
    loss, floor = None, 1.0
    if method in NETS:
        m, loss = fit_net(u, teach, hide, *NETS[method], seed)
        torch.save(m.state_dict(), path.with_suffix(".pt"))
        f = by_net(u, m, *NETS[method])
    elif method == "autoencoder":
        f = by_autoencoder(u, teach, seed)
    elif method == "linear":
        f = by_linear(u, teach)
    elif method == "mixture":
        f = by_mixture(u)
    else:
        f, floor = (lambda ix, standard: (u.X[ix], np.zeros_like(u.X[ix]))), P.MIN_SPREAD
    ixs, ups, boths = [], [], []
    for i in hide:
        st = u.standard(u.rows[i])
        if st:
            (a, a2), (b, b2) = f(st[0], st[0]), f(st[1], st[0])
            ixs.append(st[1]); ups.append(score(b, a, floor)); boths.append(score(b2, a2, floor))
    tmp = path.with_suffix(".tmp.npz")
    np.savez_compressed(tmp, ix=np.concatenate(ixs), up=np.concatenate(ups), both=np.concatenate(boths), loss=np.nan if loss is None else loss)
    tmp.replace(path)
    return path.name


# ---- report

def threshold(scores_by_device, target=TARGET_FPR):
    """The smallest score at which the mean over devices of the share above it is at most target."""
    s = [np.sort(v) for v in scores_by_device]
    grid = np.unique(np.concatenate([[0.0], *s]))
    rate = np.mean([(len(v) - np.searchsorted(v, grid, side="right")) / len(v) for v in s], 0)
    return float(grid[np.argmax(rate <= target)])


def table(u):
    """Per judged unit: what it is."""
    n = len(u.X)
    t = {k: np.empty(n, object) for k in ("dev", "exp", "mode", "family")} | {k: np.zeros(n, bool) for k in ("holds", "clean", "active", "long")}
    for r in u.rows:
        a = slice(r["start"], r["start"] + r["T"])
        for k in ("dev", "exp", "mode", "long"):
            t[k][a] = r[k]
        for k in ("family", "holds", "clean"):
            t[k][a] = r[k]
        t["active"][a] = u.active(r)
    return t


def event(flags):
    """First unit at which two of the last three are flagged, or None."""
    f = np.convolve(flags.astype(int), [1, 1, 1])[:len(flags)] >= 2
    return int(f.argmax()) if (f & flags).any() else None


def measure(u, t, S, thr):
    """S: score per unit (nan where not judged). thr: {kind: threshold}."""
    judged = ~np.isnan(S)
    cut = np.array([thr.get(KIND.get(d), np.nan) for d in t["dev"]])
    flag = judged & (S > cut)
    ben = judged & (t["mode"] == "full") & t["clean"] & t["active"]
    devs = sorted(set(t["dev"][ben]))
    fpr = {d: float(flag[ben & (t["dev"] == d)].mean()) for d in devs}
    out = {"fpr": fpr, "normal_units": {d: int((ben & (t["dev"] == d)).sum()) for d in devs}, "fpr_mean": float(np.mean(list(fpr.values()))), "fpr_worst": max(fpr.values()),
           **{f"fpr_mean_{n}": float(np.mean(r)) if (r := [flag[m].mean() for d in devs if (m := ben & (t["dev"] == d) & (t["long"] == v)).any()]) else None for n, v in (("long", True), ("short", False))}}
    for name, mode in (("usual", "full"), ("weak", "weak")):
        a = judged & (t["mode"] == mode) & t["holds"] & (t["family"] != "none")  # the routine ARP of a scanner is labelled attack before its window
        pairs = {f"{d}/{f}": float(flag[a & (t["dev"] == d) & (t["family"] == f)].mean()) for d, f in sorted({(d, f) for d, f in zip(t["dev"][a], t["family"][a])})}
        topic = [v for k, v in pairs.items() if k.startswith("attacker") and k.endswith("topic_abuse")]
        rest = [v for k, v in pairs.items() if not (k.startswith("attacker") and k.endswith("topic_abuse"))]
        out[name] = {"pairs": pairs, "mean": float(np.mean(list(pairs.values()))), "mean_without_topic_by_attackers": float(np.mean(rest)), "topic_by_attackers": float(np.mean(topic)), "units": int(a.sum())}
        long_ = [flag[m].mean() for d, f in sorted({(d, f) for d, f in zip(t["dev"][a & t["long"]], t["family"][a & t["long"]])}) if (m := a & t["long"] & (t["dev"] == d) & (t["family"] == f)).any()]
        out[name]["mean_long_captures"] = float(np.mean(long_))
    return out, flag


def growing(u, flag):
    """Share of the attack at which the first event comes; 1.0 if none. Beside it: events in the same time without the attack."""
    by_exp = {(r["exp"], r["dev"]): r for r in u.rows if r["mode"] == "full"}
    out = {}
    for r in u.rows:
        g = np.flatnonzero(r["family"] != "none") if r["mode"] == "grow" else []
        if len(g):
            a = slice(r["start"] + g[0], r["start"] + g[-1] + 1)
            o = by_exp[r["exp"], r["dev"]]["start"]
            e, chance = event(flag[a]), event(flag[o + g[0]:o + g[-1] + 1])
            out.setdefault(f"{r['dev']}/{r['family'][g[0]]}", []).append((1.0 if e is None else (e + 1) / len(g), e is not None, chance is not None))
    return {"pairs": {k: {"share_at_first_event": round(float(np.mean([x[0] for x in v])), 3), "found": sum(x[1] for x in v), "runs": len(v), "event_without_attack": sum(x[2] for x in v)} for k, v in out.items()},
            "mean_share": float(np.mean([np.mean([x[0] for x in v]) for v in out.values()])), "found": sum(x[1] for v in out.values() for x in v), "runs": sum(map(len, out.values())),
            "event_without_attack": sum(x[2] for v in out.values() for x in v)}


def verdict(res):
    """The go rule of an1_rules.md, for the main network, mean of the seeds."""
    m, rivals = res[MAIN]["mean"], {k: res[k]["mean"] for k in ("profile_frozen", *SIMPLE)}
    weak, topic = min(m["weak"] - r["weak"] for r in rivals.values()), min(m["topic"] - r["topic"] for r in rivals.values())
    usual = m["usual"] - max(r["usual"] for r in rivals.values())
    c = {"1_false_alarms": m["fpr_mean"] <= 0.01 and m["fpr_worst"] <= 0.02, "2_benefit": weak >= 0.05 or topic >= 0.05, "3_no_loss": usual >= -0.02}
    return {"conditions": c, "gain_weak": weak, "gain_topic": topic, "difference_usual": usual, "go": all(c.values())}


def report(cache, work):
    u, _ = load(cache)
    t, res = table(u), {}
    ben = (t["mode"] == "full") & t["clean"] & t["active"]
    for method, seeds in [(m, SEEDS) for m in (*NETS, "autoencoder")] + [(m, (0,)) for m in SIMPLE]:
        for side in ("up", "both") if method != "profile" else ("up",):
            runs, losses = [], []
            for s in seeds:
                S = np.full(len(u.X), np.nan)
                for k in KINDS:
                    z = np.load(Path(work) / f"{k}_{method}_{s}.npz")
                    S[z["ix"]] = z[side]
                    losses.append(float(z["loss"]))
                own = {d: S[ben & (t["dev"] == d) & ~np.isnan(S)] for d in KIND}
                thr = {k: threshold([v for d, v in own.items() if KIND[d] != k and len(v)]) for k in KINDS}
                rules = {method if side == "up" else f"{method}_two_sided": thr} | ({"profile_frozen": dict.fromkeys(KINDS, 0.5)} if method == "profile" else {})
                for name, th in rules.items():
                    r, flag = measure(u, t, S, th)
                    r["growing"], r["thresholds"] = growing(u, flag), th
                    res.setdefault(name, {"seeds": []})["seeds"].append(r)
    for r in res.values():
        s = r["seeds"]
        avg = lambda f: float(np.mean([f(x) for x in s]))
        worst = {d: float(np.mean([x["fpr"][d] for x in s])) for d in s[0]["fpr"]}
        r["mean"] = {"fpr_mean": avg(lambda x: x["fpr_mean"]), "fpr_worst": max(worst.values()), "fpr_worst_device": max(worst, key=worst.get), "usual": avg(lambda x: x["usual"]["mean_without_topic_by_attackers"]),
                     "weak": avg(lambda x: x["weak"]["mean"]), "topic": avg(lambda x: x["usual"]["topic_by_attackers"]), "topic_weak": avg(lambda x: x["weak"]["topic_by_attackers"]), "growing_share": avg(lambda x: x["growing"]["mean_share"]),
                     "growing_found": avg(lambda x: x["growing"]["found"] / x["growing"]["runs"]), "usual_long": avg(lambda x: x["usual"]["mean_long_captures"]), "weak_long": avg(lambda x: x["weak"]["mean_long_captures"]), "fpr_long": avg(lambda x: x["fpr_mean_long"])}
    out = {"status": "exploratory, captures used before; weak and growing attacks are simulated", "rules": "experiments/configs/an1_rules.md", "judged": {"units": int(ben.sum()), "devices": len(KIND)}, "verdict": verdict(res), "methods": res}
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8", newline="\n")
    for k, r in sorted(res.items(), key=lambda x: -x[1]["mean"]["weak"]):
        print(f"{k:24}", {a: round(b, 4) if isinstance(b, float) else b for a, b in r["mean"].items()})
    print(json.dumps(out["verdict"], indent=1))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("what", choices=("run", "report"))
    ap.add_argument("--cache", type=Path, required=True)
    ap.add_argument("--work", type=Path, required=True)
    ap.add_argument("--workers", type=int, default=6)
    a = ap.parse_args()
    if a.what == "report":
        return report(a.cache, a.work)
    a.work.mkdir(parents=True, exist_ok=True)
    with ProcessPoolExecutor(a.workers) as ex:
        for i, f in enumerate([ex.submit(one, j, a.cache, a.work) for j in jobs()], 1):
            print(i, f.result(), flush=True)


if __name__ == "__main__":
    main()
