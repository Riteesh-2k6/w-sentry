"""Dataset statistics per capture, device type, attack family and split.

    PYTHONPATH=. C:/ProgramData/anaconda3/python.exe -m models.compare.dataset_stats

Writes experiments/results/DATASET-STATS/summary.json and paper/tables/dataset_stats.tex.
PCAPs and flows_labelled.csv are git-ignored, so each is taken from this worktree or a
sibling worktree and accepted only if it matches the SHA-256 in this worktree's manifest.
If no copy of the labelled CSV matches, it is rebuilt from the verified PCAP with flowmeter and label_join
and accepted only if its flow and label counts equal the manifest's ("flows_source": "rebuilt"; the bytes
differ because the current extractor writes more columns). A capture that fails either way is listed under
"skipped". A unit is one device in one 2 s bin.
"""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "feature-extractor/python"))
import flowmeter  # noqa: E402
import label_join  # noqa: E402
import sequences  # noqa: E402
import timebins  # noqa: E402

BIN_S = 2.0
PRIMARY = "identity_phase3b_h1a"  # the split of the paper's time-bin network
OUT_JSON = ROOT / "experiments/results/DATASET-STATS/summary.json"
OUT_TEX = ROOT / "paper/tables/dataset_stats.tex"
KEYS = ("captures", "flows", "units", "attack_units", "labelled_attack_units")


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def find(roots, rel, want):
    """First copy of rel whose hash is want (any copy in this worktree if the manifest records none)."""
    for r in roots if want else roots[:1]:
        p = r / rel
        if p.is_file() and (not want or sha(p) == want):
            return p
    return None


def rebuild(manifest, m, pcap, out):
    """flows_labelled.csv from the PCAP, or None if its counts differ from the manifest's."""
    ext, want = m.get("extraction", {}), m.get("labels", {})
    out.parent.mkdir(parents=True, exist_ok=True)
    raw = out.with_name("flows.csv")
    flowmeter.extract(pcap, raw, ext.get("flow_timeout_s", 120.0),
                      icmp_keying=tuple(map(int, ext.get("schema_version", "0.1.1").split("."))) >= (0, 2, 0))
    got = label_join.join(manifest, raw, out, update_manifest=False)
    return out if "counts" in want and (got["counts"], got["flows"]) == (want["counts"], want["flows"]) else None


def load(exp_id, manifest, roots, tmp):
    """(per-capture record, None) or (None, reason)."""
    m = json.loads(manifest.read_text())
    pcap_rel = m["pcap"]["path"]
    csv_rel = f"dataset/processed/{exp_id}/flows_labelled.csv"
    want = m.get("labels", {}).get("labelled_sha256")
    pcap = find(roots, pcap_rel, m["pcap"]["sha256"])
    # no recorded label hash: take any copy; exp_bins still checks its packets per flow against the hashed PCAP
    flows = find(roots, csv_rel, want) if want else next((r / csv_rel for r in roots if (r / csv_rel).is_file()), None)
    source = "copy"
    if pcap and not flows:
        flows, source = rebuild(manifest, m, pcap, tmp / "rebuilt" / exp_id / "flows_labelled.csv"), "rebuilt"
    if not pcap or not flows:
        return None, "no " + " and no ".join(n for n, p in (("PCAP", pcap), ("flows_labelled.csv", flows)) if not p) + " matching the manifest"
    for src, rel in ((manifest, f"dataset/manifests/{exp_id}.json"), (pcap, pcap_rel), (flows, csv_rel)):
        (tmp / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, tmp / rel)
    try:
        rows, info = timebins.exp_bins(exp_id, BIN_S, root=tmp)
    except Exception as e:  # a failed check skips the capture, it is never disabled
        return None, f"{type(e).__name__}: {e}"
    flow_rows = sequences.load_flows(exp_id, tmp)
    assert len(flow_rows) == len(flows.read_text().splitlines()) - 1, f"{exp_id}: flow count differs from CSV lines"
    role = {d["device_id"]: d["role"] for d in m["devices"]}
    nflows = Counter(f["device_id"] for f in flow_rows)
    devices = {}
    for d in info["devices"]:
        mine = [r for r in rows if r["device_id"] == d]
        devices[d] = {"type": role.get(d, "unlisted"), "flows": nflows[d], "units": len(mine),
                      "attack_units": dict(Counter(r["attack_family"] for r in mine if r["attack_pkts"])),
                      "labelled_attack_units": dict(Counter(r["attack_family"] for r in mine if r["label"]))}
    return {"exp_id": exp_id, "flows_source": source, "attack_families": sorted({w["label"] for w in info["windows"]}),
            "device_types": sorted({v["type"] for v in devices.values()}), "flows": len(flow_rows),
            "flows_without_device": nflows["unknown"], "units": len(rows),
            "attack_units": sum(1 for r in rows if r["attack_pkts"]),
            "labelled_attack_units": sum(r["label"] for r in rows), "devices": devices}, None


def total(captures, device_ids=None):
    """Totals over captures; device_ids restricts flows and units as a split manifest does."""
    t = dict.fromkeys(KEYS, 0)
    for c in captures:
        t["captures"] += 1
        if device_ids is None:
            for k in KEYS[1:]:
                t[k] += c[k]
            continue
        for d, v in c["devices"].items():
            if d in device_ids:
                t["flows"] += v["flows"]
                t["units"] += v["units"]
                t["attack_units"] += sum(v["attack_units"].values())
                t["labelled_attack_units"] += sum(v["labelled_attack_units"].values())
    return t


def by_type_family(captures):
    out = defaultdict(lambda: {"captures": set(), "flows": 0, "units": 0,
                               "attack_units": Counter(), "labelled_attack_units": Counter()})
    for c in captures:
        for v in c["devices"].values():
            o = out[v["type"]]
            o["captures"].add(c["exp_id"])
            o["flows"] += v["flows"]
            o["units"] += v["units"]
            o["attack_units"].update(v["attack_units"])
            o["labelled_attack_units"].update(v["labelled_attack_units"])
    return {t: {**o, "captures": len(o["captures"]), "attack_units": dict(sorted(o["attack_units"].items())),
                "labelled_attack_units": dict(sorted(o["labelled_attack_units"].items()))}
            for t, o in sorted(out.items())}


def split_stats(captures):
    out = {}
    for f in sorted((ROOT / "experiments/splits").glob("*.json")):
        s = json.loads(f.read_text())
        parts = s.get("splits") or {k: s[k] for k in ("train", "val", "test") if k in s}
        res = {}
        for name, spec in parts.items():
            if not isinstance(spec, dict) or "exp_ids" not in spec:
                continue
            have = [captures[e] for e in spec["exp_ids"] if e in captures]
            res[name] = {**total(have, spec.get("device_ids")), "listed": len(spec["exp_ids"]),
                         "missing": [e for e in spec["exp_ids"] if e not in captures]}
        if res:
            out[f.stem] = res
    return out


def tex(summary):
    esc = lambda s: s.replace("_", r"\_")
    row = lambda name, *v: " & ".join([name, *map(str, v)]) + r" \\"
    lines = ["% generated by models/compare/dataset_stats.py; do not edit (needs booktabs)",
             "% unit: one device in one 2 s bin; labelled: bin label of the attack window; packet: holds an attack packet",
             f"% {summary['totals']['captures']} captures counted, {len(summary['skipped'])} skipped",
             r"\begin{tabular}{@{}lrrrrr@{}}", r"\toprule",
             r" & & & & \multicolumn{2}{c}{Attack units} \\", r"\cmidrule(l){5-6}",
             r"Device type, attack family & Captures & Flows & Units & Labelled & Packet \\", r"\midrule"]
    for t, o in summary["by_device_type"].items():
        lab, pkt = o["labelled_attack_units"], o["attack_units"]
        lines.append(row(esc(t), o["captures"], o["flows"], o["units"], sum(lab.values()), sum(pkt.values())))
        lines += [row(r"\quad " + ("outside the window" if f == "none" else esc(f)), "", "", "", lab.get(f, 0), pkt.get(f, 0))
                  for f in sorted(set(lab) | set(pkt))]
    a = summary["totals"]
    cols = ("captures", "flows", "units", "labelled_attack_units", "attack_units")
    lines += [r"\midrule", row("All counted captures", *[a[k] for k in cols]), r"\midrule",
              r"\multicolumn{6}{@{}l}{Split \texttt{" + esc(PRIMARY) + r"}} \\"]
    for name, s in summary["splits"][PRIMARY].items():
        v = [s[k] for k in cols]
        if s["missing"]:
            v[0] = f"{s['captures']}/{s['listed']}"
        lines.append(row(r"\quad " + name, *v))
    return "\n".join(lines + [r"\bottomrule", r"\end{tabular}"]) + "\n"


def main():
    listing = subprocess.check_output(["git", "worktree", "list", "--porcelain"], cwd=ROOT, text=True)
    others = [Path(l[9:]) for l in listing.splitlines() if l.startswith("worktree ")]
    roots = [ROOT] + [r for r in others if r.resolve() != ROOT]
    manifests = sorted((ROOT / "dataset/manifests").glob("*.json"))
    captures, skipped = {}, {}
    with tempfile.TemporaryDirectory() as tmp:
        for f in manifests:
            rec, why = load(f.stem, f, roots, Path(tmp))
            if rec:
                captures[f.stem] = rec
            else:
                skipped[f.stem] = why
    caps = list(captures.values())
    summary = {"bin_s": BIN_S, "timebins_version": timebins.__version__, "manifests": len(manifests),
               "attack_units_definition": "units holding at least one attack packet; labelled_attack_units are bin labels by attack window",
               "totals": total(caps), "by_device_type": by_type_family(caps),
               "splits": split_stats(captures), "skipped": skipped, "captures": caps}

    # self-check
    assert len(captures) + len(skipped) == len(manifests), "captures lost"
    t = summary["totals"]
    assert sum(o["units"] for o in summary["by_device_type"].values()) == t["units"], "units lost by device type"
    for k in ("attack_units", "labelled_attack_units"):
        assert sum(sum(o[k].values()) for o in summary["by_device_type"].values()) == t[k], f"{k} lost"
    p = summary["splits"][PRIMARY]
    in_split = json.loads((ROOT / f"experiments/splits/{PRIMARY}.json").read_text())["splits"]
    assert sum(s["captures"] + len(s["missing"]) for s in p.values()) == sum(len(v["exp_ids"]) for v in in_split.values())

    # the seed-17 test set as main.tex section Results states it: 5455 benign bins, 64 attack bins
    assert (p["test"]["units"] - p["test"]["labelled_attack_units"], p["test"]["labelled_attack_units"]) == (5455, 64)

    for path, text in ((OUT_JSON, json.dumps(summary, indent=1) + "\n"), (OUT_TEX, tex(summary))):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    print(json.dumps({"totals": t, "skipped": len(skipped), PRIMARY: p}, indent=1))


if __name__ == "__main__":
    main()
