"""Summarise IoT-23 conn.log.labeled files (streaming, stdlib).

Usage:
  python -I iot23_label_stats.py OUT.json FILE [FILE ...]
  python -I iot23_label_stats.py OUT.json --tar ARCHIVE.tar.gz README_DIR
The tar mode streams the archive (never extracts conn logs: the small package expands to >20 GB),
summarises every */bro/conn.log.labeled, copies README.md members into README_DIR and records the
member list. Per file: data rows, label and detailed-label counts, proto and service counts, ts
range, top originator hosts, flows per (label, proto). Input is untrusted: parsed as text only.
"""
import io, json, re, sys, tarfile
from collections import Counter
from pathlib import Path

SPLIT = re.compile(r"\s+")  # tail is 'tunnel   label   detailed' (3 spaces) in most files, tab-separated in some (34-1)


def stats(name, lines):
    rows = 0
    lab, det, proto, svc, orig, lp = Counter(), Counter(), Counter(), Counter(), Counter(), Counter()
    t0 = t1 = None
    fields = None
    for line in lines:
        if line.startswith("#fields"):
            fields = line.rstrip("\n").split("\t")[1:]
            continue
        if line.startswith("#"):
            continue
        cols = line.rstrip("\n").split("\t")
        if len(cols) < 21:
            continue
        tail = SPLIT.split(" ".join(cols[20:]).strip())
        label = tail[1] if len(tail) > 1 else "?"
        detail = tail[2] if len(tail) > 2 else "?"
        ts = float(cols[0])
        if t0 is None or ts < t0: t0 = ts
        if t1 is None or ts > t1: t1 = ts
        rows += 1
        lab[label] += 1
        det[f"{label}|{detail}"] += 1
        proto[cols[6]] += 1
        svc[cols[7]] += 1
        orig[cols[2]] += 1
        lp[f"{label}|{cols[6]}"] += 1
    return {"file": name, "rows": rows, "ts_first": t0, "ts_last": t1,
            "span_h": round((t1 - t0) / 3600, 2) if rows else None,
            "labels": dict(lab), "detailed": dict(det), "proto": dict(proto),
            "service": dict(svc.most_common(15)), "top_orig": dict(orig.most_common(4)),
            "label_proto": dict(lp), "fields": fields}


def main():
    out = Path(sys.argv[1])
    res, members = [], []
    if sys.argv[2] == "--tar":
        rd = Path(sys.argv[4]); rd.mkdir(parents=True, exist_ok=True)
        src = sys.stdin.buffer if sys.argv[3] == "-" else None  # "-" lets a still-growing download be piped through tail -f
        with tarfile.open(None if src else sys.argv[3], "r|gz", fileobj=src) as tf:
            for m in tf:
                if not m.isfile():
                    continue
                members.append({"name": m.name, "size": m.size})
                scen = m.name.split("/")[-3] if m.name.endswith("bro/conn.log.labeled") else m.name.split("/")[-2]
                if m.name.endswith("bro/conn.log.labeled"):
                    r = stats(scen, (l.decode("utf-8", "replace") for l in tf.extractfile(m)))
                    r["tar_member_bytes"] = m.size
                    res.append(r); print(scen, r["rows"], r["labels"], flush=True)
                    out.write_text(json.dumps({"members": members, "stats": res}, indent=1))
                elif m.name.endswith("README.md"):
                    (rd / f"{scen}.README.md").write_bytes(tf.extractfile(m).read())
    else:
        for p in sys.argv[2:]:
            r = stats(Path(p).name, open(p, encoding="utf-8", errors="replace")); res.append(r); print(r["file"], r["rows"], r["labels"], r["proto"])
    out.write_text(json.dumps({"members": members, "stats": res}, indent=1))


main()
