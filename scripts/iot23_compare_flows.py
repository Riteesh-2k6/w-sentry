"""Compare our flow CSV (flowmeter schema 0.1.1) with a Zeek conn.log.labeled for the same capture.

Usage: python -I iot23_compare_flows.py OURS.csv CONN.log.labeled
Match rule: same protocol, same unordered (ip:port) endpoints, closed intervals overlap.
Prints one JSON object. Untrusted inputs: parsed as text only.
"""
import csv, json, sys
from collections import Counter, defaultdict

ours_csv, zeek = sys.argv[1], sys.argv[2]
PROTO = {"tcp": 6, "udp": 17, "icmp": 1}
idx, ours_n, ours_by = defaultdict(list), 0, Counter()
t_o = [None, None]
with open(ours_csv, newline="") as fh:
    for r in csv.DictReader(fh):
        p = int(r["proto"]); ours_by[p] += 1; ours_n += 1
        s, e = float(r["start_ts"]), float(r["end_ts"])
        t_o = [s if t_o[0] is None or s < t_o[0] else t_o[0], e if t_o[1] is None or e > t_o[1] else t_o[1]]
        k = (p, frozenset([(r["ip_a"], int(r["port_a"])), (r["ip_b"], int(r["port_b"]))]))
        idx[k].append([s, e, 0, set()])
z_n, z_by, matched, lab_unmatched, t_z = 0, Counter(), 0, Counter(), [None, None]
lab_all = Counter()
with open(zeek, encoding="utf-8", errors="replace") as fh:
    for line in fh:
        if line.startswith("#"):
            continue
        c = line.rstrip("\n").split("\t")
        if len(c) < 21:
            continue
        tail = " ".join(c[20:]).split()
        label = tail[1] if len(tail) > 1 else "?"
        p = PROTO.get(c[6])
        s = float(c[0]); d = 0.0 if c[8] == "-" else float(c[8]); e = s + d
        z_n += 1; z_by[c[6]] += 1; lab_all[label] += 1
        t_z = [s if t_z[0] is None or s < t_z[0] else t_z[0], e if t_z[1] is None or e > t_z[1] else t_z[1]]
        ports = (int(c[3]), int(c[5])) if c[3] != "-" else (0, 0)
        k = (p, frozenset([(c[2], ports[0]), (c[4], ports[1])]))
        hit = False
        for o in idx.get(k, ()):
            if o[0] <= e + 1e-6 and s <= o[1] + 1e-6:
                o[2] += 1; o[3].add(label); hit = True
        if hit:
            matched += 1
        else:
            lab_unmatched[label] += 1
ours_hit = sum(1 for v in idx.values() for o in v if o[2])
ours_multi = sum(1 for v in idx.values() for o in v if o[2] > 1)
ours_mixed = sum(1 for v in idx.values() for o in v if len(o[3]) > 1)
print(json.dumps({"ours_flows": ours_n, "ours_by_proto": dict(ours_by), "zeek_rows": z_n, "zeek_by_proto": dict(z_by),
                  "ours_ts": t_o, "zeek_ts": t_z, "zeek_rows_matched": matched, "zeek_unmatched_by_label": dict(lab_unmatched),
                  "zeek_labels": dict(lab_all), "ours_matched": ours_hit, "ours_matching_multiple_zeek": ours_multi, "ours_with_mixed_labels": ours_mixed}))
