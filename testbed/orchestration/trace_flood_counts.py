"""Requested, sent, on-wire and drop counts of every phase-3 flood. python testbed/orchestration/trace_flood_counts.py [raw_dir]"""
import sys, json, re, glob, os, struct, statistics as st
from concurrent.futures import ProcessPoolExecutor
sys.path.insert(0, "feature-extractor/python")
import flowmeter
RAW = sys.argv[1] if len(sys.argv) > 1 else "dataset/raw"
def one(d):
    e = os.path.basename(d); ev = {}; drops = []
    for f in glob.glob(d + "/logs/*"):
        for l in open(f, encoding="utf-8", errors="replace"):
            m = re.search(r'(\{.*"event": "flood_(begin|end)".*\})', l)
            if m: ev[m.group(2)] = json.loads(m.group(1))
            m = re.search(r"(\d+) packets (captured|received by filter|dropped by kernel)", l)
            if m: drops.append(int(m.group(1)))
    b, x = ev["begin"], ev["end"]; kind = b.get("kind", "tcp"); ts = []; first = last = None
    for t, link, data, olen in flowmeter.read_pcap(f"{d}/{e}.pcap"):
        first = first or t; last = t
        off = {1: 14, 113: 16, 276: 20}.get(link)
        if off is None or len(data) < off + 20 or data[off] >> 4 != 4: continue
        ip = data[off:]; ihl = (ip[0] & 15) * 4; dst = ".".join(map(str, ip[16:20])); p = ip[9]; l4 = ip[ihl:]
        if dst != b["target"] or not (b["ts"] - .5 <= t <= x["ts"] + 1): continue
        if kind == "udp" and p == 17 and struct.unpack("!H", l4[2:4])[0] == b["port"]: ts.append(t)
        if kind == "icmp" and p == 1 and l4[0] == 8: ts.append(t)
        if kind == "tcp" and p == 6 and l4[13] & 0x12 == 2 and struct.unpack("!H", l4[2:4])[0] == b["port"]: ts.append((t))
    gaps = [(q - p) * 1000 for p, q in zip(ts, ts[1:])]
    req = b["rate_pps"] * b["duration_s"]
    return dict(exp=e[4:20] + " " + e[21:].replace("attack_", ""), kind=kind, req=int(req), sent=x["sent"], on_wire=len(ts),
                pps=round(x["sent"] / (x["ts"] - b["ts"]), 1), want=b["rate_pps"], gap_med=round(st.median(gaps), 1), gap_p90=round(sorted(gaps)[int(.9 * len(gaps))], 1),
                bins2s=len({int((t - first) // 2) for t in ts}), flood_s=round(x["ts"] - b["ts"], 1), cap_s=round(last - first, 1), drops=drops)
if __name__ == "__main__":
    ds = sorted(d for d in glob.glob(RAW + "/*flood*") if "_v3" in d and os.path.exists(f"{d}/{os.path.basename(d)}.pcap"))
    with ProcessPoolExecutor(6) as ex:
        for r in ex.map(one, ds): print(r)
