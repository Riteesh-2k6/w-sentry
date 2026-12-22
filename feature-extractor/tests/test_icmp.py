"""Schema 0.2.0 ICMP: flow separation by echo id, request/reply aggregation, packet counting,
non-echo keying, -1 for non-ICMP flows, and 0.1.1 compatibility (legacy keying, missing columns).
Run: python feature-extractor/tests/test_icmp.py (or pytest)."""
import csv
import json
import struct
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE)); sys.path.insert(0, str(HERE.parent / "python"))
import flowmeter  # noqa: E402
import sequences  # noqa: E402
from test_flowmeter import eth, ipv4, pcap, tcp  # noqa: E402

A, T = "10.10.1.66", "10.10.2.10"


def icmp(typ, code=0, ident=0, seq=0, body=b"x" * 8):
    return struct.pack("!BBHHH", typ, code, 0, ident, seq) + body


def frame(ts, src, dst, l4, proto=1):
    return ts, eth(ipv4(src, dst, proto, l4))


def extract(frames, **kw):
    with tempfile.TemporaryDirectory() as d:
        p, c = Path(d, "t.pcap"), Path(d, "f.csv")
        p.write_bytes(pcap(frames))
        summ = flowmeter.extract(p, c, **kw)
        return summ, list(csv.DictReader(c.open()))


def echo_frames(ident, n, t0):
    out = []
    for s in range(n):
        out.append(frame(t0 + s * 0.01, A, T, icmp(8, 0, ident, s)))
        out.append(frame(t0 + s * 0.01 + 0.001, T, A, icmp(0, 0, ident, s)))
    return out


def test_schema_roles():
    sch = json.loads((HERE.parent / "schema" / "flow_schema_v0.2.0.json").read_text())
    roles = {f["name"]: f["role"] for f in sch["fields"]}
    assert sch["version"] == flowmeter.__version__ == "0.2.0"
    assert roles["icmp_type"] == roles["icmp_code"] == "feature"
    assert roles["icmp_id"] == roles["icmp_seq_first"] == roles["icmp_seq_last"] == "identifier"
    assert list(roles) == flowmeter.FIELDS


def test_separation_aggregation_counting():
    frames = echo_frames(7, 3, 100.0) + echo_frames(9, 2, 100.5) + [frame(101.0, T, A, icmp(3, 3, body=b"y" * 28))]
    frames.sort(key=lambda f: f[0])
    summ, rows = extract(frames)
    assert summ["icmp"] == 11 and len(rows) == 3, rows
    by_id = {r["icmp_id"]: r for r in rows if r["icmp_id"] != "-1"}
    assert set(by_id) == {"7", "9"}  # two ids -> two flows
    r7, r9 = by_id["7"], by_id["9"]
    assert (r7["fwd_pkts"], r7["bwd_pkts"]) == ("3", "3")  # requests and replies share one flow
    assert (r9["fwd_pkts"], r9["bwd_pkts"]) == ("2", "2")
    assert r7["icmp_type"] == "8" and r7["icmp_seq_first"] == "0" and r7["icmp_seq_last"] == "2", r7
    unreach = [r for r in rows if r["icmp_id"] == "-1"][0]  # non-echo: keyed by (type, code)
    assert unreach["icmp_type"] == "3" and unreach["icmp_code"] == "3" and unreach["icmp_seq_first"] == "-1"
    assert sum(int(r["fwd_pkts"]) + int(r["bwd_pkts"]) for r in rows) == summ["icmp"]  # nothing lost


def test_same_id_is_one_flow_and_non_icmp_is_minus_one():
    frames = echo_frames(5, 4, 100.0) + [frame(100.2, A, T, tcp(40000, 1883, flowmeter.TCP_SYN), 6)]
    _, rows = extract(frames)
    assert len(rows) == 2
    t = [r for r in rows if r["proto"] == "6"][0]
    assert [t[k] for k in ("icmp_type", "icmp_code", "icmp_id", "icmp_seq_first", "icmp_seq_last")] == ["-1"] * 5


def test_legacy_011_keying_and_missing_columns():
    frames = echo_frames(7, 3, 100.0) + echo_frames(9, 2, 100.5)
    _, old = extract(frames, icmp_keying=False)
    assert len(old) == 1 and (old[0]["fwd_pkts"], old[0]["bwd_pkts"]) == ("5", "5")  # 0.1.1: one flow
    # a 0.1.1 flows_labelled row has no icmp_* columns; a 0.2.0 feature list still reads it
    row = {k: "1" for k in sequences.feature_names("0.1.1")}
    row.update(flow_id="0", start_ts="1", end_ts="2", device_id="d", exp_id="e", label="benign", attack_family="none")
    feats = sequences.feature_names("0.2.0")
    assert {"icmp_type", "icmp_code"} <= set(feats) and not {"icmp_id", "icmp_seq_first"} & set(feats)
    x, _ = next(sequences.windows_for([row], 1, 1, feats))
    assert [x[0][feats.index(f)] for f in ("icmp_type", "icmp_code")] == [-1.0, -1.0] and len(x[0]) == len(feats)


if __name__ == "__main__":
    for n, f in list(globals().items()):
        if n.startswith("test_"):
            f()
    print("icmp schema 0.2.0 self-check passed")
