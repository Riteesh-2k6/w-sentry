"""Self-check for bounded-memory extraction: idle flows leave the table as capture time advances
without changing flow_id order or expiry_reason, and a capture with more flows than
--max-open-flows keeps every packet and is deterministic.
Run: python feature-extractor/tests/test_streaming.py"""
import csv
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "python"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import flowmeter  # noqa: E402
from test_flowmeter import eth, ipv4, pcap, tcp, udp  # noqa: E402

A, B = "10.10.1.11", "10.10.2.10"


def dgram(ts, sport):
    return ts, eth(ipv4(A, B, 17, udp(sport, 53, b"q")))


def run():
    with tempfile.TemporaryDirectory() as d:
        p, c = Path(d, "t.pcap"), Path(d, "a.csv")

        def extract(frames, **kw):
            p.write_bytes(pcap(frames))
            summary = flowmeter.extract(p, c, **kw)
            return summary, c.read_bytes(), list(csv.DictReader(c.read_text().splitlines()))

        # 1 is never seen again, 2 comes back after the timeout, 3 is reset, 4 is still open at the end
        frames = [dgram(100.0, 1), dgram(101.0, 2), (102.0, eth(ipv4(A, B, 6, tcp(3, 80, flowmeter.TCP_RST)))),
                  dgram(400.0, 4), dgram(401.0, 2), dgram(401.5, 5), (600.0, eth(b"", eth_type=0x86DD))]
        summ, out, rows = extract(frames)
        assert [(r["port_a"], r["expiry_reason"]) for r in rows] == [
            ("3", "rst"), ("2", "idle"), ("1", "eof"), ("4", "eof"), ("2", "eof"), ("5", "eof")], rows
        assert summ["peak_open_flows"] == 3 and summ["ipv6"] == 1 and summ["other"] == 1, summ  # flows left early
        slack, flowmeter.REORDER_SLACK = flowmeter.REORDER_SLACK, float("inf")  # keep every flow until the end
        try:
            summ, kept, _ = extract(frames)
        finally:
            flowmeter.REORDER_SLACK = slack
        assert summ["peak_open_flows"] == 4 and kept == out, "eager expiry changed the output"

        # more concurrently open flows than the limit
        frames = [dgram(100 + i / 1000, 1000 + i) for i in range(500)] + [dgram(101 + i / 1000, 1000 + i) for i in range(500)]
        summ, out, rows = extract(frames, max_open_flows=50)
        assert summ["peak_open_flows"] == 50 and summ["forced_evictions"] == summ["flows"] - 50 == 950, summ
        assert sum(int(r["fwd_pkts"]) for r in rows) == 1000 and [int(r["flow_id"]) for r in rows] == list(range(1000))
        assert extract(frames, max_open_flows=50)[1] == out, "not deterministic"
        summ, _, _ = extract(frames)
        assert summ["flows"] == 500 and summ["forced_evictions"] == 0, summ
    print("streaming self-check passed")


def test_streaming():
    run()


if __name__ == "__main__":
    run()
