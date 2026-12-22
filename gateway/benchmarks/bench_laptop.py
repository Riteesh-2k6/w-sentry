"""Edge-cost measurements that can run anywhere: label the host honestly.

Times the reference flow extractor on a registered PCAP and the policy engine on
synthetic DetectionEvents, records peak RSS, and writes one JSON with the host identity.
These numbers describe the machine they ran on (today a laptop), never the UNO Q.

Usage: python gateway/benchmarks/bench_laptop.py --pcap PATH [--pcap PATH ...]
           [--events 10000] [--repeat 20] [--out deployment/arduino-uno-q/measurements/<label>.json]
"""
import argparse
import datetime as dt
import hashlib
import json
import os
import platform
import random
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "feature-extractor" / "python"))
sys.path.insert(0, str(ROOT / "gateway"))
import flowmeter  # noqa: E402
from policy.engine import PolicyEngine  # noqa: E402


def peak_rss_mb():
    try:
        import psutil
        mi = psutil.Process().memory_info()
        return round(getattr(mi, "peak_wset", mi.rss) / 2**20, 1)
    except ImportError:
        import resource
        ru = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return round(ru / 1024, 1) if sys.platform != "darwin" else round(ru / 2**20, 1)


def host_info():
    cpu = platform.processor()
    if sys.platform == "win32":
        try:
            cpu = subprocess.run(["powershell", "-NoProfile", "-Command", "(Get-CimInstance Win32_Processor).Name"],
                                 capture_output=True, text=True, timeout=30).stdout.strip() or cpu
        except Exception:
            pass
    elif Path("/proc/cpuinfo").exists():
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.lower().startswith(("model name", "hardware", "model")):
                cpu = line.split(":", 1)[1].strip()
                break
    ram = None
    try:
        import psutil
        ram = round(psutil.virtual_memory().total / 2**30, 1)
    except ImportError:
        pass
    return {"label": "laptop", "note": "NOT the UNO Q; measured on the development laptop",
            "cpu": cpu, "cores": os.cpu_count(), "ram_gb": ram, "os": platform.platform(),
            "python": platform.python_version()}


def bench_flowmeter(pcap, repeat):
    pcap = Path(pcap)
    sha = hashlib.sha256(pcap.read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "flows.csv"
        times = []
        for _ in range(repeat):
            t = time.perf_counter()
            summary = flowmeter.extract(str(pcap), str(out))
            times.append(time.perf_counter() - t)
    med = statistics.median(times)
    pk = summary["packets"]
    return {"pcap": pcap.name, "pcap_sha256": sha, "bytes": pcap.stat().st_size, "packets": pk,
            "flows": summary["flows"], "repeat": repeat, "wall_s_median": round(med, 4),
            "wall_s_min": round(min(times), 4), "packets_per_s_median": round(pk / med),
            "packets_per_s_best": round(pk / min(times)), "extractor_version": flowmeter.__version__}


IPS = {"temp-sensor-01": "10.10.1.11", "smart-plug-01": "10.10.1.12", "plc-01": "10.10.1.21",
       "coap-sensor-01": "10.10.1.31", "attacker-01": "10.10.1.66"}


def synthetic_events(n, seed=7):
    rng = random.Random(seed)
    devs = ["temp-sensor-01", "smart-plug-01", "plc-01", "coap-sensor-01", "attacker-01"]
    t = 1766300000.0
    for i in range(n):
        t += rng.expovariate(20.0)
        d = rng.choice(devs)
        p = rng.betavariate(5, 1) if d == "attacker-01" else rng.betavariate(1, 8)
        fam = rng.choice(["flood_tcp", "scan_port"])
        yield {"iface_version": "0.1", "ts": t, "device_id": d, "src_ip": IPS[d], "flow_ids": [i],
               "window": {"n": 32, "stride": 8, "start_ts": t - 16}, "model": {"name": "tcn", "version": "0.1.0", "checkpoint_sha256": "0" * 64},
               "binary": {"p_attack": round(p, 4)}, "multiclass": {fam: round(p, 4), "benign": round(1 - p, 4)},
               "anomaly": {"model": "dae", "score": round(rng.gammavariate(2, 0.7), 3), "threshold": 2.0},
               "uncertainty": {"ece_bucket": 0.9, "calibrated": True}, "latency_ms": {"features": 1.0, "inference": 4.0}}


def bench_policy(n):
    events = list(synthetic_events(n))
    with tempfile.TemporaryDirectory() as td:
        eng = PolicyEngine(allowlist=["plc-01"], engineering_hosts=["10.10.2.22"], inventory=IPS, log_path=str(Path(td) / "d.jsonl"))
        lat = []
        t0 = time.perf_counter()
        actions = {}
        for e in events:
            t = time.perf_counter()
            d = eng.handle(e)
            lat.append(time.perf_counter() - t)
            actions[d["action"]] = actions.get(d["action"], 0) + 1
        wall = time.perf_counter() - t0
        eng.close()
        log_bytes = (Path(td) / "d.jsonl").stat().st_size
    lat.sort()
    return {"events": n, "wall_s": round(wall, 4), "events_per_s": round(n / wall),
            "latency_us_p50": round(lat[len(lat) // 2] * 1e6, 1), "latency_us_p95": round(lat[int(len(lat) * 0.95)] * 1e6, 1),
            "latency_us_max": round(lat[-1] * 1e6, 1), "decisions_by_action": actions, "log_bytes": log_bytes,
            "with_jsonl_log": True}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pcap", action="append", default=[])
    ap.add_argument("--events", type=int, default=10000)
    ap.add_argument("--repeat", type=int, default=20)
    ap.add_argument("--out")
    a = ap.parse_args()
    res = {"measured_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), "host": host_info(),
           "flowmeter": [bench_flowmeter(p, a.repeat) for p in a.pcap], "policy_engine": bench_policy(a.events)}
    res["peak_rss_mb_process"] = peak_rss_mb()
    res["peak_rss_note"] = "peak RSS of this benchmark process after both benchmarks (interpreter + extractor + engine + event list)"
    text = json.dumps(res, indent=2)
    print(text)
    if a.out:
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(text + "\n")


if __name__ == "__main__":
    main()
