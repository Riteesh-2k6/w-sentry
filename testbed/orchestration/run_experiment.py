"""Experiment orchestrator: one command from scenario to PCAP, features and manifest.

    python testbed/orchestration/run_experiment.py --scenario benign_temp_sensor --duration 60

Steps: build and start the compose topology with the scenario's env, wait, collect
service logs, stop (tcpdump flushes on SIGTERM), copy the PCAP out of the gateway's
volume, hash it, tear down, run the reference extractor, write the manifest.
Ground truth = scenario file + application logs; nothing here looks at a model (ADR-003).

Backend: Docker Compose only for now. The same steps map onto Linux network namespaces
for a Docker-free WSL2 run (see docs/architecture/overview.md, risk R1).
"""
import argparse
import datetime as dt
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
COMPOSE = ROOT / "testbed" / "network" / "docker-compose.yml"
sys.path.insert(0, str(ROOT / "feature-extractor" / "python"))
import flowmeter  # noqa: E402


def sh(*args, env=None, check=True, capture=False):
    print("+", " ".join(args), flush=True)
    return subprocess.run(args, env=env, check=check, text=True,
                          capture_output=capture, encoding="utf-8", errors="replace")


FILES = [COMPOSE]  # plus OVERRIDE for scenarios with "compose_override" (docs/handover/ws1-independent.md)
OVERRIDE = COMPOSE.with_name("docker-compose.independent.yml")
COPIED_KEYS = ("condition", "capture_set", "attacker_identity", "network_config", "smoke", "flood_repeat", "pair", "p4_row", "p5_row")  # scenario -> manifest


def compose(*args, env, **kw):
    return sh("docker", "compose", *(x for f in FILES for x in ("-f", str(f))), *args, env=env, **kw)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def capture_span(pcap):
    """(first_packet_ts, last_packet_ts, packets) straight from the PCAP: the capture's own clock."""
    first = last = None; n = 0
    for ts, *_ in flowmeter.read_pcap(pcap):
        first = ts if first is None else first
        last = ts; n += 1
    return first, last, n


def resolve_label_windows(scenario, logs_dir, capture_start):
    """Absolute label windows for the manifest.

    Ground truth is the attacker's own JSON log (ADR-003): its *_begin / *_end events give
    the real window. The scenario's offsets are the plan, measured from the attacker
    container's start (ATTACK_START_OFFSET_S), not from the capture, so they are kept only
    as `declared_offset_s`. Without a log the window falls back to capture_start + offsets
    and says so in `source`.
    """
    ip2dev = {d["ip"]: d["device_id"] for d in scenario["devices"]}
    out = []
    for w in scenario.get("label_windows", []):
        begin = end = None
        log = Path(logs_dir) / f"{ip2dev.get(w['attacker_ip'], '')}.log"
        if log.exists():
            for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
                if "{" not in line:
                    continue
                ev = json.loads(line[line.index("{"):])
                name = ev.get("event", "")
                if name.startswith(("reconnect_", "idle_")):  # a benign device's own cycle, not the attack window
                    continue
                if name.endswith("_begin") and begin is None:
                    begin = ev["ts"]
                elif name.endswith("_end"):
                    end = ev["ts"]
        if begin is not None and end is not None:
            start_ts, end_ts, source = begin, end, "attacker_log"
        else:
            start_ts = capture_start + w["start_offset_s"]
            end_ts = capture_start + w["end_offset_s"]
            source = "declared_offsets_from_first_packet"
        out.append({"label": w["label"], "attacker_ip": w["attacker_ip"], "target_ip": w["target_ip"],
                    **{k: w[k] for k in ("attacker_port_range", "claimed_ip") if k in w},
                    "start_ts": round(start_ts, 6), "end_ts": round(end_ts, 6), "source": source,
                    "declared_offset_s": [w["start_offset_s"], w["end_offset_s"]],
                    "offset_reference": "attacker container start, not capture start"})
    return out


def service_states(env):
    """{service: {state, exit_code}} from `compose ps -a` after stop (tcpdump's exit is the capture's)."""
    r = compose("ps", "-a", "--format", "json", env=env, check=False, capture=True)
    out = {}
    for line in r.stdout.splitlines():
        if line.strip():
            recs = json.loads(line)
            for rec in recs if isinstance(recs, list) else [recs]:
                out[rec.get("Service")] = {"state": rec.get("State"), "exit_code": rec.get("ExitCode")}
    return out


def container_macs(env):
    """{IP: MAC} of the running containers, from Docker and not from the traffic: the list ARP claims are judged against."""
    ids = compose("ps", "-q", env=env, capture=True).stdout.split()
    nets = [n for c in json.loads(sh("docker", "inspect", *ids, capture=True).stdout) for n in c["NetworkSettings"]["Networks"].values()]
    return {n["IPAddress"]: n["MacAddress"] for n in nets if n["IPAddress"]}


def stop_containers(env):
    """Stop everything; return the time just before it. Closing connections after it are the recorder's doing, not a device's (E-P4-EXP-1, item 4)."""
    at = round(time.time(), 6)
    compose("stop", env=env, check=False)
    return at


def git_commit():
    if os.environ.get("IOTV2_GIT_COMMIT"):  # "<hash>[+dirty]", for a Windows worktree that git inside WSL cannot read
        h, _, d = os.environ["IOTV2_GIT_COMMIT"].partition("+")
        return {"commit": h, "dirty": bool(d)}
    r = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True)
    dirty = subprocess.run(["git", "-C", str(ROOT), "status", "--porcelain"], capture_output=True, text=True).stdout.strip()
    return {"commit": r.stdout.strip() or "none", "dirty": bool(dirty)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scenario", required=True, help="name of testbed/scenarios/<name>.json")
    ap.add_argument("--duration", type=int, default=60, help="seconds of traffic to record")
    ap.add_argument("--flow-timeout", type=float, default=120.0)
    ap.add_argument("--keep", action="store_true", help="leave containers running after capture")
    a = ap.parse_args()

    nf = Path("/proc/sys/net/bridge/bridge-nf-call-iptables")
    if nf.exists() and nf.read_text().strip() == "1":
        sys.exit("bridge-nf-call-iptables is 1: the host would drop traffic the gateway forwards. "
                 "Run deployment/wsl/setup_ubuntu.sh or: sysctl -w net.bridge.bridge-nf-call-iptables=0")
    scenario = json.loads((ROOT / "testbed" / "scenarios" / f"{a.scenario}.json").read_text())
    start = dt.datetime.now(dt.timezone.utc)
    exp_id = f"exp_{start.strftime('%Y%m%dT%H%M%SZ')}_{a.scenario}"
    env = {**os.environ, "EXP_ID": exp_id, **scenario.get("env", {})}
    if o := scenario.get("compose_override"):  # true: conditions B and C; a name: docker-compose.<name>.yml
        FILES.append(OVERRIDE if o is True else COMPOSE.with_name(f"docker-compose.{o}.yml"))
    if os.environ.get("IOTV2_COMPOSE_EXTRA"):  # one-off control runs only (flood_repeats.py)
        FILES.append(Path(os.environ["IOTV2_COMPOSE_EXTRA"]))
    if left := service_states(env):  # their logs would end up in this run's, and the label window with them
        sys.exit("containers of the compose project already exist: "
                 + ", ".join(f"{k} ({v['state']})" for k, v in sorted(left.items()))
                 + ". Another session may be recording. Check with `docker compose ps -a`; nothing was removed.")
    raw_dir = ROOT / "dataset" / "raw" / exp_id
    proc_dir = ROOT / "dataset" / "processed" / exp_id
    (raw_dir / "logs").mkdir(parents=True)
    proc_dir.mkdir(parents=True)

    # compose service -> device_id (the log's file name); they differ only for a renamed attacker identity
    names = {"gateway": "gateway", "broker": "broker", **{d.get("service", d["device_id"]): d["device_id"]
             for d in scenario["devices"] if d["role"] not in ("gateway", "mqtt_broker")}}
    services = list(names)
    stop_ts, macs = None, {}
    try:
        build = [] if os.environ.get("IOTV2_NO_BUILD") else ["--build"]  # campaigns: one prebuilt image set, no registry calls
        compose("up", "-d", *build, *services, env=env)
        print(f"recording {a.duration}s ...", flush=True)
        t0 = time.time()
        try:
            macs = container_macs(env)
        except (subprocess.CalledProcessError, ValueError, KeyError) as e:    # the recording is worth more than the list
            print(f"WARNING: no MAC addresses from Docker ({e!r})", flush=True)
        if missing := [d["device_id"] for d in scenario["devices"] if d["ip"] not in macs]:
            print(f"WARNING: no MAC address for {', '.join(missing)}: ARP claims cannot be judged in this recording", flush=True)
        time.sleep(max(0.0, a.duration - (time.time() - t0)))
        print(f"recording done after {time.time() - t0:.1f}s of wall clock", flush=True)
    finally:
        if not a.keep:
            stop_ts = stop_containers(env)  # before the logs, so tcpdump's exit statistics are in gateway.log
        states = service_states(env)
        for svc in services:
            r = compose("logs", "--no-color", "--timestamps", svc, env=env, check=False, capture=True)
            (raw_dir / "logs" / f"{names[svc]}.log").write_text(r.stdout + r.stderr)
    end = dt.datetime.now(dt.timezone.utc)

    pcap = raw_dir / f"{exp_id}.pcap"
    compose("cp", f"gateway:/captures/{exp_id}.pcap", str(pcap), env=env)
    if not a.keep:
        compose("down", "-v", env=env, check=False)
    digest = sha256(pcap)
    (raw_dir / f"{exp_id}.pcap.sha256").write_text(f"{digest}  {pcap.name}\n")

    summary = flowmeter.extract(pcap, proc_dir / "flows.csv", a.flow_timeout)
    first_ts, last_ts, _ = capture_span(pcap)
    manifest = {
        "exp_id": exp_id,
        "scenario_id": scenario["scenario_id"],
        "description": scenario["description"],
        "attack_family": scenario["attack_family"],
        "label_default": scenario["label_default"],
        "label_windows": resolve_label_windows(scenario, raw_dir / "logs", first_ts),
        **{k: scenario[k] for k in COPIED_KEYS if k in scenario},
        "devices": scenario["devices"],
        "macs": macs,
        "capture_location": scenario["capture_location"],
        "start_utc": start.isoformat(), "end_utc": end.isoformat(),
        "clock_note": "start_utc/end_utc are the orchestrator's wall clock; use capture.first_packet_ts for anything measured against packets",
        "capture": {"first_packet_ts": first_ts, "last_packet_ts": last_ts,
                    "duration_s": None if first_ts is None else round(last_ts - first_ts, 6),
                    "containers_stop_ts": stop_ts},
        "requested_duration_s": a.duration,
        "generator_config": scenario.get("env", {}),
        "compose_file": str(COMPOSE.relative_to(ROOT)), "compose_sha256": sha256(COMPOSE),
        **({"compose_override_sha256": sha256(FILES[1])} if len(FILES) > 1 else {}),
        "git": git_commit(),
        "pcap": {"path": str(pcap.relative_to(ROOT)), "sha256": digest, "bytes": pcap.stat().st_size},
        "logs": sorted(p.name for p in (raw_dir / "logs").iterdir()),
        "services": states,
        "extraction": summary,
        "processed": str((proc_dir / "flows.csv").relative_to(ROOT)),
        "host": {"platform": sys.platform, "python": sys.version.split()[0]},
    }
    (ROOT / "dataset" / "manifests" / f"{exp_id}.json").write_text(json.dumps(manifest, indent=2))
    shutil.copy(ROOT / "dataset" / "manifests" / f"{exp_id}.json", raw_dir / "manifest.json")
    print(json.dumps({"exp_id": exp_id, "pcap_bytes": manifest["pcap"]["bytes"], **summary}, indent=2))


if __name__ == "__main__":
    main()
