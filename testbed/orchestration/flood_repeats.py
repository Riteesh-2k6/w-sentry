"""Controlled flood repeats: the old sender (origin/v2's attack.py) against the deadline sender.

    python testbed/orchestration/flood_repeats.py     # on the Windows host; one WSL session per run, resumable

UDP and ICMP floods at the seed-17 requested rates (100 and 50 packets/s), seed-17 scenarios with 15 s benign
phases, three repeats each, old and new interleaved (arm same_request). Second arm, same_rate: the old sender at its
old request against the new one at 25 and 22 packets/s, so both reach about the same rate, three more repeats each,
interleaved. For every run it counts the flood packets at each stage:
requested, sent (attacker log), captured at the gateway, in the extracted flows, in the 2 s bins. These runs
are controls, not part of the independent campaign.
"""
import csv
import json
import re
import shutil
import statistics
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "testbed" / "orchestration"))
sys.path.insert(0, str(ROOT / "feature-extractor" / "python"))
import label_join  # noqa: E402
import timebins  # noqa: E402
import validate_benign_run as V  # noqa: E402
from make_identity_v3 import scenario  # noqa: E402
from report_attack_run import wire_packets  # noqa: E402

OUT = ROOT / "experiments" / "results" / "E-WS1-flood-repeats"
SHARED = Path(r"C:/Users/Riteesh/Programming/iot-edge-firewall-v2/dataset")
PRE, POST = 15, 15
EQUAL_RATE = {"udp": "25", "icmp": "22"}
FAMILIES = {"udp": ("attack_flood_udp_v3", 17, 20, 60), "icmp": ("attack_flood_icmp_v3", 1, 10, 50)}  # scenario, proto, window s, capture s


def wsl_path(p):
    p = Path(p).resolve().as_posix()
    return f"/mnt/{p[0].lower()}{p[2:]}"


def git(*a):
    return subprocess.run(["git", "-C", str(ROOT), *a], capture_output=True, check=True).stdout


def prepare():
    """The old sender as a file, the override that mounts it, and the two shortened scenarios."""
    OUT.mkdir(parents=True, exist_ok=True)
    old = OUT / "attack_origin_v2.py"
    old.write_bytes(git("show", "origin/v2:testbed/attackers/attack.py").replace(b"\r\n", b"\n"))
    override = OUT / "compose.old-sender.yml"
    override.write_bytes(f'services:\n  attacker-01:\n    volumes:\n      - "{wsl_path(old)}:/app/attack.py:ro"\n'.encode())
    for fam, (name, _, window, _) in FAMILIES.items():
        _, sc = scenario(name, 17)
        sc["env"].update(ATTACK_START_OFFSET_S=str(PRE), ATTACK_BENIGN_AFTER_S=str(POST))
        sc["label_windows"][0].update(start_offset_s=PRE, end_offset_s=PRE + window)
        sc.update(scenario_id=f"rep_flood_{fam}", description=f"Flood-sender control run (not a campaign capture): {name} seed 17 with {PRE} s benign phases.")
        sc["flood_repeat"] = True  # keeps these out of the campaign
        for sid, rate in ((f"rep_flood_{fam}", sc["env"]["ATTACK_RATE_PPS"]), (f"rep_flood_{fam}_eq", EQUAL_RATE[fam])):
            one = {**sc, "scenario_id": sid, "env": {**sc["env"], "ATTACK_RATE_PPS": rate}}
            (ROOT / "testbed/scenarios" / f"{sid}.json").write_bytes((json.dumps(one, indent=2) + "\n").encode())
    return override


def record(fam, sender, override, sid):
    dur = FAMILIES[fam][3]
    commit = git("rev-parse", "HEAD").decode().strip()
    if git("status", "--porcelain", "--", "testbed/attackers", "testbed/network", "testbed/orchestration", "testbed/devices").strip():
        commit += "+dirty"
    before = set((ROOT / "dataset/manifests").glob(f"*_{sid}.json"))
    extra = f"export IOTV2_COMPOSE_EXTRA={wsl_path(override)}" if sender == "old" else ""
    script = f"""cd {wsl_path(ROOT)}
sysctl -w net.bridge.bridge-nf-call-iptables=0 >/dev/null
docker compose -f testbed/network/docker-compose.yml down -v --remove-orphans >/dev/null 2>&1
export IOTV2_GIT_COMMIT={commit}
export IOTV2_NO_BUILD=1
{extra}
python3 testbed/orchestration/run_experiment.py --scenario {sid} --duration {dur} > /tmp/rep.log 2>&1 < /dev/null
rc=$?
[ $rc -ne 0 ] && tail -20 /tmp/rep.log
exit $rc
"""
    r = subprocess.run(["wsl", "-d", "Ubuntu", "-u", "root", "--", "bash", "-s"], input=script.encode(), capture_output=True, timeout=600)
    new = sorted(set((ROOT / "dataset/manifests").glob(f"*_{sid}.json")) - before)
    if r.returncode or not new:
        raise SystemExit(f"run failed: {r.stdout.decode(errors='replace')[-2000:]}")
    return new[-1]


def stages(manifest_path, fam):
    """Flood packets attacker -> target at every stage of the pipeline."""
    proto = FAMILIES[fam][1]
    man = json.loads(manifest_path.read_text())
    exp = man["exp_id"]
    labels = label_join.join(manifest_path)
    w = man["label_windows"][0]
    atk = w["attacker_ip"]
    raw = ROOT / "dataset/raw" / exp
    pcap = ROOT / man["pcap"]["path"]
    evs, _, _ = V.events(raw / "logs/attacker-01.log")
    begin = next(e for e in evs if e["event"] == "flood_begin")
    end = next(e for e in evs if e["event"] == "flood_end")
    gw = (raw / "logs/gateway.log").read_text(errors="replace")
    captured, _ = wire_packets(pcap, atk, w["target_ip"], f"flood_{fam}", w.get("attacker_port_range"))

    flows = list(csv.DictReader((ROOT / man["processed"]).with_name("flows_labelled.csv").open(newline="")))
    mine = {int(r["flow_id"]) for r in flows if r["label"] == "attack" and int(r["proto"]) == proto and r["ip_a"] == atk}
    in_flows = sum(int(r["fwd_pkts"]) for r in flows if int(r["flow_id"]) in mine)

    # the bin builder's own packet list; exp_bins also asserts that every packet lands in exactly one bin
    first = man["capture"]["first_packet_ts"]
    flood = [p for p in timebins.packets(pcap, man["extraction"]["flow_timeout_s"]) if p[1] in mine and p[2] == 0]
    bins = {}
    for p in flood:
        k = int((p[0] - first) // 2)
        bins[k] = bins.get(k, 0) + 1
    rows, _ = timebins.exp_bins(exp, 2.0)

    ts = [p[0] for p in flood]
    gaps = [b - a for a, b in zip(ts, ts[1:])]
    requested = round(begin["rate_pps"] * begin["duration_s"])
    achieved = end.get("achieved_pps", end["sent"] / (end["ts"] - begin["ts"]))
    shutil.copytree(raw, SHARED / "raw" / exp, dirs_exist_ok=True)
    shutil.copy(manifest_path, SHARED / "raw" / exp / "manifest.json")
    shutil.copytree(ROOT / "dataset/processed" / exp, SHARED / "processed" / exp, dirs_exist_ok=True)
    return {"exp_id": exp, "requested_pps": begin["rate_pps"], "requested": requested, "sent": end["sent"], "captured": captured,
            "in_flows": in_flows, "in_2s_bins": sum(bins.values()), "attack_bins": len(bins),
            "attack_pkts_all_bins": sum(r["attack_pkts"] for r in rows),
            "attack_pkts_all_flows": sum(int(r["fwd_pkts"]) + int(r["bwd_pkts"]) for r in flows if r["label"] == "attack"),
            "kernel_drops": int(re.search(r"(\d+) packets dropped by kernel", gw).group(1)),
            "achieved_pps": round(achieved, 2), "window_s": round(end["ts"] - begin["ts"], 3),
            "median_gap_ms": round(1000 * statistics.median(gaps), 2),
            "gap_cv": round(statistics.pstdev(gaps) / statistics.mean(gaps), 3),
            "pcap_sha256": man["pcap"]["sha256"], "git": man["git"]["commit"], "label_flows": labels["counts"]["label"]}


if __name__ == "__main__":
    override = prepare()
    out = OUT / "repeats.json"
    res = json.loads(out.read_text()) if out.exists() else []
    for arm in ("same_request", "same_rate"):
        for rep in (1, 2, 3):
            for fam in FAMILIES:
                for sender in ("old", "new"):
                    if any((r["arm"], r["family"], r["sender"], r["repeat"]) == (arm, fam, sender, rep) for r in res):
                        continue
                    sid = f"rep_flood_{fam}_eq" if (arm, sender) == ("same_rate", "new") else f"rep_flood_{fam}"
                    row = {"arm": arm, "family": fam, "sender": sender, "repeat": rep, **stages(record(fam, sender, override, sid), fam)}
                    res.append(row)
                    out.write_text(json.dumps(res, indent=1) + "\n")
                    print(json.dumps(row), flush=True)
