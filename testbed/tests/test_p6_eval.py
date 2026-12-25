"""Phase 6 scenarios against docs/phase6/seed-rule.md, and the overlay. Generated, never recorded here."""
import json
import re
import sys
from collections import Counter
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
for p in ("testbed/orchestration", "testbed/attackers", "feature-extractor/python"):
    sys.path.insert(0, str(ROOT / p))
import attack  # noqa: E402
import label_join  # noqa: E402
import run_experiment  # noqa: E402
from make_p4_eval import scenarios as p4_scenarios  # noqa: E402
from make_p5_eval import scenarios as p5_scenarios  # noqa: E402
from make_p6_eval import FAMILIES, NEW, scenarios, smoke  # noqa: E402

PREFIX = {d: v[2] for d, v in NEW.items()}
duration = lambda s: int(re.search(r"--duration (\d+)", s["description"]).group(1))
device_seeds = lambda s: [v for k, v in s["env"].items() if k.endswith("_SEED") and k != "ATTACK_SEED"]


def test_each_device_runs_each_attack_once_per_set():
    scs = dict(scenarios())
    assert len(scs) == 32
    for seed in (43, 47):
        mine = [s for s in scs.values() if s["capture_set"] == f"P6-{seed}"]
        runs = Counter((a["device_id"], a["family"], a["level"]) for s in mine for a in s["attacks"])
        assert len(runs) == 56 and set(runs.values()) == {1} and {f for _, f, _ in runs} == set(FAMILIES)
        assert Counter(duration(s) for s in mine) == {960: 14, 1800: 2}
        assert all(not s["attacks"] and not s["label_windows"] and s["attack_family"] == "none" for s in mine if duration(s) == 1800)


def test_times_and_settings():
    for s in dict(scenarios()).values():
        env, starts = s["env"], sorted(a["start_s"] for a in s["attacks"])
        assert all(b - a >= 89.9 for a, b in zip(starts, starts[1:])) and all(360 <= x <= 900 for x in starts)
        for d, p in PREFIX.items():
            assert 10 <= float(env[f"{p}_RARE_AT_S"]) <= duration(s) - 50
        for a, w in zip(s["attacks"], s["label_windows"], strict=True):
            p = PREFIX[a["device_id"]]
            assert abs(float(env[f"{p}_RARE_AT_S"]) - a["start_s"]) >= 60
            assert (env[f"{p}_ATTACK_FAMILY"], float(env[f"{p}_ATTACK_START_OFFSET_S"]), float(env[f"{p}_ATTACK_RATE_PPS"])) == (a["family"], a["start_s"], a["rate"])
            assert a["rate"] == FAMILIES[a["family"]][0] / (1 if a["level"] == "usual" else 10)
            assert w["attacker_ip"] == NEW[a["device_id"]][1] and w["end_offset_s"] - w["start_offset_s"] == pytest.approx(30 if a["family"] == "scan_host" else 20)
            attack.lab_only(env[f"{p}_ATTACK_TARGET_IP"], env.get(f"{p}_ATTACK_SWEEP_CIDRS", "10.10.1.0/24"))


def test_no_capture_replays_a_device_schedule_of_another():
    p6 = [s for _, s in [*scenarios(), *smoke()]]
    seeds = [v for s in p6 for v in device_seeds(s)]
    assert len(seeds) == len(set(seeds))
    assert not set(seeds) & {v for _, s in [*p4_scenarios(), *p5_scenarios()] for v in device_seeds(s)}


def test_smoke_runs_every_attack():
    sm = dict(smoke())
    assert len({(a["family"], a["level"]) for s in sm.values() for a in s["attacks"]}) == 14
    full = sm.pop("smoke_p6_full")
    assert full["smoke"] and full["capture_set"] == "SMOKE-P6" and duration(full) == 960
    assert all(s["smoke"] and duration(s) == 240 and s["capture_set"] == "SMOKE-P6" and max(a["start_s"] for a in s["attacks"]) <= 190 for s in sm.values())


def test_committed_files_are_the_generator_output_and_the_plan_reaches_the_manifest():
    for sid, s in [*scenarios(), *smoke()]:
        assert json.loads((ROOT / "testbed/scenarios" / f"{sid}.json").read_text()) == s
    assert {"attacks", "p6_row"} <= set(run_experiment.COPIED_KEYS)


def test_only_events_of_the_attack_program_move_a_window(tmp_path):
    ev = lambda name, ts: json.dumps({"ts": ts, "event": name})  # noqa: E731
    lines = [ev("firmware_begin", 1), ev("reconnect_begin", 2), ev("flood_begin", 60), ev("idle_end", 65), ev("flood_end", 80), ev("firmware_end", 99), "Traceback"]
    assert label_join.attack_window(lines) == (60, 80)
    source = (ROOT / "testbed/attackers/attack.py").read_text(encoding="utf-8")
    logged = set(re.findall(r'"(\w+_begin)"', source))
    assert logged == set(label_join.ATTACK_BEGIN) and set(label_join.ATTACK_END) == set(re.findall(r'"(\w+_end)"', source))


def test_two_attackers_in_one_capture_get_their_own_windows(tmp_path):
    s = dict(smoke())["smoke_p6_1"]
    for i, a in enumerate(s["attacks"]):
        (tmp_path / f"{a['device_id']}.log").write_text("\n".join(json.dumps({"ts": t, "event": e}) for t, e in ((100 * i + 1, "scan_begin"), (100 * i + 21, "scan_end"))))
    w = run_experiment.resolve_label_windows(s, tmp_path, 0.0)
    assert [(x["start_ts"], x["end_ts"], x["source"]) for x in w] == [(100 * i + 1, 100 * i + 21, "attacker_log") for i in range(4)]


def test_overlay():
    yaml = pytest.importorskip("yaml")
    svc = yaml.safe_load((ROOT / "testbed/network/docker-compose.p6.yml").read_text())["services"]
    assert set(svc) == {*NEW, "cloud-01", "smart-plug-02"}
    sc = next(s for _, s in scenarios())
    for d, (role, ip, p, _) in NEW.items():
        e, cmd = svc[d]["environment"], svc[d]["command"][-1]
        assert (e["DEVICE_ID"], e["OWN_IP"], svc[d]["networks"]["iot_lan"]["ipv4_address"]) == (d, ip, ip)
        assert cmd.endswith(f"exec python -u {role}.py") and "SEED=$$ATTACK_SEED python -u attack.py &" in cmd
        used = set(re.findall(r"\$\{(\w+):-", " ".join(map(str, e.values()))))
        assert {k for k in sc["env"] if k.startswith(p + "_")} <= used and "ATTACK_SEED" in used
