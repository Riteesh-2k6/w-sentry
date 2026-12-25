"""The four Phase 6 programs against docs/phase6/device-brief.md, from their dry runs. No traffic is looked at."""
import contextlib
import io
import json
import os
import runpy
import signal
import sys
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "testbed/orchestration"))
from make_p6_eval import NEW, scenarios, smoke  # noqa: E402

SECONDS = {"attack": 960, "benign": 1800}


def dry(program, seed, rare_at, seconds):
    """The program's own main, in this process: its settings are read when it is loaded, and each run loads it afresh."""
    settings, out = {"DRY_RUN": "1", "SEED": seed, "RARE_AT_S": rare_at, "DURATION_S": str(seconds)}, io.StringIO()
    before = signal.getsignal(signal.SIGTERM)
    try:
        with mock.patch.dict(os.environ, settings), contextlib.redirect_stdout(out):
            runpy.run_path(str(ROOT / "testbed/devices" / f"{program}.py"), run_name="__main__")
    finally:
        signal.signal(signal.SIGTERM, before)
    return [json.loads(line) for line in out.getvalue().splitlines()]


def check(job):
    sid, sc, device = job
    role, _, prefix, _ = NEW[device]
    seconds = 240 if sc.get("smoke") and not sid.endswith("full") else SECONDS[sc["p6_row"]]
    ev = dry(role, sc["env"][f"{prefix}_SEED"], sc["env"][f"{prefix}_RARE_AT_S"], seconds)
    where = f"{sid} {device}"
    assert ev[0]["event"] == "start" and all({"ts", "device_id", "event"} <= set(e) and e["device_id"] == device for e in ev), where
    assert not [e for e in ev if e["event"].endswith(("_begin", "_end"))], where
    still, rare, kinds = {}, [], set()
    for e in ev:
        if e["event"] == "activity_start":
            assert (e["kind"], e["rare"]) not in still, where
            still[e["kind"], e["rare"]] = e["ts"]
        elif e["event"] == "activity_stop":
            begun = still.pop((e["kind"], e["rare"]))
            rare += [(begun - ev[0]["ts"], e["ts"] - begun)] if e["rare"] else []
            kinds |= set() if e["rare"] else {e["kind"]}
    (at, length), = rare
    assert not still and 10 <= length <= 30 and abs(at - float(sc["env"][f"{prefix}_RARE_AT_S"])) < 1, where
    assert len(kinds) >= 2 or sc.get("smoke"), where
    return where


def test_every_schedule_of_every_scenario():
    jobs = [(sid, sc, d) for sid, sc in [*scenarios(), *smoke()] for d in NEW]
    assert len(list(map(check, jobs))) == 37 * 4


def test_a_seed_is_one_schedule():
    shape = lambda s: [(e["event"], e.get("kind"), round(e["ts"] - r[0]["ts"], 3)) for r in [dry("lamp", s, "100", 960)] for e in r]  # noqa: E731
    assert shape("5") == shape("5") != shape("6")
