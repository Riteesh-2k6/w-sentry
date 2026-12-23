"""A run must not start on top of another run's containers, and a report must notice if one did."""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "testbed/orchestration"))
import report_attack_run as report  # noqa: E402
import run_experiment  # noqa: E402


def test_refuses_when_containers_of_the_project_exist(monkeypatch, tmp_path):
    (tmp_path / "testbed/scenarios").mkdir(parents=True)
    (tmp_path / "testbed/scenarios/x.json").write_text(json.dumps({"devices": [], "env": {}}))
    calls = []
    monkeypatch.setattr(run_experiment, "ROOT", tmp_path)
    monkeypatch.setattr(run_experiment, "FILES", list(run_experiment.FILES))
    monkeypatch.setattr(run_experiment, "service_states", lambda env: {"gateway": {"state": "exited", "exit_code": 0}})
    monkeypatch.setattr(run_experiment, "compose", lambda *a, **k: calls.append(a))
    monkeypatch.setattr(sys, "argv", ["run_experiment.py", "--scenario", "x"])
    with pytest.raises(SystemExit, match="gateway"):
        run_experiment.main()
    assert not calls and not (tmp_path / "dataset").exists()


# the contaminated capture: the window opens 155 s before the first packet and both runs are in the log
MANIFEST = {"capture": {"first_packet_ts": 1000.0, "last_packet_ts": 1170.0},
            "label_windows": [{"start_ts": 845.0, "end_ts": 1082.6}]}


def test_window_must_lie_inside_the_capture():
    assert not report.window_inside_capture(MANIFEST)
    assert report.window_inside_capture({**MANIFEST, "label_windows": [{"start_ts": 1060.0, "end_ts": 1080.0}]})
    assert not report.window_inside_capture({**MANIFEST, "label_windows": [{"start_ts": 1160.0, "end_ts": 1171.0}]})


def test_one_attack_run_per_log():
    ev = lambda *names: [{"event": n} for n in names]
    assert report.one_run_per_log(ev("reconnect_begin", "scan_begin", "reconnect_begin", "idle_begin", "idle_begin", "scan_end"))
    assert not report.one_run_per_log(ev("scan_begin", "start", "scan_begin", "scan_end"))
