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


def test_stop_time_is_taken_before_the_containers_stop(monkeypatch):
    order = []
    monkeypatch.setattr(run_experiment, "compose", lambda *a, **k: order.append(a[0]))
    monkeypatch.setattr(run_experiment.time, "time", lambda: order.append("clock") or 1000.1234567)
    assert run_experiment.stop_containers({}) == 1000.123457
    assert order == ["clock", "stop"]


def test_one_attack_run_per_log():
    ev = lambda *names: [{"event": n} for n in names]
    assert report.one_run_per_log(ev("reconnect_begin", "scan_begin", "reconnect_begin", "idle_begin", "idle_begin", "scan_end"))
    assert not report.one_run_per_log(ev("scan_begin", "start", "scan_begin", "scan_end"))


@pytest.mark.parametrize("family,sent,end", [
    ("scan_host", {"2054": 241}, {"icmp_probes": 0, "arp_probes": 229}),  # exp_20261223T093400Z: too slow to reach the broker ping
    ("flood_udp", {}, {"sent": 0}),
    ("flood_icmp", {}, {"sent": 0}),
])
def test_a_protocol_nothing_was_sent_on_counts_as_zero(family, sent, end):
    assert report.log_matches(family, sent, 0, end)


@pytest.mark.parametrize("family,sent,end", [
    ("scan_host", {"2054": 241}, {"icmp_probes": 1, "arp_probes": 229}),
    ("scan_host", {}, {"icmp_probes": 0, "arp_probes": 229}),
    ("flood_udp", {}, {"sent": 500}),
    ("flood_icmp", {}, {"sent": 220}),
])
def test_traffic_the_log_claims_and_the_capture_lacks_still_fails(family, sent, end):
    assert not report.log_matches(family, sent, 0, end)
