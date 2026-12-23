"""The three Phase 4 devices (docs/dataset-documentation/phase4-devices.md), stdlib only, loopback only."""
import json
import re
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for p in ("testbed/devices", "testbed/orchestration"):
    sys.path.insert(0, str(ROOT / p))
import camera  # noqa: E402
import media_sink  # noqa: E402
import thermostat  # noqa: E402

OVERRIDE = (ROOT / "testbed/network/docker-compose.p4.yml").read_text()


def events(text):
    return [json.loads(line) for line in text.splitlines()]


def no_attack_like_names(evs):
    """The label resolver takes any *_begin/*_end that is not reconnect_/idle_ as the attack window."""
    return not [e for e in evs if e["event"].endswith(("_begin", "_end")) and not e["event"].startswith(("reconnect_", "idle_"))]


def test_camera_uploads_to_the_sink_over_one_connection_and_reconnects(monkeypatch, capsys):
    with media_sink.Server(("127.0.0.1", 0), media_sink.Sink) as srv:
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        for k, v in {"SINK_HOST": "127.0.0.1", "SINK_PORT": srv.server_address[1], "PERIOD": 0.005, "DURATION": 0.5,
                     "P_RECONNECT": 0.05, "GAP": (0.01, 0.02)}.items():
            monkeypatch.setattr(camera, k, v)
        camera.main()
        srv.shutdown()
    evs = events(capsys.readouterr().out)
    cam = [e for e in evs if e["device_id"] == "camera-01"]
    closed = [e for e in evs if e["device_id"] == "media-sink-01" and e["event"] == "closed"]
    sent = sum(e["bytes"] for e in cam if e["event"] == "chunk_sent")
    reconnects = sum(e["event"] == "reconnect_end" for e in cam)
    assert sent > 0 and sum(e["bytes"] for e in closed) == sent
    assert reconnects >= 1 and len(closed) == reconnects + 1  # one connection, plus one per reconnect
    assert no_attack_like_names(evs) and not [e for e in evs if "error" in e["event"] or e["event"] == "connect_failed"]


def test_camera_rate_varies_slowly_and_replays_from_the_seed():
    import random

    a = [camera.interval(t, random.Random(5), 0.0) for t in range(0, 120, 10)]
    assert a == [camera.interval(t, random.Random(5), 0.0) for t in range(0, 120, 10)]
    assert max(a) / min(a) > 1.5 and all(x > 0 for x in a)


class FakeClient:
    def __init__(self):
        self.published = []

    def publish(self, topic, payload, qos=0):
        self.published.append((topic, json.loads(payload)))

    def loop_stop(self):
        pass

    def disconnect(self):
        pass


def run_thermostat(monkeypatch, seconds, **settings):
    now = [0.0]
    client = FakeClient()
    monkeypatch.setattr(thermostat.time, "time", lambda: now[0])
    monkeypatch.setattr(thermostat.time, "sleep", lambda s: now.__setitem__(0, now[0] + s))
    monkeypatch.setattr(thermostat, "connect", lambda: client)
    monkeypatch.setattr(thermostat, "rng", __import__("random").Random(3))
    for k, v in {"DURATION": seconds, **settings}.items():
        monkeypatch.setattr(thermostat, k, v)
    thermostat.main()
    return client


def test_thermostat_reports_about_once_a_minute_with_rare_commands(monkeypatch, capsys):
    c = run_thermostat(monkeypatch, 3600.0)
    reports = [t for t, _ in c.published if t.endswith("/report")]
    commands = [t for t, _ in c.published if t.endswith("/set")]
    assert 45 <= len(reports) <= 75 and 0 < len(commands) < len(reports) / 2
    assert all(t.startswith("home/thermostat-01/") for t, _ in c.published)
    assert no_attack_like_names(events(capsys.readouterr().out))


def test_thermostat_answers_a_command(capsys):
    c = FakeClient()

    class Msg:
        payload = json.dumps({"setpoint_c": 19.5, "req_id": 7}).encode()

    thermostat.on_message(c, None, Msg())
    assert c.published == [("home/thermostat-01/ack", {"setpoint_c": 19.5, "req_id": 7})]
    assert events(capsys.readouterr().out)[0]["event"] == "cmd_applied"


def test_thermostat_topic_change_stays_in_its_namespace(monkeypatch, capsys):
    c = run_thermostat(monkeypatch, 900.0, TOPIC_CHANGE_S=450.0)
    topics = [t for t, _ in c.published if t.endswith("/report")]
    assert topics[0] == "home/thermostat-01/report" and topics[-1] == "home/thermostat-01/zone2/report"
    assert "topic_change" in [e["event"] for e in events(capsys.readouterr().out)]


def test_override_adds_only_new_services_and_gives_each_the_attack_of_condition_d():
    base = (ROOT / "testbed/network/docker-compose.yml").read_text()
    services = lambda text: set(re.findall(r"^  ([\w-]+):$", text.split("\nservices:\n")[1].split("\nnetworks:")[0], re.M))
    new = services(OVERRIDE)
    assert new == {"smart-plug-02", "camera-01", "thermostat-01", "media-sink-01"} and not new & services(base)
    for prefix in ("PLUG2", "CAMERA", "THERMO"):
        assert f"ATTACK_FAMILY: ${{{prefix}_ATTACK_FAMILY:-}}" in OVERRIDE
    assert OVERRIDE.count("../attackers/attack.py:/app/attack.py:ro") == 3
    # the anonymous ACL already confines every client id to home/<id>/#
    assert (ROOT / "testbed/brokers/acl_anonymous.conf").read_text().strip() == "pattern readwrite home/%c/#"


def test_camera_waits_for_the_sink_before_its_first_connection_counts_as_failed(monkeypatch, capsys):
    calls = []

    def create(*a, **k):
        calls.append(1)
        if len(calls) < 3:
            raise ConnectionRefusedError("sink not listening yet")
        return "socket"

    monkeypatch.setattr(camera.socket, "create_connection", create)
    monkeypatch.setattr(camera.time, "sleep", lambda s: None)
    assert camera.connect(patience=20) == "socket"
    assert [e["event"] for e in events(capsys.readouterr().out)] == ["sink_wait", "sink_wait", "connected"]
