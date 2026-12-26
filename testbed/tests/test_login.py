"""COV-3: the login service, its benign user and login_bruteforce, over real sockets on this computer's loopback only."""
import json
import random
import re
import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / p) for p in ("testbed/attackers", "testbed/devices", "testbed/orchestration", "feature-extractor/python")]
import attack  # noqa: E402
import label_join  # noqa: E402
import login_service  # noqa: E402
import login_user  # noqa: E402
import report_attack_run  # noqa: E402

SCENARIOS = {"attack_login_bruteforce": ("plc-poller-01", "POLLER", "10.10.1.14", "camera-01"),
             "attack_login_bruteforce_out": ("smart-plug-01", "PLUG", "10.10.2.44", "camera-02")}


@pytest.fixture
def lab(monkeypatch):
    """{program: its log events}, with a running service."""
    logs = {m: [] for m in (attack, login_service, login_user)}
    for m, out in logs.items():
        monkeypatch.setattr(m, "log", lambda e, out=out, **kw: out.append({"event": e, **kw}))
    monkeypatch.setattr(login_service, "FAIL_DELAY_S", 0.05)
    server = login_service.Server(("127.0.0.1", 0), login_service.Login)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    for k, v in dict(HOST="127.0.0.1", PORT=port, TYPING_S=(0.0, 0.01)).items():
        monkeypatch.setattr(login_user, k, v)
    for k, v in dict(TARGET_IP="127.0.0.1", TARGET_PORT=port, RATE_PPS=20.0, DURATION_S=0.5).items():
        monkeypatch.setattr(attack, k, v)
    yield logs
    server.shutdown()
    server.server_close()


def count(events, name):
    return sum(e["event"] == name for e in events)


@pytest.mark.parametrize("mistakes,connections", [(0, 1), (1, 1), (2, 1), (3, 2)])
def test_the_user_gets_in_after_the_mistakes(lab, mistakes, connections):
    login_user.login(random.Random(1), "person", mistakes)
    start, stop = lab[login_user]
    assert (start["event"], stop["event"]) == ("login_start", "login_stop")
    assert stop["mistakes"] == mistakes and stop["connections"] == connections and stop["commands"] >= 1
    assert count(lab[login_service], "login_refused") == mistakes and count(lab[login_service], "login_ok") == 1


def test_a_mistyped_password_is_never_the_right_one():
    r = random.Random(3)
    typed = [login_user.mistyped(r) for _ in range(200)]
    assert login_service.PASSWORD not in typed and {len(t) - len(login_service.PASSWORD) for t in typed} == {-1, 0, 1}
    assert (login_user.USER, login_user.PASSWORD) == (login_service.USER, login_service.PASSWORD)


def test_every_block_of_sessions_holds_every_kind():
    kinds = login_user.kinds(random.Random(5))
    for _ in range(3):
        block = sorted(next(kinds) for _ in range(8))
        assert block == [("person", 0)] * 3 + [("person", 1), ("person", 2), ("person", 3)] + [("script", 0)] * 2


def test_a_person_types_and_a_script_does_not(lab, monkeypatch):
    waits = []
    monkeypatch.setattr(login_user, "TYPING_S", (0.5, 2.5))
    monkeypatch.setattr(login_user.time, "sleep", waits.append)        # the same module as the service's: its pauses are 0.05
    for who in ("script", "person"):
        del waits[:]
        login_user.login(random.Random(1), who, 0)
        assert [0.5 <= w <= 2.5 for w in waits] == [who == "person"] * len(waits) and len(waits) >= 4


def test_the_service_waits_before_it_refuses(lab, monkeypatch):
    waits = []
    monkeypatch.setattr(login_service, "FAIL_DELAY_S", 3.0)
    monkeypatch.setattr(login_service.time, "sleep", waits.append)
    login_user.login(random.Random(1), "script", 2)
    assert waits.count(3.0) == 2


def test_the_user_stays_in_the_lab(monkeypatch):
    monkeypatch.setattr(login_user, "HOST", "8.8.8.8")
    monkeypatch.setattr(login_user, "log", lambda *a, **k: pytest.fail("acted before the check"))
    with pytest.raises(SystemExit, match="outside the lab"):
        login_user.main()


@pytest.mark.parametrize("tries", [1, 3])
def test_the_attack_only_guesses_wrong_and_both_logs_agree(lab, monkeypatch, tries):
    monkeypatch.setattr(attack, "LOGIN_TRIES", tries)
    attack.login_bruteforce()
    begin, end = lab[attack][0], lab[attack][-1]
    assert (begin["event"], end["event"]) == ("bruteforce_begin", "bruteforce_end")
    assert end["connections"] == 10 and end["guesses"] == end["refused"] == 10 * tries and not end["errors"]
    assert count(lab[login_service], "login_refused") == end["refused"] and not count(lab[login_service], "login_ok")
    assert report_attack_run.log_matches("login_bruteforce", {}, 10, end)
    assert not report_attack_run.log_matches("login_bruteforce", {}, 9, end)
    for wrong in ({"refused": end["refused"] - 1}, {"failed": 1}, {"guesses": 0, "refused": 0}):
        assert not report_attack_run.log_matches("login_bruteforce", {}, 10, {**end, **wrong})


def test_the_attack_reports_what_went_wrong(lab, monkeypatch):
    monkeypatch.setattr(attack, "LOGIN_WORDS", (login_service.PASSWORD,))
    monkeypatch.setattr(attack.rng, "choice", lambda seq: seq[-1])      # the right account
    attack.login_bruteforce()
    end = lab[attack][-1]
    assert (end["guesses"], end["refused"], end["failed"]) == (10, 0, 0)
    monkeypatch.setattr(attack, "TARGET_PORT", 1)                       # nobody listens
    attack.login_bruteforce()
    end = lab[attack][-1]
    assert (end["guesses"], end["failed"]) == (0, 10) and end["errors"]


def test_the_attack_never_holds_too_many_connections(lab, monkeypatch):
    monkeypatch.setattr(attack, "RATE_PPS", 200.0)
    attack.login_bruteforce()
    assert lab[attack][0]["connections_per_s"] == 20 and lab[attack][-1]["connections"] <= 11


def test_the_attack_keeps_to_its_ports(lab, monkeypatch):
    monkeypatch.setattr(attack, "SPORTS", (21000, 21999))
    monkeypatch.setattr(attack, "SCAN_BIND", True)
    attack.login_bruteforce()
    seen = [e["port"] for e in lab[login_service] if e["event"] == "login_refused"]
    assert len(set(seen)) == 10 and all(21000 <= p <= 21999 for p in seen)


def test_the_word_list_never_holds_the_password():
    assert login_service.PASSWORD not in attack.LOGIN_WORDS and attack.GOOD_PASS not in attack.LOGIN_WORDS
    assert min(map(len, attack.LOGIN_WORDS)) < len(login_service.PASSWORD) < max(map(len, attack.LOGIN_WORDS))
    assert len(login_service.PASSWORD) in map(len, attack.LOGIN_WORDS)


@pytest.mark.parametrize("sent", [b"", b"x" * 5000, b"\xff\xfb\x01\r\n\xff\r\n", b"operator\r\n"])
def test_the_service_survives_odd_input(lab, sent):
    import socket
    with socket.create_connection((login_user.HOST, login_user.PORT), timeout=5) as s:
        s.sendall(sent)
        s.shutdown(socket.SHUT_WR)
        while s.recv(4096):
            pass
    login_user.login(random.Random(1), "script", 0)
    assert count(lab[login_service], "login_ok") == 1


def test_the_window_is_the_attacks_own_log():
    lines = [json.dumps({"ts": t, "event": e}) for t, e in ((1, "login_start"), (2, "bruteforce_begin"), (3, "login_stop"), (9, "bruteforce_end"), (12, "login_stop"))]
    assert label_join.attack_window(lines) == (2, 9)


def test_the_victims_log_is_the_second_witness():
    w = {"attacker_ip": "10.10.2.22", "attacker_port_range": [1024, 32767]}
    refused = lambda peer, port: {"event": "login_refused", "peer": peer, "port": port}
    evs = [refused("10.10.2.22", 2000), refused("10.10.2.22", 40000), refused("10.10.1.66", 2000), {"event": "login_ok", "peer": "10.10.2.22", "port": 2001}]
    evs += [{"event": "login_ok", "peer": "10.10.2.22", "port": 40001}, {"event": "dropped", "peer": "10.10.2.22", "error": "TimeoutError"}]
    assert report_attack_run.victim_log(evs, w) == {"refused": 1, "accepted": 1, "user_logins": 1}


def test_each_login_check_can_fail():
    kinds = dict.fromkeys(("person_0", "person_1", "person_2", "person_3", "script_0"), 1)
    seen, user = {"refused": 9, "accepted": 0, "user_logins": 6}, {"completed": kinds, "during_attack": 1}
    failed = lambda s={}, u={}, during=8: [k for k, ok in report_attack_run.login_checks({**seen, **s}, {**user, **u}, 9, 10, during).items() if not ok]
    assert failed() == []
    assert failed({"refused": 8}) == failed({"accepted": 1}) == ["victim_refused_every_guess"]
    assert failed({"user_logins": 4}) == failed({"user_logins": 7}) == ["user_logged_in_on_the_same_pair"]
    assert failed(u={"completed": {"person_0": 5}}) == ["every_kind_of_login"]
    assert failed(u={"during_attack": 0}) == ["user_logged_in_during_attack"]
    assert failed(during=2) == ["host_keeps_working"]


def test_the_users_logins_are_counted_by_kind_and_against_the_window():
    evs = [{"event": e, "ts": t, "who": "person", "mistakes": m} for e, t, m in
           (("login_start", 1, 0), ("login_stop", 4, 0), ("login_start", 8, 2), ("login_stop", 12, 2), ("login_start", 21, 0), ("login_stop", 22, 0), ("login_start", 30, 1))]
    assert report_attack_run.user_logins(evs, {"start_ts": 10, "end_ts": 20}) == {"completed": {"person_0": 2, "person_2": 1}, "during_attack": 1}


@pytest.mark.parametrize("name", SCENARIOS)
def test_scenarios_and_compose_agree(name):
    device, prefix, target, camera = SCENARIOS[name]
    sc = json.loads((ROOT / f"testbed/scenarios/{name}.json").read_text(encoding="utf-8"))
    overlay = (ROOT / "testbed/network/docker-compose.cov3.yml").read_text(encoding="utf-8")
    base = (ROOT / "testbed/network/docker-compose.yml").read_text(encoding="utf-8")
    env, w = sc["env"], sc["label_windows"][0]
    ip = {d["device_id"]: d["ip"] for d in sc["devices"]}
    assert sc["compose_override"] == "cov3" and env[f"{prefix}_ATTACK_FAMILY"] == w["label"] == sc["attack_family"] == "login_bruteforce"
    assert w["attacker_ip"] == ip[device] and w["target_ip"] == env[f"{prefix}_ATTACK_TARGET_IP"] == target and target in ip.values()
    assert env[f"{prefix}_LOGIN_HOST"] == target == ip[camera]                     # the user logs in where the attack guesses
    assert w["attacker_port_range"] == [1024, 32767] == [int(p) for p in env[f"{prefix}_ATTACK_SPORTS"].split("-")]
    service = lambda n: re.search(rf"^  {n}:\n(?:    .*\n)+", overlay, re.M).group(0)
    assert "login_service.py" in service(camera) and "login_user.py & exec" in service(device) and "SEED=$$ATTACK_SEED python -u attack.py" in service(device)
    # the two ends lie on different sides of the gateway, or it would see nothing
    assert w["attacker_ip"].rsplit(".", 1)[0] != target.rsplit(".", 1)[0]
    for k in env:
        assert re.search(rf"\$\{{{k}[:}}]", overlay + base), k
    attack.lab_only(target)
