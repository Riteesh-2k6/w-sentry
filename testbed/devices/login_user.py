"""Who logs in to login_service.py with good reason: the benign side of COV-3. Runs beside the workload of the host that
also attacks, so neither a login nor the host's address means an attack.

Every eight logins hold three right ones and one each with 1, 2 and 3 mistyped passwords by a person, and two right ones
by a script that answers at once, as the attack does; in shuffled order. After the third mistake the service hangs up and
the person connects again. LOGIN_HOST empty: nothing happens. It must lie in the lab (attack.py's check, mounted beside).
Standard library only; all randomness from SEED; one JSON line per event (ADR-003).
"""
import json
import os
import random
import socket
import time

DEVICE_ID = os.environ.get("DEVICE_ID", "plc-poller-01")
HOST = os.environ.get("LOGIN_HOST", "")
PORT = int(os.environ.get("LOGIN_PORT", "23"))
PERIOD_S = float(os.environ.get("LOGIN_PERIOD_S", "30"))              # mean pause between two logins
TYPING_S = tuple(float(x) for x in os.environ.get("LOGIN_TYPING_S", "0.5-2.5").split("-"))
SEED = int(os.environ.get("LOGIN_SEED", "1"))
USER, PASSWORD = "operator", "iot-demo-login"                         # testbed only; login_service.py has the same pair
BLOCK = (("person", 0),) * 3 + (("person", 1), ("person", 2), ("person", 3)) + (("script", 0),) * 2


def log(event, **kw):
    print(json.dumps({"ts": time.time(), "device_id": DEVICE_ID, "event": event, **kw}) + "\n", end="", flush=True)


def kinds(rng):
    """(who, mistakes) per login, for ever."""
    while True:
        yield from rng.sample(BLOCK, len(BLOCK))


def mistyped(rng):
    """The password with one character missing, wrong or too many."""
    i = rng.randrange(len(PASSWORD))
    return PASSWORD[:i] + rng.choice(("", "#", "#" + PASSWORD[i])) + PASSWORD[i + 1:]


def read_until(s, *ends):
    """What the service says up to one of ends, or up to the end of the connection."""
    got = b""
    while not got.endswith(ends):
        if not (part := s.recv(4096)):
            break
        got += part
    return got


def login(rng, who, mistakes):
    """One login: connect, type, mistype, connect again if thrown out, run a few commands, leave."""
    log("login_start", who=who, mistakes=mistakes)
    left, connections, commands = mistakes, 0, rng.randint(1, 3)

    def type_line(text):
        time.sleep(rng.uniform(*TYPING_S) if who == "person" else 0)
        s.sendall(text.encode() + b"\r\n")

    while True:
        connections += 1
        with socket.create_connection((HOST, PORT), timeout=20) as s:
            said = read_until(s, b"login: ")
            while said.endswith(b"login: "):
                type_line(USER)
                read_until(s, b"Password: ")
                type_line(mistyped(rng) if left else PASSWORD)
                left -= left > 0
                said = read_until(s, b"login: ", b"$ ")
            if not said.endswith(b"$ "):
                if connections > 1:
                    raise ConnectionError("not let in")
                continue
            for _ in range(commands):
                type_line(rng.choice(("status", "config", "log")))
                read_until(s, b"$ ")
            type_line("exit")
            read_until(s)
            break
    log("login_stop", who=who, mistakes=mistakes, connections=connections, commands=commands)


def main():
    from attack import lab_only
    lab_only(HOST)
    rng = random.Random(SEED)
    log("login_user_start", host=HOST, period_s=PERIOD_S, seed=SEED)
    for who, mistakes in kinds(rng):
        time.sleep(max(1.0, rng.gauss(PERIOD_S, PERIOD_S * 0.3)))
        try:
            login(rng, who, mistakes)
        except OSError as e:
            log("connect_failed", error=str(e))


if __name__ == "__main__" and HOST:
    try:
        main()
    except KeyboardInterrupt:
        pass
