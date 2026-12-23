"""attack.py stops before sending when its environment names a target outside the lab networks."""
import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "attackers"))
import attack  # noqa: E402


@pytest.mark.parametrize("target", ["8.8.8.8", "192.168.1.1", "10.30.0.1", "10.10.200.5", "10.10.0.0/16", "10.0.0.0/8", "0.0.0.0/0", "example.com", "", "10.10.1.0/24,1.1.1.1/32"])
def test_refuses_anything_outside_the_lab(target):
    with pytest.raises(SystemExit, match="outside the lab"):
        attack.lab_only(target)


def test_accepts_every_address_the_scenarios_use():
    seen = set()
    for f in (ROOT / "scenarios").glob("*.json"):
        for k, v in json.loads(f.read_text(encoding="utf-8")).get("env", {}).items():
            if re.search(r"TARGET_IP|SWEEP_CIDRS|BROKER_HOST$|_PEER$", k) and v:
                seen.add(v)
    assert len(seen) > 3
    attack.lab_only(*seen)


def test_main_checks_before_it_does_anything(monkeypatch):
    monkeypatch.setattr(attack, "TARGET_IP", "8.8.8.8")
    monkeypatch.setattr(attack, "log", lambda *a, **k: pytest.fail("acted before the check"))
    with pytest.raises(SystemExit, match="outside the lab"):
        attack.main()
