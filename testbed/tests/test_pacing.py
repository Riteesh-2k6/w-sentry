"""Flood pacing against a fake clock: the send cost must not be added to the period."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "attackers"))
import attack  # noqa: E402


def run(rate, duration, cost):
    """cost(n) = seconds send n takes. Returns (sent, elapsed, send times)."""
    now, times = [100.0], []

    def send(n):
        times.append(now[0])
        now[0] += cost(n)

    sent, elapsed = attack.paced_loop(1 / rate, duration, send, clock=lambda: now[0],
                                      sleep=lambda s: now.__setitem__(0, now[0] + s))
    return sent, elapsed, times


def test_send_cost_does_not_lower_the_rate():
    sent, elapsed, _ = run(25, 20, lambda n: 0.027)
    assert sent == 500 and abs(elapsed - 20) < 1e-6


def test_no_unbounded_catch_up_after_a_stall():
    _, _, t = run(25, 20, lambda n: 1.0 if n == 10 else 0.001)
    burst = [b - a for a, b in zip(t[11:], t[12:]) if b - a < 0.02]
    assert len(burst) <= attack.MAX_LAG


def test_sender_slower_than_requested_stops_at_the_deadline():
    sent, elapsed, _ = run(100, 10, lambda n: 0.05)
    assert sent == 200 and elapsed <= 10.05
