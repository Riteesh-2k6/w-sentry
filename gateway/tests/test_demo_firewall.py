"""Smoke test for the end-to-end firewall demo: it detects, it stays dry-run, and the
default (safe) config does not auto-block a short burst while illustration mode shows the full ladder."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for _p in (ROOT, ROOT / "gateway", ROOT / "feature-extractor/python"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import demo_firewall as dfw  # noqa: E402

FLOOD = "exp_20261222T044337Z_attack_syn_flood_v3_s13"  # h1a VAL split: held out from weight training


def test_default_detects_but_never_blocks_a_short_burst():
    text = dfw.run(dfw.DEFAULT_EXP, dfw.DEFAULT_RUN, show_ruleset=False, illustrate=False)
    assert "W-SENTRY AI firewall" in text
    assert "reached observe" in text and "after attack start" in text          # the attack is detected
    assert "add element inet iotv2 isolated" not in text                        # safe default never isolates a brief burst
    assert "restricted at end of capture     : none" in text                    # and restricts nobody
    assert "none executed" in text                                             # dry-run invariant (ADR-011)


def test_illustration_shows_full_ladder_still_dry_run():
    text = dfw.run(FLOOD, dfw.DEFAULT_RUN, show_ruleset=False, illustrate=True)
    assert "isolate_device" in text                                            # escalation reaches isolate
    assert "add element inet iotv2 isolated" in text                           # a real DROP is rendered
    assert "NON-DEFAULT" in text                                                # clearly labelled as not the default
    assert "none executed" in text                                            # but still executed nothing
