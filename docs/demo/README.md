# W-SENTRY AI firewall -- end-to-end demo

One command runs the whole system on a recorded capture and prints what the firewall would do:

```
PYTHONPATH=. python gateway/demo_firewall.py                 # default: a port scan, safe default config
PYTHONPATH=. python gateway/demo_firewall.py --list          # allowed captures that contain an attack
PYTHONPATH=. python gateway/demo_firewall.py --exp <exp_id> --show-ruleset
PYTHONPATH=. python gateway/demo_firewall.py --exp exp_20261222T044337Z_attack_syn_flood_v3_s13 --illustrate-escalation
```

Every run prints the capture's split part (train / val / test / in no scored split); the frozen model trained on the `train` part only.

Use the interpreter that has torch (here: `C:/ProgramData/anaconda3/python.exe`).

## What it does

```
pcap --> flows (flowmeter) --> 2 s time bins --> frozen TCN (evidence) --> policy engine --> nftables text
```

- The **frozen TCN** (E-M3-TCN-8, a registered checkpoint, sha256-pinned) scores each 2 s bin per device and
  emits *evidence only* -- it names no action (ADR-005).
- The **policy engine** turns accumulated evidence into a decision (observe / alert / rate_limit / isolate),
  with the safety invariants below.
- The **enforcement layer** renders the exact `nftables` commands the decision implies and **executes nothing**
  (ADR-011): there is no code path in this project that changes a real firewall.

## Two things the output shows

1. **Default (safe) config.** Even when the model is certain (p_attack = 1.000) within ~1 s, a *short* attack
   escalates only to `alert` / `log_only`. The engine demands sustained, disjoint windows of evidence
   (`limit_units` for rate_limit, `isolate_units` for isolate) before it will restrict. A brief burst never
   auto-blocks. See `firewall_default_portscan.txt`.

2. **`--illustrate-escalation` (non-default).** Counts each 2 s bin as one evidence unit so the full ladder is
   visible on a short capture: observe -> rate_limit -> isolate, ending with a rendered
   `add element inet iotv2 isolated` (a DROP). This reproduces one cell of `gateway/monitoring/replay_captures.py`'s
   sensitivity grid and is labelled NON-DEFAULT in the header. See `firewall_escalation_synflood.txt` (a val-split capture).

## Honesty / scope

- This is a **dry run on recorded captures** -- exploratory, not a new detection result and not a real-time
  measurement (same basis as `gateway/monitoring/replay_captures.py`). Each run prints which split part the
  capture is in (the default is in no scored split; the escalation sample is a val capture). The clock is the
  end of each 2 s bin.
- Ground truth for the attack line comes from the **attacker's log**, never from the model.
- The demo refuses captures after the registration cutoff (`check_allowed`), so it cannot touch an unscored
  registered test set.
- No real enforcement exists; the `nftables` text is what *would* run.

Regenerate the sample files:

```
PYTHONPATH=. python gateway/demo_firewall.py --show-ruleset --save docs/demo/firewall_default_portscan.txt
PYTHONPATH=. python gateway/demo_firewall.py --exp exp_20261222T044337Z_attack_syn_flood_v3_s13 \
    --illustrate-escalation --show-ruleset --save docs/demo/firewall_escalation_synflood.txt
```
