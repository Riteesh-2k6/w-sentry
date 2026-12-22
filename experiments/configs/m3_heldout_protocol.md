# Protocol: capture-, device- and family-held-out evaluation on matched units (E-M3-CMP-3)

Registered: this file's first commit, before any model of this experiment was trained. Date: 2026-12-22. Owner: Member 3.

**Exploratory.** Every capture used here is a phase-3 capture that some model has already been scored on (seeds 7, 11, 13, 17). There are no hypotheses and no verdicts; the reading rules below are fixed before
the runs so that they are not chosen after them. No campaign capture (seeds 19, 23) is used.

Known when written: E-M3-CMP-1, E-M3-TCN-2 and -3, E-M3-BASE-2 and -3, and the unit counts per capture, device and family.

## Leakage rules

Every split of this experiment satisfies both, and a test asserts them for each split file:

1. A test capture is in neither train nor validation, whatever its devices.
2. The held-out device (as initiator) has no row, or the held-out family no capture, in train or validation, in any capture.

`identity_phase3b_device_held_out.json` breaks rule 1: its train and test parts are the same 23 captures, separated by device only. A capture shares its timing, attack and traffic with all its devices. So H2 of
E-M3-TCN-2 and E-M3-BASE-2 was measured on a device-disjoint, not capture-disjoint, split. It is not used here and not edited.

The held-out device can still be the responder in other devices' flows; those flows belong to their initiator and stay.

## Splits (`experiments/splits/heldout_*.json`)

Base: `identity_phase3b_h1a` (train: seeds 7 and 11 and the poller scan, 16 captures; validation: seed 13, 7 captures; test: seed 17, 8 captures). 042651Z is the attacker-01 port scan of seed 7, in no part of
the base. 041627Z (light benign phase) stays out, as before.

| Split | Train and validation | Test |
|---|---|---|
| `capture` (reference) | base | the 8 seed-17 captures, all devices |
| `family_<f>`, seven of them | base without every capture of family f | the 8 seed-17 captures (identical units to the reference); and, reported apart, every phase-3 capture of family f, seeds 7 to 17 |
| `device_smart-plug-01` | base without 041209Z, 044708Z, 045023Z (its attacks), without its rows elsewhere | its rows in the 8 seed-17 captures and those three |
| `device_plc-poller-01` | base without 042225Z (its attack) but with 042651Z, so that `scan_port` is still a known family; without its rows elsewhere | its rows in the 8 seed-17 captures and 042225Z |
| `device_attacker-01` | base without its rows | its rows in the 8 seed-17 captures |
| `device_<d>_ref` | the captures of `device_<d>`, with the device's rows kept | the same rows as `device_<d>` |

- `device_<d>` against `device_<d>_ref` differs only in the rows of d, so the paired difference is the cost of not having seen the device. For attacker-01 the reference is `capture`.
- No other device has attacked in phase 3, so no other is held out.
- **attacker-01 is confounded.** UDP flood, ICMP flood, host scan, authentication abuse and topic abuse were only ever launched by it. Without its rows these are unseen families too; only `flood_tcp` (6 units) and `scan_port` (3) are
  a known family from an unseen device. Its result is reported per family and is not called a device effect.
- **plc-poller-01 has 3 attack units** (one capture). Its recall is not interpretable; its FPR is.
- **smart-plug-01 has 18 attack units**, three captures, one family.

## Models

Nine: the seven of E-M3-CMP-1 and the two logistic regressions of the addendum, with the same configuration, both heads, seeds 0, 1, 2. The `capture` reference is the frozen models. The rest is trained here:
11 splits x 9 models x 2 heads x 3 seeds = 594 fits. TCNs choose the epoch on the validation part of their own split, which lacks the held-out family or device. No other choice is made.

## Evaluation

Unit, truth, aggregation, thresholds: section 3 of `m3_independent_protocol.md`.

- **View: all units, no output = benign** is primary here, because a missed unit is a miss whatever the reason. The common set of the nine models is given beside it.
- Reported per split and model: detection recall of the held-out family or of the device's attacks (any attack class counts), benign FPR, macro-F1 over present classes, and the paired difference to the reference on identical units. The multi-class head cannot
  name an unseen family; its class recall is 0 by construction, and detection recall is what counts.
- Reading rule for detection recall, mean over seeds: "found" >= 0.80, "missed" <= 0.20, "partly" between. With fewer than 10 attack units the word is "too few units" and only the count is given. A recall is read together with its FPR: "found" with FPR above
  0.05 is written "flagged with everything else".
- Unit counts: seed-17 test, `flood_tcp` 6, `flood_udp` 11, `flood_icmp` 6, `scan_port` 3, `scan_host` 16, `mqtt_auth_abuse` 11, `mqtt_topic_abuse` 11. So on identical units `flood_tcp`, `flood_icmp` and `scan_port` are too few; the all-seeds test raises
  them to 36, 12 and 10.
- Variability: std over the three training seeds, and, where a family has several test captures, the range over captures of the seed mean. Not pooled.

## Limits

One testbed. A found unseen family usually shares its shape with a seen one (a SYN flood and a port scan are the same flow; both MQTT abuses are short TCP sessions), so "found" is not evidence of unknown-attack detection. Units of a capture are not independent.

## Correction, 2026-12-22, before any training

The table lists 12 trained splits (seven families, three devices, two device references), not 11. So there are 12 x 9 x 2 x 3 = 648 fits, not 594. Nothing else changes.

## Correction, 2026-12-23, after scoring

Section "Evaluation" gives 36 `flood_tcp` units over all seeds. It is 42: seven captures of six units, 24 from attacker-01 and 18 from the plug. The reading rule (at least 10 units) is not affected. No rule was changed.
