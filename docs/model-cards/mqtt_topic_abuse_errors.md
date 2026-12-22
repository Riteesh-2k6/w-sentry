# Why E-M3-TCN-8 over-calls mqtt_topic_abuse (E-M3-ERR-1)

Date: 2026-12-22. Analysis of saved checkpoints on the seed-17 test. Nothing was trained or changed. The script first checks that
each checkpoint reproduces its saved confusion matrix exactly.

**Finding.** The class has recall 1.000 and precision 0.333 / 0.500 / 0.550 (training seeds 0 / 1 / 2). Every false positive is a
benign bin of the attacker device. No other family is confused with it. The model reacts to a **sharp fall in the attacker's traffic**,
which happens during topic abuse and also whenever a benign phase ends.

## Confusion on seed 17 (true class in rows; benign row and topic-abuse row, seeds 0 / 1 / 2)

| True | benign | flood_icmp | flood_tcp | flood_udp | mqtt_auth_abuse | mqtt_topic_abuse | scan_host | scan_port |
|---|---|---|---|---|---|---|---|---|
| benign | 5431 / 5440 / 5442 | 0 / 0 / 0 | 1 / 0 / 1 | 0 / 2 / 0 | 1 / 2 / 1 | **22 / 11 / 9** | 0 / 0 / 2 | 0 / 0 / 0 |
| mqtt_topic_abuse | 0 | 0 | 0 | 0 | 0 | 11 / 11 / 11 | 0 | 0 |

All other families are entirely on the diagonal in all three seeds.

| Class | Test bins | Recall (0 / 1 / 2) | Precision (0 / 1 / 2) |
|---|---|---|---|
| flood_icmp | 6 | 1 / 1 / 1 | 1 / 1 / 1 |
| flood_tcp | 6 | 1 / 1 / 1 | 0.857 / 1 / 0.857 |
| flood_udp | 11 | 1 / 1 / 1 | 1 / 0.846 / 1 |
| mqtt_auth_abuse | 11 | 1 / 1 / 1 | 0.917 / 0.846 / 0.917 |
| mqtt_topic_abuse | 11 | 1 / 1 / 1 | **0.333 / 0.500 / 0.550** |
| scan_host | 16 | 1 / 1 / 1 | 1 / 1 / 0.889 |
| scan_port | 3 | 1 / 1 / 1 | 1 / 1 / 1 |

## Where the false positives are
The union over seeds is 22 bins; 9 are wrong in all three seeds.
- **19 of 22 are the end of the attacker's last benign phase**: 4 are the last, partly filled bin and 15 are the empty bins just after it. This occurs in all eight captures, also the pure benign one.
- **3 of 22 are the first bins after the topic abuse stops**, while the attack is still inside the 8-bin window.
- Of the attacker's benign windows that end empty after activity, 15 of 56 are wrong. For the other devices it is 0 of 741.
- The seed-13 validation captures show the same picture (18 / 10 / 7 false positives, all on the attacker device).

## Examples (TCP packets per 2 s bin, oldest first; `--` is no traffic)

| Window | Truth | Bins |
|---|---|---|
| topic abuse capture, bin 31 | mqtt_topic_abuse | 104 106 92 96 106 118 106 **28** |
| topic abuse capture, bin 36 | mqtt_topic_abuse | 118 106 28 20 28 22 28 20 |
| benign capture, bin 61 (3 of 3 seeds wrong) | benign | 84 106 82 96 108 92 106 **36** |
| benign capture, bin 63 (3 of 3 seeds wrong) | benign | 82 96 108 92 106 36 -- -- |
| UDP flood capture, bin 73 (3 of 3 seeds wrong) | benign | 120 96 94 108 104 48 -- -- |

## Why
1. **The attack is invisible to the features.** Topic abuse is a permitted TCP connection to the usual broker port; the violation is the topic name and the broker's refusal. No feature holds MQTT topics, packet types or refusals.
2. **The testbed supplies a substitute cue.** The attacker runs its benign mix (about 100 packets per bin) and its attack one after the other, never together. Topic abuse is a light attack, so its start looks like the benign mix stopping.

The fall is not the only cue: windows made up only of topic-abuse bins, with no fall inside them, are also recognised. But the perfect recall was measured
in a design where attack and benign traffic never overlap, so it must not be read as detection of topic abuse as such.

## Consequences
- The model is unchanged. Tuning a threshold or a class weight would hide a data problem.
- Data first: benign lulls and stops labelled benign, and topic abuse running on top of the benign mix. If the errors follow the lulls, the explanation is confirmed.
- Then features: MQTT control-packet counts and refusal codes, where the traffic is not encrypted.
- The independent captures of 2026-12-22 keep the phase-3 attack timing on purpose, one factor at a time, so they will probably show the same errors.

Reproduce: `python -m models.audit.mqtt_topic_errors`; every false positive with its features is in `experiments/results/E-M3-ERR-1/errors.json`.
