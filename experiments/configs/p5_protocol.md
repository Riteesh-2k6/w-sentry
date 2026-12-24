# Protocol: does a profile repair a classifier that condemns an unseen device? (E-P5-1)

Registered: this file's first commit, pushed before any capture with seed 37 or 41 exists. Date: 2026-12-24.
The project lead approved the values of the limits on 2026-12-24 (`docs/phase5/draft.md`) and, the same day, that they apply to `smart-plug-01` only. Nothing below changes afterwards, except by a dated addendum that says what was known when it was written.

## Known when written
- Every result up to E-P4-EXP-1. The classifier trained without a plug flagged 88 % of the benign units of `smart-plug-01` (E-M3-CMP-3).
- A check on used captures, made to see whether this test can work: the same classifier flags `smart-plug-01` in 95 to 99 % of its benign units and `smart-plug-02` in 0 % (Phase 4 development and evaluation captures). That is why `smart-plug-02` is not a target.
- On development captures the profile's false alarms on `smart-plug-01` were 0.53 % pooled and 2.4 % in the worst capture (E-P4-DEV-2). So a low rate is **expected**; the test can fail, but a pass is no surprise.
- The profile found topic abuse, UDP flood, SYN flood and port scan by this plug in Phase 4 (E-P4-EXP-1, profiles fitted on many captures, not on 300 s).

## Question
The classifier has never seen a plug and condemns this one. Does a profile filled from 300 s of the plug's own traffic, used instead, remove the false alarms and still find attacks?

## Data
Seeds 37 and 41, one set each, 12 captures per set:

| Captures | Number | |
|---|---|---|
| benign, 900 s | 2 | |
| attack by `smart-plug-01`, 450 s, attack from 340 s after its start, 20 s | 10 | `flood_tcp`, `flood_udp`, `scan_port`, `mqtt_auth_abuse`, `mqtt_topic_abuse`, twice each |

- `flood_icmp` and `scan_host` are left out: the profile found them easily before. The five kept include the two it had most trouble with.
- In every capture the devices of condition D work, and `smart-plug-02` and `smart-plug-03` with them, both benign. No `attacker-01`, no camera, no thermostat.
- `smart-plug-03` is new: the program of `smart-plug-01` with a report every 1.0 s, reconnect after 0.7 of the reports, gap 0.2 to 1.0 s, command to itself 0.3, no host discovery. These values are fixed here, before the device has ever run, and do not change whatever the classifier does with it.
- Each capture has its own device seeds. Scenario files are committed before recording. A capture is rejected and repeated only for a failed integrity check, before any model scored it, with id and reason recorded.

## Methods, all frozen
- **Classifier:** `tcn_2s`, binary, seeds 0, 1, 2, trained without any plug (`device_smart-plug-01` of E-M3-CMP-3, hashes in its `training.json`), threshold 0.5.
- **Profile:** as in `p4_frozen.json`: 21 features, 150 bins from the device's first packet, threshold 0.5. Bins inside the observation time are not judged.
- **Reported beside them:** a unit flagged by both; the Random Forest on the same windows trained without a plug (`rf_bin2s` of the same split).

## Units
As in `p4_protocol.md`: 2 s units, one decision per unit, set value = mean over the training seeds, all methods on the same units after the observation time.
**The recorder's tail is not scored:** a unit counts only if it ends before `capture.containers_stop_ts` of the manifest, the time at which the recorder starts to stop the containers. Every rate is also reported with the tail.

## Limits, on `smart-plug-01`
| | Measure | Limit |
|---|---|---|
| Premise | benign FPR of the classifier | at least 20 % in both sets |
| L | benign FPR of the profile | at most 5 % |
| L | recall of the profile on all attack units pooled | at least 70 % |
| R | everything below | reported |

**Verdict.** Premise missed in a set: **inconclusive**, whatever the other rows say. Otherwise supported if both L rows are met in both sets; "mixed" if a row is met in one set only, and then the hypothesis is not supported.

**Reported:** both L measures for the classifier, the forest and "both"; per family and per capture; attacks without any flagged unit; time from the start of an attack to the end of its first flagged unit; binary macro-F1, precision and recall; the classifier's FPR inside the observation time; the share of benign units not judged; benign FPR of all methods on `smart-plug-02` and `smart-plug-03`.

## What makes a run invalid
A capture older than this registration; a hash that differs; scoring one set before the other is complete; a manifest without `containers_stop_ts`. An invalid run is reported and repeated only if no score was seen.

## What this cannot show
- One target device, two sets, four attacks per family: a **pilot**. No claim about real networks, other devices, slow attacks, edge hardware or real time.
- `smart-plug-01` is unseen for the classifier, not for the design of the profile: its features and its threshold were chosen on development captures that contain this plug. Only `smart-plug-03` is new to both, and it is reported, not judged.
- The observation time is assumed clean. Phase 4 showed that an attack inside it can blind the profile.
