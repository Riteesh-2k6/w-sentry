# Handover: identity-control splits (`v2-ws3-identity-splits`)

Date: 2026-12-21. Owners: Member 3 with Member 2. Decision: approved decision 6 (ADR-009 item 3,
D3.4). Registry: E-AUDIT-3a-d, E-AUDIT-4 (blocked), E-QC-2.

## Result in one line

Identity still explains the training labels on every phase-2 split (max identity-only binary
macro-F1 0.849 capture, 0.790 device-held-out, 0.777 family-held-out, 0.825 pooled; threshold 0.7,
unchanged). Down from 0.98-1.00 (E-AUDIT-1), not under the threshold. Both strict xfails stay.

## What is on the branch

| Path | What |
|---|---|
| `experiments/splits/identity_phase2_capture.json` | capture-level split; train has attacker-01's benign phase (E-WS1-01, -02, -04, -05) and the plug's SYN flood (E-WS1-07) |
| `experiments/splits/identity_phase2_device_held_out.json` | smart-plug-01 never in train; test is its flows (attack and benign) |
| `experiments/splits/identity_phase2_family_held_out.json` | flood_tcp never in train; test holds both phase-2 SYN floods and E002 |
| `experiments/configs/audit_identity_phase2.json` | E-AUDIT-3: same method and threshold as `audit_identity.json` |
| `experiments/results/E-AUDIT-3/identity/` | all numbers below |
| `models/tests/test_audit.py` | identity test parametrised `[phase1]` (E-AUDIT-1 config, kept) and `[phase2]`; both `xfail(strict=True)` |
| `models/common/data.py` | loader labels with label_join's rule (CIDR targets, window overlap); it labelled 0 of 254 scan_host flows before |
| `feature-extractor/python/quality_checks.py` | label-conflict check uses `label_join.pair_matches` (it failed both scan_host captures before) |
| `docs/dataset-documentation/quality_report_2026-12-21_phase2.md` | E-QC-2, all checks pass |

Commands (repo root, models venv):

```
python feature-extractor/python/flowmeter.py dataset/raw/<exp>/<exp>.pcap dataset/processed/<exp>/flows.csv
python feature-extractor/python/label_join.py dataset/manifests/<exp>.json
python -m models.audit.identity_explains_labels --config experiments/configs/audit_identity_phase2.json
python -m pytest models/tests feature-extractor/tests -q
```

Re-extracting all 14 registered captures reproduced every committed `labels.labelled_sha256`. The two
failed runs (E000-fail, E001-fail) have no `labels` block on v2; running label_join on them adds one,
which was reverted.

## Why identity still explains the labels

The audit is per flow, and attacks produce many more flows than benign behaviour:

| capture-split training part | attack | benign |
|---|---|---|
| attacker-01 | 1423 | 74 |
| smart-plug-01 | 467 | 18 |
| IP pair 10.10.1.66 - 10.10.2.10 (attacker - broker) | 1170 | 67 |
| IP pair 10.10.1.12 - 10.10.2.22 (plug - its flood target) | 467 | 0 |
| each of 253 scan_host sweep pairs (attacker - swept host) | 1 | 0 |
| every other device | 0 | 18 or fewer each |

A majority-label lookup per identity therefore still reproduces most labels. No choice of captures
fixes it: every attack capture has the same imbalance, and the low-volume ones (flood_icmp 1 flow,
mqtt_topic_abuse 15) only pass when they are the only attacks in training, which says nothing
about identity.

What-if (not a measurement): replicating the existing benign flows of attacker-01 and smart-plug-01
k times and rerunning `identity_scores` gives, device view / IP view:

| benign volume | capture | device-held-out | family-held-out |
|---|---|---|---|
| today (1x) | 0.773 / 0.849 | 0.763 / 0.790 | 0.754 / 0.777 |
| 3x | 0.619 / 0.762 | 0.594 / 0.648 | 0.617 / 0.656 |
| 6x | 0.527 / 0.708 | 0.487 / 0.556 | 0.525 / 0.572 |
| 11x | 0.448 / 0.657 | 0.392 / 0.504 | 0.384 / 0.615 |

Replication adds no new IP pairs, so the attack-only pairs stay; real captures will differ.

## Blockers for Member 1 (captures, not splits)

1. Benign volume from each attacking identity comparable to its attack volume: today's benign phase
   is about 24 flows against 185-519 attack flows per capture. Roughly 3x would clear the held-out
   splits, roughly 11x the capture split. Longer benign phases, more short benign sessions, or
   shorter or lower-rate attacks all work.
2. Benign traffic on the attack IP pairs: the plug never talks to 10.10.2.22 except to flood it.
   Either the plug also has legitimate traffic to its target, or it floods a host it already talks
   to (the broker).
3. Attacks from more benign devices (one device, one family today), so attack flows spread over
   identities that carry benign traffic in other captures.
4. Benign host discovery (ARP or ping to many hosts from a benign device, or from attacker-01 in its
   benign phase), so the sweep pairs are not attack-only.
5. More benign flows per device: benign devices give a median of 1 flow per capture, so validation
   has 0 windows at N=32 in every split.

## Data-quality anomalies (E-QC-2)

- flood_icmp is one flow (519 + 519 packets, 19.9 s). Schema 0.1.1 has no ICMP id or seq (the
  schema 0.2.0 track).
- mqtt_topic_abuse: 15 attack flows, 244 packets, all TCP/1883 like benign MQTT.
- flood_udp: the broker's ICMP port-unreachable reply is one attack flow whose device_id is
  `broker` (label_join attributes by initiator), so the victim carries an attack label.
- Devices in both roles across phase 2: attacker-01 (1438 attack / 124 benign) and smart-plug-01
  (467 / 22); broker 1 / 0 as above; all others benign only.
- 21-26 attacker-target flows per capture lie outside the window and stay benign (the benign
  phase, as intended).
- One `unknown` IGMP flow (docker bridge) in E-WS1-05.

## DAE

Still NOT VALIDATED (`docs/model-cards/dae_shortcut_audit.md`). E-AUDIT-4 was not run because its
precondition, a split on which identity does not explain the labels, does not exist yet.

## To pick up

1. When Member 1's new captures land: extract, label-join, add them to the `identity_phase2_*`
   splits (or new `identity_*` files) and rerun the audit. If a parameter XPASSes, strict mode fails
   the suite: remove the xfail for that parameter only and record the passing split.
2. Then rerun E-AUDIT-2 on that split as E-AUDIT-4 and judge it against every criterion in
   `audit_dae_shortcut.json`.
3. Not checked here: identity on the time-bin unit (ADR-008). Per (device, bin) the flood fills
   about 20 bins instead of hundreds of flows, so the balance differs. Run it as an extra view, not
   as a replacement for the flow-level test.
