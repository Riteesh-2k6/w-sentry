# Protocol: attacks from devices that keep working, condition D (E-M3-CMP-4)

Registered: commit 204ed2f4b985f52929b5f928e2142d52046d5570, 2026-12-22T15:51:53Z (pushed to origin/v2-ws3-m3-compare by 2026-12-22T15:52:02Z).

Date: 2026-12-22. Owner: Member 3. Separate from `m3_independent_protocol.md` (d295fce), which is unchanged; its sets A, B, C and its verdicts do not involve condition D.
Written before any condition D capture existed. Known when written: everything up to E-M3-CMP-1 (seed 17); that a few captures of set A19 and two testbed smoke captures exist, none scored by
any model; and that with the plug held out of training the TCN flagged 88% of its benign bins (E-M3-TCN-2). On seed 17 the 2 s TCN had no false positive on any
benign device other than attacker-01, but no benign device attacked there.

## 1. Question

In phase 3 almost all attacks come from attacker-01. Here an existing device attacks under its own address while its normal workload goes on, so identity says nothing about the label, and
benign and attack traffic share the same 2 s intervals. Does the frozen 2 s TCN find the attack, and does it leave the device alone before and after?

## 2. Captures

Two sets, D19 and D23 (seeds 19 and 23), of nine captures each: seven with a new (device, family) pair, two controls with a pair that training has. No attacker-01 container. Network, addresses,
device workload, attack tool, requested rate, attack duration and the 60 s of normal work before and after are those of the phase-3 scenario of the same family.

| Family | Attacking device | Target | Pair in the train part? | Role |
|---|---|---|---|---|
| flood_tcp | plc-poller-01 | plc-01, port 502 | no | new |
| flood_udp | smart-plug-01 | broker | no | new |
| flood_icmp | temp-sensor-01 | broker | no | new |
| scan_port | smart-plug-01 | broker | no | new |
| scan_host | temp-sensor-01 | 10.10.1.0/24 and broker | no | new |
| mqtt_auth_abuse | temp-sensor-01 | broker, port 1884 | no | new |
| mqtt_topic_abuse | smart-plug-01 | broker, port 1883 | no | new |
| flood_tcp | smart-plug-01 | broker | yes: 041209Z, 044708Z (and validation 045023Z) | control |
| scan_port | plc-poller-01 | plc-01, ports 400-599 | yes: 042225Z | control |

All other pairs in the train part belong to attacker-01 (all families but scan_port). So smart-plug-01 and plc-poller-01 are devices seen attacking, with other families; **temp-sensor-01 never attacks
in training or validation** and is the harder case.

- The poller is upstream of the gateway, so its targets must be on the IoT LAN; that is why it attacks the PLC. The sweep is given to the sensor because the plug's own benign ARP discovery would merge with it into the same flows.
- The attack must overlap the workload: the attacking device's own sessions continue inside the attack window. Member 1 checks per capture that at least one benign flow of that device starts inside the window, and
  records its benign packets/s before and during the attack. A capture failing this is rejected and repeated before any scoring.
- Manifests as in the independent protocol: absolute `label_windows` with the device as `attacker_ip`, `attacker_port_range` where the family has ports, `capture` span, `devices`. Seeds follow
  `make_identity_v3.py` (device seeds 10 x seed + i); the seed is also in the scenario name.
- Sets are listed in `experiments/configs/m3_same_device_sets.json`: `{"D19": {"condition": "D", "seed": 19, "new": [seven ids], "control": [two ids]}, "D23": ...}`.
- If the testbed cannot run a new pair, it may be replaced by another pair of the same family that is not in training, by an addendum committed before any condition D capture is scored. Rejection rules, the
  registration-time check, the intensity report and the ban on dropping captures after scoring are those of the independent protocol.

## 3. Evaluation

Models: the frozen ones (`m3_frozen_models.json`), nothing retrained or re-thresholded. Unit, truth, decision rule, thresholds and metrics are those of section 3 of the independent protocol.

- **Host units** (primary): units of the attacking device in its own capture, over the seven new-pair captures of a set. About 540 benign and 60 attack units per set. Restricting to one device per capture means a model cannot
  score by telling devices apart.
- Host benign FPR: share of benign host units called an attack.
- The control captures are pooled apart, with the same metrics, and enter no hypothesis.

## 4. Hypotheses for the frozen 2 s TCN

Set value = mean over training seeds 0, 1, 2. Both sets are needed, as in the independent protocol: "supported in both sets", "mixed" or "not supported".

| Id | Role | Metric on host units of the new pairs | Bound |
|---|---|---|---|
| HD1 | primary | binary macro-F1 | >= 0.85 |
| HD2 | primary | host benign FPR (binary) | <= 0.02 |
| HD3 | secondary | multi-class macro-F1 | >= 0.60 |
| HD4 | secondary | host benign FPR of temp-sensor-01 alone (its three captures, about 230 benign units) | <= 0.05 |

- Condition D is **passed** only if HD1 and HD2 are both supported in both sets. A detector that finds the attack by condemning the device fails on HD2, one that spares the device by missing the attack fails on HD1.
- 0.02 is about 11 of 540 units, or 1.5 per capture. The windows just after an attack still contain attack bins, so 0 is not expected; more than that means the host is penalised for having attacked. The bounds are judgements, not estimates.
- Expected failure, registered as such: `mqtt_topic_abuse`. On seed 17 the TCN answers to a fall in the attacker's traffic, which does not happen here because the plug keeps publishing. Expected recall of that family below 0.5. It is reported per set with its count (about 11 units).
- Everything >= 0.999 in every seed is "at ceiling".

Reported beside the verdicts, deciding nothing: attack recall per (device, family) pair with counts; false positives split into before, within 16 s after (the window still holds attack bins) and later than that; FPR of the devices
that do not attack; the control pairs; the same metrics for every other frozen model; the common-set and all-unit views; the host FPR of the same three devices in A19 and A23, where they do not attack.

## 5. Variability and limits

- Capture-set variability is the absolute difference of D19 and D23 (n = 2 sets). Training-seed variability is the std over three seeds inside each set (n = 3). They are not pooled.
- Two sets give no interval, no test and no estimate of the effect of condition D against A. Each pair is one capture per set: a pair is an example, not an estimate.
- Device and family are confounded: every new pair has one device, so a miss cannot be put down to the device or to the family.
- The devices are the training devices. This tests one identity with two behaviours, not an unknown device.
- One scoring, after both sets are complete: `python -m models.compare.m3_same_device`, written before the first scoring.
