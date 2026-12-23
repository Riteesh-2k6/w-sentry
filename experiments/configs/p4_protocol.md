# Protocol: Phase 4, unfamiliar devices and unfamiliar attacks (E-P4-1 to E-P4-4)

Registered: this file's first commit, pushed before any capture with seed 29 or 31 exists. Date: 2026-12-23.
The limits marked **L** were approved by the project lead on 2026-12-23 (`docs/phase4/plan.md`). Nothing below changes afterwards, except by a dated addendum that says what was known when it was written. No limit changes after its data are scored.

Known when written: every result up to E-M3-CMP-4 and E-M4-4, and the exploratory E-MQTT-1 to -3 of the unmerged branch `v2-ws3-mqtt-aware`.

## 1. Data
- **Development:** seeds 7, 11 (train) and 13 (validation), and new captures with seeds 7, 11 or 13. The scored sets of M3 (seeds 17, 19, 23) are used for no training, tuning, threshold or design choice.
- **Evaluation:** seeds 29 and 31, recorded after this registration, one set each. Scored once, by one command, when both sets are complete and the hashes of all models, thresholds and profile settings are committed.
- **Unseen devices**, in no development capture: `smart-plug-02` (same kind as a known device, other schedule), `camera-01` (steady upload), `thermostat-01` (rare messages). Their behaviour is written down and committed before it is recorded. A method is developed by leaving out known devices, never on these three.

| Captures per set | Number | Used for |
|---|---|---|
| each of the 7 families from the known attacker, condition A of M3 | 3 each, 21 | P4-2; known-attack recall; known devices |
| the 9 device and family pairs of condition D of M3 | 9 | recall while the device works |
| benign, all devices and the three unseen ones, at least 900 s | 1 | P4-1 |
| attack by an unseen device after its observation time, one per device | 3 | P4-1 |
| attack by an unseen device inside its observation time, one per device | 3 | P4-1, reported |

The attack families of the last two rows are fixed in the scenario files before recording. A capture is rejected and repeated only for a failed integrity check, before any model has scored it, with id and reason recorded.

## 2. Common rules
- Unit, truth and "one decision per unit" as in `m3_independent_protocol.md`, section 3. All units; no output counts as benign.
- A set value is the mean over training seeds 0, 1, 2. Seeds on the wrong side of a limit are listed.
- **Verdict:** a limit is met only if both sets meet it; one of two is "mixed", none is "not met". A hypothesis is supported only if all of its **L** and **G** rows are met. Nothing else can rescue it.
- **Abstention** ("still observing", "unknown") on an attack unit counts as missed. On benign units it is not a false alarm, but its share is reported beside every false-positive rate.
- Repeated alerts inside one unit count once. Rates are over 2 s units, never over packets or overlapping windows.
- Thresholds are chosen on validation data only. Profile settings are chosen on development devices only; a profile itself is filled from the device's own observation time.
- Address, MAC, device name and client id are not model inputs. A profile is looked up by device but contains behaviour only.

## 3. E-P4-1: an unseen device is observed, profiled, then judged
Observation time: the first **300 s** after the device's first packet. Units inside it are not in the rates below.

| | Measure | Limit |
|---|---|---|
| L | benign FPR of each of the three unseen devices | at most 5 % |
| L | benign FPR of each known device that does not attack in the capture | at most 0.5 % |
| L | benign FPR of the attacking device | not above the frozen M3 model on the same captures |
| G | known-attack recall, condition A captures | at least 90 % |
| G | known-attack recall, condition D captures | not below the frozen M3 model on the same captures |
| G | recall of attacks by unseen devices after the observation time, the 3 captures pooled, at the threshold judged against the 5 % | at least 70 % |
| R | attacks inside the observation time: recall, and FPR and recall afterwards | reported |
| R | benign FPR inside the observation time; recall of attacks by unseen devices at an FPR of 1 % on them; every rate per device | reported |

**G** rows are guards. They only make passing harder: without them a method that never flags a new device would pass. The two known-attack guards stand in the approved plan's text; the third was added at registration, after advice from outside the team; that advice asked for it at an FPR of 1 %, which would have tightened the approved 5 %, so the 1 % figure is only reported.
Baselines on the same units: the frozen M3 model without a profile; its maximum-softmax score; one global profile instead of one per device; the policy engine's present rule (no model evidence for an unknown device).

## 4. E-P4-2: a family that is not in training
For each of the 7 families the models are trained without it (as `heldout_family_*` of E-M3-CMP-3) and scored on the 3 captures of that family in each set. A unit is found if it is flagged for any reason; naming the family is not required.

| | Measure | Limit |
|---|---|---|
| L | mean of the 7 family recalls, at the threshold chosen on validation | at least 70 % |
| L | benign FPR at that threshold, all benign units of the set's 21 captures | at most 1 % |
| L | gain in mean recall over the maximum-softmax score of the same classifier, both at the largest threshold setting that keeps the FPR on these benign units at or below 1 % | at least 10 percentage points |

Each family's recall is reported; the mean must not hide a family that is never found. The denoising autoencoder of phase 2 is not a candidate.

## 5. E-P4-3: MQTT facts
| | Measure | Limit |
|---|---|---|
| L | denied topic operations and failed logins, by the controller's log, that are reported as facts | all |
| L | permitted operations reported as facts | none |

At least one benign capture per set changes topics inside the permitted namespace. Encrypted MQTT is out of reach for a passive rule and is stated as such.

## 6. E-P4-4: from capture to rule, isolated
| | Measure | Limit |
|---|---|---|
| L | restrictions started by benign traffic, all benign captures of both sets | 0 |
| L | model, extractor or nftables fails | no new restriction, old ones expire, operator alert |

Runs only by replay and only in an isolated network namespace, and only after an ADR allows that. No rule reaches the host or a real network.

## 7. What makes a run invalid
A capture older than this registration; a hash that differs from the committed one; an unseen device, or a held-out family, in training or validation; scoring one set before the other is complete; a benign profile built from labelled attack units without being reported as such.
An invalid run is reported and repeated only if no score was seen.

## 8. What this cannot show
This is a controlled pilot: three unseen devices, three captures per family and two sets in one virtual testbed, no statistical proof. No claim about real networks, other device kinds, time-of-day behaviour, edge hardware or real time.
