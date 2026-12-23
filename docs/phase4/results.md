# Phase 4 results: unfamiliar devices and unfamiliar attacks

Scored once on 2026-12-23, both sets (seeds 29 and 31, 74 captures), at commit 3a1ba66. Protocol `experiments/configs/p4_protocol.md`, method `p4_method_addendum.md`. Every row was recomputed from the stored unit files with separate code (`python -m models.novelty.p4_recompute`); the largest difference is 2e-16.

| Hypothesis | Verdict | Why |
|---|---|---|
| E-P4-1: a new device can be judged after 300 s of observation | **not supported** | 15 of 16 rows met; one of them, recall in condition D, could not fail. The idle known device `attacker-01` has 0.65 % false alarms in P4-29 (limit 0.5 %) and 0 % in P4-31: "mixed" |
| E-P4-2: attack families absent from training are found | **supported** | all three rows met in both sets, but MQTT topic abuse is never found |

## E-P4-1
| Row | P4-29 | P4-31 | Limit | |
|---|---|---|---|---|
| Unseen FPR, smart-plug-02 / camera-01 / thermostat-01 | 0.00 / 0.00 / 0.96 % | 0.28 / 0.00 / 1.11 % | 5 % | met |
| Known idle FPR, attacker-01 | **0.65 %** | 0.00 % | 0.5 % | **mixed** |
| Known idle FPR, the 8 other known devices | 0 % | 0 % | 0.5 % | met |
| Attacking device FPR (frozen model) | 0.73 % (0.78 %) | 0.74 % (0.83 %) | not above the frozen model | met |
| Recall, condition A | 98.6 % | 95.6 % | 90 % | met |
| Recall, condition D (frozen model) | 72.1 % (72.1 %) | 68.0 % (68.0 %) | not below the frozen model | met, cannot fail: the frozen model is compared with itself |
| Recall, unseen devices after observation | 97.4 % | 100 % | 70 % | met |

- **The missed row is not the new method.** Known devices are judged by the frozen M3 classifier alone. It flags 2, 3 and 4 of 463 idle units (three training seeds) in one 900 s capture; two per seed would have passed. The verdict stays "not supported".
- **The frozen classifier alone would have met every row for the unseen devices too:** FPR at most 0.23 %, recall 76 % and 75 %. The profile raises recall to 97 % and 100 %, and it raises false alarms too: 0.32 and 0.46 % over the three devices against 0.11 and 0.15 %, mostly in the seconds in which the recorder stops (below). These three devices are not like the plug of E-M3-CMP-3, which had 88 %
  false alarms when no plug was in training. So **this evaluation does not show that a profile repairs that case.**
- One profile for all devices fails: 95 % false alarms on the camera in both sets.
- **Other registered baselines:** maximum softmax has 5.2 and 6.6 % false alarms on the camera and finds 9 and 5 % of the unseen devices' attack units; the policy engine's present rule finds none.
- **Reported rows:** recall of unseen devices at 1 % FPR on them 97.4 and 100 %; per device in P4-29 camera 93.8 %, the others 100 %, in P4-31 all 100 %. After an attack inside the observation time the FPR is 0 %, except the thermostat in P4-31 (1.16 %, 1 of 86 units); those captures hold no later attack.
  The frozen classifier's FPR inside the observation time is 1.3 and 1.1 % on the camera, 0 % on the others.
- **The observation time is a blind spot.** None of the 6 attacks inside it is reported, by design. The frozen classifier finds 48 to 67 % of those units. 56 % of the unseen devices' benign units fall outside the judged time.

| Binary scores, macro-F1 (attack precision / recall) | P4-29 | P4-31 | Frozen classifier |
|---|---|---|---|
| Condition A | 0.980 (0.94 / 0.99) | 0.972 (0.93 / 0.96) | the same model |
| Condition D | 0.903 (0.93 / 0.72) | 0.890 (0.93 / 0.68) | the same model |
| Attack by an unseen device, after observation | 0.974 (0.93 / 0.97) | 0.969 (0.88 / 1.00) | 0.916, 0.908 |

In the last row 88 % of the benign units belong to known devices, which the same classifier judges in both columns. Macro-F1 has no registered limit here; it was computed after the scoring (E-P4-EXP-1).

## E-P4-2
| Row | P4-29 | P4-31 | Limit |
|---|---|---|---|
| Mean recall of the 7 families | 84.0 % | 83.9 % | 70 % |
| Benign FPR, worst of the 7 family models | 0.42 % | 0.45 % | 1 % |
| Gain over maximum softmax at 1 % FPR | 75.4 points | 75.9 points | 10 points |

| Family absent from training | Units | Profile or classifier | Classifier alone |
|---|---|---|---|
| flood_tcp | 18, 18 | 1.00, 1.00 | 0.83, 0.81 |
| flood_udp | 33, 33 | 0.97, 1.00 | 0.01, 0.03 |
| flood_icmp | 18, 18 | 1.00, 1.00 | 0.00, 0.00 |
| scan_port | 9, 10 | 1.00, 1.00 | 0.52, 0.43 |
| scan_host | 48, 48 | 1.00, 0.99 | 0.04, 0.06 |
| mqtt_auth_abuse | 33, 34 | 0.91, 0.88 | 0.00, 0.00 |
| **mqtt_topic_abuse** | 33, 34 | **0.00, 0.00** | 0.00, 0.00 |

The profile alone reaches 84.0 and 83.7 %: the classifier adds almost nothing. The mean hides a family that is never found. For topic abuse the written broker rule (ADR-012) remains the only evidence.
All seven were launched by the known attacker, whose profile was fitted on development captures. The method says "outside the range of this device", not which attack it is.
**"Absent from training" holds for the models and the profiles, not for the design:** the features, the upward direction and the 0.3 floor were chosen while the development recall of all seven families was visible (method addendum, section 1).

## Exploratory (E-P4-EXP-1, planned before the captures existed, changes no verdict)
1. **The two excluded features put back** (`iat_mean`, `pkt_len_mean`): topic abuse 0.00 to 0.73, the other families unchanged within 0.02, benign FPR 0.15 to 0.44 % becomes 0.38 to 0.64 %. In these captures the attacker's normal traffic stops during the attack, so the gain may measure our tool.
   In the same-device captures, where the work goes on, the two features add nothing: the profile finds 0.86 of the topic-abuse units with and without them. So in these captures the miss is specific to `attacker-01` (the plug: 0.86 of 22 units, 2 captures). Its wide normal range is the likely reason, which was not tested.
2. **Condition D has a gap the profile might close.** The classifier misses both topic-abuse attacks by the plug completely; the profile alone (fitted without the family) finds 0.86 to 1.00 of every family there, at 0 to 1.5 % FPR. Known devices do not use the profile in the frozen method. A hypothesis for new captures, not a result.
3. **Time to the first flagged unit**, from the start of the attack to the end of that 2 s unit, in recorded traffic, not a system latency: median 1.3 s in condition A (longest 8.0), 1.9 s in D (longest 11.8), 1.5 s for unseen devices (longest 1.9). Never flagged: 2 of 18 in D and 6 of 42 for left-out families, all topic abuse; 6 of 6 inside the observation time.
4. **Most false alarms of the unseen devices coincide with the end of the recording.** 13 of 17 flagged units (thermostat 12 of 15, plug 1 of 2) fall in the seconds in which the containers are stopped and their connections close. Benign units above the 300 s range at all, mostly below the threshold: plug 49 of 1456, thermostat 34 of 1455, camera 7 of 1446. All of this stays in the registered rates. Next time the tail must be cut by a rule fixed in advance.
5. **An attack during observation can blind the profile.** After a port scan inside the observation time the plug's profile finds 0 % of a later SYN flood, with a clean profile 100 %. For the camera and the thermostat, with other family pairs, nothing is lost. This is a constructed comparison: the later attack is taken from another capture of the same device and set.
6. **Uncertainty.** Resampling captures: condition A 0.95 to 0.99, condition D 0.52 to 0.86, unseen devices 0.96 to 1.00. With 6 to 42 captures from two seeds these are a rough guide. The mean family recall depends on which families are chosen: resampling the seven families gives 0.55 to 1.00.

## What this does not show
Three unseen devices, two seeds, one virtual testbed, attacks far above normal traffic. No claim about real networks, slow attacks, other device kinds, edge hardware or real time. The device is recognised by its address; a spoofed address gets the wrong profile.

## Data notes
- 74 captures valid. One rejected (E-WS1-188-rej, host shut down while recording, repeated), one surplus (E-P4-SURPLUS-1, checker error, never scored).
- One host scan of P4-29 (093400Z, camera) ran at 7.6 probes/s, all others at about 15. Cause unknown. It stays in the set.
- The five captures after the restart carry a load record, the others do not.
- These captures are used now: analysis yes, untouched test or tuning no.
