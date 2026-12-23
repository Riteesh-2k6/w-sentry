# Phase 4 plan (limits approved 2026-12-23, registered in `experiments/configs/p4_protocol.md`)

Date: 2026-12-23. Based on an external recommendation (ChatGPT, requested by the project lead) and checked against the project's own results. The project lead approved the limits below on 2026-12-23.
The protocol is the binding text; where the two differ, the protocol holds.

**P4-1 and P4-2 were scored on 2026-12-23: P4-1 not supported (one of 16 rows missed), P4-2 supported. See `results.md`. A draft for the next experiment is in `docs/phase5/draft.md`. The text below is the plan as approved.**

## Goal
Make the system behave sensibly when it meets something unfamiliar. Not another round of accuracy tuning.

## Order
| Id | Work | Needs the board | Why at this place |
|---|---|---|---|
| P4-1 | Unseen benign devices: observe, profile, then judge | no | 88 % false alarms on an unseen plug makes the detector unusable for a new device |
| P4-2 | Unseen attack families: novelty score beside the classifier | no | six of seven families are found less than half of the time, five of them almost never |
| P4-3 | MQTT facts (denied topic, failed login) as deterministic evidence | no | the topic rule is merged (PR 26, ADR-012, dry run); what is missing is listed below |
| P4-4 | Pipeline replay: capture to extractor to model to policy engine to nftables in a namespace | no | the engine exists and its generated rules load in a throwaway namespace; the path from capture to rule and its failure cases do not. Needs a new ADR (see Decisions) |
| P4-5 | ARM64 build of extractor and runtime | no | finds missing packages before the board arrives; emulated timings are not results |
| P4-6 | IoT-23 as external test | no | waits for the licence decision |
| P4-7 | Latency, memory, packet loss and power on the UNO Q | yes | |

P4-3, P4-4 and P4-5 are independent of each other and of P4-1. P4-2 should reuse the device profile of P4-1.

## Where this plan differs from the recommendation
1. **Condition D counts as passed.** The recommendation reads the seed below the bound as a possible failure. The registered rule is the mean over seeds, so the verdict stands and is called narrow.
2. **Known-device false alarms are judged per device, not pooled at 1 %.** Pooled, the frozen model has 0.11 to 0.19 % in conditions A to C, but all of it comes from the attacking device (1.0 to 1.7 % of its benign units); every other device has none.
   A pooled 1 % would hide both a new false alarm source and a five-fold loss.
3. **"At least 90 % recall on known attacks" holds for conditions A to C only.** In condition D the present model finds 63 to 68 %, so there the limit is "not lower than the frozen model".
4. **MQTT topic abuse is not simply invisible.** Flow-based tree models trained on it find 75 to 100 % of its units in condition D (E-M3-CMP-4). No model finds it when the family is left out of training. Broker facts are still the better source, because they state the violation.
5. **One held-out plug is not enough.** The testbed has one device of each kind. P4-1 needs new benign device types and second instances, otherwise "unseen device" stays a sample of one or two.
6. **Profiles need longer captures.** Present captures last about 160 s. A profile period of several minutes needs new recordings; time-of-day features cannot be studied here at all.
7. **The 17 s to a rate limit is mostly by design.** ADR-011 asks for two windows that share no data, and one window is 16 s. Only the rest is scheduling and inference. Faster limiting means changing that rule, a safety decision.
8. **Names.** P4-n instead of "M4-GENERALIZATION", because M4 is the policy engine.

## Already in place
In a dry-run replay the policy engine did not restrict a device absent from training (E-M4-2, one replay of used captures: 0 restrictions of the unseen plug; without the rule the binary head restricts it for about 2,870 of 3,438 benign seconds). The price is that such a device gets no model detection at all. P4-1 is about removing that price, not about preventing wrong blocks.

## P4-3: what is already there
Merged on 2026-12-23 (PR 26), after two reviews; the last fixes were not reviewed again. All results are exploratory, on used captures, in a dry run.
- A written topic rule on top of the frozen TCN removes its topic-abuse false positives (E-MQTT-1). A TCN trained with MQTT features becomes worse than the present one when MQTT cannot be read (E-MQTT-2). So MQTT stays a separate rule and does not become a model input.
- The rule blocks the device for 300 s (`R-MQTT-TOPIC`, policy engine 0.8.0). The first version limited it to 10 packets/s, above the attacker's 7. That the block contains the attack is not measured.
- A topic counts only if the broker acknowledged it on a connection it accepted. A connection that cannot be read, encrypted ones included, raises an alert and restricts nobody (`R-MQTT-UNREADABLE`).
- Open: with two devices restricted, a third is only logged (cap of ADR-011, ADR-012).
- Missing: failed logins, a live source of the facts, the topics of encrypted MQTT (needs the broker's log), a check against a real broker, new captures.

## Data rule
All captures up to 2026-12-23 are development data from now on for new models. Each P4 hypothesis needs captures recorded after its protocol is committed (proposal: seeds 29 and 31, new device types, two sets per condition as in M3). Tuning uses
training and validation captures only (seeds 7, 11, 13), not the scored sets of M3.

## Limits, approved
| Id | Primary measure, both sets needed | Limit | Present value |
|---|---|---|---|
| P4-1 | benign FPR on each unseen device, after a fixed observation time | at most 5 % | 88 % (plug), 0.1 % (poller) |
| P4-1 | benign FPR of each known device that does not attack | at most 0.5 % | 0 % in A to C |
| P4-1 | benign FPR of the attacking device | not higher than the frozen model on the same captures | 1.0 to 1.7 % in A to C; 0.6 and 0.9 % in D |
| P4-1 | recall of an attack that starts inside the observation period | reported; the profile must not learn it as normal | not measured |
| P4-2 | mean recall over held-out families at a benign FPR of at most 1 % | at least 70 % | about 18 % (mean of seven, FPR 0.1 %) |
| P4-2 | gain over the maximum softmax score at the same FPR | at least 10 percentage points | not measured |
| P4-3 | denied topics and failed logins reported, permitted ones not | all of them, in both sets | topics: 4 of 4 attacks, 0 restrictions in 27 other captures (E-MQTT-3, used captures); failed logins: not built |
| P4-4 | restrictions started by benign traffic in the test suite | 0 | 0 in 32 captures (dry run) |
| P4-4 | model, extractor or nftables fails | no new restriction, old ones expire, operator alert | tested for the engine alone |

A missed limit is reported as a negative result. No limit is changed after its data are scored.

## Known risks
- An observation period is a blind spot: a device that is compromised when it joins teaches a bad profile.
- The seed-17 test has 3 to 16 attack units per family, so family recall there moves in steps of 6 to 33 points. P4-2 needs more captures per family than M3 had.
- The denoising autoencoder stays NOT VALIDATED: it learned device identity. It is not a starting point for P4-2 until that is solved.

## Decisions needed from the project lead
1. Done 2026-12-23: the limits above.
2. The IoT-23 licence.
3. Which new device types to add for P4-1. Taken as proposed, without an objection so far: a second plug with another schedule, a camera-like device with steady upload, a thermostat with rare messages.
4. When the UNO Q is available.
5. For P4-4: a new ADR that allows rules to be applied inside an isolated namespace. ADR-011 says that no code path applies rules; live enforcement stays excluded.
6. Done 2026-12-23: a topic violation is blocked for 300 s (ADR-012).
