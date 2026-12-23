# Phase 4 plan (DRAFT, not registered, no experiment started)

Date: 2026-12-23. Based on an external recommendation (ChatGPT, requested by the project lead) and checked against the project's own results. The limits below are proposals. They become binding only when the project lead approves them and they
are committed as a protocol before the data they judge exist.

## Goal
Make the system behave sensibly when it meets something unfamiliar. Not another round of accuracy tuning.

## Order
| Id | Work | Needs the board | Why at this place |
|---|---|---|---|
| P4-1 | Unseen benign devices: observe, profile, then judge | no | 88 % false alarms on an unseen plug makes the detector unusable for a new device |
| P4-2 | Unseen attack families: novelty score beside the classifier | no | five of seven families are mostly missed |
| P4-3 | MQTT facts from the broker log (denied topic, failed login) as deterministic evidence | no | small, uses logs the testbed already writes; feeds the policy engine's protocol-fact input |
| P4-4 | Pipeline replay: capture to extractor to model to policy engine to nftables in a namespace | no | engine and rules exist; the live path and its failure cases do not |
| P4-5 | ARM64 build of extractor and runtime | no | finds missing packages before the board arrives; emulated timings are not results |
| P4-6 | IoT-23 as external test | no | waits for the licence decision |
| P4-7 | Latency, memory, packet loss and power on the UNO Q | yes | |

P4-3, P4-4 and P4-5 are independent of each other and of P4-1. P4-2 should reuse the device profile of P4-1.

## Where this plan differs from the recommendation
1. **Condition D counts as passed.** The recommendation reads the seed below the bound as a possible failure. The registered rule is the mean over seeds, so the verdict stands and is called narrow.
2. **Known-device false alarms: at most 0.5 %, not 1 %.** The frozen model already has 0.11 to 0.19 % over all units; 1 % would allow it to get five times worse.
3. **"At least 90 % recall on known attacks" holds for conditions A to C only.** In condition D the present model finds 63 to 68 %, so there the limit is "not lower than the frozen model".
4. **MQTT topic abuse is not simply invisible.** Flow-based tree models trained on it find 75 to 100 % of its units in condition D (E-M3-CMP-4). No model finds it when the family is left out of training. Broker facts are still the better source, because they state the violation.
5. **One held-out plug is not enough.** The testbed has one device of each kind. P4-1 needs new benign device types and second instances, otherwise "unseen device" stays a sample of one or two.
6. **Profiles need longer captures.** Present captures last about 160 s. A profile period of several minutes needs new recordings; time-of-day features cannot be studied here at all.
7. **The 17 s to a rate limit is mostly by design.** ADR-011 asks for two windows that share no data, and one window is 16 s. Only the rest is scheduling and inference. Faster limiting means changing that rule, a safety decision.
8. **Names.** P4-n instead of "M4-GENERALIZATION", because M4 is the policy engine.

## Already in place
The policy engine does not restrict a device that is absent from training (E-M4-2: 0 restrictions of the unseen plug; without the rule the binary head restricts it for about 2,870 of 3,438 benign seconds). The price is that such a device gets no model detection at all. P4-1 is about removing that price, not about preventing wrong blocks.

## Data rule
All captures up to 2026-12-23 are development data from now on for new models. Each P4 hypothesis needs captures recorded after its protocol is committed (proposal: seeds 29 and 31, new device types, two sets per condition as in M3). Tuning uses
training and validation captures only (seeds 7, 11, 13), not the scored sets of M3.

## Proposed limits, for approval
| Id | Primary measure, both sets needed | Proposal | Present value |
|---|---|---|---|
| P4-1 | benign FPR on each unseen device, after a fixed observation time | at most 5 % | 88 % (plug), 0.1 % (poller) |
| P4-1 | benign FPR on known devices | at most 0.5 % | 0.11 to 0.19 % |
| P4-1 | recall of an attack that starts inside the observation period | reported; the profile must not learn it as normal | not measured |
| P4-2 | mean recall over held-out families at a benign FPR of at most 1 % | at least 70 % | about 18 % (mean of seven, FPR 0.1 %) |
| P4-2 | gain over the maximum softmax score at the same FPR | at least 10 percentage points | not measured |
| P4-3 | denied topics and failed logins reported, permitted ones not | all of them, in both sets | not built |
| P4-4 | restrictions started by benign traffic in the test suite | 0 | 0 in 32 captures (dry run) |
| P4-4 | model, extractor or nftables fails | no new restriction, old ones expire, operator alert | tested for the engine alone |

A missed limit is reported as a negative result. No limit is changed after its data are scored.

## Known risks
- An observation period is a blind spot: a device that is compromised when it joins teaches a bad profile.
- The seed-17 test has 3 to 16 attack units per family, so family recall there moves in steps of 6 to 33 points. P4-2 needs more captures per family than M3 had.
- The denoising autoencoder stays NOT VALIDATED: it learned device identity. It is not a starting point for P4-2 until that is solved.

## Decisions needed from the project lead
1. The limits above, above all 5 % for an unseen device and 70 % for unseen families.
2. The IoT-23 licence.
3. Which new device types to add for P4-1 (proposal: a second plug with another schedule, a camera-like device with steady upload, a thermostat with rare messages).
4. When the UNO Q is available.
