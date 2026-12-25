# Draft: does the profile hold on device types that nobody designed for?

**Approved 2026-12-25 by the project lead: the limits, the design, the four device kinds and the two recordings. Nothing here is registered or recorded yet.** The binding text is `experiments/configs/p6_protocol.md`, committed before the first capture.

## Why this one next
E-P5-1 was supported on one plug that the profile's design already knew, chosen because the network fails on it. Open: device types that are new to everything, attacks weaker than ours, and rare normal activity outside the observation time.
ChatGPT, asked as an outside reader, chose the same experiment and proposed limits. Two passes of an independent review changed how all four rows are counted and one value. Where the draft departs from ChatGPT's limits is said below.

**New evidence, on used captures only (E-P6-DEV-1, `python -m models.novelty.p6_evidence`).** Each frozen classifier condemns a different unseen device:

| Benign units flagged | Network (`tcn_2s`) | Random Forest (`rf_bin2s`) | Profile |
|---|---|---|---|
| smart-plug-01 (models trained without it) | **97.0 %** | 2.5 % | 0.20 % |
| camera-01 | 0.2 % | **95.2 %** | 0 % |
| smart-plug-02 | 0 % | 0 % | 0.33 % |
| smart-plug-03 | 0 % | 0 % | 0.19 % |
| thermostat-01 | 0.3 % | 0 % | 0.10 % |

So the forest, which looked harmless on the plug of Phase 5, is no safe replacement for the network. A classifier may fail on a new device, and nothing says beforehand on which. Whether the profile avoids this on *new* types is the question.

## Hypotheses
Each is judged alone; there is no joint verdict. A hypothesis is supported only if every row of it is met in both sets.
- **E-P6-1, false alarms:** a profile of the first 300 s keeps false alarms low on every one of four new device types, whatever they do in normal operation except one declared rare activity.
- **E-P6-2, detection:** it finds attacks by these devices at our usual rate and at about a tenth of it.
- **E-P6-3, benefit:** at the usual rate it is clearly better on these devices than each of the two frozen classifiers.

## Proposed limits
| | Measure, in each set | Limit | Seen on used captures |
|---|---|---|---|
| E-P6-1 | benign FPR of the profile on **active** units outside the one declared rare activity, **each** of the 4 devices | at most 2 % | 0 to 0.79 % |
| E-P6-2 | recall at the usual rate, mean over the 28 device-family pairs | at least 80 % | 98 % (8 pairs) |
| E-P6-2 | recall at about a tenth of the rate, same mean | at least 60 % | 76 % (8 pairs, simulated) |
| E-P6-3 | balanced accuracy at the usual rate, mean over the 4 devices, minus that of **each** classifier | at least 10 points | 10.4 over the network, 39.5 over the forest (3 devices, one family and 2 attacks each) |

- **Active units only.** A 2 s unit without a packet can never be flagged. Counting it would let a quiet device pass: the thermostat is active in 15 % of its units, and its rate rises from 0.10 to 0.68 % when only those count. A device with fewer than 200 active benign units in a set makes E-P6-1 inconclusive, unless another device misses the limit: then it is not supported. With the brief below this should never happen; it is a safeguard.
- **What 2 % means:** up to 36 flagged units per hour for a device that is always active. Seen so far: 0 to 6 per hour. It is a research limit, not one an operator would accept.
- **Recall** is the share of flagged units among those that hold at least one packet of the attack. At a tenth of the rate some units of the attack window hold none (in the simulated topic abuse, 40 of 44). Recall over the whole window is reported beside it. Counted over the window the simulation gives 61 %, not 76 %; the limit is therefore 60 % and not the 50 % of the first version.
- **Balanced accuracy** of a device: half its recall (mean over its 7 families) plus half (1 - FPR). A classifier that flags everything gets 0.5, so it cannot win by condemning.
- **For all methods** the 16 s after a device's own attack are left out, the profile's rate in E-P6-1 included, because the classifiers' window still holds the attack. They are reported apart.
- **E-P6-3 may well fail.** The network has 0.888 on the three devices it never saw (camera, second plug, thermostat), the profile 0.992. If a classifier reaches more than 0.90, ten points are out of reach: the verdict is then "not supported", in words "no clear benefit shown". There is no third outcome. It is judged at the usual rate only: the classifiers were never trained on weaker attacks and find almost none, so with those in the mean the profile would win by construction. The comparison at a tenth is reported.

**Departures from ChatGPT's limits**
| Its proposal | Here | Why |
|---|---|---|
| FPR at most 1 % | 2 % of active units | Counted this way the rates seen are up to 0.79 %. On 8 rows that must all pass, 1 % leaves almost no margin |
| 70 % of attacks found | recall of units | One flagged unit "finds" an attack of 11. At 2 % false alarms chance alone finds one attack in five, at the rates seen 2 to 8 %. Attacks found are reported |
| At most 15 points lost without the largest packet length | reported | One family of seven moves the mean by 14 points at most, so the row could hardly fail |
| Median latency at most 2 s | reported | Units are 2 s long: at full rate the row would measure the unit, not the method |
| Forest plus profile as a method | reported | Combined with the forest, the camera would keep its 95 % |

## Design
- **Four new device kinds:** a door and motion sensor, a voice assistant, an energy meter that sends its readings itself, and a lamp. Not another plug, and not a polled device: the extractor gives a flow to the side that opens it, so a polled meter would have next to no traffic of its own.
- **Written blind.** A separate author gets a brief and a fixed list of testbed files, and nothing else: no `docs/`, no `experiments/`, no `models/`, no registry. The brief and the rule for the device seeds are committed word for word before the programs exist; the programs are committed before their first packet and not changed after it. After that only the same author may repair a crash or a breach of the brief, without changing any timing or size, and it is recorded. Whether a program keeps the brief is checked from its parameters and its log, never from binned traffic. The smoke test computes no profile and no model output.
- **What the brief fixes for every device:** it opens its own connections; sends its first packet within 10 s of its start; is active in at least one 2 s unit in ten; logs every activity with its kind.
- **What the brief leaves open on purpose:** how often each activity occurs. The author is not told that a profile observes for 300 s. A door opened every 15 minutes or a voice query every 10 is normal, and the profile may flag it: that counts against E-P6-1. The FPR is also reported apart for kinds of activity that the profile saw in its 300 s and kinds it did not.
- **One rare activity per device is measured, not judged.** It is named in the description before any traffic exists (such as a firmware check or a bulk upload) and happens once per capture, at a uniformly random time, 10 to 30 s long, logged by the device. A profile is bound to flag what it first sees after its 300 s, so a limit that included it would be decided by whoever sets its length.
  Its units are those that overlap the logged interval widened by 4 s on both sides. The generator keeps it at least 30 s away from the device's own attack.
  Every event is reported: inside or outside the observation, flagged or not, and the FPR with it included. About 11 of 16 events per device and set should fall outside.
- **Methods, all frozen:** the profile of `p4_frozen.json` (21 features, 300 s, threshold 0.5), `tcn_2s` and `rf_bin2s` of `m3_frozen_models.json`. No retraining, no tuning. Reported beside them: each classifier combined with the profile, both ways ("either", "both").
- **Attacks:** all seven families, none left out, each at the usual setting and at a tenth of it, 20 s long (host scan 30 s). Every device runs each of the 14 once per set: 56 attacks per set. The tenth is defined by the tool's setting; the number of packets or tries achieved is reported. For two families it is not a tenth: topic abuse has a fixed pause of about 1 s per round, which leaves about a third (5 rounds instead of 15); the host scan is slower than its setting already, which leaves about 15 to 30 %, by ARP only.
- **Four attacks per capture, one per device,** never two at the same time, at least 60 s apart, at random times from 360 s on. So each attack meets its own profile, and attacks no longer always start 40 s after the observation. False alarms of the other devices during an attack are a row of their own (0.45 % on used captures, by the reviewer's count).
- **Two sets,** seeds 43 and 47. Per set 14 attack captures of 960 s and 2 benign ones of 1800 s: 32 captures, about 5 hours per set. One set per night is possible; nothing is scored before both are complete. Disk use depends on the devices; it is measured in the smoke test (11 GB are free).
- **Kept from Phase 5:** units after the recorder starts to stop the containers are not scored; ground truth from the attack's own log; a capture is rejected only for a failed integrity check and before any scoring; one scoring run; recomputation with separate code; an independent review.

## Reported without a limit
Per device, family, rate and capture; the rare activities; attacks without a flagged unit; time to the first flagged unit; binary macro-F1; false alarms per hour and over all units; the profile without each single feature in turn; how many of the four devices each method condemns (more than 20 % of active benign units); the other devices in the captures.

## How it can fail, and what that would mean
- **E-P6-1:** 300 s do not show everything a new device normally does. This is the likeliest failure, because nobody fixes how often its activities occur. Then the observation must be longer, or the profile must be able to learn later, which opens it to poisoning.
- **E-P6-2 at a tenth:** weak logins (36 % in the simulation) and a weak host scan (29 %) hide in normal traffic. The mean can cover one failing family, so the table per family stands beside it.
- **E-P6-3:** a frozen classifier is good enough on most new devices, and the profile is an insurance against the one it condemns.

## What it will not show
- **Four device kinds are the sample.** The two sets are the same programs on the same host with other seeds, so the 8 rows of E-P6-1 are not 8 independent tests.
- Virtual devices, written by one team, with invented numbers. The four kinds and the bounds of the brief were chosen by people who know the profile; only the programs are blind.
- The simulated weaker attacks drop flows at random; 5 of the 8 simulated pairs are `smart-plug-01`, and ICMP flood is not among them.
- Nothing about attacks during the observation time. That is the next experiment, on its own. No enforcement, no real-time or edge claim.

## Work before recording
- Four device programs; a scenario generator.
- Names of attack events as a fixed list in `run_experiment.py` and `label_join.py`. Today any event ending in `_begin` or `_end` in a device's log can move the attack window.
- The scorer, extended from `p5.py`: several attack families and windows per capture, which `m3.py`, `p5.py` and `p4_explore.py` refuse or misread today. Recording and labelling already take several attacking devices, one attack each.
- Tests, a smoke test with four attackers, and a review of all of it before registration. No new dependency.

## Decisions needed from the project lead
1. The four limits above, counted as described.
2. One declared rare activity per device is measured and reported, not judged. Everything else a device does counts.
3. The four device kinds.
4. Two recordings of about 5 hours on the laptop, which has to stay on and otherwise idle.
