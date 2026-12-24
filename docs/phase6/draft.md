# Draft: does the profile hold on device types that nobody designed for?

**Draft, 2026-12-24. Nothing here is registered, recorded or trained.** The project lead has to approve the limits first. After that the binding text is `experiments/configs/p6_protocol.md`, committed before the first capture.

## Why this one next
E-P5-1 was supported on one plug that the profile's design already knew, chosen because the network fails on it. Open: device types that are new to everything, attacks weaker than ours, and rare normal activity outside the observation time.
ChatGPT, asked as an outside reader, chose the same experiment and proposed limits. Where this draft departs from them is said below.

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
- **E-P6-1, false alarms:** a profile of the first 300 s keeps false alarms low on every one of four new device types, rare normal activity included.
- **E-P6-2, detection:** it finds attacks by these devices at our usual rate and at a tenth of it.
- **E-P6-3, benefit:** on these devices it is better than the better of the two frozen classifiers.

## Proposed limits
| | Measure, in each set | Limit | Seen on used captures |
|---|---|---|---|
| E-P6-1 | benign FPR of the profile, **each** of the 4 devices | at most 2 % | 0 to 0.33 % per device, 4.1 % in the worst single capture |
| E-P6-2 | recall at the usual rate, mean over the 28 device-family pairs | at least 80 % | 89 to 100 % |
| E-P6-2 | recall at a tenth of the rate, same mean | at least 50 % | 7 to 98 %, about 60 % on average (simulated) |
| E-P6-3 | balanced accuracy, mean over the 4 devices, minus that of the better classifier in that set | at least 10 points | profile 0.99 and 0.81, network 0.79 and 0.49, forest 0.64 and 0.45 (usual rate, a tenth) |

- Recall is the share of 2 s attack units flagged. Balanced accuracy of a device = half its recall (mean over its 14 attacks) plus half (1 - FPR). A classifier that flags everything gets 0.5, so it cannot win by condemning.
- The simulated weaker attacks drop 90 % of the attack flows at random. A real slow attack is timed differently, so these numbers are a guide only.
- **If the better classifier already reaches 0.90 in a set, E-P6-3 is inconclusive:** there is no room for 10 points.

**Departures from ChatGPT's limits**
| Its proposal | Here | Why |
|---|---|---|
| FPR at most 1 % | 2 % | The devices will have rare normal activity, which no earlier test judged. 2 % is about 24 s of false alarms in 20 minutes; still stricter than the 5 % of Phases 4 and 5 |
| 70 % of attacks found | recall of units | One flagged unit "finds" an attack of 11 units. At 2 % false alarms that happens by chance in about one attack in five, and in the simulation nearly every attack is found that way. Attacks found are reported |
| At most 15 points lost without the largest packet length | reported | With seven families one family can only move the mean by 14 points, so the row could hardly fail |
| Median latency at most 2 s | reported | Units are 2 s long: at full rate the row would measure the unit, not the method |
| Forest plus profile as a method | reported | Combined with the forest, the camera would keep its 95 % |

## Design
- **Four new device types, written blind.** One author describes them from public descriptions of real products, without seeing `models/`, any result or the profile's features. Proposed kinds: a door and motion sensor (silent, then bursts), a voice assistant (irregular up- and downloads), an energy meter that is polled, and a lamp that fetches firmware. Not another plug.
  Each has at least one **rare normal activity** at a random time of the run, as real devices do. The descriptions are committed before any traffic of these devices exists and do not change afterwards. The smoke test checks that they run and never computes a profile or a model output.
- **Methods, all frozen:** the profile of `p4_frozen.json` (21 features, 300 s, threshold 0.5), `tcn_2s` and `rf_bin2s` of `m3_frozen_models.json`. No retraining, no tuning. Reported beside them: each classifier combined with the profile, both ways ("either", "both").
- **Attacks:** all seven families, none left out, each at the usual rate and at a tenth, 20 s long (host scan 30 s). Every device runs each of the 14 once per set: 56 attacks per set.
- **Four attacks per capture, one per device,** never two at the same time, at least 60 s apart, at random times from 360 s on. So each attack meets its own profile, and attacks no longer always start 40 s after the observation. The labelling code already takes one window per attacking device.
- **Two sets,** seeds 43 and 47. Per set 14 attack captures of 960 s and 2 benign ones of 1800 s: 32 captures, about 5 hours per set, about 0.6 GB. One set per night is possible; nothing is scored before both are complete.
- **Kept from Phase 5:** units after the recorder starts to stop the containers are not scored; ground truth from the attack's own log; a capture is rejected only for a failed integrity check and before any scoring; one scoring run; recomputation with separate code; an independent review.

## Reported without a limit
Per device, family, rate and capture; attacks without a flagged unit; time to the first flagged unit; binary macro-F1; false alarms per hour; the rare activities one by one, flagged or not; the profile without each single feature in turn; how many of the four devices each classifier condemns (more than 20 % of benign units); the other devices in the captures.

## How it can fail, and what that would mean
- **Rare activity is the likeliest reason.** A profile flags what it did not see in its first 300 s. If E-P6-1 fails there, 300 s are too short or the profile must be able to learn later, which opens it to poisoning.
- Weak topic abuse and failed logins: 7 and 27 % in the simulation. The mean can hide them, so the table per family stands beside it.
- Neither classifier condemns a new device: then E-P6-3 rests on recall alone.

## What it will not show
- Virtual devices on one testbed, written by one team. "New" means new to the models and to the profile's design, not real products.
- Nothing about attacks during the observation time. That is the next experiment, on its own.
- No enforcement, no real-time or edge claim.

## Work before recording
Four device programs with their descriptions; a scenario generator; the scorer, extended from `p5.py` with tests; a smoke test; a review of all of it before registration. No new dependency.

## Decisions needed from the project lead
1. The four limits above, with the inconclusive rule of E-P6-3.
2. Two recordings of about 5 hours on the laptop, which has to stay on and otherwise idle.
3. The four device kinds.
