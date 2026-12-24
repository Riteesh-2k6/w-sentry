# Phase 5 results: a profile in place of a classifier that condemns an unseen plug (E-P5-1)

Scored once on 2026-12-24, both sets (seeds 37 and 41, 24 captures, none rejected), at commit bd35c35. Protocol `experiments/configs/p5_protocol.md`, addendum `p5_addendum.md`, both committed before the first capture. The rates were recomputed from the stored unit files with separate code (`python -m models.novelty.p5_recompute`); no difference.

**Verdict: supported.** The premise and both limits are met in both sets.

| On `smart-plug-01` | P5-37 | P5-41 | Limit | |
|---|---|---|---|---|
| Premise: benign FPR of the classifier trained without a plug | 96.8 % | 97.2 % | at least 20 % | met |
| Benign FPR of the profile | 0.33 % (4 of 1229) | 0.08 % (1 of 1229) | at most 5 % | met |
| Recall of the profile, all attack units | 97.3 % (107 of 110) | 98.2 % (108 of 110) | at least 70 % | met |

A low false-alarm rate was expected: the profile's features and threshold were chosen on development captures that contain this plug (protocol, "Known when written").

## All methods on the same units
| P5-37 / P5-41 | Benign FPR | Recall | Macro-F1 | Attacks never found |
|---|---|---|---|---|
| Profile, 300 s of the plug's own traffic | 0.33 / 0.08 % | 97.3 / 98.2 % | 0.983 / 0.992 | 0 and 0 of 10 |
| Classifier (`tcn_2s`, no plug in training) | 96.8 / 97.2 % | 94.8 / 96.7 % | 0.105 / 0.103 | 0 and 0 |
| Random Forest, same windows, no plug in training | 2.79 / 2.28 % | 54.2 / 54.2 % | 0.775 / 0.786 | 2 and 2 |
| Classifier and profile both | 0.33 / 0.08 % | 92.1 / 94.8 % | 0.968 / 0.983 | 0 and 0 |

**Beside the forest, as the addendum asks (no registered claim):** the profile is better here, by 43 and 44 points of recall and 2.5 and 2.2 points of false alarms. The forest does not condemn the plug. All its false alarms lie in the 16 s after an attack, while attack bins are still in its input window (41 and 33 % of those units); elsewhere it has none in 2291 units.
Its weakness is recall. In the scorer's trial it had 90.9 % on one SYN flood capture; with five families it has 54 %, and topic abuse is never found. So the profile repairs the network's false alarms, and it finds more than a classical model that never had them. That a profile is *needed* is still not shown: other models or thresholds were not tried.

| Recall by family (22 units, 2 attacks per set) | Profile | Classifier | Forest |
|---|---|---|---|
| flood_tcp | 1.00, 1.00 | 1.00, 1.00 | 0.89, 0.91 |
| flood_udp | 1.00, 1.00 | 1.00, 1.00 | 0.53, 0.52 |
| scan_port | 1.00, 1.00 | 0.79, 0.83 | 0.82, 0.77 |
| mqtt_auth_abuse | 1.00, 1.00 | 1.00, 1.00 | 0.47, 0.52 |
| mqtt_topic_abuse | 0.86, 0.91 | 0.95, 1.00 | 0.00, 0.00 |

The classifier's recall means little: it flags nearly everything this plug does.

## Reported, no limit
- **What was missed:** 5 of 220 attack units, all topic abuse. Topic abuse is found narrowly: its median score is 0.77 (threshold 0.5), the floods and scans 8 to 13. The five false alarms score 0.52 to 0.84, so a benign peak of this plug can look as strong as topic abuse.
- **Where the false alarms are:** one in each benign capture of P5-37, none in those of P5-41, the other three in attack captures, 24 s before or 68 and 90 s after the attack.
- **Time to the first flagged unit,** from the attack's start to the end of that 2 s unit, in recorded traffic, not a system latency: profile median 1.5 and 1.2 s, longest 1.8 s. The forest: median 6.3 and 4.5 s where it finds the attack, longest 13.1 s.
- **Not judged:** 60 % of the plug's benign units, by design. In a 450 s capture the observation takes two thirds. Inside that time the classifier flags 97 % and the forest 3 %.
- **The recorder's tail** changes little: profile FPR 0.29 and 0.15 % with it.
- **The other plugs, always benign:**

| Benign FPR, P5-37 / P5-41 | Profile | Classifier | Forest |
|---|---|---|---|
| smart-plug-02 | 0.37 / 0.45 % | 0 / 0 % | 0 / 0 % |
| smart-plug-03, new to every method and to the design | 0.15 / 0.22 % | 2.8 / 2.3 % | 0 / 0 % |

The classifier does not condemn plugs in general, only this one of three. For `smart-plug-02` the profile is the worse choice.

## What this does not show
- One target device, chosen because the classifier fails on it, two attacks per family and set, one virtual testbed: a pilot. Units of one capture are not independent; the captures are.
- `smart-plug-01` is new to the classifier, not to the design of the profile. No attack by `smart-plug-02` or `smart-plug-03` was recorded, so there is no recall for a plug that is new to both.
- Every attack starts about 40 s after a clean observation time and is far above the plug's normal traffic, topic abuse excepted. Slow attacks, attacks during observation and slow changes of behaviour are not tested. Phase 4 showed that an attack inside the observation time can blind the profile.
- The profile replaces the classifier for a device known to be absent from training. Nothing here tells *which* unseen devices need it.
- The port scan reaches about 800 of its 1000 ports in 20 s.
- No claim about real networks, edge hardware or real time, and nothing was blocked.

These captures are used now: analysis yes, untouched test or tuning no.
