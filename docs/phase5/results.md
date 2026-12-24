# Phase 5 results: a profile in place of a classifier that condemns an unseen plug (E-P5-1)

Scored once on 2026-12-24, both sets (seeds 37 and 41, 24 captures, none rejected), at commit bd35c35. Protocol `experiments/configs/p5_protocol.md`, addendum `p5_addendum.md`, both committed before the first capture. The rates were recomputed from the stored unit files with separate code (`python -m models.novelty.p5_recompute`); no difference. An independent review rebuilt the profile's scores from the flows and packets of all 24 captures with its own code: the same flags. It also corrected the reading of the forest, of topic abuse and of the limits below; its figures are reproduced by `python -m models.novelty.p5_explore` (E-P5-EXP-1, written after the scoring, changes no verdict).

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

**Beside the forest, as the addendum asks (no registered claim).** The forest was trained without the plug too, and it **does not condemn it**. Which of the two is better depends on the measure:
- **False alarms: the forest, away from attacks.** All its false alarms lie in the 16 s after an attack, while attack bins are still in its input window (43 and 35 % of those 80 units per set). In the other 2298 benign units it has none in any seed; the profile has 5 there and none after attacks. Over all units the profile's rate is lower by 2.5 and 2.2 points, but that difference is this echo.
- **Finding attacks: the profile.** It finds 20 of 20 attacks, the forest 16 of 20: all but topic abuse, which it never flags. The forest's unit recall of 54 % is also low because it is slow on a 20 s attack: UDP flood and failed logins are flagged mostly from the sixth unit on. Longer attacks would raise it.

So "supported" means: a profile repairs **this network's** failure on this plug. It does not mean that a profile is needed.

*Added later on 2026-12-24:* the forest is no safe replacement in general. On the used Phase 4 captures the frozen forest of M3 flags 95 % of the benign units of the unseen `camera-01`, where the network flags 0.2 % (E-P6-DEV-1, exploratory).

| Recall by family (22 units, 2 attacks per set) | Profile | Classifier | Forest |
|---|---|---|---|
| flood_tcp | 1.00, 1.00 | 1.00, 1.00 | 0.89, 0.91 |
| flood_udp | 1.00, 1.00 | 1.00, 1.00 | 0.53, 0.52 |
| scan_port | 1.00, 1.00 | 0.79, 0.83 | 0.82, 0.77 |
| mqtt_auth_abuse | 1.00, 1.00 | 1.00, 1.00 | 0.47, 0.52 |
| mqtt_topic_abuse | 0.86, 0.91 | 0.95, 1.00 | 0.00, 0.00 |

The classifier's recall means little: it flags nearly everything this plug does.

## Reported, no limit
- **What was missed:** 5 of 220 attack units, all topic abuse, 13.5 to 19.7 s after its start.
- **Topic abuse rests on one feature.** 21 of its 39 found units are flagged by the largest packet length alone, that is by the length of our tool's messages. Without that feature its recall is 0.32 and 0.50 and the recall of all attacks 0.86 and 0.90 (still above the limit; every attack is still found at least once). Its median score is 0.77 (threshold 0.5), that of the other families 5 to 13.
- **What recall 1.00 means.** The other four families move counters that this plug hardly uses. They show that a new kind of traffic is noticed, not how small an attack may be.
- **The five false alarms** are single units a little above the largest count of the 300 s: 8 SYN packets against 6 (three times), 8 FIN against 6, 24 packets towards the plug against 20. Two lie in the benign captures of P5-37, one 24 s before an attack starts, two 48 and 70 s after one ends. Their scores, 0.52 to 0.84, are as high as those of topic abuse. Five alarms in 1.4 h of judged benign time are about 3.7 per hour for this device.
- **Time to the first flagged unit,** from the attack's start to the end of that 2 s unit, in recorded traffic, not a system latency: profile median 1.5 and 1.2 s, longest 1.8 s. The forest: median 6.3 and 4.5 s where it finds the attack, longest 13.1 s.
- **Not judged:** 60 % of the plug's benign units, by design. In a 450 s capture the observation takes two thirds. Inside that time the classifier flags 97 % and the forest 3 %, all of it in the plug's first 60 s.
- **The recorder's tail** changes little: profile FPR 0.29 and 0.15 % with it.
- **The other plugs, always benign:**

| Benign FPR, P5-37 / P5-41 | Profile | Classifier | Forest |
|---|---|---|---|
| smart-plug-02 | 0.37 / 0.45 % | 0 / 0 % | 0 / 0 % |
| smart-plug-03, new to every method (the program of smart-plug-01 with other timing) | 0.15 / 0.22 % | 2.8 / 2.3 % | 0 / 0 % |

The classifier does not condemn plugs in general, only this one of three. For `smart-plug-02` the profile is the worse choice.

## What this does not show
- One target device, chosen because the classifier fails on it, one virtual testbed: a pilot. The sample is 20 attacks (4 per family) in 24 captures, not 220 and 2458 units. The two sets are the same day and host with other seeds.
- **The plug's one rare event is never judged.** Its host discovery runs once per capture, from about 8 to 27 s after its first packet (all 24 logs), always inside the observation. What is judged is steady operation, at most 10 min after the observation.
- `smart-plug-01` is new to the classifier, not to the design of the profile. No attack by `smart-plug-02` or `smart-plug-03` was recorded, so there is no recall for a plug that is new to both.
- Every attack starts about 40 s after a clean observation time. Host scan and ICMP flood, the families closest to the plug's own discovery, were left out. Slow or later attacks, attacks during observation and slow changes of behaviour are not tested. Phase 4 showed that an attack inside the observation time can blind the profile.
- The profile replaces the classifier for a device known to be absent from training. Nothing here tells *which* unseen devices need it.
- The port scan reaches about 800 of its 1000 ports in 20 s.
- No claim about real networks, edge hardware or real time, and nothing was blocked.

These captures are used now: analysis yes, untouched test or tuning no.
