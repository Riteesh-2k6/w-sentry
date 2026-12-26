# Phase 6 results: the 300 s profile on four device kinds nobody designed for (E-P6-1, E-P6-2, E-P6-3)

Scored once on 2026-12-26, both sets (seeds 43 and 47, 32 captures, none rejected), at commit 0422df2. Protocol `experiments/configs/p6_protocol.md`, registered on 2026-12-25 before the first capture; limits, programs and scorer unchanged since. Every value with a limit was recomputed by separate code that was committed before the scoring (`python -m models.novelty.p6_recompute`): largest difference 2e-16. That code has its own profile, attack windows (from the manifests), rare activity (from the device logs), masks and rates; it shares with the scorer the 2 s bins and the probabilities of the network and the forest.

## Verdicts
| | Measure | P6-43 | P6-47 | Limit | |
|---|---|---|---|---|---|
| **E-P6-1: not supported** | Benign FPR of the profile, `door-sensor-01` | 1.14 % (11 of 969) | 0.73 % (7 of 954) | at most 2 % | met |
| | `voice-assistant-01` | **7.66 %** (90 of 1175) | **10.11 %** (124 of 1227) | at most 2 % | **missed** |
| | `energy-meter-01` | 0.06 % (1 of 1614) | 0.12 % (2 of 1606) | at most 2 % | met |
| | `lamp-01` | **2.73 %** (26 of 951) | **3.78 %** (36 of 952) | at most 2 % | **missed** |
| **E-P6-2: supported** | Recall of the profile, usual setting, mean of 28 pairs | 99.0 % | 99.1 % | at least 80 % | met |
| | the same at a tenth of the setting | 96.9 % | 96.5 % | at least 60 % | met |
| **E-P6-3: supported** | Balanced accuracy of the profile minus the network | 16.5 points | 14.4 points | at least 10 | met |
| | minus the forest | 24.0 points | 23.2 points | at least 10 | met |

In words: a profile of a device's first 300 s finds nearly every attack on devices it was not designed for, also weak ones, but it takes ordinary behaviour that first appears after those 300 s for an attack. The voice assistant was expected to fail (protocol, "Known when written"). **The lamp was not.**

## Why E-P6-1 failed
Explained after the scoring (E-P6-EXP-1, `python -m models.novelty.p6_explore`); changes no verdict.
- **Two activities make almost all alarms.** All 62 of the lamp's come while it is dimmed, 212 of the voice assistant's 214 while it plays music.
- **They are flagged when they are new to the profile.** Where every running kind of activity had occurred in the 300 s, the FPR is at most 2.1 % on every device. Where one had not, it is 31 and 35 % for the voice assistant and 68 and 80 % for the lamp. Where no activity is logged it is 0 in both sets.
- **So the rate depends on how often a device does something it had not done in its first 5 minutes.** Music plays about every 10 minutes, dimming happens about every 10 minutes. The two devices that pass do everything they do within 300 s.
- A longer observation or a profile that keeps learning may help. Neither was tested, and a longer observation is a longer time without protection.

**The rare activities are not in these rates, by the protocol.** Each device has one per capture (firmware update, upload). The profile flags them for the same reason: 89 to 94 % of the units on door sensor, energy meter and lamp, 34 and 47 % on the voice assistant. With them included, the FPR is 5.1 to 14.9 % and **all four devices are over 2 % in both sets**.

False alarms per hour of judged time, rare activity left out: door sensor 3.5 / 2.2, voice assistant 28.6 / 39.3, energy meter 0.3 / 0.6, lamp 8.2 / 11.5. These are flagged 2 s units, not incidents. The rate of E-P6-1 counts only units with traffic; over all units it is 0.0 to 2.2 %.

## All methods on the same units
P6-43 / P6-47. Network and forest are the frozen models of M3, which never saw these devices; mean over three training seeds.

| | Profile | Network `tcn_2s` | Forest `rf_bin2s` |
|---|---|---|---|
| FPR door sensor | 1.1 / 0.7 % | 0.1 / 0.0 % | 0 / 0 % |
| FPR voice assistant | 7.7 / 10.1 % | **17.4 / 18.6 %** | 0.2 / 0.3 % |
| FPR energy meter | 0.1 / 0.1 % | 0.4 / 0.4 % | 0.1 / 0.1 % |
| FPR lamp | 2.7 / 3.8 % | 0 / 0 % | 0 / 0 % |
| Recall, usual setting | 99.0 / 99.1 % | 67.6 / 71.4 % | 48.1 / 49.1 % |
| Recall, a tenth | 96.9 / 96.5 % | 3.5 / 4.3 % | 1.1 / 2.3 % |
| Balanced accuracy, usual setting | 98.1 / 97.7 % | 81.5 / 83.3 % | 74.0 / 74.5 % |
| Macro-F1, both settings | 0.942 / 0.927 | 0.684 / 0.688 | 0.680 / 0.685 |
| Attacks of 56 not flagged in at least one training seed | 0 / 0 | 30 / 28 | 31 / 29 |
| Devices condemned (FPR over 20 %) | none | none | none |

- **E-P6-3 is won by recall, not by fewer false alarms.** On false alarms the forest is better on every device but the energy meter, where they are equal, and the network is better on two of four. Whoever needs few false alarms gets them from the forest, at the price of half the attack units at the usual setting and nearly all weak ones.
- The classifiers' recall is also low because they judge a window of 16 s and are slow on a 20 s attack. Longer attacks would raise it.
- No classifier condemned any of the four devices. The failure of Phase 5 (97 % on one plug) did not appear again; the network's 17 to 19 % on the voice assistant is its worst case here.
- **Combining does not repair it.** Profile and forest both: FPR 0 % on all four, but recall 48 / 49 % and at a tenth 1.1 / 2.3 %. Profile and network both: voice assistant still at 3.2 / 4.3 %. Either of profile and network: voice assistant at 21.8 / 24.4 %.

## Reported, no limit
- **Recall by family at a tenth, P6-43 / P6-47:** topic abuse 81.2 / 83.5 %, host scan 96.9 / 92.2 %, the other five 100 / 100 %. At the usual setting: topic abuse 93.2 / 95.5 %, host scan 100 / 98.4 %, the rest 100 %.
- **What "a tenth" was:** floods a tenth exactly (42 to 50 packets against 420 to 500), port scan 98 of about 800 ports, logins 20 of about 180, host scan 71 of about 455 ARP probes, topic abuse 5 of 15 rounds, that is a third.
- **Why weak attacks are found here.** Development data with thinned attacks gave 59 % (E-AN-1). The devices differ: these four send little, so a few packets per 2 s already leave their range. The figure says that quiet devices are easy to watch, not that weak attacks in general are.
- **Single features.** Without the ICMP count, recall at a tenth falls by 6.2 and 7.4 points; without any other feature by at most 1.4. Without the largest packet length the voice assistant has 5.3 % in P6-43 and the same 10.1 % in P6-47. No single feature explains the failure.
- **All units of the attack window,** also those without an attack packet: recall 97.9 / 98.2 % at the usual setting, 90.2 / 91.6 % at a tenth.
- **Time to the first flagged unit** from the first unit with an attack packet, in recorded traffic, not a system latency: profile median 2 s, longest 4 s (units are 2 s long).
- **In the 16 s after an attack** (left out above): the voice assistant 17.2 / 23.1 % with the profile, the other three 0 %. **While another new device attacks:** 4.9 / 3.4 %.
- **Other devices:** smart plugs, sensors and pollers at most 1.1 % with the profile, the gateway 3.6 / 4.1 %. The broker has 60 and 82 %, but on 35 and 38 counted units, and all 52 flagged ones lie within 20 s of an attack.

## What this does not show
- **The sample is four programs and 112 attacks, not 9448 units.** The two sets are the same programs on the same host with other seeds: agreement between them shows repeatability, not generality.
- How often music plays or a lamp is dimmed was invented by the programs' author. Another author would have got another FPR. That the failure comes from behaviour first seen after 300 s does not depend on it; its size does.
- The programs are blind to the profile's features, threshold and observation time, not to the existence of the project.
- Attacks last 20 to 30 s and come after a clean observation time of 300 s. An attack during that time can blind the profile (Phase 4). Slow attacks and slow changes of behaviour are not tested.
- The laptop switched several times between mains and battery during captures 03 to 08 of P6-47. No packet was dropped and every check passed; the effect on timing was not measured separately.
- Virtual devices on one kernel and one clock. No claim about real networks, edge hardware or real time, and nothing was blocked.

These captures are used now: analysis yes, untouched test or tuning no.
