# External test on Gotham 2025: results (E-EXT-1, E-EXT-2, E-EXT-3)

Scored once on 2026-12-26 at commit 0117d4c, 90 captures made by others, nothing trained or tuned on them. Protocol `experiments/configs/ext_protocol.md`, registered and independently reviewed before the scoring. A separate recomputation gives the same 11 values (largest difference 0). This text and the analysis after the scoring were reviewed on 2026-12-28 by another model, which recomputed every number and corrected the explanations; numbers and verdicts of the limits did not change.

## Verdicts
| | Measure | Result | Limit | |
|---|---|---|---|---|
| **E-EXT-1: not supported** | benign FPR of the profile, 8 device kinds | 0.5 to 15.6 %, only 2 kinds within the limit | at most 2 % each | **missed** |
| **E-EXT-2: supported** | recall of the profile, 6 pairs of device and flood | 100 % | at least 80 % | met |
| **E-EXT-3: not supported** | balanced accuracy of the profile minus the network | 6.7 points | at least 10 | **missed** |
| | minus the forest | 42.7 points | at least 10 | met |

In words: on someone else's recordings the profile finds every flood, but it raises too many false alarms, and its lead over the network is smaller than required.

## False alarms by device kind
Share of the counted benign 2 s units that are flagged. Network and forest: mean over three training seeds.

| Kind (copies) | Units | Profile | Network | Forest | One feature |
|---|---|---|---|---|---|
| cooler-motor (15) | 38902 | 0.5 % | 0.0 % | **31.2 %** | 0.1 % |
| predictive-maintenance (15) | 13960 | 1.1 % | **71.6 %** | 0.0 % | 0.0 % |
| domotic-monitor (5) | 1666 | **2.5 %** | 3.4 % | 0.0 % | 2.4 % |
| air-quality (1) | 260 | **4.6 %** | 5.9 % | 0.0 % | 4.6 % |
| building-monitor (5) | 1250 | **4.9 %** | 5.2 % | 0.0 % | 4.7 % |
| hydraulic-system (15) | 7499 | **6.2 %** | 0.2 % | 0.0 % | 1.3 % |
| combined-cycle (10) | 477 | **14.7 %** | 0.0 % | 0.0 % | 14.7 % |
| combined-cycle-tls (5) | 263 | **15.6 %** | 0.0 % | 0.0 % | 15.6 % |
| city-power (1), not judged | 57 | 19.3 % | 0.0 % | 0.0 % | 19.3 % |

As false alarms per hour and device the profile has 3.6 to 15.3; these are flagged units, not incidents. **Network and forest each fail badly on one kind** (328 and 397 per hour). The network's figure depends on the training seed: 79, 94 and 42 %. The forest's comes from 5 of the 15 `cooler-motor` copies (93 to 94 % each, the others 0 %). Why these devices trip the two models was not examined.

## Floods
Recall of the units with flood packets:

| Device, flood | Units | Profile | Network | Forest | One feature |
|---|---|---|---|---|---|
| building-monitor-1, ICMP / UDP / TCP | 4 / 4 / 7 | 100 / 100 / 100 % | 100 / 67 / 71 % | 0 / 0 / 0 % | 100 / 100 / 100 % |
| combined-cycle-1, ICMP / UDP / TCP | 3 / 4 / 7 | 100 / 100 / 100 % | 100 / 67 / 71 % | 0 / 0 / 29 % | 100 / 100 / 100 % |
| **Mean of the 6 pairs** | | **100 %** | **79 %** | **5 %** | **100 %** |

- **The floods are easy.** Counting packets alone finds all of them. E-EXT-2 confirms that the profile works on foreign traffic, not that it is needed. For `combined-cycle-1` the 100 % was certain before the scoring.
- **The network notices most floods at once.** Over 8 floods and 3 seeds it flags a flood unit in 22 of 24 cases, in 19 of them the first. One seed misses both UDP floods and raises its flag only just after them, which can be chance, because it also flags part of the control traffic. No flood was recorded on the kind where it fails.
- Balanced accuracy: profile 95.1 %, network 88.4 %, forest 52.4 %, one feature 95.2 %. The two flooding devices are not among the kinds on which the network fails. **The lead of the profile therefore depends on which devices happen to be infected.**

## Why E-EXT-1 failed
Found after the scoring (`python -m models.external.explore`); changes no verdict. The 8 judged kinds have 1034 alarms, **with two causes of similar size.**

**1. Behaviour that first appears after the 300 s: 474 alarms (46 %).** This is the cause known from Phase 6.
- MQTT, 113 alarms: every counted unit with such traffic is flagged. `air-quality` and `building-monitor` send about every 10 minutes, first at about 540 s of the benign capture, `domotic-monitor` every 15 minutes, first at 828 to 856 s. When the first one falls depends on when the recording starts: on the Mirai infection day it came after 184 to 466 s.
- Pings, 361 alarms: `cooler-motor` and `hydraulic-system` send one about every 10 minutes; all are flagged.

**2. Known traffic in slightly larger amounts: 560 alarms (54 %).** The range learned in 300 s is too narrow, and one or two packets more are enough.
- `hydraulic-system`, 284 alarms: mostly one or two packets above the largest count seen. One copy (`-13`) has 116 of them, because its 300 s happened to be quiet.
- `predictive-maintenance`, 151 alarms (within the limit), `cooler-motor` 13, `domotic-monitor` 1.
- `combined-cycle` and `combined-cycle-tls`, 111 alarms (and all 11 of `city-power`): two address lookups, normally about 5 s apart, fall into the same 2 s unit. This comes from how we cut time into units, not from the device. It alone puts both kinds far over the limit.

## Reported, no limit
- **Telnet scans sent by the 4 infected devices** (826 units): profile 100 %, network 96 to 97 %, forest at most 0.5 %. This is a real Mirai scan, an attack kind the models know only from our own port scans. **The 100 % of the profile was certain in advance:** none of the four had any TCP traffic in its 300 s. Counting packets finds all units too. 761 of them also hold control packets, so this row and the Mirai control traffic are mostly the same units.
- **Control traffic of Merlin:** profile 100 % (843 units on two devices), network 18 and 20 %, one feature 24 and 96 %. **Also certain in advance on both devices,** for the same reason. It is no evidence that the profile recognises control traffic.
- **A profile from another day can fail for a technical reason.** On the attack days it flags 49 % of 257 clean units of `building-monitor-1` (Merlin), 38 % of 39 (network scan) and 53 % of 40 of `air-quality-1` (network scan). A profile from the same day flags 5.4, 3.8 and 3.8 % of the units it judges. Nearly all of these alarms (156 of 163) come from address lookups counted as "started by the device". Device and gateway ask each other at almost the same moment, and our extractor credits whoever happens to be first for the whole capture. That order differed between the days. It starts long before the attack, so it is neither an attack effect nor changed behaviour.
- "Clean" means no labelled attack packet in the unit. Network and forest look back 16 s, so their rates on clean units near an attack are not pure false alarm rates.
- **CoAP amplification: 0 % for every method** (8 units). The device only answers, and our methods judge what a device starts.
- Macro-F1, all benign units and the 29 flood units: profile 0.52, network 0.46, forest 0.45, one feature 0.57. They are low because 64,334 benign units stand against 29.

## What this means
1. The profile's high flood recall and its false alarms both carry over from our own testbed. Its lead over the network does not: 6.7 points here, 14.4 and 16.5 in Phase 6.
2. The 300 s observation is one weak point, a range that allows almost no variation is the other. A longer observation could help with both, but not with the two technical effects (address lookups split by the 2 s grid, and who counts as the starter). Those need a change in how traffic is counted. **None of this was tested. It has to be developed on our own data, because these captures are now used.**
3. No method is good enough alone: the forest misses the floods, the network and the forest each fail on one device kind, and the profile raises alarms on rare or slightly larger normal traffic.

## What this does not show
- Two flooding devices and 8 floods by one tool. Emulated devices, no video devices, no Wi-Fi frames, no real-time claim. Nothing was blocked.
- Copies of a kind run the same software, so the sample is closer to 8 kinds than to 71 devices. They still differ: the profile flags 2.5 to 26.9 % on the copies of `hydraulic-system`.
- The Mirai floods (EXT-5) and IoT-23 (EXT-6) are not scored.
