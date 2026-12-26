# External test on Gotham 2025: results (E-EXT-1, E-EXT-2, E-EXT-3)

Scored once on 2026-12-26 at commit 0117d4c, 90 captures made by others, nothing trained or tuned on them. Protocol `experiments/configs/ext_protocol.md`, registered and independently reviewed before the scoring. A separate recomputation gives the same 11 values (largest difference 0). This text and the analysis after the scoring have not had an independent review.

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

As false alarms per hour and device the profile has 3.6 to 15.3; these are flagged units, not incidents. **Network and forest each fail completely on one kind** (328 and 397 per hour). The network's figure depends on the training seed: 79, 94 and 42 %.

## Floods
Recall of the units with flood packets:

| Device, flood | Units | Profile | Network | Forest | One feature |
|---|---|---|---|---|---|
| building-monitor-1, ICMP / UDP / TCP | 4 / 4 / 7 | 100 / 100 / 100 % | 100 / 67 / 71 % | 0 / 0 / 0 % | 100 / 100 / 100 % |
| combined-cycle-1, ICMP / UDP / TCP | 3 / 4 / 7 | 100 / 100 / 100 % | 100 / 67 / 71 % | 0 / 0 / 29 % | 100 / 100 / 100 % |
| **Mean of the 6 pairs** | | **100 %** | **79 %** | **5 %** | **100 %** |

- **The floods are easy.** Counting packets alone finds all of them. E-EXT-2 confirms that the profile works on foreign traffic, not that it is needed. For `combined-cycle-1` the 100 % was certain before the scoring.
- **The network is slow, not blind.** It flags all 8 floods within 16 s of their start, on average over the seeds. It misses single units.
- Balanced accuracy: profile 95.1 %, network 88.4 %, forest 52.4 %, one feature 95.2 %. The two flooding devices are not among the kinds on which the network fails. **The lead of the profile therefore depends on which devices happen to be infected.**

## Why E-EXT-1 failed
Found after the scoring (`python -m models.external.explore`); changes no verdict. **The same cause as in Phase 6: normal behaviour that first appears after the 300 s.**
- `air-quality`, `building-monitor` and `domotic-monitor` send their readings over MQTT about every 10 minutes, for the first time after more than 500 s. **All 113 units with such traffic are flagged,** and they are 113 of the 114 alarms.
- `cooler-motor` and `hydraulic-system` check their connection with a ping about every 10 minutes: all 361 such units are flagged. `hydraulic-system` has 284 alarms from other traffic, not explained yet.
- The two `combined-cycle` kinds and `city-power`: every alarm is a unit with two address lookups instead of one. These devices start almost nothing else, so the smallest change leaves their range.

## Reported, no limit
- **Telnet scans sent by the 4 infected devices** (198 to 211 units each): profile 100 %, network 96 to 97 %, forest at most 0.5 %. This is a real Mirai scan, an attack kind the models know only from our own port scans. Counting packets finds them all too.
- **Control traffic of Merlin:** profile 100 % (843 units on two devices), network 18 and 20 %, one feature 24 and 96 %. For `combined-cycle-1` this was certain in advance. For `building-monitor-1` it was not, **but the profile also flags 49 % of its 257 units without attack traffic on that day** (5 % with a profile learned on the same day). So part of this may be a stale profile, and it is no evidence of detecting control traffic.
- **A profile learned on another day can go stale:** in the network-scan captures 53 % of 40 clean units of `air-quality-1` and 38 % of 39 of `building-monitor-1` are flagged, with a same-day profile 2.5 and 2.6 %. The cause was not examined.
- **CoAP amplification: 0 % for every method** (8 units). The device only answers, and our methods judge what a device starts.
- Macro-F1, all benign units and the 29 flood units: profile 0.52, network 0.46, forest 0.45, one feature 0.57. They are low because 64,334 benign units stand against 29.

## What this means
1. The result of our own testbed carries over in both directions: high recall, and false alarms on behaviour the profile has not seen yet.
2. The 300 s observation is the weak point. A device that reports every 10 minutes cannot be learned in 5. A longer observation or a profile that keeps learning is the obvious next idea. **It was not tested here. It has to be developed on our own data, because these captures are now used.**
3. No method is good enough alone: the forest misses the floods, the network and the forest each condemn a whole device kind, and the profile raises alarms on rare normal behaviour.

## What this does not show
- Two flooding devices and 8 floods by one tool. Emulated devices, no video devices, no Wi-Fi frames, no real-time claim. Nothing was blocked.
- Copies of a kind behave nearly alike: the sample is 8 kinds.
- The Mirai floods (EXT-5) and IoT-23 (EXT-6) are not scored.
