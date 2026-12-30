# Protocol: the frozen detectors on Gotham 2025 (E-EXT-1, E-EXT-2, E-EXT-3)

Registered: the commit that sets `REGISTERED` in `models/external/score.py`. The project lead approved plan and limits on 2026-12-26 (`docs/external/plan.md`). Nothing below changes afterwards, except by a dated addendum that says what was known when it was written.

## Known when written
- All results up to Phase 6. No model and no profile has been run on any Gotham capture; the scorer was tested on made-up units only.
- Traffic overviews, label counts and the gate below, that is, how many units each device and class has. The device kinds differ widely: a cooler motor sends in 7 of 10 units, a combined-cycle device starts nothing but address lookups (ARP).
- **Expected:** E-EXT-1 probably fails, because Phase 6 failed on behaviour first seen after 300 s. E-EXT-2 probably holds: the floods have about 1000 packets per second.

## Data
Gotham 2025 (Zenodo 14502760, CC BY 4.0): 90 captures, every one without the video devices and without the Mirai floods. Sizes, CRC-32 and SHA-256: `dataset/registry/gotham_download_log.json`. Files stay outside the repository. The unit files that are scored are listed with their hashes in `experiments/configs/ext_units.json`.
- **Truth:** the authors' address rules at commit cad1575, per packet, in `models/external/gotham.py`. One addition: a TCP connection attempt to port 23 or 2323 that their rules leave unlabelled or call a TCP scan is `scan_telnet`. Compared with the authors' own tables: `building-monitor-1` 196,245 of 197,107 packets agree (99.6 %), `combined-cycle-1` 471,544 of 472,360 (99.8 %), every flood packet among them. The other 862 and 816 belong to the network scan and are "Unknown" in their tables.
- **Gate, passed:** 8 of 9 kinds have at least 200 counted benign units. `city-power` has 57 and is not judged. Units with flood packets sent by the device (ICMP / UDP / TCP): `combined-cycle-1` 3 / 4 / 7, `building-monitor-1` 4 / 4 / 7.

## Methods, all frozen
- **Profile:** `p4_frozen.json`: 21 features, 150 units from the device's first packet, threshold 0.5. Observed in the **benign** capture, used on every capture of the same device.
- **Network** `tcn_2s` and **forest** `rf_bin2s`: binary, seeds 0, 1, 2, threshold 0.5, hashes in `m3_frozen_models.json`. A rate is the mean over the training seeds.
- Reported beside them: the profile with one feature, packets sent by the device in its own flows; the profile observed in the first 300 s of the attack capture itself.

## Units
2 s units, one decision per unit and method.
- **Benign unit that counts:** benign capture, after the observation time, at least one packet in a flow the device started.
- **Attack unit that counts:** at least one flood packet sent by the infected device in the capture `merlin`.
- Control traffic is neither: it is reported apart.

## Limits. Each hypothesis is judged alone
| | Measure | Limit |
|---|---|---|
| E-EXT-1 | benign FPR of the profile, each device kind with at least 200 counted units, all copies together | at most 2 % |
| E-EXT-2 | recall of the profile, mean over the 6 pairs of flooding device and flood type | at least 80 % |
| E-EXT-3 | balanced accuracy of the profile, mean over the 2 flooding devices, minus that of the network, and minus that of the forest | at least 10 points each |

Balanced accuracy of a flooding device: half its recall (mean over the 3 flood types) plus half (1 - FPR of its device kind). The FPR of the kind, because `combined-cycle-1` alone has only 46 counted units.

## Reported without a limit
Everything in `rates()`: FPR per copy, false alarms per hour, macro-F1, every single flood and whether it is flagged within 16 s (the classifiers' window), telnet scans sent by infected devices, traffic of attack captures without an attack packet, control traffic, and all other classes, each per capture. Classes named `sent login` and `sent scan` are mostly the device's **replies** to an outside attacker. No detection claim is made from them.

## The Mirai floods (EXT-5)
Same methods, units and limits, on `combined-cycle-1` and `building-monitor-1`, flood types UDP and TCP, GRE reported. They get their own verdict beside the first one and never replace it. Whether they are fetched is the project lead's decision and does not depend on the result. The present `score()` cannot run them: the code for it, with its own output folder `experiments/results/E-EXT-5/` and unit list, is added and committed before those captures are scored.

## What makes a run invalid
A hash that differs, a second scoring, or a scoring before the independent review is answered. An invalid run is reported.

## Before the result is reported
`models/external/recompute.py`, committed before the scoring, recomputes every value with a limit with its own profile, masks and rates. It shares with the scorer the unit files and the outputs of network and forest.

## Found by the independent review, before any score
Another model reviewed protocol, adapter, scorer and recomputation (2026-12-26). It confirmed the flood packets per unit with its own pcap reader and found no error that changes a verdict. Its points, fixed or written down here:
- **Half of E-EXT-2 is certain in advance.** `combined-cycle-1` starts nothing but ARP on the benign day. One IP packet in a flow it starts is therefore above the threshold (2.3 against 0.5). All its 14 flood units must be flagged, and so must its control traffic. Only `building-monitor-1` can make this row fail, so **its three pairs are always reported beside the mean.**
- **E-EXT-3 leaves out one cost of the profile.** The FPR comes from the benign day only. Alarms on the attack day outside attack traffic are in no limit; they are reported as "clean active" (135 and 257 units on the two flooding devices).
- "Within 16 s" counts from the first flood unit. Control bursts start 8 to 9 units after some floods end and would otherwise earn the flag.

## What this cannot show
- **E-EXT-2 and E-EXT-3 rest on 2 devices and 8 floods, all by one tool.** Each type weighs a third of a device, and some types have 3 units.
- `combined-cycle` and `combined-cycle-tls` are judged on address lookups almost alone. A low FPR there says little.
- Copies of a kind behave nearly alike: the sample is 8 kinds, not 71 captures.
- Emulated devices, no Wi-Fi frames, no video, no real-time claim. Floods only.
