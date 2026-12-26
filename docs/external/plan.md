# External test plan: our frozen detectors on Gotham 2025 and IoT-23

**Approved 2026-12-26: the plan, its limits and the EXT-0 download. EXT-0 to EXT-4 are done: E-EXT-2 supported, E-EXT-1 and E-EXT-3 not supported (`docs/external/results.md`). EXT-5 and EXT-6 are open.** The protocol goes to `experiments/configs/ext_protocol.md` and is committed before the first score.

## Why
Every V2 result comes from our own virtual testbed. We wrote the devices, the attacks and the recorder, so we cannot tell whether a detector learned attacks or our lab. This test uses recordings made by others. **Nothing is trained or tuned on them** (ADR-010), whatever the result.

## Question
Do the methods of Phase 6, unchanged, also work on devices and attacks that someone else built?
- **Profile:** `p4_frozen.json`, 300 s of observation, threshold 0.5.
- **Network** `tcn_2s` and **forest** `rf_bin2s`: binary, seeds 0, 1, 2, hashes in `m3_frozen_models.json`.
- **One added baseline:** the same profile with a single feature, packets sent. If it does as well, the attacks are easy and a high recall says little.

## What was checked for this plan (2026-12-26)
Sources: the Zenodo record 14502760, the file list of its zip, the first packets of 26 captures, the paper (arXiv:2502.03134) and the authors' labelling code (`othmbela/gotham-network-packet-labeller`, commit cad1575). No model or profile was run.

| Finding | Consequence |
|---|---|
| The zip (23.8 GB) can be read file by file. Without the video devices and the Mirai floods it is 0.11 GB zipped, 0.34 GB unpacked | no full download; the laptop has 9.2 GB free |
| Licence CC BY 4.0; classic pcap, Ethernet | usable, the extractor's reader fits |
| The paper and README describe a metadata folder, **the zip has none.** The label rules are in the GitHub repository | pin the commit, save the rules with a hash |
| The paper says labels follow attack times. **The published code uses addresses, ports and protocol only, no times** | we label with the same address rules and take the times from the packets |
| The last infection rule labels every remaining packet between two `192.168` addresses "TCP Scan" | not used as truth unless confirmed by flags and ports |
| Each capture shows one device. The hosts behind the network scan (`192.168.35.10`) and the first Mirai infection (`192.168.0.100`) **have no capture** | our methods judge the sender, so these attacks are only reported |
| Three devices send the floods: `combined-cycle-1`, `building-monitor-1`, `ip-camera-museum-1` | they carry the main test |
| 78 benign captures, but only 12 device kinds, with near-identical copies | the sample is the kind, not the capture |
| Benign and attack captures are from different days, 14 to 25 January 2025 | the profile is learned on one day and used on another, which we have never tested |
| Floods are short: about 5 s (Merlin) and 10 s (Mirai) according to the paper | few 2 s units per attack; the classifiers' 16 s window is at a disadvantage |

Still open: the paper's table gives 3,134,004 packets and 3.45 GB, the benign folder alone has 7.1 GB. We report our own counts and do not use the table.

**IoT-23**, from the label files on disk: in three of the five malware captures no labelled malicious flow starts in the first 300 s (34-1: 315 s, 20-1: 334 s, 8-1: 4133 s). In 1-1 and 42-1 one starts within 6 s, so no clean profile is possible there. The infected Raspberry Pi has no capture from before the infection.

## Steps
| Step | Work | Needs | Ends with |
|---|---|---|---|
| EXT-0 | Fetch 90 small Gotham captures (0.11 GB zipped) and the authors' label tables of the two flooding devices (0.17 GB zipped, 2.4 GB unpacked, so read without unpacking to disk), check each against the zip's CRC-32, record SHA-256. Kept outside the repo | approval of the download | file list |
| EXT-1 | Adapter: writes our manifest and labels for each capture, then uses `flowmeter.py` and `timebins.py` unchanged. Tests first | EXT-0 | units and labels, **no score** |
| EXT-2 | Gate: enough usable data? (below) | EXT-1 | go, or stop with the reason |
| EXT-3 | Protocol and scorer committed; independent review before scoring | EXT-2, approval of the limits | registration |
| EXT-4 | One scoring run; limits recomputed by separate code; result reported either way | EXT-3 | results in `docs/external/results.md` |
| EXT-5 | Mirai floods of `combined-cycle-1` and `building-monitor-1` (3.9 GB zipped, 4.5 GB unpacked, one file at a time), under the same protocol | space, own approval | second part of the results |
| EXT-6 | IoT-23 (this is COV-6), nothing new to download | answer of the Stratosphere Lab on the licence | reported, no limit |

The video devices are left out at first: 6 of 78 benign captures hold 7.0 of 7.1 GB. That removes two camera kinds and the stream consumer and leaves 9 kinds, **so nothing is claimed about video.** EXT-5 is named in the protocol before EXT-4 is scored, so that the first result cannot decide how it is judged.

EXT needs no recording and can run beside COV-1 to COV-3, but not during a recording on the same laptop.

## How it is judged
2 s units, one decision per unit and method, as in Phase 6.
- **Observation:** the first 300 s of the device in its **benign** capture. That profile then judges the rest of that capture and all attack captures. A profile from the first 300 s of the attack capture itself is reported beside it.
- **Benign unit that counts:** benign capture, after the observation, at least one packet in a flow the device started.
- **Attack unit that counts:** at least one flood packet sent by the infected device to the victim named in the label rules.
- **Control traffic** (contact with the attacker's server) is neither benign nor flood. It is reported apart.
- A device kind is judged over all its copies together; the worst copy is reported too.

**Gate EXT-2.** Go if at least 5 kinds have 200 counted benign units each, and both flooding devices have at least 3 attack units for each of ICMP, UDP and TCP. Kinds below 200 are listed as not judged. If a CoAP device never starts a flow itself, our methods cannot judge it, and the report says so. For the two flooding devices our labels must also agree with the authors' tables on at least 99 % of the packets that both cover; otherwise the difference is explained first.

## Limits, approved 2026-12-26
The limits of Phase 6, so that nobody can say they were made to fit.

| | Measure | Limit | Phase 6 |
|---|---|---|---|
| E-EXT-1 | benign FPR of the profile, every judged device kind | at most 2 % | missed: 7.7 and 10.1 %, 2.7 and 3.8 % on two of four devices |
| E-EXT-2 | recall of the profile, mean over the device and flood-type pairs | at least 80 % | met: 99 % |
| E-EXT-3 | balanced accuracy of the profile minus that of the network, and minus that of the forest | at least 10 points each | met: 14 to 24 points |

In EXT-4 E-EXT-2 and E-EXT-3 rest on **2 devices and 6 pairs.** That is thin, and the verdict will say so.

Reported without a limit: every kind, copy and flood; macro-F1; false alarms per hour; attacks never flagged; attacks flagged within 16 s, because the classifiers need that long; the one-feature baseline; scans by infected devices, if the packets confirm them; scans, password guessing and floods seen from the victim's side; the CoAP amplification; control traffic.

## IoT-23 (EXT-6)
- 34-1, 20-1 and 8-1 with the profile from their own first 300 s. "Clean" there means only that no label says otherwise: the device was already infected. 1-1 and 42-1 with network and forest only.
- Benign: Hue, Echo and Somfy, for false alarms.
- Scans and floods are reported apart from control traffic. 20-1 and 8-1 hold control traffic only.
- No limit, because three captures of one kind of device cannot carry a verdict.

## Expected, written before any score
- **E-EXT-1 will probably fail.** Some Gotham devices alternate between active and quiet periods, and Phase 6 failed on behaviour first seen after 300 s.
- E-EXT-2 will probably be met: a flood of about 1000 packets per second is easy to see, and the one-feature baseline may see it too.
- Control traffic will mostly be missed.

## What it will not show
- Gotham is emulated, like our testbed. It is independent of us, but not real hardware. Only IoT-23 has real devices.
- Neither contains Wi-Fi frames. AWID3 (COV-4) remains the only step towards the wireless part of the title.
- Gotham's small set tests floods. It says nothing about our MQTT rules or ARP spoofing.
- No comparison with published scores: others train on Gotham and classify packets; we do neither.

## Decisions
Approved 2026-12-26:
1. The limits above.
2. The download for EXT-0: 0.29 GB from Zenodo (parts of `GothamDataset2025.zip`), plus the label rules from GitHub.

Open:
1. Who writes to the Stratosphere Lab about IoT-23 (already open in `docs/coverage/plan.md`).
