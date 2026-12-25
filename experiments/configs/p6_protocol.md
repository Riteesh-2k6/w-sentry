# Protocol: the 300 s profile on four device kinds nobody designed for (E-P6-1, E-P6-2, E-P6-3)

Registered: the commit that sets `REGISTERED` in `models/novelty/p6.py`, pushed before any capture with seed 43 or 47 exists. The project lead approved limits and design on 2026-12-25 (`docs/phase6/draft.md`). Nothing below changes afterwards, except by a dated addendum that says what was known when it was written.

## Known when written
- Every result up to E-P6-DEV-1. On used captures the network flags 97 % of the benign units of `smart-plug-01`, the forest 95 % of those of `camera-01`, the profile at most 0.79 % of the active units of any device.
- The four programs and their description (`docs/dataset-documentation/phase6-devices.md`), committed at 8c7f221 before their first packet. Their author worked from `docs/phase6/device-brief.md` and a fixed list of files. Short summaries of the project's goal and of the Phase 4 and 5 results were in that session's context; the author reports to have used none of it. So the programs are blind to the profile's features, threshold and observation time, not to the existence of the project.
- The smoke captures (seed 99) were used to see that everything runs. No profile score and no model output was computed on them.
- **Expected from reading the programs, before any score:** E-P6-1 is likely to fail on `voice-assistant-01`. It plays music for 1 to 4 minutes about every 10 minutes, in many runs for the first time after the 300 s, and a profile flags what it has not seen. The programs and the limit stay as they are.

## Data
`docs/phase6/seed-rule.md` and the committed scenario files `p6_s43_01` to `p6_s47_16`. Per set (seeds 43 and 47) 14 captures of 960 s with four attacks each, one per new device, and 2 benign captures of 1800 s. Per set every new device runs each of the seven families once at the usual setting and once at a tenth of it. The devices of condition D and `smart-plug-02` work in every capture.
A capture is rejected and recorded again only for a failed integrity check of `preflight`, before any score, with id and reason in the registry. The repeat uses the same scenario file.

## Methods, all frozen
- **Profile:** `p4_frozen.json`: 21 features, 150 units from the device's first packet, threshold 0.5.
- **Network:** `tcn_2s`; **forest:** `rf_bin2s`; both binary, seeds 0, 1, 2, threshold 0.5, hashes in `m3_frozen_models.json`. A rate is the mean over the training seeds.
- Reported beside them: each classifier or the profile; each classifier and the profile.

## Units
2 s units, one decision per unit and method.
- **Benign unit that counts:** judged by the profile (after its observation time), active (at least one packet), outside the device's own attack, not in the 16 s after it, not after `containers_stop_ts`, not in the declared rare activity.
- **Rare activity:** the units that overlap the interval between `activity_start` and `activity_stop` with `rare: true` in the device's log, widened by 4 s on both sides.
- **Attack unit that counts:** inside the attack window of the attacker's log and holding at least one packet of the attack.

## Limits. A hypothesis is supported only if every row of it is met in both sets; each is judged alone
| | Measure, per set | Limit |
|---|---|---|
| E-P6-1 | benign FPR of the profile, each of the 4 devices | at most 2 % |
| E-P6-2 | recall of the profile at the usual setting, mean over the 28 device-family pairs | at least 80 % |
| E-P6-2 | the same at a tenth of the setting | at least 60 % |
| E-P6-3 | balanced accuracy of the profile at the usual setting, mean over the 4 devices, minus that of the network, and minus that of the forest | at least 10 points each |

- Balanced accuracy of a device: half its recall (mean over its 7 families) plus half (1 - FPR).
- A device with fewer than 200 counted benign units in a set makes E-P6-1 inconclusive, unless a device with enough units misses the limit: then it is not supported.
- E-P6-3 has no third outcome. A classifier above 0.90 leaves no room for 10 points; the verdict is then "not supported", in words "no clear benefit shown".

## Reported without a limit
Everything in `rates()` of `models/novelty/p6.py`: per device, family, setting and capture; recall over the whole attack window; attacks without a flagged unit; time to the first flagged unit; binary macro-F1; false alarms per hour, over all units, with the rare activity, in the 16 s after an attack, while another new device attacks, and apart for kinds of activity that did and did not occur in the observation time; every rare activity; the profile without each single feature; the devices each method condemns (more than 20 % of counted benign units); the other devices in the captures. Packets or tries achieved per attack, from the logs.

## What makes a run invalid
A capture older than the registration; a hash that differs; scoring before both sets are complete; a second scoring. An invalid run is reported and repeated only if no score was seen.

## Other methods on these captures
A method that is not named here may be scored on them only under its own protocol, frozen and registered before the first capture with seed 43 or 47 exists. Otherwise these captures count as used for it.

## What this cannot show
As in `docs/phase6/draft.md`: four virtual device kinds are the sample, the two sets are the same programs on the same host, the numbers in the programs are invented, the observation time is assumed clean. No enforcement, no real-time or edge claim.
