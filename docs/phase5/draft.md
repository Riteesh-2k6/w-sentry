# Draft: does a profile repair a classifier that condemns an unseen device?

**Superseded on 2026-12-24 by `experiments/configs/p5_protocol.md`, which is binding.** The project lead decided that the limits apply to `smart-plug-01` only, for the reason below.

**Draft, 2026-12-23. Nothing here is registered, recorded or trained. The project lead approved the limits on 2026-12-24.**

**Open since then (2026-12-24): the design cannot work for one of its two plugs.** On captures that were already used, the classifier trained without a plug flags `smart-plug-01` in 95 to 99 % of its benign units (three `p4dev` benign captures, both Phase 4 benign captures) and `smart-plug-02` in 0 % (both Phase 4 benign captures).
`smart-plug-02` reports every 5 s and seldom reconnects; `smart-plug-01` reports every 0.6 s and reconnects after 90 % of its reports. The premise row asks for at least 20 % on each plug, so the result would be "inconclusive" whatever the profile does.
Proposal: the limits keep their values and apply to `smart-plug-01`, which launches all attacks. `smart-plug-02` and a new busy plug, `smart-plug-03`, run in the same captures and their false alarms are reported. This needs the project lead's decision before registration.

## Why this one next
Phase 4 left one question open. An unseen smart plug got 88 % false alarms when no plug was in training (E-M3-CMP-3), and the range profile was built for that case. The three unseen devices of E-P4-1 did not trigger it: the classifier alone stayed at or below 0.23 %.
So the benefit of a profile on false alarms is untested. The outside reader (ChatGPT) was asked to choose between this, profiles for known devices, and an observation time that resists an attack; it also chose this one.

## Design
- **The case is chosen from old evidence, not searched for.** Classifier: the three `tcn_2s` binary models of E-M3-CMP-3 trained without any smart plug (`device_smart-plug-01`, hashes in `training.json`). No retraining. Unseen devices: `smart-plug-01` and `smart-plug-02`.
- **Profile:** as frozen in `p4_frozen.json` (21 features, 150 bins of observation, threshold 0.5). Nothing is tuned.
- **Compared on the same units after the observation time:** classifier alone, profile alone, and flagged by both. The classifier is also reported inside the observation time.
- **New captures**, seeds 37 and 41, one set each: 2 benign of 900 s, and 10 with an attack by a plug after 300 s (5 families the plug can launch, both plugs). 24 captures, about 4 hours.
- **The recorder's tail is cut by a rule fixed beforehand:** the recorder writes the time at which it starts to stop the containers into the manifest, and units that end after it are not scored. In E-P4-1, 13 of 17 false alarms on unseen devices lay there.

## Proposed limits (both sets must meet all of them)
| | Measure | Limit |
|---|---|---|
| Premise | benign FPR of the classifier alone on each plug | at least 20 %, otherwise the case did not occur and the test is **inconclusive**, not supported |
| L | benign FPR of the profile on each plug | at most 5 % |
| L | recall of the profile on the plugs' attacks, all families pooled | at least 70 % |
| R | per family, per device, per capture; attacks never flagged; time to the first flagged unit | reported |

**Where this differs from the outside advice.** It proposed a recall gain of at least 10 points and an FPR at most 1 point above the classifier's. A classifier that flags nearly everything has a recall near 1, so no profile can gain 10 points on it; the improvement to look for is in the false alarms.
Its limit of 70 % recall per family would rest on 2 captures per family and set, so it is reported and not a limit. It asks for at least 10 attack events per family, otherwise the result is to be called a pilot. This would be a pilot: 4 per family.

## Not part of it
- Profile beside the classifier for known devices (E-P4-EXP-1, item 2) and an observation time that resists an attack (item 5). Each needs its own registration.
- No enforcement, no claim about real networks or about devices other than these two plugs.

## Decisions needed
1. The limits above, the premise row included.
2. Seeds 37 and 41, and about 4 hours of recording on the laptop.
