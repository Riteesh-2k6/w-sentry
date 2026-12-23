# Draft: does a profile repair a classifier that condemns an unseen device?

**Draft, 2026-12-23. Nothing here is registered, recorded or trained. The limits need the project lead's approval first.**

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
