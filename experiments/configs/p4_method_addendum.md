# Addendum to p4_protocol.md: the method, and readings of the protocol

Date: 2026-12-23. **Known when written:** all results up to E-P4-DEV-1. No capture with seed 29 or 31 exists, and the long development captures (`p4dev_*`) have not been scored. No limit of the protocol changes. Code: `models/novelty/profile.py`, `models/novelty/p4.py`.

## 1. Method
- **Range profile.** Per device and feature: the maximum and the spread (standard deviation, at least 0.3) of log(1 + value) over the device's observed 2 s bins. The score of a bin is its largest rise above such a maximum, in units of that spread. A silent bin scores 0.
- **Features.** The 24 of timebin 0.1.0 without `iat_mean`, `pkt_len_mean` and `active`. They can rise when a device becomes quieter. In this testbed the attacker's normal traffic stops while it attacks: during topic abuse it sends a median of 24 packets per bin, benign 98. With `iat_mean` the development recall of topic abuse is 0.76, without it 0.00, so that recall comes from the recording procedure. `pkt_len_mean` added nothing; it is left out for the same reason, without evidence of its own. Features, direction and the 0.3 were chosen while the development recall of all seven families was visible: "not in training" holds for the models and profiles, not for these choices.
- **Known device (E-P4-1).** The frozen M3 classifier (`tcn_2s`, binary, threshold 0.5) decides alone, as before.
- **Unseen device (E-P4-1).** Silent for 150 bins from its first packet. Then its own profile, filled from these 150 bins, decides alone; the classifier is not asked, because on devices left out of training its benign FPR ranged from 0.1 % to 88 % (E-M3-CMP-3) and nothing tells beforehand which it will be.
- **Threshold for unseen devices.** Every known device in the `p4dev_*` captures is treated as unseen. The smallest of 0, 0.5, 1 and 2 is taken that keeps the pooled benign FPR of every device except `attacker-01` at or below 1 %, a fifth of the limit, because other devices may be less regular. `attacker-01` alternates phases of different traffic by design; it is reported and not used. If none of the four does it, the method is not frozen and this addendum gets a successor first.
- **Family not in training (E-P4-2).** A unit is flagged if the binary classifier trained without the family says attack, or if the device's profile, filled from the training captures without the family, exceeds a threshold. That threshold is chosen on the benign validation units at 0.5 %; the classifier has the other half of the registered 1 %.

## 2. Readings, fixed before any score
- **Known devices** are the devices with benign units in the training captures. `media-sink-01`, the camera's counterpart, is neither known nor one of the three unseen devices; its rates are reported.
- **Benign FPR of an unseen device** uses all its benign units after observation in all captures of the set, also in captures where another device attacks. Only the device that attacks inside its own observation time is left out in that capture and reported apart, as the protocol says.
- **Attack units of an unseen device that were not judged** count as missed.
- **Observation time** is the 150 bins from the bin of the first packet. The next bin is neither observed nor judged, because the 300 s end inside it.
- **Attacking device FPR** is compared on all benign units of attacking devices, known and unseen, except inside or after an attack that began within the observation time. For known devices the method is the frozen model, so only the unseen ones can make a difference.
- **Condition D recall cannot fail:** all its devices are known, so the frozen model is compared with itself. The row is no evidence for anything.
- **FPR of a known device** pools its units over all captures of the set in which it does not attack; every device has its own row. One wrong unit is 1.25 % of a single 160 s capture, so a rate per capture would be another test.
- **Benign FPR of E-P4-2** is the worst of the seven family models, each a mean over training seeds, because a mean of seven would hide one noisy model.
- **Seeds:** a set value is the mean over seeds; seeds on the wrong side are listed.
- **Before scoring** the command checks that every attack of an unseen device lies after, or inside, its observation time as its capture says, and that method, thresholds and capture list are committed.
- **At 1 % FPR (E-P4-2, gain row)** the classifier's calls stay and the profile threshold is lowered or raised to use the rest of the 1 %. If the calls alone exceed 1 %, recall counts as 0.
- **Baselines** of section 3: the frozen model asked about every device; its maximum softmax with the threshold at 1 % on development validation units; one global profile from all known devices, same threshold rule; the policy engine's present rule, which has no model evidence for an unknown device.

## 3. What can be expected to fail
Attacks inside a device's normal range, such as topic abuse, are missed by construction. An attack inside the observation time raises the profile, so later attacks of the same strength would be missed too. On development data failed logins are only slightly above the normal range of some devices.
