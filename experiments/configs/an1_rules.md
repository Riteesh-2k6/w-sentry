# E-AN-1: rules of the development comparison

Written on 2026-12-24 after the project lead approved `docs/anomaly/plan.md` with two additions (attention against a slow increase, a global overview) and **before any anomaly network was trained.** Exploratory: every capture was used before. It decides stop or go, nothing else.

## Methods
All predict or describe the same 21 features (log1p, `models/novelty/profile.py`) of one device in one 2 s unit and give an upward deviation per feature.

| Name | What it knows |
|---|---|
| `net` | the device's last 8 units |
| `net_mem` | the same, and **attention over the device's own first 300 s** (150 units), which stay fixed |
| `net_all` | the same as `net`, and **attention over all other devices** in the capture during the last 8 units |
| **`net_mem_all`** | both. **This is the main model; the go decision is about it alone.** The three others show what each part adds |
| `profile` | frozen device profile, with its frozen threshold 0.5 (`profile_frozen`) and with the common threshold rule |
| `linear` | ridge regression from the last 8 units |
| `mixture` | Gaussian mixture, up to 3 states, on the device's own 300 s |
| `autoencoder` | the existing autoencoder on 8 units |

- Networks: TCN (2 blocks, 32 channels), up to 3 normal states, each with a value and a variation per feature (at least 0.3 log units). One setting, no search; this replaces the four versions named in the plan.
- **Training against a slow increase:** in half of the training samples the last 8 units are raised by a random amount that grows over time, while the unit to predict stays normal. All four networks get this, so a difference between them is not due to it. No attack is used.
- Deviation of a feature: how far it lies above the predicted value, in units of the predicted variation, for the nearest state with a share of at least 5 %. The score of a unit is the profile's own rule applied to these deviations: how far the largest one exceeds what the device showed in its 300 s.

## Data
- Captures of phase 3b, A to D, P4DEV, P4, P5. Only their manifests, PCAPs and labelled flows are read; PCAP hashes are checked. `unseen_inside` captures (attack within the 300 s) are left out.
- Ten folds, each leaves one **kind** of device out, also as "other device" in training: plugs (3), attackers (2), camera, camera's sink, thermostat, temperature sensor, PLC, PLC poller, CoAP sensor, CoAP client. Gateway and broker are never judged.
- Training: normal units outside the attack windows and the 16 s after them.
- The 300 s: in captures over 400 s the device's own first 150 units from its first packet, and only later units are judged. Shorter captures cannot hold them, so they come from normal units of the **other** captures of the same set. This is easier than real use and is reported apart.
- Seeds 0, 1, 2.

## Threshold
One per method and fold: the smallest score at which the normal active units of the **other** nine kinds, each scored by the models that did not see it, give a false positive rate of at most 0.5 % (mean over devices). Half of the 1 % limit, as in Phase 4. Attacks play no part.

## Measures
- False positive rate: normal active units outside attack windows and the 16 s after them, per device.
- Recall: units that hold at least one attack packet; mean over (device, family) pairs. Usual rate, and a tenth simulated by dropping 90 % of the attack flows (for ICMP, which is one flow, of its packets).
- Topic abuse by the attackers apart.

## Go, if all hold for `net_mem_all` (mean of three seeds)
1. False positive rate at most 1 % as mean over devices and at most 2 % on each.
2. Recall at a tenth of the rate, **or** of topic abuse by the attackers at the usual rate, at least 5 points above **each** of `profile_frozen`, `profile`, `linear` and `mixture`.
3. Recall at the usual rate, topic abuse by the attackers left out, at most 2 points below the best of these four.
Otherwise stop. A stop is a result and is reported as one.

## Reported without a limit
- **Slow increase (simulated):** a recorded attack is mixed into later normal traffic of the same device, its share growing from 0 to 100 % over 480 s. Reported: the share at which two of three units in a row are flagged, per method. The profile cannot be dragged along, because its standard is fixed; the question is whether the networks are.
- The three other networks; each seed; the autoencoder; long and short captures apart; a two-sided score as an audit for silence.
- Letting the standard follow the device is not part of this. It comes only after a go.

## Amendments, 2026-12-25, after an independent review of the code
Made after training had begun (the 3 `net` runs of the plug fold were finished) but **before any score, false positive rate or recall was looked at.** All runs start again.
1. **Nine folds, not ten.** The camera's sink starts no flow in any capture, so it has no units to judge.
2. Recall counts only units inside an attack window. The routine ARP exchange of a scanner with the gateway starts before the window and is labelled attack; it would have added five pairs that no method can find.
3. The tenth of an attack is drawn anew for every capture. In 4 of the 190 attack captures nothing of the attack is left; these do not count towards the weak attacks. One fixed draw had kept the same positions in all of them (6 to 10 % of the flows).
4. Topic abuse by the attackers is the mean of the two attackers, like all other recalls. The time left out after an attack is 16 s, not 18 s, as written above.
5. A simulated growing attack no longer has TCP or flow counts in a unit without a packet.

**Correction, 2026-12-25, after the result:** not 3 but 18 runs were finished when training was stopped for these amendments: 15 of the plug fold (`net`, `net_all`, `net_mem`, autoencoder, and the three simple methods) and the 3 `net` runs of the attacker fold. All 18 were discarded; their scores were not opened. The 3 was the count of the evening before.

**Addition, 2026-12-26, after a second review:** three more plug networks (`net_mem_all`) had been trained but not scored when training was stopped; they were discarded too. The review found no record that a score of the discarded runs was opened and no file of them in the final result. With nine folds the threshold comes from the other eight kinds, not nine. Nothing was run again.

Made plain, not changed:
- Condition 2 is read strictly: the same one of its two measures must be 5 points above all four rivals.
- In training the standard is any 150 consecutive normal units of the device in the set; in judging a long capture it is its first 300 s.
- In judging, the network sees all other devices in the capture, also those of the left-out kind. In training it never does.
- Only the networks are trained with a raised past. The linear method is not, so it may follow a slow increase more easily.
