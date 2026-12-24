# Addendum to `p5_protocol.md` (E-P5-1), 2026-12-24

Written before any capture with seed 37 or 41 exists. No limit, method or verdict rule changes.

**What was seen after the registration.** The scorer was tried on two captures already used in development (`exp_20261223T042203Z_p4dev_benign_s7`, `exp_20261223T044021Z_p4dev_flood_tcp_smart-plug_s7`; 361 benign and 11 attack units of `smart-plug-01` after its observation time). These captures have no `containers_stop_ts`; the first packet plus the requested duration stood in for it:

| Method | benign FPR | recall |
|---|---|---|
| classifier (`tcn_2s` without a plug) | 97.0 % | 100 % |
| Random Forest on the same windows, without a plug | 0.0 % | 90.9 % |
| profile | 0.0 % | 100 % |

The forest avoids the failure here almost as well as the profile. In E-M3-CMP-3 it had 5.5 % on shorter captures. So whatever the verdict, "supported" would mean that a profile repairs **this network's** failure. It would not mean that a profile is needed.
The write-up must put the forest's row beside the profile's, and say which of the two is better and by how much, without a registered claim.

**Readings fixed here.**
- A unit "ends before the stop" if the start of its 2 s bin plus 2 s is not later than `containers_stop_ts`.
- An attack unit without a decision counts as missed. An attack unit after the stop would make the capture invalid; the preflight refuses it.
- The profile has no training seed, so its set value is one number.

**Correction.** The protocol gives 0.53 % as the profile's pooled development rate on `smart-plug-01`. That is the worst device's rate (`plc-poller-01`). `smart-plug-01` has 0.47 % (8 of 1695 units, E-P4-DEV-2). The 2.4 % for its worst capture is right.

**Further caveats, after an independent review of the scorer and before recording.**
- `containers_stop_ts` comes from the orchestrator's clock, unit times from the capture. The preflight bounds their difference only roughly; no skew was seen in the 95 captures of 2026-12-23.
- About half of the plug's scored benign units come from captures with an attack. The first 7 units after an attack still have attack bins in the 16 s input of the classifier and the forest. The profile looks at one unit only.
- "Trained without a plug" means without any row of `smart-plug-01`. Other MQTT clients (`temp-sensor-01`, the benign phase of `attacker-01`) were in training.
- "Every rate with the tail" covers FPR, recall, the binary scores, FPR per capture and the share not judged. No attack unit lies in the tail, so recall is the same.
