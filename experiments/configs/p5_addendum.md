# Addendum to `p5_protocol.md` (E-P5-1), 2026-12-24

Written before any capture with seed 37 or 41 exists. No limit, method or verdict rule changes.

**What was seen after the registration.** The scorer was tried on two captures already used in development (`exp_20261223T042203Z_p4dev_benign_s7`, `exp_20261223T044021Z_p4dev_flood_tcp_smart-plug_s7`; 361 benign and 11 attack units of `smart-plug-01` after its observation time):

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
