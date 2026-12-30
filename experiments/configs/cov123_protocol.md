# Protocol (DRAFT for approval): COV-1, COV-2, COV-3 — one recording campaign (E-COV1-1, E-COV2-1, E-COV3-1)

> **Status: DRAFT, decisions resolved. Nothing is registered, recorded or scored.** The five open decisions were resolved by the project lead on 2026-12-29 and are folded in below (see *Decisions*). Registration is still a separate later step: the commit that sets `REGISTERED`, pushed **before any capture with seed 53 or 59 exists**. Limits, order and scope were approved 2026-12-24 (`docs/coverage/plan.md`). Nothing below changes after registration except by a dated addendum stating what was known when written.
>
> **Sequencing gate:** COV-2 now includes PR #46's source-MAC / IP-MAC consistency check, so **PR #46 must be reviewed, trialled and merged into `v2` before this protocol is registered.** Until then this stays a draft.

## Scope and why one campaign
COV-1 (failed MQTT logins), COV-2 (ARP spoofing) and COV-3 (password guessing on a device login) share one recording campaign because they run on the same testbed, the same host, and only one recording can run at a time. Each is scored against its own approved limits. The detectors differ: COV-1 is a written rule, COV-2 is a written rule (ARP), COV-3 is the **frozen** TCN and device profile with no new rule.

## Known when written
- Every result up to and including Phase 6 (`docs/phase6/results.md`), the external test (`docs/external/results.md`), and the two coverage smoke trials: **E-COV2-SMOKE** (seed 7, both ARP variants work; `docs/coverage/plan.md`) and **E-COV3-SMOKE** (seed 7, login brute force built, labels confirmed by an independent review).
- The frozen models and their hashes (`m3_frozen_models.json`, `p4_frozen.json`): the profile (21 features, 150 units, threshold 0.5), the network `tcn_2s`, the forest `rf_bin2s` (binary, seeds 0/1/2, threshold 0.5).
- COV-1 rule `R-MQTT-LOGIN` (ADR-014) and COV-2 rule `R-ARP-SPOOF` (ADR-015) as built; the COV-2 source-MAC / IP-MAC consistency check from **PR #46** is in scope (decided 2026-12-29) and must be merged into `v2` before registration — see *Decisions* and the sequencing gate.
- The smoke captures used only to see that everything runs; no detector score was computed on them.
- **Expected before any score (COV-3):** the 300 s observation window holds no login (decided 2026-12-29), so benign logins that follow are novel to the profile. As in Phase 6, the profile is therefore likely to **miss** the COV-3 benign-FPR limit; the supervised TCN, not a novelty detector, is the more likely of the two to meet it. The design and limit stay as they are; this is recorded so the result is not reinterpreted afterward.

## Development step (seed 7), before registration
These captures fix the open parameters below and are **never** evaluation data. They are recorded, inspected, the thresholds and schedules are set, and the chosen values are written into this protocol **before** the `REGISTERED` commit. After registration none of them changes.
- **COV-1 threshold (set):** `R-MQTT-LOGIN` = **5 refused CONNACKs from one device within 60 s**. Verify on seed-7 captures that the benign "mistype 1–3×" controls never reach 5-in-60 s (a single wrong password must never trip it). Only abandoned if a dev capture shows 5/60 s is senseless, with the change written down before registration.
- **COV-3 schedule (set):** **up to 3 guesses per connection** (`LOGIN_TRIES=3`), attacker rate **≤20 connections/s**, benign-login period **`LOGIN_PERIOD_S` ≈ 20 s**, tuned on seed-7 so that captures rarely lack a benign login during the attack window (target well under the reviewer's ~1-in-5 rejection at 30 s). The **300 s observation window contains no login** (decided 2026-12-29).
- **COV-2 variants (set):** record the variants listed under *Data*; the **label window runs until the ARP repair**. Confirm each variant's effect on seed-7 before the campaign.

## Data
Development seed **7**; evaluation seeds **53 and 59** (43/47 belong to Phase 6; 29/31/37/41 are used). Per evaluation set:
- **COV-1:** ≥5 attack captures (`mqtt_auth_abuse`) and ≥2 benign captures; benign captures include devices that mistype a password 1–3 times.
- **COV-2:** ≥5 attack captures **per variant** and ≥2 benign captures. Benign controls: normal device discovery, and a device that restarts and re-announces itself. Variants (set 2026-12-29): (a) broadcast spoof, (b) victim-only spoof, (c) a claim to **another device's** MAC (tests false accusation of an innocent device), (d) forged **requests**, (e) forged messages to the **gateway** about a victim, (f) a **non-relaying** attack where victims lose connectivity. Relaying is set explicitly per capture, not left to Docker's default.
- **COV-3:** ≥5 attack captures (`login_bruteforce`, inward and outward directions) and ≥2 benign captures with correct and mistyped logins. The profile's **300 s observation window contains no login** (decided 2026-12-29); benign logins occur only after it, so they are novel to the profile.
- Capture durations and per-capture schedules are fixed in the committed scenario files (`cov_s53_*`, `cov_s59_*`) and checked by a dry-run test before the order to record.
- A capture is rejected and re-recorded **once** only for a failed `preflight` integrity check, before any score, with id and reason in the registry. Checks run per capture as they appear and print no score.

## Methods — all frozen
- **COV-1:** `R-MQTT-LOGIN` only (engine version at registration; ADR-014). Fact source: broker CONNACK refusals (`mqttbins.py`). Dry run, 300 s block, no enforcement.
- **COV-2:** `R-ARP-SPOOF` (ADR-015) **and** the source-MAC / IP-MAC consistency check from **PR #46** (decided 2026-12-29), both frozen and registered together with their benign controls and the ADR-015 amendment. **PR #46 must be merged into `v2` before registration** (sequencing gate above). ARP facts from the dedicated reader (sender IP, sender MAC, request/reply); the MAC-consistency check compares the source MAC of IP packets against the Docker MAC list; ground truth from the attacker's log by MAC. TTL (63 relayed vs 64 direct) is reported but is never an input to the check.
- **COV-3:** frozen **TCN (`tcn_2s`)** and **device profile (`p4_frozen.json`)** as they are — this is an attack family absent from their training. No new rule. The forest `rf_bin2s` is reported beside them. A retrained model would be a new version under its own protocol.

## Units and ground truth
- 2 s units for COV-3 (profile/TCN/forest), one decision per unit and method, matching Phase 6.
- COV-1 and COV-2 are rule decisions counted per **attack unit** = one attack run (and, for COV-2, the named device), per the approved limit wording.
- Ground truth is always the attacker's log (and, for COV-3, the victim service log as a second witness; for COV-2, the MAC in the attacker's log). Never a model. Labels by capture; raw PCAPs immutable.

## Limits (approved 2026-12-24). Each row must hold in **both** sets; each judged alone.
| Step | Measure | Limit |
|---|---|---|
| COV-1 | attacks reported by the rule | all |
| COV-1 | restrictions of devices that did not attack (single mistyped logins included) | 0 |
| COV-2 | broadcast attacks reported, right device named | all |
| COV-2 | benign ARP traffic reported as spoofing | 0 |
| COV-2 | victim-only attacks | reported, no limit |
| COV-3 | recall of attack units (device profile **or** TCN) | ≥ 70 % |
| COV-3 | benign FPR per device (correct + mistyped logins included) | ≤ 1 % |

"All"/"0" are only as strong as the counts, so counts are always reported (≥5 attack per variant/set, ≥2 benign per set).

## Reported without a limit
Per capture/variant/direction/device: recall over the full attack window; attacks with no flagged unit; time to first flag; binary macro-F1; false alarms per hour (overall, in the 16 s after an attack, during discovery/restart, in vs. after the observation window); for COV-2, relayed-packet counts, source-MAC vs. MAC-list comparison, and TTL (63 relayed vs 64 direct) **reported but never a model input or silent rule input**; for COV-3, per-direction results and the blind spot of same-LAN guessing. Before reporting, separate code recomputes every value with a limit and an independent review checks result and wording.

## What makes a run invalid
A capture older than the registration commit; a changed hash; scoring before both sets are complete; a second scoring. An invalid run is reported and repeated only if no score was seen.

## Other methods on these captures
Only the frozen methods named here may be scored. Any other method (e.g. a retrained model) may be scored only under its own protocol, frozen and registered before the first seed-53/59 capture exists; otherwise these captures count as **used** for it.

## What this cannot show
- COV-1..3 are virtual devices without a radio: they widen attack-category coverage, not the evidence for wireless networks.
- One attack tool per category; a slower or different tool may look different.
- COV-2 limits are partly **met by construction** while the attack uses the attacker's own MAC and Docker's default relaying; the harder variants exist to make the evaluation meaningful.
- Same-LAN guessing (COV-3) and victim-only unicast ARP (COV-2) are invisible at the gateway; reported as known blind spots needing a sensor at the switch/AP.

## Decisions (resolved 2026-12-29 by the project lead)
These were the five open parameters; each is now fixed and folded into the sections above. Values were tuned on the seed-7 development captures and do not change after the `REGISTERED` commit.
1. **COV-1 threshold:** `R-MQTT-LOGIN` = **5 refused CONNACKs from one device within 60 s** (*Development step*, *Methods*).
2. **COV-2 scope and variants:** the source-MAC / IP-MAC consistency check (**PR #46**) is **in scope** for COV-2, frozen and registered with `R-ARP-SPOOF`; **PR #46 must merge into `v2` before registration** (sequencing gate). Variant set: (a) broadcast, (b) victim-only, (c) another device's MAC, (d) forged requests, (e) gateway-forgery about a victim, (f) non-relaying; relaying is set explicitly per capture (*Data*, *Methods*).
3. **COV-2 counting:** an alert that **names the correct device** counts as "reported" (a restriction is not required); the **attack run** is counted, not the message; the **label window runs to the ARP repair** (*Development step*, *Units and ground truth*).
4. **COV-3 schedule:** up to **3 guesses per connection** (`LOGIN_TRIES=3`), attacker rate **≤20 connections/s**, benign-login period **`LOGIN_PERIOD_S` ≈ 20 s**; the **300 s observation window contains no login**, so benign logins are novel to the profile — which is therefore expected to miss the COV-3 benign-FPR limit, the TCN the more likely of the two to meet it (*Known when written*, *Development step*, *Data*).
5. **Counts:** **≥5 attack captures per variant/set and ≥2 benign per set** are achievable in the campaign's recording time (*Limits*).
