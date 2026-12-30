# Attack coverage plan

**Approved 2026-12-24 (limits, order and scope; see the end). Nothing here is registered, recorded or trained yet.** Each evaluation gets its own protocol in `experiments/configs/`, committed before its first evaluation capture.

## Why
The project title is "AI-Powered Intrusion Detection System for Wireless Networks Using Deep Learning", and the project lead wants the system to detect all sorts of intrusions. V2 so far covers floods, scans and MQTT misuse at the IP layer, on a testbed without a radio.
No system detects every intrusion. The goal is therefore: **every major category has a detector and a measured result, misses included.**

## Coverage
| Category | Today | Evidence | Step |
|---|---|---|---|
| Floods (TCP, UDP, ICMP) | tested | M3, Phases 4 and 5 | none |
| Port and host scans | tested | M3, Phase 4 | none |
| MQTT topic abuse | tested; from `attacker-01` the profile misses it, the written rule finds it | Phase 4, E-MQTT-3 | none |
| MQTT failed logins | the models find it when trained on it, the profile when not; no written rule | M3, Phase 4 | COV-1 |
| Spoofing, man in the middle | a rule for false address claims (ADR-015), not yet tested on a recorded attack | none | COV-2 |
| Password guessing outside MQTT | login, user and attack built, not yet tested on any detector | none | COV-3 |
| Wi-Fi link attacks | missing | none | COV-4, COV-5 |
| Botnet and malware traffic | missing | none | COV-6 |
| Unfamiliar attacks | partly: mean recall 84 % over left-out families, topic abuse 0 % | E-P4-2 | Phase 6 |
| Web attacks (SQL injection and similar) | **out of scope** | none | needs request content, which is usually encrypted |

## Order
| Step | Work | Needs | Can start |
|---|---|---|---|
| COV-0 | Wi-Fi attacks are required: confirmed 2026-12-24. Open: request AWID3 access | a team member (the form asks for personal details) | now |
| COV-1 | Failed MQTT logins as a written fact | nothing new | rule built 2026-12-24 (ADR-014), evaluation open |
| COV-2 | ARP spoofing: evidence, attack, rule | nothing new | code built 2026-12-24 (ADR-015), trial recordings 2026-12-26, evaluation open |
| COV-3 | Password guessing on a device login | nothing new | code built 2026-12-26, evaluation open |
| COV-4 | AWID3 audit, no training | access | when access is granted |
| COV-5 | Wi-Fi detector | COV-4 passed | after COV-4 |
| COV-6 | Botnet traffic from IoT-23 | licence decision | after the decision; design proposed in `docs/external/plan.md` (EXT-6) |
| Phase 6 | New device types, weaker attacks (`docs/phase6/draft.md`) | its own approval | see below |

COV-1 to COV-3 share one recording campaign. COV-4 is desk work and runs beside it on another computer. **Phase 6 may run while COV-4 waits for access;** only the laptop's recording time is shared, never two recordings at once. Wi-Fi attacks are required (confirmed 2026-12-24), so COV-5 has priority over Phase 6 as soon as COV-4 has passed.

**Approved 2026-12-24:** a deep learning anomaly model comes before COV-3 (`docs/anomaly/plan.md`). **Its first stage ended on 2026-12-25 with stop**, so COV-3 is next.

## COV-1: failed MQTT logins
- `mqttbins.py` already reads the broker's refusals (CONNACK), and `attack.py` already has the attack `mqtt_auth_abuse`. Missing: a fact for the policy engine and a rule.
- Proposed rule `R-MQTT-LOGIN`: 5 refused logins from one device within 60 s. A single wrong password must never count as an attack. The threshold is checked on development captures and then fixed.
- The checks of the topic rule apply: only what the broker acknowledged counts, and one forged packet must not restrict a device.
- Needs an ADR, because a new rule can restrict a device.

## COV-2: ARP spoofing
**What is missing, found while writing this plan:**
1. The extractor keeps only the sender and target IP of an ARP message. The MAC addresses and the kind of message (request or reply) are dropped, so a forged reply looks like one from the gateway itself.
2. `label_join.py` labels by IP pair. A forged reply carries the gateway's IP, so it would be labelled as gateway traffic and not as an attack.
3. The rule `R-ARP-GW-CLAIM` exists in the policy engine, but nothing in the repository produces the fact it needs.
4. The gateway sees broadcasts and frames sent to itself, but not unicast frames between two devices on the same LAN. **A forged reply sent only to the victim is invisible at the gateway.**

**Work:**
- A separate reader for ARP facts (sender IP, sender MAC, reply or request) beside the flow table, as `mqttbins.py` does for MQTT. Flow schema and frozen models stay unchanged.
- An attack `arp_spoof` in `attack.py`, inside the lab networks only, that restores the correct addresses when it ends. Two variants: broadcast and victim only.
- Ground truth from the attacker's log by MAC address.
- The fact must name the device by its MAC. The restriction must hit the attacker and never the gateway, whose address is forged.
- Extension to other devices' addresses, checked against the inventory. Benign controls: normal discovery, and a device that restarts and announces itself.
- The victim-only variant is recorded and reported as a known blind spot. Closing it needs a sensor on the access point or switch.

**Trial recordings, 2026-12-26** (E-COV2-SMOKE, seed 7, one capture per variant, not evaluation data):
- **The attack works.** During it almost every IP packet of the victims reached the gateway through the attacker's MAC address: 488 of 492 from the four LAN devices (broadcast), 263 of 263 from `smart-plug-01` (victim only). The other four are from `coap-sensor-01`, which had just asked for the gateway and got the true answer. The container relays the packets, so the victims keep sending at about their usual rate. For up to 1.2 s after the label window, until the repair, 27 and 17 more packets were relayed; after the repair none. The report now checks the effect; before, it would have passed an attack that every victim ignored.
- Broadcast: 30 forged messages sent, 30 captured, 30 facts, all naming `attacker-01`; `R-ARP-SPOOF` isolates it from the first one. Victim only: 30 sent, 0 captured, no fact, no decision, as expected.
- **The victim-only attack is not invisible after all, only its ARP messages are.** All 263 packets the plug sent during it carry the attacker's MAC with the plug's IP address. A comparison of the source MAC of IP packets with the same MAC list would show it, as long as the attacker relays the traffic under its own MAC. No such check exists; it needs a decision, an amendment to ADR-015 and its own benign controls. (Updated 2026-12-29: this check now exists — R-IP-MAC, alert only, policy engine 0.11.0 / arpfacts 0.2.0, PR #46; ADR-015 amended. The restart/re-announce benign control is still to be recorded.)
- **`attacker-01` stops its own work during the attack**, the mark the review objected to in COV-3. The rule reads only ARP messages, so it cannot use this. A model could: these scenarios must not be used to test one.

**Open for the protocol:** let a working device attack (as in condition D) instead of `attacker-01`; whether the source MAC check is built first; attacks without relaying, where the victims lose their connection; claims to another device's address; a device that restarts during the capture as a benign control.

**Added by an independent review of the trial:**
- **The COV-2 limits are decided by construction as long as the attack is this simple.** The rule compares with a MAC list taken from Docker, and the attacker always uses its own MAC, so seeds 53 and 59 would repeat the trial's result. A meaningful evaluation needs variants: a forged Ethernet sender, another device's MAC (which would accuse an innocent device), forged requests, and forged messages to the gateway about a victim.
- The interception is one-way: packets to the victims still go directly. A two-way attack has to send forged messages to the gateway as well, and those the gateway sees.
- Relaying comes from Docker's default setting. It has to be set explicitly, and be switchable for attacks without relaying.
- Relayed packets arrive with TTL 63, direct ones with 64. TTL must not become a feature or part of a source MAC check without saying so.
- To be fixed beforehand: whether the label window runs until the repair, whether an alert without a restriction counts as "reported", and whether the attack or the message is counted. (Resolved 2026-12-29 in `experiments/configs/cov123_protocol.md`: the label window runs to the repair; "reported" = an alert naming the correct device; the attack run is counted.)

## COV-3: password guessing
- A small login service on one virtual device, Telnet-like and written with the standard library, because IoT botnets spread through such logins. An attack `login_bruteforce` against it, with made-up test passwords only.
- Benign controls: correct logins, and a user who mistypes one to three times. Without them the detector would only learn that a login means an attack.
- **First test: the frozen TCN and the device profile as they are.** For them this is an attack family never seen in training. A retrained model would be a new version with its own protocol; the frozen models do not change.
- SSH is not covered by this. It is encrypted, so only the number and length of connections can be seen. It is a possible later addition.

**As built, 2026-12-26** (`login_service.py`, `login_user.py`, `docker-compose.cov3.yml`, attack `login_bruteforce`):
- **Two directions, because the gateway sees only what crosses it.** Inwards: `plc-poller-01`, outside the LAN, guesses on `camera-01`. Outwards: `smart-plug-01`, inside the LAN, guesses on `camera-02` at another site, as an infected device would. Guessing between two devices of the same LAN is invisible at the gateway, as with ARP spoofing.
- **The host that attacks keeps working and also logs in with good reason,** before, during and after the attack. Of every eight logins a person makes three right ones and one each with 1, 2 and 3 mistyped passwords; two come from a script that answers at once. So neither the host, a login nor machine speed as such marks an attack. `report_attack_run.py` checks that these logins took place.
- The service answers a wrong password after 3 s and hangs up after three. The attack therefore opens connections in parallel, at most 20 per second. It makes one guess per connection or up to three (`LOGIN_TRIES`).
- Ground truth is the attacker's log and its source ports, as for the other attacks. The service logs every refusal, so the victim's log is a second witness (`report_attack_run.py`).
- No written rule: the plan asks first what the frozen detectors do.
- **Independent review, 2026-12-26:** the labels were right. In the first version the outward attacker stopped its own work during the attack, only the attack answered at machine speed and all its passwords were shorter than the right one, and nothing checked the benign logins. All fixed, and the same reviewer confirmed the fixes on the PCAPs and found nothing that blocks a merge.
- **What still sets the attack apart in this testbed:** with one guess per connection it hangs up after one refusal, which the user never does; a refusal at machine speed occurs only in the attack, because the script never mistypes; the user's account name is always the same; and all connections of one attack look alike, because it is one tool against one service.
- Left open for the protocol: rates, the number of guesses per connection, how often the person logs in, and whether the 300 s in which a profile is learned contain logins. The last one decides much of the false-alarm rate. The pause between logins (`LOGIN_PERIOD_S`) must be short enough for the report's checks: at 30 s, about one capture in five would hold no login during the attack and be rejected by chance (reviewer's simulation, one guess per connection).

## COV-4: AWID3 audit
No model is trained in this step. Questions, each answered from the files:
1. Usage terms: none were found on the dataset pages read. They must be clear before any use.
2. Is there more than one independent recording per attack? The dataset's page suggests one set per attack.
3. How are frames labelled? The published filters use frame numbers and fixed addresses, which a model could learn as a shortcut.
4. Which attacks can be seen in management frames: deauthentication, disassociation, (re)association, rogue access point, evil twin. KRACK and Kr00k need other frames and are not promised.
5. How much normal traffic is there outside the attack recordings?

**Passes if** the terms allow the use, at least three Wi-Fi attacks have usable labels, and one honest split exists: separate recordings, or AWID2 for training and AWID3 for testing, or time blocks with a gap. The last is weaker evidence and has to be called that.
**If it fails:** look for another dataset, or record our own Wi-Fi frames on our own access point. That needs an adapter with monitor mode.

## COV-5: Wi-Fi detector
- A separate module with its own features and its own results.
- Compared on identical splits: simple counting rules, Random Forest and a small TCN. **The simplest one that is not clearly worse is kept,** even if that is a counting rule. The TCN at the IP layer remains the project's deep learning part either way.
- MAC addresses, frame numbers, channel and time are never model inputs. The shortcut audit of ADR-009 applies.
- Limits are set after the audit and before any training.
- **No claim that both layers together are better.** AWID3 and our testbed contain different networks. That claim needs a recording of both layers from the same devices.
- Not new by itself: combining Wi-Fi and IP features on AWID3 (Chatzoglou et al., Sensors 2022) and training on AWID2 with a test on AWID3 for deauthentication (Khalid et al., PLOS ONE) are published.

## COV-6: botnet traffic
- IoT-23 as an external test only, never for training (ADR-010). Nine PCAPs are already on disk outside the repository.
- Blocked by the licence question: Zenodo says CC BY 4.0, but 20 of 23 scenario descriptions ask for the lab's authorisation. A short email to the Stratosphere Lab would settle it.
- Reported apart: scans and floods by infected devices, which resemble our families, and contact with the control server.
- **Expected result: poor on control-server contact.** It is rare, small and looks like normal traffic. A miss is reported as a miss.

## Limits, approved 2026-12-24 (COV-1 to COV-3)
Each must hold in both evaluation sets. Development uses seed 7, evaluation seeds 53 and 59 (43 and 47 belong to Phase 6).

| Step | Measure | Limit |
|---|---|---|
| COV-1 | attacks reported by the rule | all |
| COV-1 | restrictions of devices that did not attack, single mistyped passwords included | 0 |
| COV-2 | broadcast attacks reported, and the right device named | all |
| COV-2 | benign ARP traffic reported as spoofing | 0 |
| COV-2 | victim-only attacks | reported, no limit |
| COV-3 | recall of attack units, device profile or TCN | at least 70 % |
| COV-3 | benign FPR per device, units with correct and mistyped logins included | at most 1 % |

"All" and "0" are only as strong as the number of recordings, so counts are always given: at least 5 attack captures per variant and set, and at least 2 benign captures per set. The present values are unknown for COV-2 and COV-3. If development shows a limit to be senseless, it is changed **before** registration and the change is written down.

## Rules that stay
- Protocol before evaluation captures, one scoring run, negative results reported.
- Ground truth comes from the attack's log, never from a model. Raw captures are never changed. Splits by capture.
- Frozen models and earlier results stay as they are.
- Everything stays a dry run. No rule is applied to a network.
- Attacks run only inside the lab networks. `attack.py` refuses other targets.

## What it will not show
- COV-1 to COV-3 are virtual devices without a radio. They widen the attack coverage, not the evidence for wireless networks.
- AWID3 is an enterprise Wi-Fi, not an IoT home network. A result there says nothing about our own devices.
- One attack tool per category. Another tool, or a slower attacker, may look different.

## Until then, the wording for report and presentation
> The system aims to cover the major categories of intrusion in wireless IoT networks. Floods, scans and MQTT misuse have been evaluated on a virtual testbed. Spoofing, password guessing, Wi-Fi link attacks and botnet traffic are planned.

## Decisions
Approved 2026-12-24, as proposed:
1. The limits above.
2. Web attacks stay out of scope.
3. `R-MQTT-LOGIN` blocks for 300 s, as for topic abuse (ADR-012). Dry run.
4. COV-1 to COV-3 come before Phase 6. **Changed by the project lead on 2026-12-25:** Phase 6 is recorded first, because it is ready and COV-3 is not built. Phase 6 was scored on 2026-12-26 (`docs/phase6/results.md`).
5. The system must also detect Wi-Fi-specific attacks.

Open:
1. Who writes to the Stratosphere Lab about IoT-23.
2. Who requests AWID3.
