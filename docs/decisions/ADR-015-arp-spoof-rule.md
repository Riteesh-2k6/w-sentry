# ADR-015: A false claim to the gateway's address in ARP isolates the sender

Date: 2026-12-24 (amended 2026-12-29, see below). Status: accepted for dry run (plan approved by the project lead, `docs/coverage/plan.md`, COV-2). Implementation: policy engine 0.11.0, `feature-extractor/python/arpfacts.py` 0.2.0.

## Context

ARP has no authentication: any device on the LAN can claim any address and so pull traffic to itself. The flow table keeps only the two IP addresses of an ARP message, so a forged one looks as if the gateway had sent it.

## Decision

1. `arpfacts.py` compares every ARP request and reply with a **given list of MAC addresses**. The recorder takes the list from Docker (`macs` in the manifest), not from the traffic, which an attacker could write.
2. **The fact names the device that owns the sending MAC, never the one whose address is claimed.** If the Ethernet sender and the claimed MAC differ, the MAC is not listed, or it is the gateway's own, it names nobody, and that can only raise an alert.
3. A false claim to the **gateway's** address fires `R-ARP-SPOOF`: `isolate_device`, 600 s (1200 s with model evidence), as the older `R-ARP-GW-CLAIM`, which has no producer.
4. A false claim to **another device's** address raises an alert only. Two devices that swapped addresses, or an outdated list, look the same.
5. An incomplete list is refused, not worked around: silence must not stand for "nothing wrong".
6. MAC addresses are never model inputs. The flow schema and the frozen models are unchanged.
7. `arp_spoof` labels no flow. Its ground truth is `label_join.forged_arp` — one definition, `arpfacts.forged_ts`, shared with `report_attack_run.py`: the attacker's own forged claims by the mode it logged (the forged MAC — another device's when framed, else its own — and the gateway-facing IP: the victim for a two-way attack, else the claimed address). `report_attack_run.py` holds the log against the capture and checks that the address tables were repaired. In the time bins the attacking device is labelled, as for other attacks, although its own bins do not show the forged messages.

## Consequences

- E-ARP-1: no report in 6,176 ARP messages of 31 used captures; one made-up forged message per capture was traced to the right device in 31 of 31. This shows that the path works, **not how well real attacks are found:** no spoofing had been recorded then.
- **A forged message sent only to its victim does not reach the gateway and is not seen.** It is recorded and reported as a known blind spot.
- **A sender that uses another device's MAC throughout is mistaken for that device, which would then be isolated.** Only the port or the radio link a frame came in on can tell them apart. That check does not exist and is needed before live use.
- **Isolation at the gateway does not undo the attack.** Victims keep the false address until their tables are repaired, and traffic between them and the attacker does not cross the gateway.
- A proxy ARP device that answers for the gateway would be isolated. The lab has none; such a device belongs on the allowlist.
- A device with a replaced network card raises alerts until the list is updated.
- **Added 2026-12-26, first recorded attacks (E-COV2-SMOKE, one per variant, development seed):** all 30 broadcast messages were traced to the attacker, none of the 30 sent to one victim was seen. In both, nearly all IP packets of the victims (488 of 492 and 263 of 263) reached the gateway with the attacker's MAC address. That is evidence this ADR does not use yet. It also means that isolating the attacker by its IP address does not stop the relayed traffic, which carries the victims' addresses.
- Facts come from recorded files. Containment is not measured and there is no live producer.

## Amendment 2026-12-29 (R-IP-MAC; policy engine 0.11.0, arpfacts 0.2.0)

8. **A device's IP packets arriving from another listed MAC than the one that sent them raise `R-IP-MAC` (alert only).** This is the trace a victim-only, relayed ARP attack leaves at the IP layer when the attacker forwards the victim's traffic under its own MAC — invisible to R-ARP-SPOOF because the forged ARP never reaches the gateway. A forwarding device or an outdated address list looks the same, so it can only alert; it is never an enforcement action and never a model input. The gateway's own frames are exempt (it forwards other devices' packets).
9. **Evaluation window.** R-IP-MAC is scored over `[arpspoof_begin, arp_repair_sent]`, not `[arpspoof_begin, arpspoof_end]`: the relayed traffic persists about 1–1.2 s past `arpspoof_end` until the addresses are repaired (E-COV2-SMOKE, E-ARP-2). Scoring on the `arpspoof_end` window would count genuine alerts as false alarms.

### Consequences of the amendment
- **E-ARP-2 (dry run, exploratory):** 0 reports in 762,899 IP packets judged across 41 captures without ARP spoofing (15,110 ARP messages); the two 2026-12-26 trials fired as expected — broadcast: R-ARP-SPOOF isolates the attacker and R-IP-MAC names the four relayed victims; victim-only: R-IP-MAC alerts on the relayed plug. `experiments/results/E-ARP-2/summary.json`.
- **The clean result is true by construction.** R-IP-MAC fires on a single packet whenever a listed IP appears under a new or second MAC — a DHCP lease handoff, a replaced network card, a second forwarder. All 41 captures use static Docker IPs and MACs with no such benign event, so 0 shows only that no benign device forwarded. The benign control the plan requires — a device that restarts and re-announces itself — must be recorded before the "0 benign flagged" limit means anything.
- **Harder attack variants** (forged Ethernet sender, another device's MAC, forged requests, two-way forgery to the gateway, non-relaying) are in `attack.py`; their effect is read from the attacker's logged mode (`report_attack_run.py`). One thing still needs a trial to settle: whether the base variant's broadcast reply is still treated as gratuitous after the `hwdst` change. The two-way repair no longer re-resolves the victim at repair time (it reuses the MAC resolved up front), so it cannot re-poison the gateway on a failed lookup. None of the six `cov2_*` scenarios has a recorded run yet.
