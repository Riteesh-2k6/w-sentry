# Addendum: attack sender, rates and MQTT identity in the new captures

Registered: commit fc200b66fc9294bb8789c939d8361674c6873d99, 2026-12-22T15:57:26Z (pushed to origin/v2-ws3-m3-compare by 2026-12-22T15:57:35Z).

Date: 2026-12-22. Owner: Member 3. Covers `m3_independent_protocol.md` (d295fce, conditions A, B, C) and `m3_same_device_protocol.md` (204ed2f, condition D). Neither file is edited.
**No hypothesis, bound, metric, unit rule or verdict rule changes.**

## What existed when this was written

- Two testbed smoke captures (124308Z and 124737Z, UDP floods for C and B) and two captures of set A19 (125135Z benign, 125446Z SYN flood). No capture of B, C or D, and none of seed 23.
- **No model has scored any of them.** Checked for this branch: no result, split, frozen-model file or checkpoint names a seed-19 capture, and none is linked into the dataset folders the scorer reads. From the A19 SYN flood the
  manifest and the packet times of the flood were read, for the table below.
- All three points were found by the testbed owner while building the captures. None was prompted by a model result. The seed-17 comparison (E-M3-CMP-1) was known.

## 1. Flood sender and rate (A, B, C, D)

Both protocols say that requested rates are those of the earlier sets. The earlier sender never reached them: Scapy `send()` costs about 27 ms per packet on top of the sleep (E-QC-5). It is replaced by a sender that works against absolute deadlines
over one socket (c70ab14) and does reach the requested rate. With it, the old requests would give floods 2.3 (SYN, ICMP) to 4 times (UDP) stronger than in training. So "requested rate" is read as **the rate the phase-3 captures achieved**.

Recounted for this addendum from the phase-3 PCAPs (attack packets from the attacker to the target, over the label window; equal to the sender's log in every capture):

| Flood | Old request | Achieved, seeds 7 / 11 / 13 | Mean | Requested now |
|---|---|---|---|---|
| UDP | 100/s | 25.5 / 24.9 / 24.6 | 25.0 | 25 |
| ICMP | 50/s | 22.0 (seed 7 only; no other capture in the splits) | 22.0 | 22 |
| SYN, attacker-01 | 50/s | 22.7 / 20.6 / 21.2 | 21.5 | 21 |
| SYN, smart-plug-01 | 50/s | 22.8 / 20.7 / 21.9 | 21.8 | 21 |

- **The SYN request of 21 is slightly low**: the phase-3 mean is 21.5 for attacker-01 and 21.6 over all six captures, which rounds to 22. 21 is 2 to 3% below it and inside the range of the single captures (20.6 to 22.8). It stays at 21 in all sets, because
  the SYN flood of A19 was already recorded with it (achieved 21.0) and one rate for all sets matters more than 2%.
- The other families (port scan, host scan, both MQTT abuses) keep their sender and their old requests.
- **Spacing is more regular than in training.** The coefficient of variation of the gaps between flood packets is 0.16 to 0.26 in the phase-3 floods and 0.04 in the A19 SYN flood. Inter-arrival features can see that. So condition A differs from phase 3 in its seeds
  *and* in the flood sender, and a change in A on the three flood families cannot be put down to the new recording alone. A, B, C and D share the sender, so it does not separate them.
- The achieved rate per capture and the 20% flag are reported as registered. The registered intensity counts every packet the attacker sent inside attack flows. For a SYN flood that includes its resets, so the phase-3 reference reads about 43/s, twice the SYN rate; the new captures are measured the same way.

## 2. MQTT client id of the attack process (D only)

When smart-plug-01 is the host, the attack process connects as `smart-plug-01-x`. With the plug's own id the broker would drop the plug's session, which would end the normal workload the condition depends on. The broker's access list also goes by client id,
so publishing under `home/smart-plug-01/` would be permitted and not an abuse. The network identity (address, MAC, inventory entry) is still the plug's. A client id is not a feature; its two extra characters lengthen the CONNECT packet by two bytes.

## 3. Attack source ports (D only)

Attack source ports are confined to 1024-32767 for the MQTT families too, and every D window carries `attacker_port_range`, so the host's own sessions stay benign at flow level. The protocol asked for this where a family has ports; ICMP and ARP have none
and the range has no effect on them. Unit truth depends on the window times and the attacker address only and is not affected. Source ports are not features. (The flow models do get the destination port category and the bins the number of distinct destination ports; the confinement touches neither.)

## Consequence for reading the results

"Same attack tools and requested rates" in the limits of both protocols now means: same tools except the flood sender, same achieved rates. This is stated wherever condition A is reported.
