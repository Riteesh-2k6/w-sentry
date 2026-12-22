# Leakage controls in the testbed dataset (ADR-009)

Status 2026-12-22 (phase 3 controls added below). Scope: what the testbed generator does so that a device address, role or
port cannot stand in for the label. Model-side controls (identifier exclusion test, shortcut
audit) belong to WS3 and are referenced, not duplicated, here.

## The problem

In E001-E003 the attacker was one container with one IP (10.10.1.66) that produced attack
traffic only. Any model that sees `ip`, `device_id`, or a feature that identifies the sender
could score perfectly without learning behaviour.

## Controls implemented (generator side)

1. **Benign traffic from the attacker identity.** With `ATTACK_BENIGN_PHASE=1` the attacker
   container publishes benign MQTT as itself (10.10.1.66, client id `attacker-01`, topic
   `home/attacker-01/state`) for the 20 s before and `ATTACK_BENIGN_AFTER_S` after the attack
   window, using short connect-publish-disconnect sessions, plus one valid authenticated
   session on the 1884 listener each phase (so port 1884 also occurs in benign flows). Phase
   markers are `benign_phase_start/stop`, never `*_begin/*_end`, so the label window cannot
   absorb them. All `attack_*` scenarios from this phase on use it.
2. **Attack from a benign device identity.** `attack_from_plug_syn_flood`: no attacker
   container; the smart plug (10.10.1.12) keeps its normal MQTT workload and, in a bounded
   window, also runs the SYN flood against 10.10.2.22:8080. Its window's `attacker_ip` is the
   plug. Its long MQTT session to the broker overlaps the window in time but is not between the
   window's attacker and target, so it stays benign.
3. **Ground truth stays the attacker's own log** (ADR-003): the orchestrator resolves the window
   from the `*_begin/*_end` events of the device whose IP is the window's `attacker_ip`
   (`smart-plug-01.log` in the plug scenario). Benign devices' `reconnect_begin/_end` events are
   ignored by the resolver (`run_experiment.py`, `label_join.log_window`).
4. **Identity-bearing fields are not features.** The flow schema marks `ip_a/ip_b/port_*`,
   `device_id` as identifiers (ADR-002); the test that no identifier reaches a model is WS3's
   (ADR-009 item 2). The generator does not hide the identity: both identities appear with both labels.

## Phase 3 controls (2026-12-22, registry E-WS1-08..17, E-BV-5..7)

Phase 2 put both labels on two identities but left them 19:1 and 26:1 attack-heavy, and left some IP
pairs attack-only (E-AUDIT-3). Phase 3 fixes that in the captures. Scenarios come from
`testbed/orchestration/make_identity_v3.py`; every knob defaults to off, so older scenarios replay as before.

1. **Heavy attacker benign phase** (`ATTACK_BENIGN_MIX=1`): 60 s before and 60 s after the attack,
   attacker-01 opens short sessions with jitter: MQTT with 1-4 messages (some on 1884 with valid
   credentials), CoAP GETs and Modbus reads, each logged as `benign_session`. The CoAP and Modbus
   peers are upstream endpoints (`COAP_CLIENT_SERVE`, `POLLER_SERVE`): the CoAP device and the PLC
   share the attacker's subnet, so sessions to them would never cross the capturing gateway.
   Result: 552-587 benign sessions per capture against 200-227 attack flows in the flood_tcp and scan_port captures.
2. **Attacks hit peers the identity already talks to.** The plug floods the broker it publishes to
   (`attack_from_plug_to_broker`), and its MQTT sessions run through the whole capture.
3. **A third attacking identity.** The PLC poller scans PLC ports 400-599 while it keeps polling
   (`attack_from_poller_scan`). The target is the PLC, not the broker, because poller and broker share
   the upstream subnet and that traffic is not captured.
4. **Benign host discovery** (`testbed/devices/discovery.py`): the plug sweeps 10.10.1.0/26 at start-up
   in every phase-3 scenario, and attacker-01 sweeps 10.10.1.0/24 once in the benign runs; about 4 ARP
   probes per second, then one ping to the broker. No label window, so it is benign. This is a
   deliberate control, not a claim that real plugs behave like this.
5. **Port-scoped label windows.** Controls 2 and 3 put benign sessions and attack flows on one IP pair at
   the same time, and the pair-and-time rule would call those sessions attack. The attack tool is confined
   to source ports 1024-32767 (kernel sessions use 32768 and up), and the window's optional
   `attacker_port_range` tells `label_join.py`, the models loader and the quality checks. In the three plug
   captures 9-10 benign sessions overlap each window and stay benign. The ports are identifiers, never features.
6. **ICMP flood with one echo id** and an incrementing sequence number, as ping tools do. On schema 0.2.0
   the flood is one flow (E-WS1-16: 518 requests and 518 replies). `ICMP_RANDOM_ID=1` restores the old tool.
7. **Short benign sessions** from the sensor, plug, poller and CoAP client (`*_P_RECONNECT`,
   `*_RECONNECT_GAP_S`, `COAP_CLIENT_FRESH`), so benign devices give dozens of flows per capture instead of one.

Effect (E-AUDIT-5): identity-only binary macro-F1 is at most 0.449, 0.446 and 0.446 on the three
`identity_phase3_*` training parts (threshold 0.7, unchanged), and no IP pair in them (direction ignored) has more attack than
benign flows.

## Phase 3 controls for the last four families (2026-12-22, registry E-WS1-18..29)

`attack_flood_udp_v3`, `attack_scan_host_v3`, `attack_mqtt_auth_abuse_v3` and `attack_mqtt_topic_abuse_v3` (seeds 7, 11, 13)
keep the phase-2 rate, duration and target and add controls 1, 4 and 7 above.

- **Source ports.** Only the UDP flood confines its source ports (1024-32767), so only its window has `attacker_port_range`.
  The sweep sends ARP and ICMP, which have no ports. The MQTT abuses use kernel ports. The attacker runs one phase at a
  time, so none of its benign sessions overlap those windows.
- **Port range and ICMP.** The range now applies to TCP and UDP flows only. Otherwise the broker's port-unreachable replies
  to the UDP flood would have been labelled benign. The 50 earlier captures relabel identically.
- **Port 1884.** In the auth-abuse runs every second benign session is a valid login on 1884
  (`ATTACK_BENIGN_AUTH_EVERY=2`): 278-288 benign against 187-189 attack flows per capture (phase 2: 2 against 185).
- **Topic abuse.** The attacker's benign sessions publish to its allowed topic on the same broker and port 1883.
- **Sweep pairs.** attacker-01 runs no discovery of its own in the scan captures: an ARP pair stays one flow for up to
  120 s of silence, so its discovery would merge with the sweep. The benign flows on the sweep pairs come only from E-BV-5..7.

Effect (E-AUDIT-7): identity-only binary macro-F1 is at most 0.457 (capture), 0.602 (device held out) and 0.631 (family
held out) on the `identity_phase3b_*` splits, limit 0.7. The margin is smaller than in E-AUDIT-5 because three sweeps
against two benign discovery runs in training leave 252 sweep pairs attack-majority; in the capture split they are tied.

### Sweep against benign discovery in 2 s bins (E-TB-3)

Data only, no model. Median (min-max) per bin, counting bins that lie entirely inside the phase.

| Seed | Capture, device, phase | Bins | New flows per bin | Distinct peers per bin | ARP packets per bin |
|---|---|---|---|---|---|
| 7 | scan_host_v3, attacker-01, attack window | 14 | 29 (0-31) | 30 (28-31) | 30 (28-32) |
| 7 | benign_v3, attacker-01, discovery phase | 35 | 17 (13-20) | 9 (7-11) | 7 (6-8) |
| 7 | benign_v3, smart-plug-01, discovery phase | 8 | 9 (8-10) | 8 (7-10) | 7 (6-9) |
| 7 | scan_host_v3, smart-plug-01, discovery phase | 8 | 9 (7-11) | 8 (7-11) | 7 (6-10) |
| 7 | scan_host_v3, attacker-01, outside the window | 76 | 9 (0-12) | 2 (0-4) | 0 (0-4) |
| 11 | scan_host_v3, attacker-01, attack window | 14 | 28 (0-31) | 30 (27-31) | 30 (27-31) |
| 11 | benign_v3, attacker-01, discovery phase | 38 | 15.5 (13-20) | 9 (6-11) | 7 (5-9) |
| 11 | benign_v3, smart-plug-01, discovery phase | 7 | 9 (8-11) | 8 (7-9) | 7 (6-8) |
| 11 | scan_host_v3, smart-plug-01, discovery phase | 7 | 10 (8-11) | 8 (7-10) | 7 (6-9) |
| 11 | scan_host_v3, attacker-01, outside the window | 76 | 9 (0-11) | 2 (0-4) | 0 (0-4) |
| 13 | scan_host_v3, attacker-01, attack window | 14 | 29 (0-31) | 30 (19-31) | 30 (19-32) |
| 13 | benign_v3, attacker-01, discovery phase | 36 | 17 (14-20) | 9 (7-12) | 7 (6-9) |
| 13 | benign_v3, smart-plug-01, discovery phase | 8 | 9 (8-11) | 8.5 (7-9) | 7.5 (6-8) |
| 13 | scan_host_v3, smart-plug-01, discovery phase | 7 | 9 (8-11) | 9 (6-9) | 8 (5-8) |
| 13 | scan_host_v3, attacker-01, outside the window | 77 | 9 (0-12) | 2 (0-5) | 0 (0-4) |

`distinct_peers` does not overlap between the sweep (at least 19) and discovery (at most 12). `new_flows` does: the sweep's
second round reuses the first round's ARP flows, so 5-6 of its 14 bins open no new flow. Both rates are our settings (25 and
4 probes per second), so this shows that a rate feature can separate these captures, not that it would catch a slow sweep.

## What this does NOT control

- **Identity still carries some information.** The identity lookup now predicts benign for almost every
  flow, which is why its macro-F1 is about 0.45. Attack rates still differ between identities (none for the
  sensor, about a quarter for attacker-01), so ranking flows by identity gives ROC-AUC 0.62-0.70 (device) and
  0.71-0.74 (IP pair). The test says identity cannot reproduce the labels, not that it is uninformative.
- **Benign discovery and scan_host look the same per flow**: one ARP request per host. Only rate over time
  separates them, so scan_host has to be judged on time bins (ADR-008), not on single flows (numbers in E-TB-3 above).
- The benign phase's session rate (about 5 per second) is chosen for label balance, not for realism.

- Protocol/port still correlate with the family by design: UDP/9999 occurs only in attacks, and 1884 is
  benign-majority only in the phase-3 auth-abuse runs; the shortcut audit must ablate port/protocol categories (ADR-009 item 4).
- Attack payload sizes are fixed per family (64-byte UDP, 56-byte ICMP payload); flagged for
  randomisation in later versions.
- Containers share one kernel TCP/IP stack (risk R2).

## Evidence

Counts of benign and attack flows per identity are in the registry rows `E-WS1-*` and the
manifests' `labels.counts`; `testbed/orchestration/summarize_run.py <manifest>` reprints them.
