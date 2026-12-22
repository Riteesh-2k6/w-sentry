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

## What this does NOT control

- **Identity still carries some information.** The identity lookup now predicts benign for almost every
  flow, which is why its macro-F1 is about 0.45. Attack rates still differ between identities (none for the
  sensor, about a quarter for attacker-01), so ranking flows by identity gives ROC-AUC 0.62-0.70 (device) and
  0.71-0.74 (IP pair). The test says identity cannot reproduce the labels, not that it is uninformative.
- **Benign discovery and scan_host look the same per flow**: one ARP request per host. Only rate over time
  separates them, so scan_host has to be judged on time bins (ADR-008), not on single flows.
- The benign phase's session rate (about 5 per second) is chosen for label balance, not for realism.

- Protocol/port still correlate with the family by design (1884 and UDP/9999 appear mostly in
  attacks). The attacker's benign sessions include one 1884 session each, which weakens but does
  not remove this; the shortcut audit must ablate port/protocol categories (ADR-009 item 4).
- Attack payload sizes are fixed per family (64-byte UDP, 56-byte ICMP payload); flagged for
  randomisation in later versions.
- Containers share one kernel TCP/IP stack (risk R2).

## Evidence

Counts of benign and attack flows per identity are in the registry rows `E-WS1-*` and the
manifests' `labels.counts`; `testbed/orchestration/summarize_run.py <manifest>` reprints them.
