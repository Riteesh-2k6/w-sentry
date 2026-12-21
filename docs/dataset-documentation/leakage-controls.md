# Leakage controls in the testbed dataset (ADR-009)

Status 2026-12-21. Scope: what the testbed generator does so that a device address, role or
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

## What this does NOT control

- Protocol/port still correlate with the family by design (1884 and UDP/9999 appear mostly in
  attacks). The attacker's benign sessions include one 1884 session each, which weakens but does
  not remove this; the shortcut audit must ablate port/protocol categories (ADR-009 item 4).
- Attack payload sizes are fixed per family (64-byte UDP, 56-byte ICMP payload); flagged for
  randomisation in later versions.
- Containers share one kernel TCP/IP stack (risk R2).

## Evidence

Counts of benign and attack flows per identity are in the registry rows `E-WS1-*` and the
manifests' `labels.counts`; `testbed/orchestration/summarize_run.py <manifest>` reprints them.
