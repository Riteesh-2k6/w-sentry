# Port shortcut investigation (E-PORT-1..3, ADR-009, approved decision 4)

Status 2026-12-21, pilot (3 seeds, one attack family). Question: does the detector learn the attack
port instead of the attack behaviour?

## Verdict

**No port shortcut is measurable for `flood_tcp` on per-flow features, and the pilot cannot rule
one out for other families. Attack generalisation can NOT be claimed yet.**

- Familiar vs unseen attack ports: attack recall 1.000 vs 1.000 for RF, LightGBM and logistic
  regression, trained on a fixed port (1883) or on three ports (1883, 8080, 502), mean over seeds
  7/11/13, std 0.000 (`experiments/results/E-PORT-2/summary.csv`). Held-out ports 9999 and 50000
  (never in any training set): recall 1.000 for every model and condition.
- Removing the only port-derived feature (`dst_port_category`) changes nothing: macro-F1 1.000
  (logreg multi 0.9995 ± 0.0007 with and without it) (`E-PORT-3/summary.csv`, `no_port` rows).
- The port category alone cannot stand in for the label in this data: a model that sees only
  `dst_port_category` scores macro-F1 0.515 ± 0.001 (fixed) and 0.251 ± 0.001 / 0.515 (multi,
  trees / logreg), with benign FPR up to 0.69, because benign MQTT, CoAP and the attacker's own
  benign sessions share the attack ports' category (`port_only` rows).
- Benign-port control: no model flags benign services moved to alternate ports (MQTT 18830,
  Modbus 1502, CoAP 15683): FPR on alternate-port benign flows 0.000 for every full-feature
  model, so "unusual port" does not mean "attack" to them. The one benign false positive in the
  whole pilot is logreg/multi seed 13, 1 of 114 standard-port benign flows (capture s13 port 502).
- The effect being measured is zero and the spread across seeds is zero, so the 3-seed pilot
  was not expanded (decision 4: expand only if variability requires it).

**Why this does not settle the question.** The result is at ceiling. A SYN-flood flow (one SYN,
then the target's SYN-ACK/RST, no payload) has a shape no benign flow in the testbed has, so any
of the three models separates it on flag and size counts without needing the port. A detector can
be port-blind here and still rely on a different shortcut: "the only short payload-free TCP flows
are attacks". The pilot shows the port is not needed for this family; it does not show that the
model learned flood behaviour in a way that transfers.

## Design (what changed between runs: only ports)

| Factor | Values |
|---|---|
| Attack | flood_tcp from attacker-01 (10.10.1.66) to the broker host 10.10.2.10, 50 pps, 20 s, attacker benign MQTT phase 20 s before and after (`ATTACK_BENIGN_PHASE=1`) |
| Attack port | set A {1883, 8080, 502}, set B {9999, 50000}; 1883 is open on the target (SYN, SYN-ACK, attacker RST), all others closed (SYN, RST) |
| Benign-port control | every other run (global index odd): broker adds anonymous listener 18830 (same ACL; 1883 stays open), sensor/plug/attacker benign phase use it, Modbus 1502, CoAP 15683 |
| Seed s in {7, 11, 13} | attacker `ATTACK_SEED=s`, benign devices `10*s+k`, model `random_state=s` |
| Captures | 15 = 3 seeds x 5 ports, 90 s requested, 107.6-113.8 s captured, 431-462 attack flows each (= attacker log `sent`, 1:1), 36-39 benign flows |
| Splits | capture level (ADR-004), `experiments/splits/port_{fixed,multi}_s{seed}.json`: train = the other two seeds' captures whose port is in the condition's set, test = all 5 captures of seed s. No capture is split. |
| Models | RF (200 trees), LightGBM (200, min_child_samples 2), logistic regression; class_weight balanced; per-flow features of flow schema 0.1.0's column list (flows extracted with extractor/schema 0.1.1); identifiers (ip, port_a/port_b, flow_id, times) never enter (`models/audit/identity.check_features`) |
| Feature sets | all; no_port (minus `dst_port_category`); port_only (`dst_port_category` alone) |

Conditions map to the decision's list: (a) fixed = train {1883}; (b) multiple = train set A;
(c) unseen evaluation ports = set B, never trained on (and, for the fixed model, 8080 and 502 too);
(d) port-feature exclusion = `no_port`. `port_only` is an added identity-style control (like E-AUDIT-1).

## What "adequate" still needs before a generalisation claim

1. **Families where the port is the main difference between attack and benign**: mqtt_auth_abuse
   (1884) against benign authenticated sessions on a moved auth listener; flood_udp across ports
   with benign UDP (CoAP) on the same ports; scan_port over shifted ranges (expected at ceiling for
   the same reason as the flood: every probe is SYN then RST, so it was skipped in this pilot).
2. **Hard benign controls** so that flow shape alone is not a label proxy: benign connection
   failures (a client retrying a closed or restarting service), short health-check sessions,
   port-knocking-like legitimate patterns.
3. **Other representations**: time bins (ADR-008) and the TCN. The time-bin schema has no port
   identity (only `distinct_dst_ports`, a fan-out count), so the same port-variation captures can
   be rerun there unchanged.
4. **Rate and payload randomisation per run** (flood rate, payload size), attacks from other
   identities (E-WS1-07) on varied ports, and an external dataset (IoT-23, ADR-010).

## Reproduce

```
python testbed/orchestration/make_port_variation.py            # writes testbed/scenarios/pv_*.json
bash testbed/orchestration/run_batch.sh 90 pv_flood_s7_p1883 ... # inside WSL, one session
python -m models.audit.port_variation --config experiments/configs/port_variation.json
```

The driver is deterministic: a second run reproduced every number (commit 84d0e19).
