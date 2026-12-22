# Hand-over: phase-3 captures of the last four families (`v2-ws1-phase3-families`)

Date: 2026-12-22. Owners: Member 1 with Member 3. Registry: E-WS1-18..29, E-TB-3, E-AUDIT-7a-d, E-QC-4.

## Result

All attack families now exist under the phase-3 identity controls. The identity test passes on the three
`identity_phase3b_*` splits at the unchanged threshold of 0.7: identity-only binary macro-F1 is at most 0.457 (capture),
0.602 (device held out) and 0.631 (family held out). The two held-out splits pass with less margin than in E-AUDIT-5,
because the IP pair still identifies most scan_host flows (see "Weak spot").

## Captures

Run from commit `43523b7`. Reports: `experiments/results/E-WS1-v3b/`. PCAPs: main V2 checkout, `dataset/raw/<exp_id>/`.
Every applicable check passes and no run failed. Pairs are attack / benign flows.

| Row | exp_id | Seed | Attack | Benign | Attacker log | All attacker-01 flows | Attacker-broker pair | Attacker to port 1884 |
|---|---|---|---|---|---|---|---|---|
| E-WS1-18 | `exp_20261222T054051Z_attack_flood_udp_v3` | 7 | 504 | 1151 | sent=510 | 504 / 586 | 504 / 473 | 0 / 24 |
| E-WS1-19 | `exp_20261222T055524Z_attack_flood_udp_v3_s11` | 11 | 498 | 1147 | sent=500 | 498 / 582 | 498 / 465 | 0 / 24 |
| E-WS1-20 | `exp_20261222T055845Z_attack_flood_udp_v3_s13` | 13 | 488 | 1154 | sent=492 | 488 / 593 | 488 / 481 | 0 / 24 |
| E-WS1-21 | `exp_20261222T055148Z_attack_scan_host_v3` | 7 | 254 | 1174 | arp_probes=448, icmp_probes=1 | 254 / 579 | 1 / 467 | 0 / 24 |
| E-WS1-22 | `exp_20261222T061632Z_attack_scan_host_v3_s11` | 11 | 254 | 1167 | arp_probes=448, icmp_probes=1 | 254 / 572 | 1 / 471 | 0 / 24 |
| E-WS1-23 | `exp_20261222T062001Z_attack_scan_host_v3_s13` | 13 | 254 | 1078 | arp_probes=432, icmp_probes=1 | 254 / 508 | 1 / 410 | 0 / 21 |
| E-WS1-24 | `exp_20261222T054831Z_attack_mqtt_auth_abuse_v3` | 7 | 187 | 1122 | tried=187, refused=187 | 187 / 557 | 187 / 511 | 187 / 278 |
| E-WS1-25 | `exp_20261222T060201Z_attack_mqtt_auth_abuse_v3_s11` | 11 | 189 | 1143 | tried=189, refused=189 | 189 / 576 | 189 / 525 | 189 / 288 |
| E-WS1-26 | `exp_20261222T060526Z_attack_mqtt_auth_abuse_v3_s13` | 13 | 188 | 1121 | tried=188, refused=188 | 188 / 559 | 188 / 499 | 188 / 279 |
| E-WS1-27 | `exp_20261222T054517Z_attack_mqtt_topic_abuse_v3` | 7 | 15 | 1145 | rounds=15, denied_ops_attempted=60 | 15 / 582 | 15 / 465 | 0 / 24 |
| E-WS1-28 | `exp_20261222T060850Z_attack_mqtt_topic_abuse_v3_s11` | 11 | 14 | 1137 | rounds=14, denied_ops_attempted=56 | 14 / 575 | 14 / 467 | 0 / 24 |
| E-WS1-29 | `exp_20261222T061234Z_attack_mqtt_topic_abuse_v3_s13` | 13 | 15 | 1145 | rounds=15, denied_ops_attempted=60 | 15 / 588 | 15 / 471 | 0 / 24 |

The UDP flood has slightly fewer flows than datagrams because random source ports repeat; packets match the log exactly.
The sweep's 30 s bound cuts its second round short, as in phase 2. In seed 13 of scan_host (E-WS1-23) the MQTT clients
stalled for some seconds after the attack window; the cause is not identified.

## Weak spot: sweep pairs

Only the three benign runs have attacker-01 contacting every LAN host. The held-out splits train on two of them and on three
sweeps, so 252 pairs have 3 attack and 2 benign flows. The capture split has 2 and 2: it passes on a tie, and calling the
tied pairs attack would give 0.582. Two or more extra benign runs with `ATTACK_DISCOVERY_CIDR` would fix this. The splits
were written and committed (`e017bb7`) before the audit ran and were not changed afterwards.

## For Member 3

- In 2 s bins `distinct_peers` separates the sweep (19-31) from benign discovery (6-12); `new_flows` does not, because the
  second round opens no new flow. Both rates are testbed settings. Table: `docs/dataset-documentation/leakage-controls.md`.
- mqtt_topic_abuse has 14-15 attack flows per capture, so per-flow results for it will be noisy.
- UDP/9999 occurs only in attacks.
- The DAE was not rerun. It stays NOT VALIDATED.

## What changed

| Path | Change |
|---|---|
| `testbed/attackers/attack.py`, `docker-compose.yml` | the UDP flood honours `ATTACK_SPORTS`; `ATTACK_BENIGN_AUTH_EVERY` (default 25, as before) |
| `testbed/orchestration/make_identity_v3.py` | the four scenarios, three seeds each |
| `feature-extractor/python/label_join.py`, `models/common/data.py` | `attacker_port_range` applies to TCP and UDP only; the 50 earlier captures relabel identically |
| `testbed/orchestration/report_attack_run.py`, `scan_vs_discovery.py` | per-run integrity report; the E-TB-3 numbers |
| `experiments/splits/identity_phase3b_*.json`, `experiments/configs/audit_identity_phase3b.json` | new splits and audit config; `identity_phase3_*` untouched |
| `models/tests/test_audit.py` | `[phase3b]` case, no xfail |

## Choices

- The new splits drop the four phase-2 captures of these families instead of keeping both versions, because the old ones have
  the light benign phase.
- `attacker_port_range` is set only for the UDP flood. ARP and ICMP have no ports, and the MQTT tools use kernel ports.
- attacker-01 runs no discovery in the scan captures: its ARP flows would merge with the sweep (120 s idle timeout). The plug
  does the benign discovery there.

## Reproduce

```
python testbed/orchestration/make_identity_v3.py
bash testbed/orchestration/run_batch.sh 150 attack_flood_udp_v3 ...      # inside WSL; 160 for attack_scan_host_v3*
python testbed/orchestration/report_attack_run.py dataset/manifests/<exp>.json --out experiments/results/E-WS1-v3b
python testbed/orchestration/scan_vs_discovery.py <scan exp> <benign exp> --out <file.json>
python -m models.audit.identity_explains_labels --config experiments/configs/audit_identity_phase3b.json
```
