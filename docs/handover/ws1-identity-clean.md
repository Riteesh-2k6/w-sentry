# Hand-over: identity-clean captures and splits (`v2-ws1-identity-clean`)

Date: 2026-12-22. Owners: Member 1 with Member 3. Answers the blockers in
`docs/handover/ws3-identity-splits.md`. Registry: E-WS1-08..17, E-BV-5..7, E-AUDIT-5a-d, E-QC-3, E-AUDIT-6.

## Result in one line

The identity test passes on all three phase-3 splits at the unchanged threshold: identity-only binary
macro-F1 is at most 0.449 (capture), 0.446 (device held out), 0.446 (family held out) and 0.450 pooled,
against 0.7. In phase 2 it was 0.849, 0.790, 0.777 and 0.825.

## How to read that pass

The lookup now predicts benign for nearly every flow, because benign flows outnumber attack flows on every IP
pair (direction ignored). It cannot reproduce the labels, but identity is not uninformative: attack rates
still differ by device, and ranking flows by identity gives ROC-AUC 0.62-0.70 (device_id) and 0.71-0.74 (IP
pair). The audit now reports that number next to macro-F1; it decides nothing.

## Captures

All ran from commit `c2da91c`; numbers are in the registry rows, reports in `experiments/results/E-WS1-v3/`
and `experiments/results/E-BV/`. PCAPs are in the main V2 checkout under `dataset/raw/<exp_id>/`.

| Rows | Scenario | Seeds | Attack flows | Benign flows on the same IP pair |
|---|---|---|---|---|
| E-WS1-08, -09, -10 | `attack_syn_flood_v3` | 7, 11, 13 | 227, 207, 213 | 471, 473, 472 |
| E-WS1-11, -12, -13 | `attack_from_plug_to_broker` | 7, 11, 13 | 228, 207, 219 | 143, 160, 143 |
| E-WS1-14 | `attack_from_poller_scan` | 7 | 200 | 199 |
| E-WS1-15 | `attack_port_scan_v3` | 7 | 200 | 460 |
| E-WS1-16 | `attack_flood_icmp` (rerun, one echo id) | 7 | 1 (518 + 518 packets) | 23 |
| E-WS1-17 | `attack_flood_icmp_v3` | 7 | 1 (220 + 220 packets) | 457 |
| E-BV-5, -6, -7 | `benign_all_devices_v3` | 7, 11, 13 | none | all 16 validator checks pass |

Every flood or scan log count equals the number of attack flows (ICMP: the number of request packets). No run failed.
Inside a single plug capture attack flows still outnumber the plug's benign broker sessions; the balance comes
from the plug's sessions in the other captures of a split. A split with only plug captures would not be balanced.

## What changed

| Path | Change |
|---|---|
| `testbed/attackers/attack.py` | `BENIGN_MIX` heavy benign phase, `ATTACK_SPORTS` source-port range, one ICMP echo id per flood (`ICMP_RANDOM_ID=1` restores the old behaviour) |
| `testbed/devices/discovery.py` | slow benign ARP/ICMP discovery (new) |
| `testbed/devices/{temp_sensor,smart_plug,plc_poller,coap_client}.py` | knobs for short sessions; defaults unchanged |
| `testbed/network/docker-compose.yml` | the matching variables, all off by default; the poller can run `attack.py`; the poller and CoAP client can serve Modbus and CoAP upstream |
| `testbed/orchestration/make_identity_v3.py` | writes the 12 new scenarios |
| `label_join.py`, `quality_checks.py`, `models/common/data.py`, `run_experiment.py` | optional `attacker_port_range` on a label window; windows without it behave as before |
| `experiments/splits/identity_phase3_*.json`, `experiments/configs/audit_identity_phase3.json` | the splits and E-AUDIT-5 |
| `models/tests/test_audit.py` | `[phase3]` case without xfail; `[phase1]` and `[phase2]` untouched; a test that pins the threshold and views across the three configs |

## Deviations from the plan

- The poller scans the PLC, not the broker, and attacker-01's benign CoAP and Modbus sessions go to upstream
  endpoints, not to the CoAP device and the PLC. In both cases the planned pair shares a subnet, so the gateway
  would not have captured it.
- `label_join` needed the port range. Without it, the plug's concurrent MQTT sessions (9-10 per window) and the
  poller's Modbus sessions would have been labelled attack.
- E-WS1-07 (plug floods 10.10.2.22) and E-WS1-03 (random echo ids) are in no phase-3 split: the first has an
  attack-only pair, the second becomes 517 flows on schema 0.2.0.

## Open

1. Benign discovery and scan_host are the same single ARP packet per flow. Evaluate scan_host on time bins.
2. The time-bin TCN has not been rerun on these splits.
3. scan_host, flood_udp and the MQTT abuses still come from the phase-2 captures, which have the light benign phase
   (21-25 benign attacker-broker flows each). Rerun them with the v3 background before a multi-class result.
4. One seed for the poller scan, port scan and ICMP flood.

## DAE

E-AUDIT-6 (criteria unchanged from E-AUDIT-2, on `identity_phase3_capture`): one of the two criteria is met, so
the DAE stays **NOT VALIDATED**. Removing proto and dst_port_category costs no attack ROC-AUC (largest drop 0.0003
flow, 0.001 window; limit 0.05): met. A device held out of training is flagged more often than when seen, by 0.168
on average (flow) and 0.133 (window; limit 0.10): not met. Details: `docs/model-cards/dae_shortcut_audit.md`.

The audit script gained `--jobs`; on the same flows the old and new scripts write a byte-identical `summary.json`.
The committed E-AUDIT-2 numbers came from schema 0.1.0 flows. Rerun on flows from the current extractor (which no
longer emits the final-ACK flows) they shift: mean gap 0.133 flow and 0.283 window, instead of 0.148 and 0.222. The
verdict is the same. E-AUDIT-2 was left as committed.

## Reproduce

```
python testbed/orchestration/make_identity_v3.py
bash testbed/orchestration/run_batch.sh 140 <scenario> ...        # inside WSL, see deployment/wsl/README.md
python feature-extractor/python/flowmeter.py dataset/raw/<exp>/<exp>.pcap dataset/processed/<exp>/flows.csv
python feature-extractor/python/label_join.py dataset/manifests/<exp>.json --no-manifest-update
python -m models.audit.identity_explains_labels --config experiments/configs/audit_identity_phase3.json
python -m models.audit.dae_shortcut_audit --config experiments/configs/audit_dae_shortcut_phase3.json
python -m pytest models/tests -q; python -m pytest feature-extractor/tests -q
```
