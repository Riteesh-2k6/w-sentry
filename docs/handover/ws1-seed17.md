# Hand-over: seed-17 test set (`v2-ws1-seed17`)

Date: 2026-12-22. Owner: Member 1. Registry: E-WS1-30..37.

## Result

Eight captures for the confirmatory M3 test (H1a', `experiments/configs/m3_tcn_h1a_protocol.md` on `v2-ws3-h1a`).
All pass their checks, and the reference extractor (v2 `b9adf66`) and the streaming one give byte-identical `flows.csv`
(8 of 8). No model has read them.

Ordering: the protocol was committed in `9784181` at 11:26:06Z; the first capture started at 11:27:16Z (2026-12-22, UTC).

| Row | exp_id | Start (UTC) | Attack | Benign | pcap sha256 |
|---|---|---|---:|---:|---|
| E-WS1-30 | `exp_20261222T112716Z_benign_all_devices_v3_s17` | 11:27:16Z | 0 | 1375 | `78812aeccbef` |
| E-WS1-31 | `exp_20261222T113031Z_attack_syn_flood_v3_s17` | 11:30:31Z | 210 | 1133 | `bd6dfc8a2a5e` |
| E-WS1-32 | `exp_20261222T113350Z_attack_flood_udp_v3_s17` | 11:33:50Z | 388 | 1142 | `4648ecbe84d2` |
| E-WS1-33 | `exp_20261222T113715Z_attack_flood_icmp_v3_s17` | 11:37:15Z | 1 | 1136 | `db5240f9a71d` |
| E-WS1-34 | `exp_20261222T115631Z_attack_scan_host_v3_s17` | 11:56:31Z | 254 | 1171 | `b7385a31987c` |
| E-WS1-35 | `exp_20261222T115956Z_attack_mqtt_auth_abuse_v3_s17` | 11:59:56Z | 188 | 1123 | `7a94ab44a0f8` |
| E-WS1-36 | `exp_20261222T120319Z_attack_mqtt_topic_abuse_v3_s17` | 12:03:19Z | 15 | 1142 | `63b9682e2569` |
| E-WS1-37 | `exp_20261222T120638Z_attack_port_scan_v3_s17` | 12:06:38Z | 200 | 1121 | `3aab83e875eb` |

PCAPs and logs: `C:\Users\Riteesh\Programming\iot-edge-firewall-v2\dataset\raw\<exp_id>\` (PCAP hashes checked after the copy).
Manifests (absolute windows, capture span, `labels` block): `dataset/manifests/`. Run reports:
`experiments/results/E-WS1-s17/`. Quality report: `docs/dataset-documentation/quality_report_2026-12-22_seed17.md`.
`dataset/processed/` is git-ignored: run both `flowmeter.py` and `label_join.py` on each PCAP to rebuild it.

## Differences from seeds 7/11/13

- Scenarios are new `*_v3_s17.json` files that differ from the seed-7 ones only in the seeds. `make_identity_v3.py` writes them.
  No seed-7 file changed.
- `attack_from_plug_to_broker` and `attack_from_poller_scan` were not captured: the set is one capture per family.
- Slower attack rates: UDP flood 388 datagrams (seeds 7/11/13: 492-510), ICMP flood 179 echo requests (seed 7: 220).
  SYN flood (210) is in the earlier range. The cause was not measured; host load is a guess.
- `attack_port_scan_v3_s17` needed a second attempt (Docker Hub timeout before any traffic), so it is last in time order.
  The failed attempt left only logs, which are not committed.
- `report_attack_run.py` gained the attacker-log check for flood_tcp, scan_port and flood_icmp, so all seven attack
  captures go through one report.
- `models/tests` was not run here (no pandas or scikit-learn; the repo `.venv` points at a missing Python).
  `feature-extractor/tests`: 11 pass. No model code changed.

## Reproduce

```
python testbed/orchestration/make_identity_v3.py
bash testbed/orchestration/run_batch.sh <duration> <scenario>_s17     # inside WSL; durations are in the registry rows
python testbed/orchestration/report_attack_run.py dataset/manifests/<exp>.json --out experiments/results/E-WS1-s17
python testbed/orchestration/validate_benign_run.py dataset/manifests/<benign exp>.json
```
