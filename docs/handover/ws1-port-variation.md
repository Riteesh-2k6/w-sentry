# WS1 hand-over: broker validation and port-variation pilot (2026-12-21)

Branch `v2-ws1-port-variation`. Registry rows `E-BV-*`, `E-PORT-1..3`. All runs from WSL as one
session per batch: `bash testbed/orchestration/run_batch.sh <duration> <scenario>...` (set
`SHARED=/mnt/c/.../iot-edge-firewall-v2` to copy each raw directory to the shared checkout; every
PCAP of this phase is there under `dataset/raw/<exp_id>/`).

## Testbed changes

| File | Change |
|---|---|
| `testbed/attackers/attack.py` | `ATTACK_FAMILY=none`: no attack, only the benign phases (no `*_begin/_end` event); `BENIGN_MQTT_PORT` for the benign phase |
| `testbed/network/docker-compose.yml` | env knobs, defaults unchanged: `BROKER_PORT` (sensor, plug, attacker benign phase), `MQTT_ALT_PORT` (broker adds a second anonymous listener with the same ACL; 1883 stays open), `MODBUS_PORT`, `COAP_PORT` |
| `testbed/devices/*.py`, `attack.py` | each JSON log line is written in one call. Before, `print()` under `python -u` wrote the text and the newline separately, so the paho network thread's `connected` event and the main thread's next event shared one line (found by E-BV-*-fail; the orchestrator's window parser would raise on such a line in an attacker log) |
| `testbed/orchestration/run_experiment.py` | stops containers before collecting logs (tcpdump's exit statistics land in `gateway.log`), records `services` (compose state and exit code per service) in the manifest. Devices exit 137 (compose stop timeout, Python ignores SIGTERM as PID 1); the gateway exits 0 |
| `testbed/orchestration/validate_benign_run.py` | broker / pure-benign validation (traffic, capture, label, manifest checks), exit 1 on any failure |
| `testbed/orchestration/make_port_variation.py`, `testbed/scenarios/pv_flood_*.json` | the 15 port-variation scenarios |
| `testbed/scenarios/benign_all_devices_with_attacker_idle.json`, `benign_all_devices_alt_ports.json` | new pure-benign scenarios |

## Broker validation (decision 5)

See the `E-BV-*` rows. The first four runs failed only the log-integrity check (two events on one
device log line); after the logger fix the re-runs pass every check. Validation reports:
`experiments/results/E-BV/<exp_id>.json`.

## Port variation (decision 4)

Verdict and design: `docs/dataset-documentation/port-shortcut.md`. Short: no port effect for
flood_tcp on per-flow baselines (recall 1.000 familiar and unseen, port feature removal changes
nothing, port category alone macro-F1 <= 0.52), but the family is at ceiling because its flow shape
is unique, so no generalisation claim.

| exp_id | seed | attack port | benign ports | attack / benign flows |
|---|---|---|---|---|
| exp_20261221T155934Z_pv_flood_s7_p1883 | 7 | 1883 (open) | standard | 440 / 36 |
| exp_20261221T160211Z_pv_flood_s7_p8080 | 7 | 8080 | alternate | 440 / 36 |
| exp_20261221T160430Z_pv_flood_s7_p502 | 7 | 502 | standard | 440 / 36 |
| exp_20261221T160648Z_pv_flood_s7_p9999 | 7 | 9999 (B) | alternate | 455 / 36 |
| exp_20261221T160915Z_pv_flood_s7_p50000 | 7 | 50000 (B) | standard | 434 / 39 |
| exp_20261221T161341Z_pv_flood_s11_p1883 | 11 | 1883 (open) | alternate | 435 / 38 |
| exp_20261221T161601Z_pv_flood_s11_p8080 | 11 | 8080 | standard | 438 / 37 |
| exp_20261221T161822Z_pv_flood_s11_p502 | 11 | 502 | alternate | 431 / 39 |
| exp_20261221T162046Z_pv_flood_s11_p9999 | 11 | 9999 (B) | standard | 440 / 37 |
| exp_20261221T162309Z_pv_flood_s11_p50000 | 11 | 50000 (B) | alternate | 454 / 38 |
| exp_20261221T162529Z_pv_flood_s13_p1883 | 13 | 1883 (open) | standard | 456 / 38 |
| exp_20261221T162750Z_pv_flood_s13_p8080 | 13 | 8080 | alternate | 460 / 37 |
| exp_20261221T163012Z_pv_flood_s13_p502 | 13 | 502 | standard | 462 / 38 |
| exp_20261221T163226Z_pv_flood_s13_p9999 | 13 | 9999 (B) | alternate | 449 / 37 |
| exp_20261221T163444Z_pv_flood_s13_p50000 | 13 | 50000 (B) | standard | 461 / 38 |

Every capture: attack flows = attacker log `sent` (1:1), every attack flow's destination port is
the configured one, window from the attacker log (20.00-20.04 s), gateway exit 0. In
alternate-port runs the benign flows go to 18830 / 1502 / 15683 and 1884 (auth), as configured.

## Open for Members 2 and 3

- `models/common/data.py` gained `data.exclude_features` (used by E-PORT-3); results record
  `schema_version` 0.1.0 because the flow loader reads the 0.1.0 column list (identical feature
  columns to 0.1.1, the extractor version of these flows). Decision 3's schema-version regression
  test should cover this path too.
- Rerun `models.audit.port_variation` on the time-bin representation and with the TCN, and repeat
  the design for mqtt_auth_abuse, flood_udp and scan_port with hard benign controls (see the
  "adequate" list in port-shortcut.md).
- The E-PORT captures and the four new benign captures are not yet in any identity split
  (decision 6 belongs to the identity track).
