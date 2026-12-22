# Split manifests

A split manifest decides, before any windowing, which captures (and optionally which
devices) feed train, validation and test (ADR-004). The sequence builder
(`feature-extractor/python/sequences.py`) reads it and refuses to build if the same
(experiment, device) time interval would land in two splits.

## Format

```json
{
  "name": "example_unseen_family",
  "description": "why this split exists and which evaluation it serves",
  "schema_version": "0.1.1",
  "window": {"n": 32, "stride": 8},
  "splits": {
    "train": {"exp_ids": ["exp_..."], "device_ids": null},
    "val":   {"exp_ids": ["exp_..."], "device_ids": null},
    "test":  {"exp_ids": ["exp_..."], "device_ids": ["temp-sensor-01"]}
  }
}
```

- `exp_ids`: manifest ids from `dataset/manifests/`. Each must already have
  `dataset/processed/<exp_id>/flows_labelled.csv` (see the commands below).
- `device_ids`: `null` means every device in the capture; a list restricts the split to
  those devices. The same `exp_id` may appear in two splits only with disjoint device
  lists (held-out-device evaluation); the builder asserts it.
- `window`: default N and stride; `--n` / `--stride` on the command line override them.
- `schema_version`: picks the feature columns (role `feature`) from
  `feature-extractor/schema/flow_schema_v<version>.json`. Identifiers never enter the
  feature tensor.

The time-bin builder (`feature-extractor/python/timebins.py`) and the loader's `representation: "timebins"` path read the same format; `window` is ignored there (bins and window length come from `--bin` or the model config).

## Outputs

`dataset/processed/sequences/<name>/<split>.npz` (JSON when numpy is missing), git-ignored:

| key | shape | meaning |
|---|---|---|
| `X` | (windows, n, features) float32 | feature columns only, chronological within the window |
| `feature_names` | (features,) | column order of `X` |
| `device_id`, `exp_id` | (windows,) | one value per window, never mixed |
| `flow_id_min`, `flow_id_max` | (windows,) | flow id range (emission order is not chronological, so min/max) |
| `start_ts`, `end_ts` | (windows,) | window time span, used by the overlap check |
| `label` | (windows,) int | 1 if any flow in the window is attack |
| `family` | (windows,) str | majority attack_family among attack flows, else `none` |

`summary.json` next to them lists window counts per split and every (experiment, device)
with fewer than N flows, which therefore produced no window.

## Commands (from the repo root)

```powershell
python feature-extractor/python/flowmeter.py dataset/raw/<exp_id>/<exp_id>.pcap dataset/processed/<exp_id>/flows.csv
python feature-extractor/python/label_join.py dataset/manifests/<exp_id>.json
python feature-extractor/python/sequences.py experiments/splits/example_unseen_family.json
python feature-extractor/python/quality_checks.py dataset/manifests/<exp_id>.json ... --split experiments/splits/example_unseen_family.json --report docs/dataset-documentation/quality_report_<date>.md
```

`sequences.py ... --check` runs the self-checks without writing files.

## Example: `example_unseen_family.json`

Train on E001 (benign, all devices) and E002 (SYN flood), validate on E000 (benign,
single sensor, recorded earlier), test on E003 (port scan). `scan_port` is unseen at
training time, and every split is a separate capture session, so no time interval is
shared. With N=32 only `attacker-01` has enough flows per capture for a window (benign
devices keep one long-lived session each, 1-3 flows per 60-120 s capture); see
`docs/dataset-documentation/quality_report_2026-12-21.md`.

## Identity-control splits (`identity_*.json`, ADR-009 item 3, approved decision 6)

Phase-2 captures (registry E-WS1-01..07) in which an identity carries both labels: attacker-01
sends benign MQTT before and after each window (E-WS1-01, -02, -03, -04, -05, -06), and
smart-plug-01 launches a SYN flood next to its normal workload (E-WS1-07). E-WS1-04-fail (the
truncated sweep) is left out of every split. The rationale is also in each file's `description`.

| file | train | val | test | what it tests |
|---|---|---|---|---|
| `identity_phase2_capture.json` | E001, E-WS1-01, -02, -04, -05, -07 | E000, E-WS1-03 | E-WS1-06, E003, E002 | capture-level: both attacking identities with both labels in training; mqtt_topic_abuse and scan_port unseen |
| `identity_phase2_device_held_out.json` | every device but smart-plug-01 of E001 and E-WS1-01..07 | E000 | smart-plug-01 in the same captures | an attack (and benign traffic) from a device never seen in training |
| `identity_phase2_family_held_out.json` | E001, E-WS1-02, -03, -04, -05, -06 | E000 | E-WS1-01, E-WS1-07, E002 | flood_tcp unseen, once from a device seen only as benign |

Phase 3 (`identity_phase3_*.json`, `experiments/configs/audit_identity_phase3.json`, E-AUDIT-5): same three
split types on the captures E-WS1-08..17 and E-BV-5..7 plus four phase-2 captures (flood_udp, scan_host and the two
MQTT abuses). Identity-only macro-F1 is 0.449 / 0.446 / 0.446 (threshold 0.7), so these are the
identity-controlled splits to use. `audit_dae_shortcut_phase3.json` holds the E-AUDIT-6 folds built from the capture split.

Phase 3b (`identity_phase3b_*.json`, `experiments/configs/audit_identity_phase3b.json`, E-AUDIT-7): the same three split
types on phase-3 captures only. The four phase-2 captures are replaced by the 12 `_v3` runs E-WS1-18..29; the capture split
trains on seeds 7 and 11 and tests on seed 13. Identity-only macro-F1 is 0.457 / 0.602 / 0.631 (threshold 0.7). Use these for
new work. For scan_host the IP pair is still informative (252 sweep pairs tied or attack-majority in training).

H1a' (`identity_phase3b_h1a.json`, protocol `experiments/configs/m3_tcn_h1a_protocol.md`, E-M3-TCN-8): the confirmatory split.
Train is the train part of `identity_phase3b_capture` plus the ICMP flood 043017Z (16 captures), validation is the seven seed-13
captures, test is one seed-17 capture per family plus benign (8). The test captures did not exist when it was written, so each is a placeholder
`UNRESOLVED:<attack_family>:s17`. `models/common/data.py` refuses to load a part with a placeholder; `python -m models.tcn.h1a` fills
them from the manifests. Identity-only binary macro-F1 of its train part is 0.460. The port scan 042651Z is in no part.

Phase-2 status (E-AUDIT-3, `experiments/configs/audit_identity_phase2.json`): identity still explains the
training labels on all three (max identity-only binary macro-F1 0.849, 0.790, 0.777 > 0.7), because
attack flows outnumber the attacking identities' benign flows about 19:1 and the plug's target pair
and the sweep pairs are attack-only. The splits are sound as capture/device/family splits (E-QC-2:
no shared interval), but not yet identity-controlled; they need the captures listed in
`docs/handover/ws3-identity-splits.md`. Validation yields 0 windows at N=32 (benign devices give
about one flow per capture); use time bins or a smaller N.
