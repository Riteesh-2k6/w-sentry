# PROJECT_STATUS.md

Every member updates their block at least weekly. Dates are absolute (YYYY-MM-DD).

## Milestone tracker

| Milestone | Status | Notes |
|---|---|---|
| M1 Foundation | mostly done (2026-12-21) | repo, workstreams, ADRs, vertical slice ran end to end (E000), paper skeleton, literature matrix, dataset audit. Open: feature schema review by Member 2, remote repo |
| M2 Data and model prototypes | not started | |
| M3 Scientific evaluation | not started | |
| M4 System integration | not started | |
| M5 Final research and validation | not started | |

## Member 1: virtual testbed and dataset engineer

- Current work: label-join hand-off (task 4) and more attack families (flood_udp, scan_host, arp_spoof).
- Completed: compose topology, device base image, sensor behaviour model, orchestrator, scenario `benign_temp_sensor`, slice end to end (E000). 2026-12-21: added smart plug (MQTT command/response), PLC (Modbus TCP server + upstream poller), CoAP device (aiocoap observable server + upstream client), each a seeded, JSON-logging compose service; scenario `benign_all_devices` ran 120 s with all three protocols captured (E001); attacker container (`testbed/attackers/`, Scapy SYN flood + stdlib port scan, iot_lan only, env-bounded rate/window); scenarios `attack_syn_flood` and `attack_port_scan` ran 60 s each (E002, E003) with 100% of attack flows inside the attacker-logged window.
- Blockers: none. Docker Desktop stays broken on this laptop; the reference host is WSL2 Ubuntu (`deployment/wsl/`).
- Findings:
  - A Linux bridge delivers unicast only to the destination port, so the gateway captures a flow only when it routes through the gateway. IoT device servers therefore sit on `iot_lan` and their peers (broker, Modbus poller, CoAP client) sit upstream, so every protocol exchange crosses the gateway (E001). An iot_lan-to-iot_lan exchange would not be captured.
  - pymodbus 3.9 removed `zero_mode`; its slave context is one-based over a zero-based datablock. Writing the datablock directly shifts values the client reads. Drift writes now go through the context with an internal-flag logging subclass (E001-fail, fixed).
  - Attacker container starts ~2.4 s after the gateway, so the real attack window is offset ~22-42 s while the scenario declares 20-40 s relative to capture start. 100% of attack flows fall inside the attacker's own logged window (flood_begin/scan_begin .. end). The label-join (task 4) should use the attacker log's absolute window, or widen the scenario window by the startup gap. Carried from E000: Docker 28+ bridge-netfilter drop; WSL distro stops ~30 s after the last session; first full build ~4 min over 9p, later runs ~2 min.
- Next: hand E001-E003 manifests + labelled windows to Member 2 for the label-join; add flood_udp / scan_host / arp_spoof; consider aligning the attacker start to capture start in the orchestrator so scenario offsets are exact.

## Member 2: feature engineering and dataset research

- Current work: dataset pipeline on top of the extractor (2026-12-21): schema 0.1.1, label join, split manifests and sequence builder, quality checks. Commands: `feature-extractor/README.md`.
- Completed: schema draft and stdlib flow meter with self-check; public dataset audit (`docs/dataset-documentation/dataset-audit.md`, `dataset/registry/datasets.json`). 2026-12-21: schema 0.1.1 holds FIN-closed flows for the final ACK (E004, E000 artefact gone, re-extraction byte-identical); `label_join.py` (E005: device_id by ip_a, attack iff attacker-target IP pair and closed-interval overlap with the window, attacker-log window by default, counts written to each manifest under `labels`); `sequences.py` + `experiments/splits/README.md` + `example_unseen_family.json` (E006: per-split chronological windows, feature columns only, identifiers separate, self-check for exp straddling and split time overlap); `quality_checks.py` and `docs/dataset-documentation/quality_report_2026-12-21.md` (E007: all checks pass on E001-E003); `tests/test_pipeline.py` covers the window edge rule and the leak assertion.
- Findings (2026-12-21):
  - The declared 20-40 s flood window would label 53 of 437 E002 flood flows benign; the attacker log window covers 100%. The join uses the log when present and records the source in the manifest, so the orchestrator fix Member 1 mentioned is optional for labelling.
  - Benign devices hold one long-lived session per capture (1-3 flows in 60-120 s), so with N=32 only attacker-01 yields windows (train 51, test 247, val 0). A device-sequence model has nothing benign to learn from until captures are longer, the device models reconnect or publish on fresh connections, or N is reduced; needs a decision with Members 1 and 3.
  - Dataset audit (earlier today): only Gotham 2025, IoT-23 and Edge-IIoTset have PCAPs, label granularity and a licence confirmed on their own pages (CC BY 4.0); CICIoT2023 has PCAPs but no stated licence or PCAP-to-label mapping; MU-IoT is all rights reserved; UNSW IoTraffic and Deakin are benign-only; BoT-IoT and ToN_IoT pages were unreachable (503).
- Blockers: none. The gateway's own `raw/<exp>/manifest.json` copies do not carry the `labels` block (only `dataset/manifests/` does).
- Next: agree benign sequence coverage (capture length, churn, N) with Members 1 and 3; split strategy ADR (cross-device, temporal); packet-event representation; registry with verified licences.

## Member 3: deep learning and model research

- Current work: not started in code. Literature matrix done (`docs/literature-review/literature-matrix.md`, 26 verified, 6 quarantined; `paper/references/verified.bib`).
- Findings (2026-12-21): Flood et al. 2024 and Arp et al. 2022 confirm that row splits on NIDS datasets leak (same-attack flows on both sides); the TCN-for-IDS papers found (Nazre 2024, Miryahyaei 2024, Gao 2026, Mazinani 2026) all use row-level splits on public CSVs, so none is a protocol to copy. Mazinani 2026: INT8 quantisation of a TCN with dynamic padding failed and raised RAM and latency; keep dilations and padding static and test quantisation early.
- Completed: model input/output contract agreed (`gateway/INTERFACES.md`).
- Blockers: no device-level sequences until the slice runs and a public dataset with PCAPs is audited.
- Next: TCN prototype on CICIoT2023 flows (public, labelled) with a capture-level split; autoencoder prototype; baselines.

## Member 4: edge firewall, integration and paper

- Current work: gateway interfaces, UNO Q constraints, paper skeleton.
- Completed: `gateway/INTERFACES.md`, `deployment/arduino-uno-q/CONSTRAINTS.md`, `paper/manuscript/main.tex` (preliminary, no numbers).
- Blockers: UNO Q board not on hand this week to verify nftables and kernel modules.
- Next: policy engine with deterministic rules and a replayable decision log; latency benchmark harness.

## Blockers (shared)

1. Resolved 2026-12-21: Docker Desktop does not start on the main laptop (AF_UNIX error 1920). Ubuntu 26.04 was installed in WSL2 with Docker Engine; `deployment/wsl/setup_ubuntu.sh` reproduces the host.
2. No remote repository yet; large artefact storage (PCAPs) undecided (ADR-003 names a Hugging Face dataset repo as candidate).

## Experiments run

See `EXPERIMENT_REGISTRY.md`: E000-E003 (testbed captures), E004-E007 (Member 2 pipeline runs).
