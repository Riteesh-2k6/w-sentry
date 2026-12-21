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

- Current work: flow schema v0.1.0 and reference extractor (`feature-extractor/python/flowmeter.py`).
- Completed: schema draft, stdlib PCAP flow meter with self-check, public dataset audit (`docs/dataset-documentation/dataset-audit.md`, `dataset/registry/datasets.json`).
- Findings (2026-12-21): only Gotham 2025, IoT-23 and Edge-IIoTset have PCAPs, label granularity and a licence confirmed on their own pages (CC BY 4.0). CICIoT2023 has PCAPs but no stated licence or PCAP-to-label mapping; MU-IoT (Manipur University, IEEE Access 2024) is PCAP+flow labels but "all rights reserved"; UNSW IoTraffic and Deakin are benign-only; BoT-IoT and ToN_IoT pages were unreachable (503). Recommended first three: IoT-23, Gotham 2025, then CICIoT2023 once CIC confirms licence and label provenance.
- Blockers: none.
- Next: packet-event and device-sequence representations; dataset registry with verified licences; split strategy ADR.

## Member 3: deep learning and model research

- Current work (2026-12-21): model research scaffold on `v2-ws3-models`: `models/common` (JSON config, seed control, manifest + flows.csv label join, per-device chronological windows cut per split from a split manifest, scaler fit on train only, metrics incl. PR-AUC/ECE/Brier, results writer with checkpoint sha256), `models/tcn` (causal dilated residual TCN, static padding and dilations, binary and multi-class heads, receptive field printed), `models/autoencoder` (DAE on benign windows, per-feature error, benign-validation threshold), `models/baselines` (RF, LightGBM, logistic regression on per-flow and window-aggregated features). Plan: `docs/architecture/model-plan.md`; model card template: `models/common/MODEL_CARD_TEMPLATE.md`; checks: `models/tests/` (5 pass).
- Completed: literature matrix (26 verified, 6 quarantined); model I/O contract (`gateway/INTERFACES.md`); smoke runs E-SMOKE-1 (TCN vs baselines, capture-level split, unseen scan family) and E-SMOKE-2 (DAE) in `EXPERIMENT_REGISTRY.md`, each reproducing identical numbers on rerun from config + split + seed.
- Findings (2026-12-21): the manifest `start_utc` is the orchestrator wall clock, not the first packet (E002 flows start 100 s after it), so scenario offsets cannot label flows; the loader uses the attacker log's absolute begin/end events and reproduces the registry counts (437 flood_tcp, 2001 scan_port). E001 has 13 flows at 11-15 s and 3 at 155 s, so a time slice of the benign capture yields 3 held-out flows and an empty validation slice; the testbed's long-lived sessions mean "window of N flows per device" is mostly left-padding for benign devices today. Smoke numbers (macro-F1 0.93 TCN, 1.00 RF/LightGBM on windows, 0.78 DAE) are pipeline checks only: one attacker device, 31 benign training flows, shortcut through syn_cnt/rst_cnt/proto. Flood et al. 2024 and Arp et al. 2022 confirm row splits leak; Mazinani 2026: keep TCN dilations and padding static (done).
- Blockers: no data for X1-X12 (model-plan.md) until Member 1 adds families, many short seeded sessions and benign behaviour-change scenarios, and a public dataset (IoT-23 or Gotham 2025, after approval of the download) is through the extractor. Member 2's label join and sequence builder will replace `models/common/data.py` behind the same contract.
- Next: three-seed protocol and spread reporting; per-device DAE thresholds; multi-class run once two families are in training; shortcut audit script (drop feature group, re-test); hand a TCN checkpoint to Member 4 for the edge benchmark.

## Member 4: edge firewall, integration and paper

- Current work: gateway interfaces, UNO Q constraints, paper skeleton.
- Completed: `gateway/INTERFACES.md`, `deployment/arduino-uno-q/CONSTRAINTS.md`, `paper/manuscript/main.tex` (preliminary, no numbers).
- Blockers: UNO Q board not on hand this week to verify nftables and kernel modules.
- Next: policy engine with deterministic rules and a replayable decision log; latency benchmark harness.

## Blockers (shared)

1. Resolved 2026-12-21: Docker Desktop does not start on the main laptop (AF_UNIX error 1920). Ubuntu 26.04 was installed in WSL2 with Docker Engine; `deployment/wsl/setup_ubuntu.sh` reproduces the host.
2. No remote repository yet; large artefact storage (PCAPs) undecided (ADR-003 names a Hugging Face dataset repo as candidate).

## Experiments run

See `EXPERIMENT_REGISTRY.md`. None yet.
