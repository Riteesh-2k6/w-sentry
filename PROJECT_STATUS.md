# PROJECT_STATUS.md

Every member updates their block at least weekly. Dates are absolute (YYYY-MM-DD).

## Milestone tracker

| Milestone | Status | Notes |
|---|---|---|
| M1 Foundation | in progress (started 2026-12-21) | repo, workstreams, ADR-001, vertical slice, paper skeleton |
| M2 Data and model prototypes | not started | |
| M3 Scientific evaluation | not started | |
| M4 System integration | not started | |
| M5 Final research and validation | not started | |

## Member 1: virtual testbed and dataset engineer

- Current work: first vertical slice (temperature sensor -> Mosquitto -> gateway -> PCAP).
- Completed: compose topology, device base image, sensor behaviour model, orchestrator, scenario `benign_temp_sensor`.
- Blockers: Docker Desktop 4.87 fails to start on this laptop (Windows 26H2, error 1920 on AF_UNIX
  socket files under `%LOCALAPPDATA%\Docker\run`). See "Blockers" below. No Ubuntu WSL2 distro installed.
- Findings: none yet from captures.
- Next: run the slice once Docker or WSL2 Ubuntu works; add smart plug, PLC, CoAP device; first attack scenario.

## Member 2: feature engineering and dataset research

- Current work: flow schema v0.1.0 and reference extractor (`feature-extractor/python/flowmeter.py`).
- Completed: schema draft, stdlib PCAP flow meter with self-check, public dataset audit (`docs/dataset-documentation/dataset-audit.md`, `dataset/registry/datasets.json`).
- Findings (2026-12-21): only Gotham 2025, IoT-23 and Edge-IIoTset have PCAPs, label granularity and a licence confirmed on their own pages (CC BY 4.0). CICIoT2023 has PCAPs but no stated licence or PCAP-to-label mapping; MU-IoT (Manipur University, IEEE Access 2024) is PCAP+flow labels but "all rights reserved"; UNSW IoTraffic and Deakin are benign-only; BoT-IoT and ToN_IoT pages were unreachable (503). Recommended first three: IoT-23, Gotham 2025, then CICIoT2023 once CIC confirms licence and label provenance.
- Blockers: none.
- Next: packet-event and device-sequence representations; dataset registry with verified licences; split strategy ADR.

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

1. Docker Desktop does not start (2026-12-21). Workaround candidates: fix the AF_UNIX driver / reboot,
   or install Ubuntu in WSL2 and run the testbed with Linux network namespaces instead of Docker
   (the orchestrator is written so either backend can host the topology; only Docker is implemented).

## Experiments run

See `EXPERIMENT_REGISTRY.md`. None yet.
