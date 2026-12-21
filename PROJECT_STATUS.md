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

- Current work: next devices (smart plug, PLC, CoAP) and the first attack scenario.
- Completed: compose topology, device base image, sensor behaviour model, orchestrator, scenario `benign_temp_sensor`; slice ran end to end on 2026-12-21 in WSL2 Ubuntu 26.04 with Docker Engine 29.1 (see E000).
- Blockers: none. Docker Desktop stays broken on this laptop; the reference host is WSL2 Ubuntu (`deployment/wsl/`).
- Findings: Docker 28+ host rules drop IP frames a container forwards between two bridges (E000-fail); the WSL distro shuts down ~30 s after the last session exits, so experiments run inside one session; first image build took ~4 min over the 9p mount, later runs ~2 min for a 60 s capture.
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

1. Resolved 2026-12-21: Docker Desktop does not start on the main laptop (AF_UNIX error 1920). Ubuntu 26.04 was installed in WSL2 with Docker Engine; `deployment/wsl/setup_ubuntu.sh` reproduces the host.
2. No remote repository yet; large artefact storage (PCAPs) undecided (ADR-003 names a Hugging Face dataset repo as candidate).

## Experiments run

See `EXPERIMENT_REGISTRY.md`. None yet.
