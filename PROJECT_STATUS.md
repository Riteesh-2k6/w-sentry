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

- Current work: not started in code. Literature matrix done (`docs/literature-review/literature-matrix.md`, 26 verified, 6 quarantined; `paper/references/verified.bib`).
- Findings (2026-12-21): Flood et al. 2024 and Arp et al. 2022 confirm that row splits on NIDS datasets leak (same-attack flows on both sides); the TCN-for-IDS papers found (Nazre 2024, Miryahyaei 2024, Gao 2026, Mazinani 2026) all use row-level splits on public CSVs, so none is a protocol to copy. Mazinani 2026: INT8 quantisation of a TCN with dynamic padding failed and raised RAM and latency; keep dilations and padding static and test quantisation early.
- Completed: model input/output contract agreed (`gateway/INTERFACES.md`).
- Blockers: no device-level sequences until the slice runs and a public dataset with PCAPs is audited.
- Next: TCN prototype on CICIoT2023 flows (public, labelled) with a capture-level split; autoencoder prototype; baselines.

## Member 4: edge firewall, integration and paper

- Current work: gateway decision layer (done in dry run), edge measurements (laptop only), paper sections 2, 3, 5, 6.
- Completed (2026-12-21): `gateway/policy/engine.py` (stdlib; deterministic rules first: allowlist, MQTT CONNECT storm, Modbus write from a non-engineering host, ARP claim of the gateway IP; then an evidence ladder: 3 consecutive confident hits within 10 s -> `rate_limit` 60 s, 6 -> `block_temp` 300 s, with duration, severity, reason, and a JSONL decision log). `gateway/enforcement/nft_dryrun.py` renders nftables set elements with timeouts and returns EnforcementResult without executing; the rendered script passes `nft -c` under nftables 1.1.6 (WSL2 Ubuntu). `gateway/monitoring/replay.py` reproduces a decision log without a model. 7 tests in `gateway/tests/test_policy.py` pass (`python -m pytest gateway/tests`): single confident event never blocks, flood escalates and recovers after `duration_s`, allowlisted device never blocked, deterministic rules, valid nft syntax, replay reproduces the log. `gateway/INTERFACES.md` gained `decision_id`, the log format and the ProtocolObservation record. Laptop benchmark (registry B001, `deployment/arduino-uno-q/measurements/laptop_2026-12-21.json`) and a measured laptop column in `CONSTRAINTS.md`; `deployment/arduino-uno-q/verify_board.sh` (read-only probes, JSON output; smoke-tested in WSL only). Paper: Related Work (ten subsections, every claim from a matrix row), Research Gap table, TikZ architecture figure (`paper/figures/architecture.tex`, ADR-005/ADR-007), Dataset Construction from the E001-E003 manifests, V1 W-SENTRY as prior work; `main.tex` compiles with tectonic (8 pages, no overfull boxes); results stay `\pending{}`.
- Findings: the policy engine on this laptop handles 45k events/s (p95 29 us), so on the board the model, not the policy layer, will set the latency budget; the JSONL trace costs about 1 kB per decision, which matters on the 32 GB eMMC for long runs (rotate or sample `allow` lines later). A benign record during an active restriction is logged as `allow` with the active sanction named in the reason; the kernel timeout, not the engine, lifts the restriction.
- Blockers: UNO Q board not on hand this week; every edge number is laptop-only and labelled so. No model checkpoint yet, so no inference timing anywhere.
- Next: run `verify_board.sh` and the benchmark on the UNO Q when it arrives; wire L2 live capture to the engine (ProtocolObservation producers for MQTT CONNECT rate, Modbus function codes, ARP); fill the paper's dataset statistics table from Member 2's label join; complete the three bib entries with missing given names before submission.

## Blockers (shared)

1. Resolved 2026-12-21: Docker Desktop does not start on the main laptop (AF_UNIX error 1920). Ubuntu 26.04 was installed in WSL2 with Docker Engine; `deployment/wsl/setup_ubuntu.sh` reproduces the host.
2. No remote repository yet; large artefact storage (PCAPs) undecided (ADR-003 names a Hugging Face dataset repo as candidate).

## Experiments run

See `EXPERIMENT_REGISTRY.md`: E000, E000-fail, E001, E001-fail, E002, E003 (testbed), B001 (laptop benchmark).
