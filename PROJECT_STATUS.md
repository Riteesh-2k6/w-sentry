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
- Phase 2 update (2026-12-21, branch `v2-ws1-attacks`):
  - D5 PASS: fresh `attack_syn_flood` (E-WS1-01) matches the backfilled E002 manifest (same keys, window from attacker log, 15 benign flows identical); differences: 465 vs 437 SYN flows (generator rate), capture 123 s vs 93 s (longer `compose up --build`), `git.commit` = none because the run came from a git worktree whose gitdir WSL cannot follow. Patched orchestrator counts as verified.
  - D3: attacker container now publishes benign MQTT as itself before and after the window (`ATTACK_BENIGN_PHASE=1`); `attack_from_plug_syn_flood` launches the flood from the smart plug identity (E-WS1-07). Controls documented in `docs/dataset-documentation/leakage-controls.md` (ADR-009).
  - D4: flood_udp, flood_icmp, scan_host, mqtt_auth_abuse, mqtt_topic_abuse run and labelled (E-WS1-02..06; scan_host first attempt kept as E-WS1-04-fail). Broker now has per-listener config: 1883 anonymous with ACL `home/<client id>/#`, 1884 password-protected. Orchestrator window resolver and `label_join` ignore `reconnect_*` events; `label_join` accepts CIDR-list targets.
  - Findings: ICMP flood is a single flow in the flow schema (no type/id/seq), so flow features cannot see its rate (time bins needed); topic abuse is only 15 short flows and is visible as denial only in the broker log; scapy L3 sends to absent on-link hosts block on ARP (sweep now uses L2 ARP).
  - Hand-over for Members 2 and 3: `docs/handover/ws1-attacks.md`.

## Member 2: feature engineering and dataset research

- Current work (phase 2, `v2-ws2-timebins`, 2026-12-21): time-binned device observations as the primary representation (D1, ADR-008); done, handover `docs/handover/ws2-timebins.md`. Earlier: dataset pipeline on top of the extractor (schema 0.1.1, label join, split manifests, sequence builder, quality checks; commands in `feature-extractor/README.md`).
- Completed: schema draft and stdlib flow meter with self-check; public dataset audit (`docs/dataset-documentation/dataset-audit.md`, `dataset/registry/datasets.json`). 2026-12-21: schema 0.1.1 holds FIN-closed flows for the final ACK (E004, E000 artefact gone, re-extraction byte-identical); `label_join.py` (E005: device_id by ip_a, attack iff attacker-target IP pair and closed-interval overlap with the window, attacker-log window by default, counts written to each manifest under `labels`); `sequences.py` + `experiments/splits/README.md` + `example_unseen_family.json` (E006: per-split chronological windows, feature columns only, identifiers separate, self-check for exp straddling and split time overlap); `quality_checks.py` and `docs/dataset-documentation/quality_report_2026-12-21.md` (E007: all checks pass on E001-E003); `tests/test_pipeline.py` covers the window edge rule and the leak assertion.
- Completed (phase 2, 2026-12-21): `feature-extractor/python/timebins.py` + `schema/timebin_schema_v0.1.0.json` (per-device fixed bins from the PCAP through flowmeter's FlowTable, 23 features in 7 groups, `active` mask, window labels, packet-conservation / contiguity / split / determinism self-checks; `feature-extractor/tests/test_timebins.py`); loader path `representation: "timebins"` in `models/common/data.py` (flow path unchanged; `models/tests/test_timebins.py`, 2 pass); bin ablation E-TB-1 and TCN smoke E-TB-2 at 0.5/1/2/5/10 s; `docs/dataset-documentation/temporal-representation.md`.
- Findings (2026-12-21):
  - The declared 20-40 s flood window would label 53 of 437 E002 flood flows benign; the attacker log window covers 100%. The join uses the log when present and records the source in the manifest, so the orchestrator fix Member 1 mentioned is optional for labelling.
  - Benign devices hold one long-lived session per capture (1-3 flows in 60-120 s), so with N=32 only attacker-01 yields windows (train 51, test 247, val 0). A device-sequence model has nothing benign to learn from until captures are longer, the device models reconnect or publish on fresh connections, or N is reduced; needs a decision with Members 1 and 3.
  - Dataset audit (earlier today): only Gotham 2025, IoT-23 and Edge-IIoTset have PCAPs, label granularity and a licence confirmed on their own pages (CC BY 4.0); CICIoT2023 has PCAPs but no stated licence or PCAP-to-label mapping; MU-IoT is all rights reserved; UNSW IoTraffic and Deakin are benign-only; BoT-IoT and ToN_IoT pages were unreachable (503).
  - Time bins (E-TB-1): label inflation of the attack window is 1.02-1.10 up to 2 s and 1.42-1.50 at 10 s; benign protocol devices are active in 18-63% of 0.5-1 s bins and 66-95% of 2 s bins. Recommended default 2 s, 1 s as sensitivity setting. Every device gets a full sequence; the eight-flow window gives 23 of 25 (exp, device) sequences none.
  - E-TB-2: a flood-trained TCN on bins finds 0-2 of the unseen scan bins (ROC-AUC 0.03-0.10) with 0 benign false positives; the flow-window shortcut that caught the scan in E-SMOKE-1 does not carry over. Smoke only.
  - Device attribution is by flow initiator (label_join's rule): responder-only devices (plc-01, coap-sensor-01, broker) show their protocol traffic under the client that initiated it.
- Phase 3 (2026-12-21, `v2-ws2-schema-0.2.0`, handover `docs/handover/ws2-schema-020.md`): flow schema 0.2.0 adds ICMP type/code (features) and echo id/sequence (identifiers, never model input), ICMP flows keyed by echo id or (type, code); re-extracting all 15 captures changes only the ICMP flood (40 -> 556 flows; 519 requests + 519 replies conserved, 517 flows because the tool randomises the id); 0.1.1 files still load. Scope expansion: the results writer previously hard-coded schema_version "0.1.0" and the flow loader never set it; both now record the data's version (`models/tests/test_results_schema.py`).
- Blockers: none. The gateway's own `raw/<exp>/manifest.json` copies do not carry the `labels` block (only `dataset/manifests/` does).
- Next: rerun E-TB-1/E-TB-2 on the phase 2 captures (new families, attacker benign traffic, fresh orchestrator run) and on IoT-23 once audited; report `attack_pkts` purity when the attacker also sends benign traffic; a split with an attack in validation; consider a responder-view channel; registry with verified licences.

## Member 3: deep learning and model research

- Current work (2026-12-21): model research scaffold on `v2-ws3-models`: `models/common` (JSON config, seed control, manifest + flows.csv label join, per-device chronological windows cut per split from a split manifest, scaler fit on train only, metrics incl. PR-AUC/ECE/Brier, results writer with checkpoint sha256), `models/tcn` (causal dilated residual TCN, static padding and dilations, binary and multi-class heads, receptive field printed), `models/autoencoder` (DAE on benign windows, per-feature error, benign-validation threshold), `models/baselines` (RF, LightGBM, logistic regression on per-flow and window-aggregated features). Plan: `docs/architecture/model-plan.md`; model card template: `models/common/MODEL_CARD_TEMPLATE.md`; checks: `models/tests/` (5 pass).
- Completed: literature matrix (26 verified, 6 quarantined); model I/O contract (`gateway/INTERFACES.md`); smoke runs E-SMOKE-1 (TCN vs baselines, capture-level split, unseen scan family) and E-SMOKE-2 (DAE) in `EXPERIMENT_REGISTRY.md`, each reproducing identical numbers on rerun from config + split + seed.
- Findings (2026-12-21): the manifest `start_utc` is the orchestrator wall clock, not the first packet (E002 flows start 100 s after it), so scenario offsets cannot label flows; the loader uses the attacker log's absolute begin/end events and reproduces the registry counts (437 flood_tcp, 2001 scan_port). E001 has 13 flows at 11-15 s and 3 at 155 s, so a time slice of the benign capture yields 3 held-out flows and an empty validation slice; the testbed's long-lived sessions mean "window of N flows per device" is mostly left-padding for benign devices today. Smoke numbers (macro-F1 0.93 TCN, 1.00 RF/LightGBM on windows, 0.78 DAE) are pipeline checks only: one attacker device, 31 benign training flows, shortcut through syn_cnt/rst_cnt/proto. Flood et al. 2024 and Arp et al. 2022 confirm row splits leak; Mazinani 2026: keep TCN dilations and padding static (done).
- Blockers: no data for X1-X12 (model-plan.md) until Member 1 adds families, many short seeded sessions and benign behaviour-change scenarios, and a public dataset (IoT-23 or Gotham 2025, after approval of the download) is through the extractor. Member 2's label join and sequence builder will replace `models/common/data.py` behind the same contract.
- Phase 2 shortcut audit (2026-12-21, `v2-ws3-shortcut-audit`, ADR-009, D2, D3.3-3.4): `models/audit/identity.py` (identifier/time roles and forbidden names never reach a feature matrix; proto and dst_port_category tagged `categorical_identity_risk`), `models/audit/identity_explains_labels.py` (E-AUDIT-1), `models/audit/dae_shortcut_audit.py` (E-AUDIT-2, leave-one-capture-out and leave-one-device-out, flow and 8-flow window, 7 feature conditions, seeds 0-2). `models/autoencoder/train.py` now exposes `fit()` / `pick_threshold()`; E-SMOKE-2 reruns byte-identical. Tests: `models/tests/` 10 pass, 1 xfail (strict, by design, below). Verdict: `docs/model-cards/dae_shortcut_audit.md`.
- Findings (shortcut audit): identity alone explains the labels. device_id gives binary macro-F1 0.98 and the IP pair 1.00 on every training split with attacks. The DAE does not use proto or port category to detect attacks (flow ROC-AUC flood 1.000 -> 1.000, scan 0.942 -> 0.956 without them). It does reconstruct device identity: held-out benign devices are flagged more than when seen (mean FPR gap 0.148; coap-sensor-01 0.63 vs 0.26), and the unseen CoAP device is indistinguishable from the attacks (ROC-AUC 0.49). Attack separation rides on the attacker tool's SYN/RST counts. E-SMOKE-2's proto/port attribution is a padding artefact of 8-flow windows. The DAE is not a validated anomaly detector until the audit is favourable on data with the identity controls.
- Next: rerun E-AUDIT-1/2 unchanged on Member 1's attacker-identity captures (`v2-ws1-attacks`) and remove the xfail when it passes; rerun on the time-bin representation (ADR-008); per-device thresholds; multi-class run once two families are in training; hand a TCN checkpoint to Member 4 for the edge benchmark.

## Member 4: edge firewall, integration and paper

- Current work: gateway decision layer (done in dry run), edge measurements (laptop only), paper sections 2, 3, 5, 6.
- Completed (2026-12-21): `gateway/policy/engine.py` (stdlib; deterministic rules first: allowlist, MQTT CONNECT storm, Modbus write from a non-engineering host, ARP claim of the gateway IP; then an evidence ladder: 3 consecutive confident hits within 10 s -> `rate_limit` 60 s, 6 -> `block_temp` 300 s, with duration, severity, reason, and a JSONL decision log). `gateway/enforcement/nft_dryrun.py` renders nftables set elements with timeouts and returns EnforcementResult without executing; the rendered script passes `nft -c` under nftables 1.1.6 (WSL2 Ubuntu). `gateway/monitoring/replay.py` reproduces a decision log without a model. 7 tests in `gateway/tests/test_policy.py` pass (`python -m pytest gateway/tests`): single confident event never blocks, flood escalates and recovers after `duration_s`, allowlisted device never blocked, deterministic rules, valid nft syntax, replay reproduces the log. `gateway/INTERFACES.md` gained `decision_id`, the log format and the ProtocolObservation record. Laptop benchmark (registry B001, `deployment/arduino-uno-q/measurements/laptop_2026-12-21.json`) and a measured laptop column in `CONSTRAINTS.md`; `deployment/arduino-uno-q/verify_board.sh` (read-only probes, JSON output; smoke-tested in WSL only). Paper: Related Work (ten subsections, every claim from a matrix row), Research Gap table, TikZ architecture figure (`paper/figures/architecture.tex`, ADR-005/ADR-007), Dataset Construction from the E001-E003 manifests, V1 W-SENTRY as prior work; `main.tex` compiles with tectonic (8 pages, no overfull boxes); results stay `\pending{}`.
- Findings: the policy engine on this laptop handles 45k events/s (p95 29 us), so on the board the model, not the policy layer, will set the latency budget; the JSONL trace costs about 1 kB per decision, which matters on the 32 GB eMMC for long runs (rotate or sample `allow` lines later). A benign record during an active restriction is logged as `allow` with the active sanction named in the reason; the kernel timeout, not the engine, lifts the restriction.
- Blockers: UNO Q board not on hand this week; every edge number is laptop-only and labelled so. No model checkpoint yet, so no inference timing anywhere.
- Next: run `verify_board.sh` and the benchmark on the UNO Q when it arrives; wire L2 live capture to the engine (ProtocolObservation producers for MQTT CONNECT rate, Modbus function codes, ARP); fill the paper's dataset statistics table from Member 2's label join; complete the three bib entries with missing given names before submission.

## Phase 2 (approved 2026-12-21): validity gaps, attack coverage, trustworthy dataset

| Track | Branch | Scope | Status |
|---|---|---|---|
| Testbed | `v2-ws1-attacks` | fresh capture through the patched orchestrator vs backfill (D5); attacker benign traffic and attacks from a benign device (D3.1-2); UDP flood, ICMP flood, host scan, MQTT auth abuse, MQTT topic abuse (D4) | done (see Member 1 block) |
| Time bins | `v2-ws2-timebins` | time-binned device observations as primary representation, bin-duration ablation, masks (D1, ADR-008) | in progress |
| Shortcut audit | `v2-ws3-shortcut-audit` | DAE shortcut audit, identity-feature exclusion and tests (D2, D3.3-4, ADR-009) | in progress |
| IoT-23 | `v2-ws2-iot23-audit` | download and independent audit, registry entry (D6, ADR-010) | in progress |

## Blockers (shared)

1. Resolved 2026-12-21: Docker Desktop does not start on the main laptop (AF_UNIX error 1920). Ubuntu 26.04 was installed in WSL2 with Docker Engine; `deployment/wsl/setup_ubuntu.sh` reproduces the host.
2. No remote repository yet; large artefact storage (PCAPs) undecided (ADR-003 names a Hugging Face dataset repo as candidate).

## Resolved 2026-12-21: label-window time reference

Scenario offsets are measured from the attacker container's start, not from the capture, and
`start_utc` is the orchestrator's wall clock. The orchestrator now writes `capture.first_packet_ts`
/ `last_packet_ts` (from the PCAP) and absolute `label_windows` (`start_ts`/`end_ts`) resolved from
the attacker's `*_begin`/`*_end` log events into every manifest; `label_join.py` and
`models/common/data.py` read those first. `testbed/orchestration/backfill_windows.py` backfilled
E000-E003. Re-joined counts on schema 0.1.1 flows: E002 437 flood_tcp / 15 benign, E003 2000
scan_port / 15 benign, unchanged from the registry rows.

## Experiments run

See `EXPERIMENT_REGISTRY.md`: E000, E000-fail, E001, E001-fail, E002, E003 (testbed), B001 (laptop benchmark).
See `EXPERIMENT_REGISTRY.md`: E000-E003 (testbed captures), E004-E007 (Member 2 pipeline runs).
