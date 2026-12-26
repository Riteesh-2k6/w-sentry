# V2 architecture, workstreams and execution plan

Date: 2026-12-21. Owner: whole team; Member 4 keeps it current.

## 1. Understanding

V1 showed that detectors trained on one benchmark through hand-mapped features do not
transfer, that row-level splits and shuffled "windows" leak, and that nothing about live
operation (latency, memory, false blocks) was measured. V2 asks a narrower, testable
question: on traffic we generate ourselves with real protocols and controlled ground
truth, does a temporal deep-learning model over chronological per-device flow sequences
detect attacks better than classical baselines under leakage-resistant evaluation, and
can it run inside a risk-aware firewall on a Cortex-A53 gateway? The deliverable is a
testbed, a dataset, evaluated models, a gateway and a paper where every claim is backed.

## 2. Team allocation

| Member | Role | Owns | Integration surface |
|---|---|---|---|
| 1 | Virtual testbed and dataset engineer | `testbed/`, `dataset/raw`, `dataset/manifests`, `deployment/docker`, `deployment/wsl` | scenario JSON, manifest JSON, PCAP + logs |
| 2 | Feature engineering and dataset research | `feature-extractor/`, `dataset/registry`, `dataset/schemas`, `dataset/processed`, `experiments/splits` | flow schema, flows.csv, sequence files, split manifests |
| 3 | Deep learning and model research | `models/`, `experiments/configs,results,reports` | model input/output contract, checkpoints, model cards |
| 4 | Edge firewall, integration, paper | `gateway/`, `deployment/arduino-uno-q`, `paper/`, root status files | DetectionEvent / PolicyDecision JSON, benchmarks, manuscript |

Ownership can move; the directory contracts do not.

## 3. Dependency graph

```
  [M1 testbed slice] ----> PCAP+manifest ----> [M2 extractor v0.1] ----> flows.csv
         |                                            |                      |
         |                                   [M2 sequences + splits] <------+
         v                                            |
  [M1 more devices, attacks] ---> labelled captures ---+---> [M3 TCN/AE on testbed data]
                                                      |
  [M2 public dataset audit] --> PCAP datasets ------> [M3 TCN/AE/baselines on public data]  (starts NOW on CICIoT2023)
                                                      |
  [M4 gateway interfaces] <--- model I/O contract ----+---> [M4 policy engine, replay tests]  (starts NOW, no model needed)
         |
  [M4 UNO Q constraints] --> [M4 edge benchmarks] <-- checkpoints from M3
         |
  [M4 paper skeleton] (starts NOW) <-- results from every stream as they land
```

Runs in parallel from day one: testbed slice (1), extractor and schema (2), dataset
audit (2), literature matrix (3 and 4), TCN prototype on a public PCAP dataset (3),
gateway interfaces and policy engine (4), UNO Q verification (4), paper skeleton (4).
Real dependencies: device sequences need the extractor; testbed experiments need
attack scenarios; edge benchmarks need a checkpoint; final results need splits.

## 4. First ten actionable tasks

| # | Task | Owner | Done when |
|---|---|---|---|
| 1 | Get a container or namespace backend running on the dev laptop (Docker Desktop fix or WSL2 Ubuntu + netns) | 1 | `run_experiment.py --scenario benign_temp_sensor --duration 60` produces a PCAP, flows.csv and manifest |
| 2 | Add smart plug (MQTT command/response), PLC (Modbus TCP via pymodbus), CoAP device (aiocoap) as compose services with behaviour profiles and JSON event logs | 1 | one scenario runs all four devices for 10 min, logs show each behaviour event |
| 3 | First attack scenario: TCP SYN flood and port scan from an attacker container on iot_lan, with label windows in the scenario file | 1 | manifest `label_windows` non-empty; flows in the window are labelled by the join tool |
| 4 | Label join: `dataset/manifests` + flows.csv -> labelled flows with `device_id`, `label`, `attack_family` (per flow, by device IP and time window) | 2 | labelled CSV/Parquet per experiment, counts per label in the manifest |
| 5 | Device-level chronological sequences (windows of N flows per device, stride S, never across split boundaries) + split manifest format | 2 | `experiments/splits/example.json` and a sequence builder with a self-check |
| 6 | Dataset audit report and registry with verified licences, PCAP availability and leakage notes for 8 public datasets | 2 | `docs/dataset-documentation/dataset-audit.md` reviewed by the team |
| 7 | TCN prototype (causal dilated residual blocks) + DAE prototype + RF/XGBoost baselines on CICIoT2023 PCAP-derived flows through our extractor, capture-level split, seeds recorded | 3 | registry rows with macro-F1, per-class F1, PR-AUC, ECE; config and split committed |
| 8 | Policy engine v0: deterministic rules + evidence accumulation per device + decision log; replay test on synthetic DetectionEvents | 4 | `gateway/policy` tests pass without any model |
| 9 | UNO Q verification: kernel modules (nf_tables, nfnetlink), nftables version, tcpdump, Python/PyTorch CPU wheel availability, idle RAM | 4 | `deployment/arduino-uno-q/CONSTRAINTS.md` has a measured column |
| 10 | Literature matrix with verified entries and the research-gap table; paper sections 1-5 drafted without numbers | 4 (+3) | `docs/literature-review/literature-matrix.md`, `paper/manuscript/main.tex` compiles |

## 5. Shared integration contract (frozen per schema version)

Feature names, types, units, missing values: `feature-extractor/schema/flow_schema_v0.1.0.json`.
Timestamps: POSIX seconds UTC from the capture. Device id: string from the scenario
inventory, resolved by IP at label-join time. Label taxonomy v0: `benign`, then attack
families `flood_tcp`, `flood_udp`, `flood_icmp`, `scan_port`, `scan_host`, `arp_spoof`,
`mqtt_auth_abuse`, `mqtt_topic_abuse`, `login_bruteforce`, `mqtt_conn_exhaust`, `modbus_unauthorized`,
`lateral_abnormal`, `beacon_malware` (binary label = benign vs not). Sequence: N
chronological flows of one device, stride S, features only, plus a device embedding id
passed separately. Model I/O: `gateway/INTERFACES.md`.

## 6. Critical technical risks

| ID | Risk | Mitigation |
|---|---|---|
| R1 | Docker Desktop is broken on the main dev laptop (AF_UNIX socket error 1920 on Windows 26H2; recurring since October per stale `run.*` folders). No Ubuntu WSL2 distro installed. | Fix or reboot Docker; otherwise install Ubuntu in WSL2 and implement the same topology with `ip netns` + veth (ADR-007 keeps it backend-neutral). Member 1's first task. |
| R2 | Simulated devices in containers share one kernel TCP/IP stack; timing and stack fingerprints differ from real devices. | State it as a limitation; vary timing profiles; later validate on the UNO Q with one physical device. |
| R3 | Attack scenarios are synthetic and bounded; models may learn generator artefacts (fixed payload sizes, attacker IP). | Identifiers excluded from features (ADR-002); randomised attacker parameters; shortcut audit per experiment (drop each feature, re-test). |
| R4 | Public datasets without PCAPs or with per-file labels cannot go through our extractor. | Audit first (task 6); CSV-only datasets confined to external evaluation with a documented mapping or excluded. |
| R5 | UNO Q: kernel may lack nf_tables modules; PyTorch arm64 CPU wheels are large; 4 GB RAM shared with the desktop. | Verify on the board (task 9); export to ONNX/TorchScript; measure before claiming real-time. |
| R6 | Class imbalance and few attack sessions make macro-F1 noisy. | Many short sessions with different seeds; report per-class F1 with seeds; never a single run. |
| R7 | Temporal leakage through overlapping windows. | Windows built per split after the split (ADR-004); overlap test in the quality checks. |

## 7. Commands to begin

```powershell
# from the repo root
python feature-extractor/tests/test_flowmeter.py
python testbed/orchestration/run_experiment.py --scenario benign_temp_sensor --duration 60
python feature-extractor/python/flowmeter.py dataset/raw/<exp_id>/<exp_id>.pcap out.csv
```

Without Docker: `docker compose -f testbed/network/docker-compose.yml config` validates
the topology; the extractor and its test need only Python 3.11+.

## 8. Research questions

RQ1 temporal DL vs classical ML under leakage-resistant evaluation; RQ2 generalization to
unseen devices and networks; RQ3 self-supervised pretraining with scarce labels; RQ4
denoising autoencoder on unseen attack families; RQ5 detection vs model size vs edge
cost; RQ6 supervised + anomaly combination; RQ7 (added 2026-12-22, after E-M3-CMP-1) with the same temporal
representation, what do classical and deep models trade between detection quality, generalization and
computational cost. Hypotheses, not conclusions.

## 9. V1 lessons mapped to V2 rules

| V1 problem | V2 rule |
|---|---|
| Incompatible features across datasets | one extractor from packets, versioned schema (ADR-002) |
| 20-slot hand-mapped schema | no cross-dataset slot mapping; datasets go through the extractor or stay external |
| Label shortcuts in dataset fields | identifiers never features; per-feature shortcut audit |
| Random row splits | capture/session/device/network splits (ADR-004) |
| Windows from shuffled rows | chronological per-device sequences built after splitting |
| Dataset-specific learning | cross-device, cross-network, cross-dataset, unseen-family evaluations are mandatory |
| Domain adaptation unvalidated | any adaptation is tested on a held-out domain or not reported |
| Temperature scaling inconsistent | calibration (ECE, Brier, reliability) reported per split, under shift |
| WSN-DS treated as IP traffic | out of scope; wireless sensing is future work |
| No live measurements | edge benchmark suite; inference and end-to-end latency reported separately |

Mandatory quality rules (from the brief): no fabricated results or citations; training
performance is never generalization; macro-F1 and per-class always; imbalance, leakage
and shortcut learning investigated before results are accepted; seeds and configs saved;
negative and failed experiments recorded; simulation results labelled as such; no
production-readiness or novelty claims without evidence.
