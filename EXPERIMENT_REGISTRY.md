# EXPERIMENT_REGISTRY.md

One row per experiment. Config files live in `experiments/configs/`, splits in
`experiments/splits/`, outputs in `experiments/results/<exp_id>/`. Status: planned |
running | done | failed | superseded. Negative and failed results stay in the table.

| Exp ID | Hypothesis | Dataset version | Schema | Model | Config | Split | Seed | Metrics | Output | Status | Interpretation |
|---|---|---|---|---|---|---|---|---|---|---|---|
| E000 | The vertical slice reproduces identical flows from the same PCAP and extractor version | testbed v0, exp_20261221T103433Z_benign_temp_sensor | 0.1.0 | none | testbed/scenarios/benign_temp_sensor.json | n/a | sensor seed 1 | 92 packets (82 TCP, 9 ARP), 5 flows; MQTT session flow 0 = 41 fwd / 40 bwd packets, FIN-closed; 26 publishes in sensor log = 26 PUBLISH in broker log; re-extraction byte-identical (flows.csv sha256 9f9e31fe...) | dataset/manifests/exp_20261221T103433Z_benign_temp_sensor.json | done | Pipeline reproduces. Known artefact: the final ACK after the FIN pair becomes a 1-packet flow (flow 4); fix in schema 0.1.1 by holding a FIN-closed flow for one more packet. |
| E000-fail | First run of the same slice | testbed v0, exp_20261221T102353Z_benign_temp_sensor | 0.1.0 | none | same | n/a | sensor seed 1 | 12 packets, all ARP, 0 IPv4; sensor connect timed out 8 times | dataset/manifests/exp_20261221T102353Z_benign_temp_sensor.json | failed | Host bridge netfilter (Docker 28+ rules) dropped IP frames the gateway forwarded off-subnet; ARP passed. Fixed by disabling bridge-nf-call-iptables on the WSL host (deployment/wsl/setup_ubuntu.sh). Kept as a recorded failure. |
