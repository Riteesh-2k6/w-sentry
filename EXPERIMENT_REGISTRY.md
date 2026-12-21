# EXPERIMENT_REGISTRY.md

One row per experiment. Config files live in `experiments/configs/`, splits in
`experiments/splits/`, outputs in `experiments/results/<exp_id>/`. Status: planned |
running | done | failed | superseded. Negative and failed results stay in the table.

| Exp ID | Hypothesis | Dataset version | Schema | Model | Config | Split | Seed | Metrics | Output | Status | Interpretation |
|---|---|---|---|---|---|---|---|---|---|---|---|
| E000 | The vertical slice reproduces identical flows and labels from the same PCAP and extractor version | testbed v0 (benign_temp_sensor) | 0.1.0 | none | testbed/scenarios/benign_temp_sensor.json | n/a | n/a | flow count, hash equality | dataset/processed/ | planned | pending first capture |
