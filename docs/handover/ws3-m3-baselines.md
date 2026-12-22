# WS3 hand-over: M3 classical baselines (`v2-ws3-m3-baselines`, 2026-12-22)

Registry: E-M3-BASE-1..4. Protocol: `experiments/configs/m3_baselines_protocol.md`, committed before any run;
no deviations. Verdicts: `experiments/results/E-M3-BASE-4/verdicts.json`. Tables: `summary.csv` in each
`experiments/results/E-M3-BASE-*/`.

## Run

```
# flows: flowmeter.py then label_join.py --no-manifest-update for the 24 captures in audit_identity_phase3b.json
PYTHONPATH=. python -m models.baselines.m3 --config experiments/configs/m3_baselines.json    # about 10 min
PYTHONPATH=. pytest models/tests/test_m3_baselines.py
```

Python 3.12.11, scikit-learn 1.10.0, LightGBM 4.7.0. All 24 labelled files matched the manifests' hashes. A rerun of
RF and LightGBM per-flow binary, seed 0, on BASE-1 and BASE-2 gave identical confusion matrices and Brier scores.

## Things the next person needs to know

- `models/common/data.prepare` cannot read the `identity_phase3b_*` format (`{"splits": ...}`); it returns empty
  splits. It also builds columns from flow schema 0.1.0, which has no `icmp_type`. `models/baselines/m3.py`
  has its own `prepare_identity` and sets the 0.2.0 columns. Moving both into `models/common` would give the
  TCN and baselines one loader.
- Use `macro_f1_present`. The plain `macro_f1` counts classes with no support as 0 (held-out splits have only
  benign and flood_tcp in test).
- H2 is met for a narrow reason (benign ARP discovery). Extra benign runs with attacker discovery, or discovery
  from more devices, are needed before a device-generalisation statement. LightGBM on windows also raises false
  positives on non-ARP benign flows in BASE-2 (0.31); the cause is not identified.
- H3 cannot separate shared shape from generalisation: flood_tcp flows are scan_port flows to the multi-class RF.
  An unseen family with a different shape needs to be held out.
- Per flow, scan_host and benign discovery are one identical ARP request. The operating point only trades misses
  for false alarms; judge scan_host on windows or time bins.
- flood_icmp is one flow per capture. In BASE-1 it is only in validation and every model misses it (flow, binary).
- Validation cannot choose between models (BASE-1: one benign capture and that single flood_icmp flow).
