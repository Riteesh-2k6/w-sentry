# Handover: WS2 time bins (D1, ADR-008), 2026-12-21

Branch `v2-ws2-timebins`, cut from `v2` at 7100b78. Member 2.

## Done

- `feature-extractor/python/timebins.py` 0.1.0 and `feature-extractor/schema/timebin_schema_v0.1.0.json`:
  per-device bins of `bin_s` seconds from `capture.first_packet_ts`, packets re-read from the
  PCAP through `flowmeter.FlowTable` so each lands in its bin with its `flow_id`; 23 features in
  7 groups, `active` mask, bin labels from the manifest windows, `attack_pkts` purity column.
- Loader: `models/common/data.py` `prepare()` dispatches to `prepare_timebins()` when
  `data.representation == "timebins"` (needs `bin_s`, `window_n`, optional `window_stride`,
  `label_mode`; split manifest in the builder format). X is (windows, n, 24): 23 scaled features
  plus the mask channel; also returns `mask`, `last_bin`, `digest`. `results.py` records
  `data["schema_version"]` when present. The flow path is untouched.
- E-TB-1 (ablation statistics) and E-TB-2 (TCN smoke) at 0.5/1/2/5/10 s; registry rows; doc
  `docs/dataset-documentation/temporal-representation.md` with the recommended default (2 s,
  1 s as sensitivity setting).

## Reproduce (repo root; PCAPs and flows not in git)

```powershell
foreach ($e in "exp_20261221T103433Z_benign_temp_sensor","exp_20261221T111528Z_benign_all_devices","exp_20261221T111852Z_attack_syn_flood","exp_20261221T112217Z_attack_port_scan") { New-Item -ItemType Directory -Force dataset/processed/$e | Out-Null; python feature-extractor/python/flowmeter.py dataset/raw/$e/$e.pcap dataset/processed/$e/flows.csv; python feature-extractor/python/label_join.py dataset/manifests/$e.json --no-manifest-update }
python feature-extractor/tests/test_timebins.py
python feature-extractor/python/timebins.py experiments/splits/example_unseen_family.json --bin 2 --check
python feature-extractor/python/timebins.py experiments/splits/example_unseen_family.json --ablate 0.5,1,2,5,10 --out experiments/results/E-TB-1
<venv>\Scripts\python -m models.tcn.train --config experiments/configs/tb_tcn_bin2.json
<venv>\Scripts\python -m pytest models/tests -q
```

The labelled sha256 prefixes must match E005 (056cdf4ad225, ba076c6b68cd, bbf793029466,
c44edc5f92f7); the ablation's per-split digests are in `ablation.json`.

## Open

- `models/tests/test_common.py::test_labels_match_registry_counts` fails on schema 0.1.1 flows
  (expects 2001 scan flows, 0.1.1 gives 2000 as in E005); it predates this branch and is
  Member 3's file. The two new loader tests pass.
- The TCN smoke has no attack in validation (E000), so early stopping sees benign loss only;
  a split with an attack in validation needs the phase 2 captures.
- Bin labels follow the window, not the packets; once the attacker sends benign traffic
  (ADR-009 D3.1) report `attack_pkts` purity per bin.
- Device = flow initiator; servers' received traffic appears under the client. A responder
  view is not built.
- TCN runs took 2-10 min each on this laptop only because another training process shared the
  CPU; nothing in the configs depends on it.
