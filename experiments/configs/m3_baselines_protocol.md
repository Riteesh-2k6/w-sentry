# M3 classical baselines: pre-registered protocol (2026-12-22)

Written and committed before any model was fitted on the phase3b splits. Numbers live in
`experiments/results/E-M3-BASE-*/`; fixed settings in `m3_baselines.json`. Any later change is listed
under "Deviations" at the end with its reason.

## Data

- 24 phase-3 captures (testbed v2), flowmeter 0.2.0, flows re-extracted from the PCAPs; all 24 labelled
  files reproduce the manifests' `labels.labelled_sha256`.
- Columns: the role `feature` fields of `flow_schema_v0.2.0.json` (27, includes `icmp_type`, `icmp_code`),
  checked by `models/audit/identity.check_features`. No identifier or time column.
- Scaler fitted on the split's training flows only. Nothing is tuned: validation is reported, not used to fit
  or set a threshold (argmax).

## Splits (files under experiments/splits/, unchanged; no capture is cut by time)

| Row | Split | Train | Val | Test |
|---|---|---|---|---|
| E-M3-BASE-1 | identity_phase3b_capture | 15 captures: benign s7, s11; syn_flood, from_plug_to_broker, flood_udp, scan_host, mqtt_auth, mqtt_topic s7 and s11; poller_scan | benign s13, flood_icmp | 7 captures: the s13 runs of the six multi-seed attacks, and port_scan |
| E-M3-BASE-2 | identity_phase3b_device_held_out | 23 captures, every device except smart-plug-01 | benign s13 without smart-plug-01 | smart-plug-01 flows of the 23 training captures |
| E-M3-BASE-3 | identity_phase3b_family_held_out | 17 captures, no flood_tcp | benign s13 | the 6 flood_tcp captures (three of them flooded by smart-plug-01) |

In BASE-2 the same captures appear in train and test with disjoint devices, as the split defines.

## Models and representations

- RF (200 trees), LightGBM (200 rounds, min_child_samples 2), logistic regression (C 1.0, max_iter 2000);
  class_weight balanced. Seeds 0, 1, 2 = `random_state`. LightGBM without sampling and lbfgs logistic
  regression are expected to be deterministic; a std of 0 for them says nothing about robustness.
- flow: one row per flow. window: mean, std, min, max and last flow over 32 chronological flows of one
  (capture, device), stride 8, left padding, label of the last flow; windows are cut after the split.
- Tasks: binary (benign / attack) and multi-class (benign + families). A family absent from training
  cannot be predicted in multi-class mode.

## Metrics

Primary: `macro_f1_present`, macro-F1 over the classes that occur in the evaluated set (classes with no
support would otherwise count as F1 0). Also: the unrestricted macro-F1, per-class recall and F1, benign FPR,
PR-AUC, ROC-AUC, ECE, Brier, confusion matrix, share predicted attack per true family, per-capture
breakdown, benign ARP FPR beside scan_host recall (the hard pair). Mean and std (population) over seeds.

## Hypotheses and decision rules

A hypothesis holds only if the rule is met by the seed mean for both RF and LightGBM on per-flow features.
Logistic regression and the window representation are reported and do not decide.

- H1 (BASE-1): on held-out captures, binary macro-F1 >= 0.95 and multi-class macro-F1 >= 0.85 on test.
- H2 (BASE-2): detection drops on a device never seen in training. Matched comparison on one flow set, the
  smart-plug-01 flows of the seven BASE-1 test captures: binary macro-F1 of the BASE-1 model (saw the plug
  in other captures) minus that of the BASE-2 model (never saw it) >= 0.05.
- H3 (BASE-3): in binary mode, recall on the unseen family flood_tcp >= 0.80 (expected reason: scan_port in
  training has the same SYN-then-RST shape).
- H4 (BASE-4): removing proto, dst_port_category and icmp_type changes per-flow test macro-F1 by less than
  0.02 in absolute value on the capture split, binary and multi-class.

BASE-4 is run for all three models on all three splits; the decision uses BASE-1 as stated. The headline
"best per-flow model" is the one with the highest mean binary validation macro-F1 on BASE-1, ties in the
order LightGBM, RF, logistic regression. Validation is thin (flood_icmp is a single flow), so the choice
carries little information. A secondary arm also removes `icmp_code`, which still marks ICMP.

## Interpretation rules

- A 1.000 is reported as at ceiling, with the reason if the data show one.
- scan_host against benign discovery is the known hard pair (same single ARP request); report it per class.
- Negative results are results. No claim beyond the measured split, testbed and attack tools.

## Deviations

None so far.
