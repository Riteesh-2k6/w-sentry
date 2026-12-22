# M3 protocol: TCN on the identity_phase3b splits (E-M3-TCN-1..6)

Date: 2026-12-22. Owner: Member 3. Written and committed before any TCN was trained on an
`identity_phase3b_*` split. What was known when it was written: the label counts below (data only),
the earlier registry rows (E-TB-1..3, E-AUDIT-5/7, E-PORT-1..3), and a three-epoch check of the driver on the
phase-1 split `example_unseen_family` whose output was deleted. No threshold, epoch count, architecture or
split may change after this commit. A later change is a new experiment id, and this file is only appended to.

## Hypotheses and decision rules

Every metric is the mean over seeds 0, 1, 2 on the test part, at the fixed threshold 0.5 (binary) or argmax
(multi-class). "Macro-F1" is over the classes that occur in the test part. Std is the sample std over seeds.
Verdict: **supported** if the mean meets the bound, **not supported** otherwise. If the mean meets it but a
seed does not, the row says "supported, not in every seed".

| Id | Experiment | Hypothesis | Bound |
|---|---|---|---|
| H1a | E-M3-TCN-1 | The 2 s time-bin TCN separates attack from benign bins on held-out captures | binary macro-F1 >= 0.90 |
| H1b | E-M3-TCN-1 | It names the family on held-out captures | multi-class macro-F1 >= 0.80 |
| H2 | E-M3-TCN-2 | A device never seen in training costs little | binary macro-F1 on the same smart-plug-01 rows, capture model minus device-held-out model, < 0.05 |
| H3 | E-M3-TCN-3 | A family never seen in training is still called an attack | binary recall on flood_tcp >= 0.80 and benign FPR <= 0.01 |
| H4 | E-M3-TCN-1, -2, -3 | Probabilities are calibrated without post-hoc scaling | binary ECE (10 bins) <= 0.05 on each split |
| H5 | E-M3-TCN-4 | Detection does not rest on the identity-risk features | absolute change of binary macro-F1 on the capture split <= 0.02, for each of the two exclusions |
| H6 | E-M3-TCN-5 | The bin size is not critical | absolute change of binary macro-F1 on the capture split, 1 s against 2 s, <= 0.05 |
| H7 | E-M3-TCN-6 | Time bins separate the host sweep from benign discovery better than eight-flow windows | multi-class scan_host F1 on the capture split, 2 s bins minus eight-flow, > 0 |

H2 uses matched rows: the smart-plug-01 bins of the seven capture-split test captures. The capture model has seen
the plug in other captures; the device-held-out model has never seen it, but it has seen the other devices of the
same seven captures and more captures overall. The full device-held-out test part is reported next to it.

H7 compares different units (one 2 s bin against eight flows), so it compares two pipelines, not one variable.

## Interpretation rules

- 0.999 or more in every seed is reported as "at ceiling", with the reason, and supports no ranking and no robustness claim.
- A metric that is easy because of class imbalance is said to be. About 98.6% of bins are benign, so ECE over all bins is
  dominated by easy benign bins; ECE over the attack bins is reported next to it. It decides nothing.
- Per-class counts are given with per-class recall. The test part has 4 to 16 bins per family at 2 s, so one bin moves
  recall by 6 to 25 points. The std over seeds is training variation only, not uncertainty about new captures.
- scan_host against benign discovery is reported on its own: scan_host F1, sweep bins called benign, benign bins called
  scan_host, on test and on the validation capture `benign_all_devices_v3_s13`, which holds attacker-01's discovery.
- In the family-held-out split the multi-class head cannot name flood_tcp. There the multi-class run is read only as
  "called some attack", and its macro-F1 is not a result.
- No claim beyond the split that measured it. One testbed, one attack tool set, fixed rates. The DAE is NOT VALIDATED and not run.

## Fixed configuration

| Item | Value |
|---|---|
| Model | `models/tcn/model.py`, 3 residual blocks of 16 channels, kernel 3, dilations 1/2/4, dropout 0.1, no device embedding |
| Training | Adam, lr 0.001, weight decay 0.0001, batch 256, at most 100 epochs, inverse-frequency class weights from train |
| Early stopping | validation loss, patience 15, best epoch restored, only if validation has attacks the loss can judge; otherwise exactly 100 epochs and the last weights |
| Seeds | 0, 1, 2 (initialisation, dropout, batch order); one CPU thread per run (`OMP_NUM_THREADS=1`) |
| Scaling | mean and std from train only (observed bins only for time bins) |
| Label | of the last bin or flow in the window; the history before it may contain attack bins |
| Tuning | none; architecture, lr and weight decay are the E-TB-2 values. Batch 256 replaces 32 (32 leaves most batches without an attack bin, and is too slow here), and 100 epochs keep the step count at or above E-TB-2's |

Early stopping applies only to the binary runs on time bins in the capture split, whose validation has flood_icmp, a family
absent from train. Multi-class cannot use it there. The held-out splits have benign-only validation, and in
eight-flow windows the ICMP flood is one flow that ends no window. All those runs use 100 epochs.

## Representations and features

| Representation | Feature list comes from | Inputs |
|---|---|---|
| 2 s bins (primary), 1 s bins (sensitivity), 8 bins, stride 1 | `timebin_schema_v0.1.0.json`, role `feature` | 23 plus the activity mask |
| Eight-flow windows, stride 4 | `flow_schema_v0.2.0.json`, role `feature` | 27 (the 25 of 0.1.0 plus `icmp_type`, `icmp_code`) |

Both lists pass `models/audit/identity.check_features`. `models/common/data.py` still uses the 0.1.0 list, so eight-flow
numbers from other tracks may be on 25 features.

**Feature exclusion (E-M3-TCN-4).** The ablation asked for is `proto`, `dst_port_category` and `icmp_type`. The primary
representation has none of the three, so excluding them there would change nothing. Two exclusions are run instead:

- `bins_*`, primary configuration without its `protocol` group (`tcp_pkts`, `udp_pkts`, `icmp_pkts`, `arp_pkts`), the
  closest counterpart of `proto` and `icmp_type`. The time bins carry no port category; `distinct_dst_ports` is a count and stays.
- `flows_*`, eight-flow windows without `proto`, `dst_port_category`, `icmp_type`, and also `icmp_code`, because -1 on every
  non-ICMP flow makes it a copy of the same information. This is the literal ablation, compared with E-M3-TCN-6.

Neither removes every protocol trace: TCP flag counts stay, and they are zero for UDP, ICMP and ARP.

## Splits

Captures are written without the `exp_20261222T` prefix. No capture is cut in time, and no (capture, device) pair is in two splits.

| Split | Train | Val | Test |
|---|---|---|---|
| `identity_phase3b_capture` | 041848Z and 043329Z benign, 040908Z and 044005Z SYN flood, 041209Z and 044708Z plug SYN flood, 042225Z poller scan, 054051Z and 055524Z UDP flood, 055148Z and 061632Z host scan, 054831Z and 060201Z auth abuse, 054517Z and 060850Z topic abuse | 043639Z benign, 043017Z ICMP flood | 044337Z SYN flood, 045023Z plug SYN flood, 042651Z port scan, 055845Z UDP flood, 062001Z host scan, 060526Z auth abuse, 061234Z topic abuse |
| `identity_phase3b_device_held_out` | 23 captures (all of phase 3b but 043639Z), every device but smart-plug-01 | 043639Z benign without the plug | smart-plug-01 in the same 23 captures; attacks: its 3 SYN floods |
| `identity_phase3b_family_held_out` | 17 captures without flood_tcp: 041848Z and 043329Z benign, 042651Z port scan, 042225Z poller scan, 043017Z ICMP flood, and the 12 captures of UDP flood, host scan, auth abuse and topic abuse | 043639Z benign | the 6 SYN floods: 040908Z, 044005Z, 044337Z (attacker-01), 041209Z, 044708Z, 045023Z (smart-plug-01) |

Familiar and held-out: in the capture split every test capture is new, every family is in train, and scan_port is in train only
from the poller, in test only from attacker-01. In the device split the only attack family of the held-out device,
flood_tcp, is in train from attacker-01. In the family split smart-plug-01 is benign-only in train, so its three
floods are a new family from a device never seen attacking. ADR-004 asks for test captures recorded after training; seeds were
recorded interleaved, so these splits do not measure drift. The device split shares capture time between train and test.

2 s bins per part (benign / attack):

| Split | Train | Val | Test |
|---|---|---|---|
| capture | 10167 / 125 | 1274 / 6 (flood_icmp) | 4681 / 65: flood_tcp 12, scan_port 4, flood_udp 11, scan_host 16, mqtt_auth_abuse 11, mqtt_topic_abuse 11 |
| device held out | 13547 / 178 | 553 / 0 | 1943 / 18 flood_tcp |
| family held out | 11784 / 160 | 632 / 0 | 3706 / 36 flood_tcp |

Known label noise: 27 attack packets per scan_host capture fall in bins outside the window and are labelled benign.

## Outputs

`experiments/results/E-M3-TCN-<n>/<variant>_<task>_s<seed>/{metrics,config,split}.json` and `summary.json`, written by
`python -m models.tcn.m3 --config experiments/configs/m3_tcn_<n>_*.json` and the same command with `--summary`.

## Addendum 1 (post hoc, 2026-12-22, written after the results of E-M3-TCN-1..6 were seen)

Nothing above was changed and no verdict above is affected.

What happened: the capture-split binary runs on time bins are the only ones with early stopping. Their validation loss rose from the
first or second epoch, because the only attack in validation (flood_icmp) is absent from train, so the restored weights are those of
epoch 0 or 1. H1a, H2, H5 (bins), H6 and the capture part of H4 were therefore decided on nearly untrained models.

**E-M3-TCN-7** (`m3_tcn_7_posthoc_fixed_epochs.json`) repeats those runs (2 s, 1 s, and 2 s without the protocol group) with exactly 100
epochs, the rule every other run already used. It is exploratory. Its numbers may be quoted only with that label. There is no bound and
no verdict, and the choice was made after seeing test results of the multi-class runs on the same split, which used 100 epochs.

`python -m models.tcn.m3_posthoc` adds a feature-substitution check of the E-M3-TCN-2 checkpoints (why the unseen plug is flagged).

## Addendum 2 (correction, 2026-12-22)

"Known label noise" above names the wrong source. In the 2 s bins of the capture split, each UDP-flood capture has 25 attack
packets in 10 or 11 benign-labelled bins of the broker (its ICMP replies; the bin label goes to the attacker's device only), and each
scan_host capture has 2, in one early bin of attacker-01. Of the 82 broker bins in the test UDP-flood capture, the E-M3-TCN-1 models
flag one in one seed and none otherwise, so this noise does not move the results.
