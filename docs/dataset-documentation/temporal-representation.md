# Temporal representation: time-binned device observations (ADR-008)

Date: 2026-12-21. Owner: Member 2. Status: builder and loader done; default bin recommended
below from testbed-only data (E000-E003, about seven minutes of captures in total).

## What a time bin is

`feature-extractor/python/timebins.py` (schema `feature-extractor/schema/timebin_schema_v0.1.0.json`)
cuts every capture of a split into fixed bins of `bin_s` seconds, starting at the manifest's
`capture.first_packet_ts` and running to `capture.last_packet_ts`. For each device and each bin
it writes one row: 23 behavioural features in seven groups (volume, size, timing, flow,
fan_out, tcp_flags, protocol), an `active` mask, and three label columns. A device's rows are
its complete, contiguous sequence for that capture.

Windowing into model inputs happens in the loader (`models/common/data.py`,
`representation: "timebins"`): a window is `window_n` consecutive bins of one device ending at
every `window_stride`-th bin (the last bin always ends a window); the first `window_n - 1` bins
are reached through left padding with masked zeros, so with stride 1 every bin is scored exactly
once. The eight-flow window (`sequences.py`, `representation: "flows"`) stays unchanged as the
comparison baseline.

## Design decisions

| Question | Decision | Why |
|---|---|---|
| Source of per-bin counts | the PCAP, re-read through `flowmeter.FlowTable` (same timeout as the manifest's extraction) | `flows.csv` holds per-flow totals only, so a long-lived MQTT session could only be smeared over its lifetime. Re-reading gives each packet its real bin and the `flow_id` of `flows_labelled.csv`; the builder asserts per-flow packet totals equal `flows_labelled.csv`. |
| Device of a packet | the device that initiated its flow (`ip_a`, label_join's rule); both directions count for it | One owner per packet, so no packet is counted twice and the attack flows (initiated by the attacker) land on the attacker. Consequence: responder-only devices show their protocol traffic under the initiating client (the Modbus exchange appears under `plc-poller-01`, CoAP under `coap-client-01`; `plc-01` and `coap-sensor-01` keep only their ARP). The broker initiates nothing and has no sequence. |
| Long-lived flows | contribute to every bin in which they carry packets, by those packets; a silent stretch adds nothing | ADR-008. A long session is visible as a steady stream of active bins with `flows_seen = 1`, `new_flows = 0`. |
| Empty bins | kept; every feature 0, `active = 0` | ADR-008. Silence is information (the attacker's bins outside its window are silent). In the loader the scaler is fit on active train bins only, empty bins are zeroed again after scaling, and `active` is appended as the last input channel so a masked zero differs from a scaled zero. |
| Flow births and ends | `new_flows`: first packet in the bin. `closed_flows`: FIN/RST-closed flows whose last packet is in the bin | Idle and end-of-capture expiry are only known 120 s later or never, so they are not counted (causal at the bin's end). |
| Identity | no addresses, MACs, port values or device ids in the features; peers and ports enter only as counts (`distinct_peers`, `distinct_dst_ports`) | ADR-009. The `protocol` group (per-protocol packet counts) is marked so the shortcut audit can drop it as a group. |
| Bin label | 1 with the window's family iff the device's inventory IP is a window's `attacker_ip` and the bin overlaps `[start_ts, end_ts]` (windows from `label_join.resolve_windows`, absolute manifest windows first) | The task's rule. `attack_pkts` (packets of attack-labelled flows in the bin) is kept as a label-role diagnostic of purity; it is never a model input. |
| Flow churn | none introduced | ADR-008 and the phase 2 instruction. |

Self-checks run on every build: per-flow packet totals equal `flows_labelled.csv`; every
(exp, device) sequence has exactly `n_bins` contiguous bins; packets and attack packets are
conserved across bins; label counts sum to the row count; no (exp, device) appears in two
splits. `--check` and the ablation build twice and compare a SHA-256 content digest of every
split (recorded in the outputs); `.npz` files themselves carry zip write times, so byte identity
is asserted on the digest, not the zip. Tests: `feature-extractor/tests/test_timebins.py`
(synthetic capture), `models/tests/test_timebins.py` (window padding, mask, labels, and the
loader contract on E000-E003).

## Bin-duration ablation (E-TB-1, dataset statistics)

Split `experiments/splits/example_unseen_family.json`: train E001 (benign, all devices) + E002
(SYN flood), val E000 (benign, temp sensor only), test E003 (port scan, family unseen in
training). Source: `experiments/results/E-TB-1/ablation.json`.

| bin_s | split | bins | active | attack | label inflation | benign devices active |
|---|---|---|---|---|---|---|
| 0.5 | train | 3652 | 0.153 | 0.011 | 1.024 | 0.148 |
| 0.5 | test | 1456 | 0.160 | 0.030 | 1.042 | 0.146 |
| 1 | train | 1830 | 0.281 | 0.012 | 1.049 | 0.282 |
| 1 | test | 728 | 0.282 | 0.030 | 1.042 | 0.283 |
| 2 | train | 915 | 0.467 | 0.012 | 1.099 | 0.477 |
| 2 | test | 368 | 0.435 | 0.030 | 1.042 | 0.457 |
| 5 | train | 369 | 0.564 | 0.014 | 1.248 | 0.577 |
| 5 | test | 152 | 0.533 | 0.033 | 1.184 | 0.564 |
| 10 | train | 192 | 0.583 | 0.016 | 1.498 | 0.593 |
| 10 | test | 80 | 0.575 | 0.038 | 1.421 | 0.600 |

Val (E000, two sequences) has 302 / 152 / 76 / 32 / 16 bins, all benign, active 0.12 / 0.24 /
0.36 / 0.47 / 0.50. Columns: `active` = fraction of bins with a packet; `attack` = fraction of
attack-labelled bins; `label inflation` = attack-labelled seconds / attack-window seconds (1.0
is exact); `benign devices active` = active fraction over devices that are not a window's
attacker. Attack-window coverage (fraction of each window's duration inside attack-labelled
bins) is 1.0 for every bin size; it is 1.0 by construction of the overlap rule, so inflation is
the informative number. At every bin size, 0 attack-labelled bins lack attack packets and 0
attack packets fall in benign-labelled bins.

Per-device activity (train, from the same file) shows what the mask does: at 1 s
`coap-client-01` 0.63, `plc-poller-01` 0.47, `temp-sensor-01` 0.40, `smart-plug-01` 0.36,
`gateway` 0.07, `plc-01` and `coap-sensor-01` 0.02 (ARP only); at 2 s 0.95 / 0.85 / 0.68 /
0.66 / 0.13 / 0.03; at 5 s the protocol devices are 0.82-1.00.

Eight-flow baseline on the same split (`sequences.py`, n = 8, stride 4): train 108 windows,
val 0, test 499, all attack and all from `attacker-01`; 14 of 15 train (exp, device) sequences,
both val sequences and 7 of 8 test sequences yield no window. Every time-bin setting gives every
device a full sequence.

## TCN binary smoke on time bins (E-TB-2)

The E-SMOKE-1 TCN (3 residual blocks, 16 channels, kernel 3, dilations 1/2/4, receptive field
29 steps, 5,505 parameters with the 24 input channels) on windows of 8 bins, stride 1, label of
the last bin, seed 0, configs `experiments/configs/tb_tcn_bin<b>.json`, same split as E-TB-1.
Source: `experiments/results/E-TB-2-bin<b>/tcn/metrics.json`.

| bin_s | window span | train windows (attack) | test windows (scan) | test confusion [[TN, FP], [FN, TP]] | test attack F1 | test macro-F1 | test PR-AUC | test ROC-AUC |
|---|---|---|---|---|---|---|---|---|
| 0.5 | 4 s | 3652 (41) | 1456 (44) | [[1412, 0], [43, 1]] | 0.044 | 0.515 | 0.096 | 0.070 |
| 1 | 8 s | 1830 (21) | 728 (22) | [[706, 0], [20, 2]] | 0.167 | 0.576 | 0.118 | 0.095 |
| 2 | 16 s | 915 (11) | 368 (11) | [[357, 0], [10, 1]] | 0.167 | 0.576 | 0.118 | 0.100 |
| 5 | 40 s | 369 (5) | 152 (5) | [[147, 0], [5, 0]] | 0.000 | 0.492 | 0.029 | 0.099 |
| 10 | 80 s | 192 (3) | 80 (3) | [[77, 0], [3, 0]] | 0.000 | 0.490 | 0.038 | 0.032 |

Training fits at every size (train attack F1 0.976 at 0.5 s, 1.000 otherwise). Rerunning the
10 s config reproduced metrics, training history and checkpoint hash exactly.

Reading: a TCN trained on one family (SYN flood) does not find the unseen family (port scan)
in time bins: test ROC-AUC 0.03-0.10 means scan bins score below benign bins, so the model
learned a flood signature, not "unusual". It raises no false positive on 1412 / 706 / 357 /
147 / 77 benign test bins. This differs from E-SMOKE-1 (flow windows, macro-F1 0.93) where every
model caught the scan through the per-flow syn/rst shortcut on single-SYN flows; on bins that
shortcut is diluted. Neither result is evidence: one attacker, 3-41 positive training windows,
and a validation split (E000) with no attack bins, so early stopping only minimises benign loss.
The run shows that the loader path, the TCN and the results writer work on time bins.

## Recommendation

**Default `bin_s = 2` s, with 1 s as the sensitivity setting in every next experiment.**

- Label precision: at 2 s an attack window is over-labelled by 4-10% (1.042-1.099); at 5 s by
  18-25%, at 10 s by 42-50%, which cannot place a 20 s attack.
- Mask sparsity: at 0.5-1 s the benign protocol devices are active in only 18-63% of their bins,
  so most of an 8-bin window is masked; at 2 s they are active in 66-95%, at 5 s the gain is
  small (0.82-1.00) for the inflation it costs.
- Horizon: 8 bins of 2 s span 16 s, several MQTT publish periods; Member 4's evidence ladder
  (3 confident hits within 10 s) can still fire at 2 s steps, which it cannot at 5 s.
- The TCN smoke ties at 1 s and 2 s and fails at 5 s and 10 s; with 1-2 detected bins it does
  not discriminate further and is not used as evidence for the choice.

## Caveats

- Testbed only: four captures of 60-150 s, one attacker container, two attack families,
  one seed per device. None of the numbers above is evidence about real IoT traffic or about
  generalisation; the choice of bin should be re-run on longer captures, the phase 2 attack
  families and IoT-23 before it is frozen.
- The label rule marks every bin of the attacker that overlaps the window, whatever the
  attacker sends in it. Once the attacker also sends benign traffic (ADR-009 D3.1), bins inside
  the window can mix benign and attack packets; `attack_pkts` measures this and should be
  reported then.
- Device attribution by initiator hides server-side behaviour (a PLC receiving writes appears
  under the poller). A responder view (packets where the device is `ip_b`) is a possible second
  channel; it was not built.
- `distinct_dst_ports` and the flag counts separate the scan from everything else almost by
  themselves; the shortcut audit (ADR-009, Member 3) should ablate the `fan_out`, `tcp_flags`
  and `protocol` groups on this representation as well.
