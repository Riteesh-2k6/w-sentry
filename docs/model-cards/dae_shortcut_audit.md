# DAE shortcut audit: verdict (ADR-009 item 4, Decision 2)

**Status: NOT VALIDATED** (2026-12-22, E-AUDIT-6). The audit was rerun on a split that passes the identity
test, and the device criterion still fails. No DAE number is a validated anomaly-detection result.

## Phase 3 rerun on an identity-clean split (E-AUDIT-6)

Split: `identity_phase3_capture` (identity-only macro-F1 0.449, E-AUDIT-5a). Model, training, threshold rule,
ablations, seeds and criteria are those of E-AUDIT-2; folds are in
`experiments/splits/audit_dae_shortcut_phase3.json`. Every fold trains on benign flows of that split's training
captures. Numbers: `experiments/results/E-AUDIT-6/summary.json` and `fpr_by_device.csv`, means over seeds 0, 1, 2.

| Criterion (unchanged) | Flow | 8-flow window | Met |
|---|---|---|---|
| attack ROC-AUC drop <= 0.05 without proto and dst_port_category, every attack fold | largest drop 0.0003 | largest drop 0.0012 | yes |
| held-out minus seen device FPR <= 0.10 on average | 0.168 | 0.133 | **no** |
| identity-only macro-F1 <= 0.7 on the training split (E-AUDIT-5a) | 0.449 | same split | yes |

| Device (flow) | FPR held out | FPR seen | Gap |
|---|---|---|---|
| temp-sensor-01 | 0.938 | 0.414 | 0.524 |
| smart-plug-01 | 0.706 | 0.351 | 0.355 |
| plc-01 | 0.347 | 0.152 | 0.195 |
| coap-sensor-01 | 0.042 | 0.277 | -0.235 |
| gateway | 0.667 | 0.667 | 0.000 |

- The DAE still learns the device profiles it saw. A sensor it has not seen is flagged on 94% of its benign flows.
- The seen-device FPRs above are raised by the two phase-2 test captures (flood_udp, mqtt_topic_abuse), where each
  benign device has 3 or fewer flows and long sessions unlike the phase-3 training data: FPR 0.44-0.78 there,
  against 0.004-0.25 for the same four devices in the phase-3 test captures. So the failure is not an artefact of
  a low seen-device baseline.
- Detection on unseen captures is high for families that look unlike the benign sessions: ROC-AUC 0.998 (SYN flood,
  attacker), 0.994 (SYN flood, plug), 0.997 (port scan). It is lower for flood_udp (0.919) and mqtt_topic_abuse
  (0.807 per flow, 0.200 per window, attack recall 0.000 per window). These describe the audit folds and are not
  reportable detection results.
- syn_cnt and rst_cnt no longer carry detection alone: the largest single-ablation drop per flow is 0.030
  (rst_cnt, mqtt_topic_abuse), against 0.073 for syn_cnt in E-AUDIT-2.
- The gateway has one benign flow per capture, so its FPR moves in steps of one flow.

What is still missing: a second device of each type, so that "unseen device" can be separated from "unseen device
class", and an audit on time bins (ADR-008). The sections below are the phase-1 audit (E-AUDIT-1, E-AUDIT-2), kept as written.

Date: 2026-12-21. Registry: E-AUDIT-1 (identity explains labels), E-AUDIT-2 (DAE audit).
Model under audit: the E-SMOKE-2 denoising autoencoder (`models/autoencoder`, MLP 32-8, noise 0.1,
mask 0.1, 200 epochs), unchanged. Data: E000-E003 flows, schema 0.1.0 (the loader's schema).
Every number below is from `experiments/results/E-AUDIT-1/identity/metrics.json` or
`experiments/results/E-AUDIT-2/summary.json` (plus `score_quantiles.csv`, `fpr_by_device.csv`).

## Verdict

**The DAE is reconstructing device identity, not learning behavioural anomalies.** Its "normal"
is the set of device profiles it was trained on. A legitimate device it has not seen is flagged
much more often than the same device in an unseen capture, and the unseen CoAP device's benign
flows score as high as the attacks. Protocol and port category are *not* what it detects attacks
with. That attribution in E-SMOKE-2 comes from window padding (see below). It separates attacks
through the SYN/RST flag counts of the single attacker tool, and E-AUDIT-1 shows that the
attacker's identity alone also explains every attack label. So the separation it does achieve
cannot be told apart from "this is attacker-01's tool".

**The DAE is not a validated anomaly detector.** It stays unvalidated until this audit gives a
favourable verdict on data with the identity controls in place: benign traffic from the attacker,
attacks from a benign device's identity, and more than one session per benign device.

### The numbers that decide it (flow representation, mean over seeds 0, 1, 2)

| Question | Pre-registered criterion | Result | Met |
|---|---|---|---|
| Does detection rely on proto / dst_port_category? | attack ROC-AUC drop <= 0.05 when both are removed | flood 1.000 -> 1.000 (drop 0.000); scan 0.942 -> 0.956 (drop -0.015) | yes |
| Does it flag legitimate devices it has not seen? | held-out-device benign FPR minus seen-device FPR <= 0.10 on average | mean gap 0.148; coap-sensor-01 0.63 vs 0.26, smart-plug-01 0.33 vs 0.17, temp-sensor-01 0.19 vs 0.07, plc-01 0.25 vs 0.17, gateway 0 vs 0 | **no** |
| Can identity alone explain the labels? (E-AUDIT-1) | identity-only macro-F1 <= 0.7 | device_id 0.98, IP pair 1.00 on every training split with attacks | **no** |

For the held-out CoAP device, ROC-AUC between its benign flows and the attack flows is 0.486 ±
0.066, which is chance. Removing proto and port does not help (0.464, FPR still 0.63), so the
device identity is carried by its packet-size and rate features as well, not only by the
protocol fields.

## Conditions and findings

Folds (`experiments/splits/audit_dae_shortcut.json`): leave one capture out over E001/E002/E003
with E000 as an extra unseen benign session (`loco_*`), and leave one benign device out of training
everywhere (`dho_*`). Threshold = 0.95 quantile of training benign scores. No benign validation set
covers every device, so absolute FPRs are pessimistic, but every condition uses the same rule and
the comparisons between conditions are fair. Seeds: 0, 1, 2. Values are mean ± std.

1. **Full feature set.** Flow: attack ROC-AUC 1.000 ± 0.000 (flood, loco_E002) and 0.942 ± 0.021
   (scan, loco_E003). Benign FPR 0.238 on the benign-only fold (loco_E001). The scan fold is
   seed-unstable: macro-F1 0.64 ± 0.45, because in one seed of three the threshold sits above
   nearly every scan flow (attack recall 0.67 ± 0.47).
2. **Proto and dst_port_category removed.** ROC-AUC 1.000 / 0.956 ± 0.000: no loss.
3. **Single categorical ablations** (proto, dst_port_category, plus syn_cnt, fin_cnt and rst_cnt,
   which have 2-3 distinct values here and act as flags; direction_changes is a magnitude, and
   expiry_reason is role `identifier`, so it never reaches a model). The only ablation that lowers
   attack ROC-AUC on both attack folds is syn_cnt: flood 1.000 -> 0.928, scan 0.942 -> 0.869.
   rst_cnt lowers scan to 0.884. dst_port_category alone lowers scan to 0.869 ± 0.094, but that
   spread is the size of the effect and removing it together with proto costs nothing. With 23
   benign test flows per fold, one benign flow moves ROC-AUC by about 0.04.
4. **Device held out.** See the table above. In the 8-flow window representation it is worse:
   temp-sensor-01, plc-01 and coap-sensor-01 have held-out FPR 1.00 (seen 0.67, 0.33, 0.44), mean
   gap 0.222, and the held-out CoAP windows score above every attack window (ROC-AUC 0.000).
5. **Error distributions** (`score_quantiles.csv`; flow, seed 0). Benign median 0.023 / q95 0.081
   (loco_E002) against flood 0.360, where median equals q95 because all 437 flood flows are the
   same flow. Scan median 0.173. The held-out CoAP benign flows have median 0.171 and q95 18.2,
   above the flood. Per-feature error on attack flows is dominated by syn_cnt (6.58 flood, 1.55
   scan), then pkt_len_min and rst_cnt. dst_port_category is fifth (0.09, 0.29), and proto is not
   in the top five.
6. **False positives under legitimate device variation** (`fpr_by_device.csv`). A seen device in an
   unseen capture: 0.07-0.26 (flow), 0.33-0.78 (window). The same device unseen: 0.19-0.63 (flow),
   0.33-1.00 (window). The gateway's ARP flows are never flagged, because ARP from other devices
   stays in training.

### Why E-SMOKE-2 pointed at proto and port category

In the 8-flow window, proto (1.47-1.58) and dst_port_category (1.23-2.13) are again the largest
attack-window errors, yet removing them changes ROC-AUC by 0.000. Benign devices have at most 4
flows per capture, so their windows are mostly left zero-padding. Attacker windows are 8 real TCP
flows. The large proto and port errors measure "this window has many real flows", which is device
activity volume, not protocol. Flow-level results are therefore the primary ones here. This
matches ADR-008, which makes time bins the primary representation.

## What would change the verdict

- Member 1's captures (`v2-ws1-attacks`): benign traffic from the attacker container; attacks from
  a benign device's identity; several sessions per device; benign behaviour changes. Then rerun
  E-AUDIT-1 (the xfail in `models/tests/test_audit.py` must turn into a pass) and E-AUDIT-2
  unchanged.
- At least two devices of the same type (for example two MQTT sensors), so that "unseen device"
  and "unseen device class" can be told apart.
- Rerun on Member 2's time-bin representation once it is on `v2` (ADR-008).

## Reproduce

```
python -m models.audit.identity_explains_labels --config experiments/configs/audit_identity.json
python -m models.audit.dae_shortcut_audit --config experiments/configs/audit_dae_shortcut.json
python -m pytest models/tests -q
```

Needs `dataset/processed/<exp>/flows.csv` for E000-E003 (schema 0.1.0, as the loader reads). The
audit takes about 9 minutes on the laptop CPU. Two folds rerun separately gave identical metrics.
