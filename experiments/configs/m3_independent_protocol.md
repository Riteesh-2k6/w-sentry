# Protocol: frozen models on independent captures, and the architecture comparison (E-M3-CMP-2)

Registered: commit d295fceed3db8afa52e574f645a86f09e94c3998, 2026-12-22T12:38:45Z (pushed to origin/v2-ws3-m3-compare by 2026-12-22T12:38:50Z).

Date: 2026-12-22. Owner: Member 3. Written before any capture of the campaign existed in the repository or in the shared capture store.
Nothing below may change after this commit, except by a dated addendum at the end that says what was known when it was written.

Known when written: every result up to E-M3-TCN-8 and E-M3-BASE-4, including the seed-17 scores of the 2 s TCN; that the seed-17 UDP and ICMP
floods were slower (19.4 and 17.9 packets/s) than earlier seeds (about 25 and 22); and unit coverage counted on nine train and validation
captures without any model ("Unit" below). No other model of the comparison has been scored on seed 17.

## 1. Campaign

Six capture sets, each of eight captures: `benign` and one each of `flood_tcp`, `flood_udp`, `flood_icmp`, `scan_port`, `scan_host`, `mqtt_auth_abuse`,
`mqtt_topic_abuse`. 48 captures in total.

| Condition | What differs from phase 3 | Sets |
|---|---|---|
| A | nothing but the seeds: same network, same attacker | A19, A23 |
| B | attacker identity: new IP, MAC and device id | B19, B23 |
| C | network configuration: new subnets, gateway and broker addresses, plus link delay | C19, C23 |

- Scenarios, device mix, attack tools, requested rates and durations are those of the seed-17 set except for the row above and the seeds (19, 23).
- Each manifest has absolute `label_windows` (`start_ts`, `end_ts`), `devices` with the addresses in force, the `capture` span, `attack_family` and
  `generator_config.ATTACK_SEED`.
- The sets are listed in `experiments/configs/m3_campaign_sets.json`: `{"A19": {"condition": "A", "seed": 19, "exp_ids": [eight ids]}, ...}`.
- A capture may be rejected and repeated only for a failed integrity check by Member 1, never for anything a model says, and before any model has
  scored it. The id and reason are recorded. After scoring no capture is dropped, replaced or repeated.
- First packet of every capture must be later than this registration. The scorer checks it, and one capture per family, the seed and the PCAP hash.
- Attack intensity is measured, not assumed: achieved attack packets/s per capture is reported next to the mean of the phase-3 captures of the same
  family (seeds 7, 11, 13). A capture off by more than 20% is flagged "different intensity". The flag changes no verdict, but a flagged set is not
  called a repeat of the same experiment.

## 2. Models

All are trained on the train part of `experiments/splits/identity_phase3b_h1a.json` (16 captures), with its validation part (7 seed-13 captures) used
only to choose the epoch. Training seeds 0, 1, 2. Two heads: binary and multi-class. Nothing is trained, tuned, calibrated or re-thresholded on
seed 17 or on the campaign.

| Id | Input | Model |
|---|---|---|
| `tcn_2s` (reference) | 8 bins of 2 s, 23 bin features + mask | the TCN of E-M3-TCN-8, its checkpoints |
| `tcn_1s` | 8 bins of 1 s (8 s of history, not 16) | same architecture and training rule |
| `tcn_flow8` | 8 consecutive flows of one device, 27 flow features (schema 0.2.0), label of the last flow, train stride 4 | same |
| `rf_flow` | one flow, 27 features | RF, 200 trees, class_weight balanced (as E-M3-BASE-1) |
| `lgbm_flow` | one flow, 27 features | LightGBM, 200 rounds, min_child_samples 2, balanced (as E-M3-BASE-1) |
| `rf_bin2s` | exactly the 8 x 24 matrix of `tcn_2s`, flattened | RF as above |
| `lgbm_bin2s` | same | LightGBM as above |

The first five are the architecture comparison. They differ in representation and in classifier at once, so a difference among them cannot be put down
to either. The last two hold the representation fixed: `rf_bin2s` and `lgbm_bin2s` against `tcn_2s` compare classifiers only; `tcn_1s` and
`tcn_flow8` against `tcn_2s` compare representations only; `rf_flow` against `rf_bin2s` likewise.

- TCN training is that of `m3_tcn_h1a_protocol.md`: Adam, lr 0.001, weight decay 0.0001, batch 256, inverse-frequency weights, at most 100 epochs,
  patience 25 on validation macro-F1, best epoch kept. RF and LightGBM have no choice left to validation.
- Flows belong to the device that initiated them (`ip_a`, as in `label_join.py` and the bins), in training and scoring. E-M3-TCN-6 and E-M3-BASE used
  the endpoint on `10.10.1.`, which gives the poller's flows to the PLC and would break under new subnets. So `tcn_flow8` is not the model of E-M3-TCN-6.
- LightGBM here has no random part, so its three seeds are expected to be identical; its training-seed spread of 0 is then a fact about the
  algorithm, not evidence of stability.
- Thresholds are fixed: attack if P(attack) >= 0.5 (binary), argmax (multi-class).
- Every checkpoint's sha256 is committed in `experiments/configs/m3_frozen_models.json` before any campaign capture is scored. The scorer refuses a
  file whose hash differs.

## 3. The matched evaluation unit

**A unit is one (capture, device, k): device d of capture e during the 2 s interval [t0 + 2k, t0 + 2k + 2), where t0 is the manifest's
`capture.first_packet_ts`, k = 0 .. floor((t_last - t0) / 2), and d is any inventory device that initiated at least one flow in the capture.**
This is the row list of `timebins.py` at 2 s, idle intervals included.

Truth: the unit is an attack of family f if d has the `attacker_ip` of a label window of family f and the interval overlaps that window; otherwise benign.
This is the 2 s bin label. All models are scored against it, whatever label their own training rows had. Flows of a victim (such as an ICMP
unreachable in reply to a UDP flood) are in benign units, so flagging one is a false positive.

Model outputs belonging to a unit:

| Model | Output belongs to unit k if |
|---|---|
| 2 s bins | it is the window whose last bin is k (exactly one) |
| 1 s bins | it is a window whose last bin is 2k or 2k + 1 (one or two) |
| eight-flow | the last flow of the window (by start time) ends in the interval; scored at stride 1, no padding except the loader's one padded window for a device with fewer than eight flows |
| flow | the flow's `end_ts` (its last packet) lies in the interval |

One decision per unit: of the outputs in the unit, take the one with the highest attack score (P(attack), or 1 - P(benign) for multi-class), the later
one on a tie. Its probabilities and thresholded class are the model's decision for the unit. This is "any alert in the interval", the same for all models.

- `end_ts` is used because a flow record is complete only then. It is causal for `rf_flow` and `lgbm_flow`. For `tcn_flow8` earlier flows of the window
  may still be open and contribute their final totals (99 of 10443 windows in the pre-check), which can only favour `tcn_flow8`.
- Units without output: a flow model has none when no flow of the device ended in the interval. It is not given a guess in the primary comparison.
  - **Common set** (primary for the comparison): units for which all seven models have an output.
  - **All units, no output = benign** (secondary): what a gateway would see, since a silent model raises no alert.
  - Coverage is reported per model, benign and per family, with the units each model loses.
- Pre-check on nine train and validation captures, no model involved: flow models cover all SYN, UDP, port-scan and MQTT attack units, 11 of 16 `scan_host` units,
  2 of 6 `flood_icmp` units (the flood is one flow), and about 46 to 49% of benign units. So the common set says little about `flood_icmp`.
- Sensitivity, deciding nothing: the same tables with "last output in the unit" instead of "highest attack score".

Metrics per set, model, head and training seed, over the set's pooled units: macro-F1 over the classes that occur, precision, recall and F1 per class with
counts, false-positive rate on benign units, attack recall (any family), confusion matrix.

## 4. Part (i): frozen 2 s TCN in each condition

On **all units** of a set (this model covers all). The set value is the mean over training seeds 0, 1, 2.

| Id | Condition | Binary macro-F1 (primary) | Multi-class macro-F1 | FPR on benign units (binary) |
|---|---|---|---|---|
| HA | A, new captures only | >= 0.90 | >= 0.80 | <= 0.005 |
| HB | B, new attacker identity | >= 0.90 | >= 0.80 | <= 0.005 |
| HC | C, new network configuration | >= 0.80 | >= 0.70 | <= 0.015 |

HB has the bounds of HA because the model gets no address or device input. HC is looser because delay changes the inter-arrival feature and may add
retransmissions; its bounds are a judgement, not an estimate. The FPR bounds are about what the macro-F1 bounds allow with 60 attack and 5000 benign units.

Decision per bound: **supported in both sets** if both set values meet it; **mixed** if one does; **not supported** if none does. The hypothesis takes
the verdict of its primary column; the other two are reported beside it and cannot rescue it. Seeds on the wrong side of a bound are listed.
Values >= 0.999 in every seed are reported "at ceiling" and support no ranking.
The other six models are scored in the same way and listed without a verdict.

## 5. Part (ii): architecture comparison

On the **common set** of each capture set. For each model m other than `tcn_2s`: D(m, set) = macro-F1(m) - macro-F1(`tcn_2s`), same units, each the mean over
seeds. Six paired values per model and head.

| Outcome | Rule |
|---|---|
| m better than `tcn_2s` | mean of the six D > +0.02 and all six D > 0 |
| `tcn_2s` better than m | mean of the six D < -0.02 and all six D < 0 |
| no difference shown | anything else |

- Binary macro-F1 decides; multi-class gets its own verdict under the same rule, labelled secondary. If both models are at ceiling in all sets: "tie at ceiling".
- Expectation (not a hypothesis to defend): the binary comparison ends at or near ceiling for several models and shows no difference.
- "No difference shown" is not equivalence.
- Six of six in one direction has a two-sided sign-test p of 0.031 for one comparison. With six models compared it does not survive a multiplicity correction
  (Holm needs 0.0083, out of reach with six sets), and the sets are of three kinds, not six draws of one. So the outcomes are descriptive.
- Also reported: D on all units with no output = benign, per-class recall and precision, FPR, parameters, file size, multiply-accumulates or tree nodes visited, latency.

## 6. Variability

Two quantities, never pooled and never combined into one "+-":

| | What | Units |
|---|---|---|
| Capture-set variability | sample std (ddof 1) over set values, each already averaged over the three seeds. (a) over all six sets: mixes repeat captures and conditions; (b) absolute difference of the two sets inside each condition | n = 6 sets for (a); n = 2 sets per condition for (b) |
| Training-seed variability | sample std (ddof 1) over seeds 0, 1, 2 inside one set; six values listed, with their median | n = 3 models per set, the same three models in every set |

Every table states n. Units (2 s intervals) are never n: units of one capture are not independent. A set value still contains a third of the seed variance; this is stated, not
corrected.

## 7. What two sets per condition cannot show

- No confidence interval, significance test or generalisation claim for a condition. A std from two values has one degree of freedom, so (b) is given as a difference.
- No estimate of the effect of a condition: A against B or C is two values against two. The values are printed side by side with no test.
- "Supported in both sets" means two recordings met the bound. With success probability 0.7 per recording that happens 49% of the time.
- B is one new attacker identity and C one new configuration in which subnets, addresses and delay change together, so an effect in C has no single cause.
- Per-family values rest on about 3 to 16 units from one capture per set.
- Same testbed, device set, attack tools and requested rates everywhere. Nothing here speaks to unseen devices, unseen families, real networks or edge hardware.

## 8. Order of work

1. This file is pushed; the campaign may start recording.
2. The models are trained and their hashes committed.
3. E-M3-CMP-1: the comparison on seed 17, **exploratory**: `tcn_2s` has already been scored there, it has 64 attack units, one capture per family.
   It cannot change any rule above.
4. E-M3-CMP-2: one command scores every set once, when all six are listed. A run is repeated only after a crash. Scoring a subset first is not allowed.
