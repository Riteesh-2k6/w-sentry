# Hand-over: M3 TCN evaluation (`v2-ws3-m3-tcn`)

Date: 2026-12-22. Owner: Member 3. Registry: E-M3-TCN-1..7. Protocol: `experiments/configs/m3_tcn_protocol.md`.

## Result

On captures it has not seen, the time-bin TCN names the attack family well (multi-class macro-F1 0.862 +- 0.044). On a device it has
not seen, it fails: it flags 88% of the smart plug's benign bins. It finds the held-out SYN flood because that looks like the port
scan it was trained on, and it misses the held-out ICMP flood completely. All numbers are from one testbed and hold only for the
split that measured them.

## Verdicts (2 s bins unless stated, mean +- std over seeds 0, 1, 2)

| Hypothesis | Bound | Measured | Verdict |
|---|---|---|---|
| H1a binary macro-F1, held-out captures | >= 0.90 | 0.581 +- 0.011 | not supported; see "Early stopping" |
| H1b multi-class macro-F1, held-out captures | >= 0.80 | 0.862 +- 0.044 | supported |
| H2 macro-F1 lost on the same plug bins when the plug is unseen | < 0.05 | 0.421 +- 0.062 | not supported |
| H3 held-out flood_tcp: recall, benign FPR | >= 0.80, <= 0.01 | 0.972 +- 0.048, 0.004 +- 0.004 | supported |
| H4 binary ECE: capture, device, family | <= 0.05 each | 0.202, 0.863, 0.003 | not supported (family only) |
| H5 macro-F1 change without identity-risk features | <= 0.02 | bins -0.002, eight-flow -0.002 | supported; the bins half says little |
| H6 macro-F1 change, 1 s against 2 s bins | <= 0.05 | +0.0496 | supported, but says little |
| H7 scan_host F1, bins minus eight-flow | > 0 | 0.839 +- 0.279 against 0.972 +- 0.009 | not supported |

## Early stopping

The protocol stops on validation loss when validation has attacks. Only the capture-split binary bin runs qualify, and their
validation attack (flood_icmp) is not in train. The loss rose from the start, so the weights of epoch 0 or 1 were kept. H1a, H2,
H5 (bins), H6 and H4 (capture) rest on those models. The verdicts stand as registered.

E-M3-TCN-7 repeats these runs with the 100 fixed epochs all other runs used. **It is post hoc**, defined after test results were seen:
binary macro-F1 0.960 +- 0.033 at 2 s, 0.975 +- 0.007 at 1 s, 0.959 +- 0.015 without the protocol counts, mean ECE below 0.002. To
report the binary result as confirmed, repeat it under a new protocol on captures nobody has scored yet.

## What to know before using this

- **Unseen device.** On the same 593 plug bins, benign FPR is 0.003 when the plug is in train (post hoc model) and 0.868 when it is not.
  The multi-class head calls most of them mqtt_topic_abuse. Ranking survives (ROC-AUC 0.942), so a per-device threshold
  or some benign traffic from the new device may fix it; neither was tried. The model reacts mostly to `psh_cnt`
  (`E-M3-TCN-7/plug_substitution.json`). Eight-flow windows fail too (FPR 0.732).
- **scan_host against benign discovery.** No sweep bin is called benign in any seed. Two seeds of three make no false scan_host call; the third
  makes 27 on test and 7 on the validation capture with attacker-01's discovery. Eight-flow windows make 3 to 5.
- **mqtt_topic_abuse** is the weakest class on bins (F1 0.59 +- 0.08): all 11 bins are found, with 12 to 22 false calls.
- **Eight-flow binary** scores 0.997 on held-out captures and 0.996 on the held-out family, just under the 0.999 ceiling rule. The attack
  tools' flows differ from every benign flow here, so this ranks nothing.
- **Exclusion ablation.** The time bins have no `proto`, `dst_port_category` or `icmp_type`. The protocol packet counts were removed
  there, and the literal ablation ran on eight-flow windows (`icmp_code` removed as well). In eight-flow multi-class the features hurt:
  with them, the port scan from attacker-01 is named flood_tcp in two seeds of three; without them, never.
- **Small test parts.** 65 attack bins in the capture test, 4 of them scan_port. The std covers training seeds, not new captures.

## What changed

| Path | Change |
|---|---|
| `models/tcn/m3.py` | driver: variants, tasks, seeds, feature exclusion, eight-flow loading for split files with `device_ids`, summaries |
| `models/tcn/m3_verdicts.py`, `m3_posthoc.py` | verdicts from result files; matched plug rows and feature substitution |
| `models/tcn/train.py` | early-stopping rule, per-class recall and per-device counts, one checkpoint per run. A class absent from train now has weight 0; it used to get the largest weight in multi-class. E-TB-2 (2 s) reruns identically, including the checkpoint hash |
| `models/tests/test_m3_tcn.py` | 7 tests |

## Open

1. `models/common/data.py` `prepare()` cannot read the `identity_*` split format for flows, and takes its feature list from flow schema
   0.1.0. The driver works around both and uses 0.2.0 (27 features). Check the feature list before comparing with the baselines track.
2. Validation needs attacks that are in train; no phase3b split has that.
3. One held-out device and two held-out families, one of them seen only in validation. More of both are needed before any general statement.
4. No checkpoint is handed to Member 4, because the device result makes this model unfit for the gateway as it is.
5. Checkpoints are local (`models/tcn/checkpoints/`, not in git); their hashes are in each `metrics.json`.

## Reproduce

Extract and join the 24 phase-3b captures (`feature-extractor/README.md`), then from the repo root with `OMP_NUM_THREADS=1`:

```
python -m models.tcn.m3 --config experiments/configs/m3_tcn_1_capture.json            # likewise 2 to 7
python -m models.tcn.m3 --config experiments/configs/m3_tcn_1_capture.json --summary
python -m models.tcn.m3_verdicts
python -m models.tcn.m3_posthoc
```

A rerun of the multi-class capture run with seed 0 gave identical metrics and training history.
