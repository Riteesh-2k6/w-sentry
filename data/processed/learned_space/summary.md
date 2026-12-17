# Learned common feature space + edge distillation

Results live in `data/processed/learned_space/`: `table.md` has every cell, arm, balanced accuracy and
collapse count; `runs/` has per-run JSON (prediction histograms, collapse flag, MMD start/end,
target-prior estimate); `edge/` has the distillation table, ONNX files and the on-board sample.
Code: `src/models/learned_space.py`, `run_learned_space.py`, `src/models/distill.py`,
`distill_edge.py`, `scripts/unoq_bench.py`; tests in `tests/test_learned_space.py`.

## Bottom line

1. **Same-dataset:** the learned per-dataset encoder beats the 20-slot map on WSN (96.9 vs 93.6
   macro-F1) and CIC (73.2 vs 62.3), and ties on Edge (82.2 vs 82.5).
2. **Cross-dataset without target labels: mostly no real transfer, for either feature set.** The
   best arm (class-reweighted MMD + structure preservation, `wmmd_struct`) beats slot-20 on macro-F1
   in 5 of 6 single-source cells and in all 3 leave-one-dataset-out cells. Against the right floor,
   though, it clearly wins in only one place: macro-F1 of a constant majority-class predictor on the
   same rows. That place is **Edge -> CIC: 42.9 ± 1.5 macro-F1 / 50.9 ± 2.8 balanced accuracy, vs
   24.5 for the constant predictor and 17.1 for slot-20**, and the same holds for {WSN,Edge} -> CIC
   (31.8 vs 24.5). Every other cell is within noise of the constant predictor or below it, with large
   seed variance. Slot-20 beats the constant predictor in no off-diagonal cell.
3. **Why:** with disjoint columns, distribution matching does not decide which target cluster is
   which class (non-identifiable). On a toy problem, plain MMD drives the discrepancy to about 0.01
   while accuracy stays at chance. The structure term (target embedding distances must correlate with
   target input distances) recovers the clusters, and the remaining ambiguity is the label
   permutation. Paper framing: a learned space fixes the shared-slot naming problem in-domain, but
   label-free alignment across disjoint feature sets is not identifiable; transfer needs shared
   semantics or a few target labels. Next experiment: a k-shot column (5 labelled target rows per
   class).
4. **Edge:** the distilled CIC student (11.6K params) matches or beats its teacher: 77.0 vs 74.8
   macro-F1, because it also sees labels. As ONNX fp32 it is 47.5 KB with 0.07 ms single-row latency
   on this laptop. int8 cuts size 2.5x (19 KB) and costs 3.4 macro-F1. Recommended for the UNO Q:
   `student64_seed0.onnx` (fp32). On a 4 GB board, 28 KB saved is not worth 3 points. Reference:
   step-0 XGBoost reaches 82.9 macro-F1 on the same CIC rows, so the tiny MLP gives up about 6 points.

## Method (designed by a Fable subagent, implemented here)

- Per dataset: Linear(d,128) -> LayerNorm -> ReLU -> Dropout 0.1 -> Linear(128,64) -> L2 norm. Shared
  head: 10 * Linear(64,5). Inputs are `load()` native columns through `prepare()` (same splits, signed
  log, clip, train-fit RobustScaler as `run_step0.py`).
- Stage 1 (labeled source): 2000 steps, batch 512, class-weighted CE + 0.5 * SupCon (tau 0.1,
  anchors weighted by class weight). With one source the positives are same-class rows within it.
  In LODO ({A,B} -> C), positives must be same class AND a different dataset.
- Stage 2 (target, no labels: `align_target` has no target-label argument, and a test enforces it):
  source encoder and head frozen, fresh target encoder, 2000 steps of RBF-MMD (gammas 0.5/2/8)
  against frozen source embeddings. Arms: `crand` (untrained target encoder: the no-alignment
  control), `mmd` (marginal), `wmmd` (class-balanced source draws weighted by a running target-prior
  estimate from the frozen head, PADA-style, frozen at uniform for the first half: without that
  warm-up it ran away to one class on the toy), `*_struct` (+0.3 * (1 - corr of pairwise distances,
  input vs embedding)).
- Eval: target test rows whose class the source has labels for; argmax over source-class logits only;
  `src/eval/metrics.py`. 5 seeds. No checkpoint or hyperparameter selection on target labels.
- Fable also proposed a zero-padded pooled encoder as a control. It was dropped: the target block gets
  no gradient from source rows, so it reduces to `crand`.

## Transfer matrix, macro-F1 % (mean ± std, 5 seeds)

| source -> target | slot20 | crand | mmd | wmmd | wmmd_struct | constant-predictor F1 |
| --- | --- | --- | --- | --- | --- | --- |
| wsn -> cic | 1.0 ± 0.5 | 9.0 ± 6.9 | 1.7 ± 0.1 | 16.3 ± 2.1 | 11.6 ± 9.3 | 32.8 |
| wsn -> edge | 27.7 ± 5.3 | 9.5 ± 7.3 | 15.0 ± 1.7 | 21.6 ± 10.7 | 29.8 ± 10.9 | 26.5 |
| cic -> wsn | 0.6 ± 0.1 | 14.9 ± 10.2 | 0.7 ± 0.1 | 24.6 ± 4.2 | 33.1 ± 9.5 | 32.0 |
| cic -> edge | 8.2 ± 1.7 | 11.4 ± 7.2 | 16.7 ± 4.6 | 21.8 ± 9.3 | 24.0 ± 4.3 | 17.2 |
| edge -> wsn | 18.4 ± 1.2 | 14.6 ± 7.8 | 10.3 ± 1.0 | 15.2 ± 3.9 | 7.9 ± 0.2 | 32.0 |
| edge -> cic | 17.1 ± 2.6 | 7.1 ± 5.4 | 15.0 ± 2.9 | 15.2 ± 2.7 | **42.9 ± 1.5** | 24.5 |
| cic+edge -> wsn | 13.2 ± 2.1 | 13.3 ± 9.8 | 5.4 ± 1.9 | 14.8 ± 1.5 | 20.2 ± 6.5 | 32.0 |
| wsn+edge -> cic | 3.9 ± 2.2 | 6.4 ± 9.5 | 6.8 ± 0.9 | 11.4 ± 2.6 | **31.8 ± 5.2** | 24.5 |
| wsn+cic -> edge | 14.0 ± 1.9 | 12.3 ± 6.4 | 20.0 ± 4.5 | 16.4 ± 5.7 | 19.6 ± 2.2 | 17.2 |

Diagonal (learned / slot20): wsn 96.9 ± 0.3 / 93.6 ± 1.5; cic 73.2 ± 2.6 / 62.3 ± 2.1;
edge 82.2 ± 0.7 / 82.5 ± 1.1.

Caveats: the slot-20 track uses the original behavioral loaders (`load_cic` reads `IoT_Intrusion.csv`,
`load_edge` reads the DNN file), so its rows and majority rate differ from the native track. Splits,
transform, model and metric are the same. The structure weight (0.3) was set on the toy only.

## Edge distillation (CIC, 3 seeds, laptop CPU)

| model | params | size KB | macro-F1 | accuracy | p50 ms (1 row) |
| --- | --- | --- | --- | --- | --- |
| teacher (encoder+head) fp32 | 14725 | 57.5 | 74.83 ± 1.30 | 98.61 ± 0.11 | 0.129 |
| student64 onnx fp32 | 11589 | 47.5 | 76.96 ± 0.41 | 98.85 ± 0.03 | 0.070 |
| student64 onnx int8 | 11589 | 19.1 | 73.54 ± 1.03 | 98.56 ± 0.10 | 0.073 |
| student96 onnx fp32 | 23525 | 94.1 | 77.42 ± 1.23 | 98.86 ± 0.05 | 0.072 |
| student96 onnx int8 | 23525 | 31.0 | 72.12 ± 0.26 | 98.48 ± 0.09 | 0.091 |
| student128 onnx fp32 | 39557 | 156.7 | 78.06 ± 0.24 | 98.91 ± 0.02 | 0.075 |
| student128 onnx int8 | 39557 | 47.0 | 73.01 ± 1.53 | 98.49 ± 0.12 | 0.091 |

Students are 4-layer MLPs trained by KL to the teacher (T=2) + CE. The ONNX graph takes raw
CICIoT2023 feature values (order in `edge/features.json`); signed log, clip and scaling are inside it.
Torch dynamic int8 runs slower than fp32 at this size (0.42 vs 0.09 ms; full table in
`edge/table.md`), so ONNX Runtime is the deployment path. The latencies were measured on a busy laptop.

On the board: copy `edge/student64_seed0.onnx`, `edge/student64_seed0_int8.onnx`,
`edge/unoq_sample.npz` and `scripts/unoq_bench.py`, then run
`python3 -m pip install numpy onnxruntime` and
`python3 unoq_bench.py student64_seed0.onnx student64_seed0_int8.onnx --sample unoq_sample.npz`.
It prints accuracy and macro-F1 on 5000 held-out rows, p50/p99 single-row latency, batch throughput,
and peak RSS. These have not been measured on the board yet.
