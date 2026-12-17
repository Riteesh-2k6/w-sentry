# Claim check: Dec 14 conference draft

What was checked: every factual and numeric claim in `conference_paper_draft.tex` (from
`conference_paper_draft_6pages_overleaf.zip`, Dec 14 2026). Line numbers below refer to that file.

Checked against:
- the saved results, `data/processed/phase1_results.json` and `phase2_results.json`
- the code (`src/models/hybrid_dl.py`, `src/models/dann.py`, `src/models/calibration.py`,
  `src/features/preprocessor.py`, `src/data/dataset_loader.py`, `run_phase2.py`)
- the raw data in `data/raw/`
- the cited papers, through Crossref and publisher pages

Novelty was out of scope.

## Verdict summary

| Verdict | Count | Meaning |
|---|---|---|
| Does not hold | 8 | Contradicted by the saved results, the code or the setup |
| No evidence | 6 | Nothing saved or measured supports it |
| Holds, but fix the wording | 9 | The number is right; the wording or framing misleads (includes the dataset sizes in section 3) |
| Holds | 20+ | Every table number matches a saved result; architecture and training details match the code |

Every number in Tables I, III, IV, V and VII matches a saved result to the decimal. The problems
are in what the text claims those numbers show, plus two numbers that have no saved source at all.

## 1. Claims that do not hold or have no evidence

These carry the risk of rejection. Items A to D appear in the abstract or the contributions list.

| # | Claim (lines) | Verdict | Why |
|---|---|---|---|
| A | Signed-log scaling lifts Edge-IIoTset from **56.80% to 94.39%** (+37.59 pp): abstract l.61, contribution 5 l.86, Table VI and Fig. 4 l.308-330, discussion item 3 l.359 | **No evidence** | `phase2_results.json` has no such run, and no code path implements "Standard Clip [-1e9, 1e9] + RobustScaler". Fig. 4 hard-codes the value (`figures/generate_figures.py:296`). The abstract also calls 94.39% a "baseline accuracy", but 94.39% is the native-track hybrid model. Discussion item 3 ("Preprocessing dominates architecture") rests entirely on this number. |
| B | The hybrid model lifts WSN→Edge transfer from **11.94% (RF) to 80.70%** (+68.76 pp): abstract l.61, contribution 3 l.84, l.263, Fig. 2 caption l.285, l.358, l.363 | **Does not hold** as a comparison | RF is scored on the full Edge test set, so class 4, which WSN-DS never contains, counts as automatic errors. The hybrid model is scored only on classes 0, 2 and 3 (`run_phase2.py:145-147`). The two also use different feature tracks and files. The 68.76 pp is the difference between two different tests. On top of that, 80.70% may be below always predicting Normal: in the baseline split, Normal is 82.6% of classes 0, 2 and 3. The class mix of the hybrid's test subset was not saved, so this cannot be checked. |
| C | Three-domain DANN "failed to converge (~55% accuracy), confirming theoretical bounds [bendavid2010]": l.290 | **No evidence** | No metric from that run was saved. Ben-David et al. bound target error; the bound does not predict that training fails to converge. |
| D | DANN reaches 96.50% / 96.29% "without target fine-tuning" / "without per-dataset tuning": abstract l.61, contribution 4 l.85, l.290, Table V | **Does not hold** as framed | The numbers are right, but DANN was trained on *labeled* data from both datasets and tested on each one's own test set. No domain is held out, so "target" does not apply, and this is not a transfer result. The title ("...with Domain Adversarial Training") implies DANN improves transfer, and no experiment tests that. |
| E | "When standard tree ensembles (RF, XGBoost) are cross-evaluated ... average off-diagonal transfer collapses to 18.20%": l.80 | **Does not hold** | No XGBoost transfer results exist. 18.20% is RF only (the arithmetic is correct). |
| F | The rows of each window are consecutive packets: "sliding windows ... for sequential modeling" l.181, the BiLSTM captures "pre-attack setup and post-attack response cues" l.191, attention up-weights "one or two packets of a T=5 window" l.195 | **Does not hold** | `train_test_split` shuffles rows before windows are cut (`src/features/preprocessor.py:29-33`). A window is 5 random rows from the same split, not 5 consecutive packets, so the temporal reasoning does not apply. |
| G | The hybrid beats RF on Edge-IIoTset "as bounded class weighting improves recall on rare Spoofing/MITM samples": l.216 | **No evidence** for the cause | The 2.33 pp gap is correct. No per-class metrics were saved for the hybrid model, and the two runs differ in features (35 native fields vs. the 20-slot schema), input file and balancing (class weights vs. SMOTE). The gap cannot be attributed to class weighting. |
| H | Edge→CIC "retains 67.64% due to shared IP-layer semantics": l.243 | **No evidence** | Nothing tests the explanation. Also, 67.64% is far below the 95.8% you'd get by always predicting DoS on the CIC test set. |
| I | "Convolutions and temporal attention extract volumetric rate dynamics transferable across sensor and edge layers": l.263 | **No evidence** | No ablation or attribution was run. |
| J | "Routing-layer WSN metrics share minimal mutual information with transport IP flows": l.358 | **No evidence** | Mutual information was never measured. |
| K | Fig. 2 caption: RF shows "near-zero transfer across protocol barriers": l.285 | **Does not hold** | Edge→CIC is 67.64% and CIC→Edge is 26.30%. |
| L | CIC T = 1.495 indicates "slight overconfidence on high-volume DDoS classes": l.333 | **Does not hold** | Temperature scaling fits one global T and says nothing about individual classes. T starts at 1.5 (`src/models/calibration.py:15`), so 1.495 may mean the optimizer barely moved. The text also skips that temperature scaling *raised* ECE on all three datasets, which Table VII shows. |
| M | DANN objective L = L_y − λ L_d(G_d(R(G_f(x)))): l.208 | **Does not hold** (notation) | The code minimizes L_y + λ L_d with the gradient reversal layer (`src/models/dann.py:128`). Writing both R and the minus sign reverses the gradient twice. Use "+" with R, or Ganin's saddle-point form with "−" and no R. |
| N | "20-slot protocol-agnostic schema": contribution 2 l.83, l.150 | **Does not hold** as worded | Only the slot names are shared. Table II shows the "energy" slot holds expended energy in WSN-DS, packet size in CIC and a UDP stream index in Edge. That is a hand mapping, not a protocol-agnostic feature. |
| O | Dataset sizes: CIC "199,060 stratified samples", Edge "157,800 stratified samples", "1,214 MITM samples out of 157,800": l.124-125, l.199, l.216 | See section 3 | The counts match the loader. The Edge count, however, describes the file that only the native hybrid run used. |

## 2. Holds, but fix the wording

| Claim (lines) | Fix |
|---|---|
| Table I bolds RF's 99.42% for CIC-IoT-2023 (l.228) | XGBoost's 99.44% is higher. Bold it, or bold neither. |
| DANN is "within 1.13–1.29%" of per-dataset models (l.290) | Say percentage points. |
| "8 pre-training epochs followed by 25 adversarial epochs" (l.210) | "up to 25": early stopping has patience 7, and the epoch count actually run was not saved. |
| Class 3 includes "Mirai DDoS in CIC-IoT and Edge-IIoTset" (l.134) | Edge-IIoTset has no Mirai labels; Mirai is in CIC only. |
| RF transfer "under the 20-slot behavioral schema" (l.243) | The saved results record neither schema nor input file for the baselines, so the schema behind the Edge numbers cannot be confirmed. |
| Abstract: the hybrid model is "augmented with DANN training" | The 80.70% transfer result uses no DANN. DANN appears only in the pooled two-dataset run. |
| Hybrid transfer table bolds 80.70 (l.273) | Bold marks the diagonal elsewhere; bolding one off-diagonal cell presents it as a headline result. See item B. |

## 3. Dataset sizes

Recounted from `data/raw/` with the archived loader's sampling rule
(`_stratified_sample`, 200,000 cap, at least 200 rows per class, seed 42).

| Draft says | Recount | Verdict |
|---|---|---|
| WSN-DS, 374,661 samples | 374,661 rows, all mapped | Holds |
| CIC-IoT-2023, 199,060 stratified samples | 199,060, sampled from 1,048,575 rows of `IoT_Intrusion.csv` | Matches the archived loader. The saved RF/XGBoost test set (39,997 rows) implies about 199,985, so the baselines came from a slightly different, earlier sample. |
| Edge-IIoTset, 157,800 stratified samples | 157,800 = the whole "ML" Edge file. It is under the 200,000 cap, so it is not sampled at all. | **Describes one experiment only.** Only the native-track hybrid model (94.39%) uses the ML file. The RF/XGBoost baselines, the behavioral hybrid model and DANN use a 199,993-row sample of the "DNN" file (2,219,201 rows). The two files have very different class mixes: Normal is 15.4% of the ML file but 71.8% of the DNN sample. |
| 1,214 MITM samples out of 157,800 (l.199, l.216) | 1,214 in the ML file; 307 in the DNN sample | Correct for the ML file. But l.216 uses it to explain the hybrid-vs-RF gap, and RF ran on the DNN data, where the Spoofing class has 22 test rows. The comparison mixes two datasets. |
| `tcp.ack_raw` "exceeds 1.7 × 10^9 (std > 1.4 × 10^9)" (l.176) | max 4.29 × 10^9 (the 32-bit maximum); std 1.30 × 10^9 (ML file), 1.34 × 10^9 (DNN file) | The std is wrong. Say values reach 4.29 × 10^9 with std about 1.3 × 10^9. |

Reproduce with `uv run --no-project --with pandas python scripts/count_dataset_rows.py .` (the project `.venv` points at a Python that no longer exists).

## 4. Holds

- Same-dataset accuracy, RF/XGBoost/hybrid (Table I): every value matches phase 1 and phase 2.
- RF transfer matrix (Table III) and hybrid transfer matrix (Table IV): every value matches.
- DANN 96.50/96.29 and the per-dataset behavioral hybrid 97.79/97.42 (Table V); the 1.29 and 1.13 point gaps.
- Calibration temperatures and ECE values (Table VII); "ECE < 1.8% before scaling".
- Arithmetic: diagonal mean 97.03, off-diagonal mean 18.20, gap 78.83, 2.33.
- "Tree ensembles >99.4% on WSN-DS and CIC-IoT-2023"; "WSN↔CIC hybrid transfer <1%" (0.30 and 0.99).
- Architecture matches `src/models/hybrid_dl.py`: Conv1D 32 then 64 with kernel 3, batch norm, dropout 0.2; two-layer BiLSTM with 128 units per direction; attention with d_k = 256; mean pooling; head 256→128→C with dropout 0.3; AdamW (1e-3, weight decay 1e-4); class weights clipped to [0.5, 5].
- DANN settings match `src/models/dann.py` and `run_phase2.py`: γ = 5, λ = 0.1, 8 threat-only epochs.
- Preprocessing: signed log, clip to [-50, 50], robust scaler fit on the training split, stratified 70/10/20 split.
- CICIoT2023 has 33 attacks on 105 devices; WSN-DS has 374,661 records.

## 5. References

All 7 papers exist; none is fabricated. Metadata was checked through Crossref.

| Entry | Problem | Correct value |
|---|---|---|
| zhukabayeva2025 | Wrong pages; author name spelling | IEEE Access 13, pp. 86144–86166, doi:10.1109/ACCESS.2025.3569965; "Z. Ahmad" |
| sinha2025 | Missing article number | Sci. Rep. 15, Art. no. 34046, 2025, doi:10.1038/s41598-025-12867-x |
| terraf2026 | Missing pages | IEEE OJ-COMS 7, pp. 7302–7318, 2026, doi:10.1109/OJCOMS.2026.3707737 |
| duan2025 | Wrong issue; missing pages | IJICT 26(22), pp. 106–124, 2025, doi:10.1504/IJICT.2025.10071739 |
| khan2025, phalaagae2025, bilal2026 | None | |

Related-work table (Table I in the draft, l.92-115):
- **khan2025**, limitation column, is wrong. The paper says no 6G dataset exists and uses 5G/IoT datasets as proxies. It is not "restricted to simulated 6G parameters".
- **terraf2026**, dataset column, is likely wrong. The title says application-layer jamming detection, not "RF jamming captures". Check the full text.
- **bilal2026** tests across datasets, not "testbeds" (related work, l.90).
- Not confirmed from the sources reachable online; check against the full texts:
  - the dataset columns for sinha2025 (NSL-KDD/CICIDS/UNSW) and duan2025 (AWID)
  - every column for phalaagae2025 (WSN-DS, PSO)
  - the "no cross-dataset" limitations for zhukabayeva2025, sinha2025, duan2025 and phalaagae2025

## 6. Figures

| Figure | Source of its numbers | Status |
|---|---|---|
| Fig. 1 architecture | drawing | Shows DANN on the main pipeline; fine if the text stops claiming DANN improves transfer |
| Fig. 2 transfer heatmaps | hard-coded in `generate_figures.py:185-197` | Values match the saved results; caption fails (item K) and invites the B comparison |
| Fig. 3 accuracy bars | hard-coded in `generate_figures.py:245-247` | Values match the saved results |
| Fig. 4 log ablation | hard-coded `[56.80, 94.39]` in `generate_figures.py:296` | No saved source (item A) |
| `fig_rf_cm.pdf` | read from `phase1_results.json` by `make_ieee_figures.py` | Not used in the draft |

## What a fix needs

- **Remove or rerun:** A (the log ablation can be rerun: one configuration on Edge-IIoTset), C (state it without a number, or rerun), and every sentence that depends on them (discussion item 3, Fig. 4).
- **Reframe:** B and D. Compare RF and the hybrid model only under one scoring rule. Present DANN as pooled training, not transfer. The 5-seed Step 0 results (`data/processed/step0/`) already score every model the same way and could replace the mismatched comparisons.
- **Rewrite the reasoning:** F to J (shuffled windows; untested mechanisms) and L to N.
- **Fix the references:** section 5.
