# Novelty review: the W-SENTRY contribution and three proposed extensions

Date: 2026-12-16. This review covers novelty against the 2024 to 2026 literature. Whether the numbers in the drafts are correct is a separate question, answered in `paper/CLAIM_CHECK_2026-12-16.md`.

## Verdict

| # | Item | Novelty | Main reason |
|---|---|---|---|
| 1 | Existing contribution: cross-dataset evaluation on WSN-DS, CICIoT2023 and Edge-IIoTset with majority-class baselines and a protocol table, matched multi-seed results, unknown-family detection | Low to medium, leaning low | The finding is established (2022 to 2026) and was published in 2026 for CICIoT2023 with Edge-IIoTset. New here: WSN-DS inside a transfer matrix, a per-pair majority-class comparison, and family hold-outs on all three datasets. |
| 2 | Learned common feature space (per-dataset encoders, contrastive alignment, unlabeled target) | Low | Domain adaptation between IoT intrusion datasets with different feature sets and an unlabeled target has been published since 2023. A 2026 benchmark shows its gains are not reliable. |
| 3 | Real per-host temporal windows from packet captures against shuffled-row windows | Low to medium | The criticism and the correct method are published, and CICIoT2023 has already been rebuilt with per-host history. The direct comparison on these datasets was not found, but the first results in this repo sit at the ceiling. |
| 4 | Distilled int8 detector that runs and firewalls on the Arduino UNO Q | Low | The board is new, the technique is not. As planned today (32-bit float model on the Linux processor, replayed features) it adds nothing new. |

None of the four is a new method, and none should be presented as one. The paper that can be defended is an evaluation paper with a negative result. Recommended venue: IEEE CONECCT 2027 (its official page lists a 30 April 2027 deadline).

Two consequences matter more than the ratings:

- The repo holds three drafts that frame the work in two ways. `paper/w-sentry-paper-ieee.tex` (committed 2026-11-02) is an evaluation paper and already states most of its own limits. `conference_paper_draft.tex` inside `conference_paper_draft_6pages_overleaf.zip` (dated 2026-12-14) goes back to a method paper: "we propose W-SENTRY", a hybrid model that "elevates" transfer, and DANN as the remedy. A working copy, `paper/conference/conference_paper_draft.tex`, appeared while this review was being written and returns to the evaluation framing with the step-0 and withheld-family results. Prior work and the repo's own results support the evaluation framing and not the method framing.
- The title claim (accuracy does not transfer) rests on single-run numbers from the older pipeline, where the CICIoT2023 timing slot is the `IAT` column (`src/data/dataset_loader.py:170`). The newer loader removes that column because it encodes capture time (`src/data/full_features.py:27-29`). The five-seed matched results in `data/processed/step0/summary.md` cover same-dataset tests only, on each dataset's own columns, so no matched multi-seed transfer matrix exists yet.

## How this was checked

- Local files read in full: `paper/w-sentry-paper-ieee.tex`, `data/processed/step0/summary.md`, `data/processed/exp4/summary.md`, `docs/ARDUINO_UNOQ_PLAN.md`, `src/data/full_features.py`, `paper/CLAIM_CHECK_2026-12-16.md`. Read in part: `run_step0.py`, `run_exp4_unknown.py`, `src/data/dataset_loader.py`, the 14 December draft in the zip, the working copy under `paper/conference/` (wording scan only), the files under `data/processed/temporal/` and one log under `data/processed/learned_space/`. The shared notes folder was empty.
- Web: about 30 searches and 100 page fetches on 2026-12-16. A numbered source below is one whose arXiv, publisher or repository page I opened in this session and whose listed details I read on that page. Where one detail came only from a search result, the entry says so.
- IEEE Xplore, ScienceDirect, Springer, Nature, Wiley, ResearchGate, PeerJ and AAAI blocked automated reading. Papers I could see only in search results are listed as "unverified leads" under each item. No rating depends on them.
- "Not found" means my searches did not surface it. It is weaker evidence than a paper I read.
- I trained and re-ran no model. Five small checks were run on the raw data and saved results:
  1. `Time` alone does not predict the class in WSN-DS. An exact-value lookup over five random splits scores 90.80% accuracy against a 90.77% majority share, with 20.0% balanced accuracy (chance for five classes). Keeping `Time` in step 0 is not a time leak.
  2. The saved step-0 feature lists (`data/processed/step0/runs/*__rf__seed0.json`) confirm that `IAT` is gone from CICIoT2023 and `udp.stream` from Edge-IIoTset. The Edge-IIoTset list still holds `tcp.seq`, `tcp.ack`, `tcp.ack_raw`, `tcp.checksum`, `icmp.checksum`, `icmp.seq_le` and `mbtcp.trans_id`.
  3. WSN-DS rows can be put in per-node time order (details under item 3).
  4. `docs/ARDUINO_UNOQ_PLAN.md` contains no distillation, quantization or int8 step.
  5. The partial results under `data/processed/temporal/` and `data/processed/learned_space/` (written by other sessions today, still running) were read as they stood between 20:50 and 21:05. They are quoted as early indications only.

## 1. Existing contribution

### What the repo has

- 3x3 transfer matrices from one run each. Random Forest is scored on the full target test set and the hybrid model on a target restricted to the source's classes (`paper/w-sentry-paper-ieee.tex:232`). The six Random Forest transfer accuracies run from 0.18% to 67.64%, each below the target's majority share (`:344`).
- A table of protocol differences between the experiments (`:71`).
- Step 0: three models, three datasets, five seeds, one protocol (`run_step0.py:34-42`). The tree ensembles match or beat the hybrid model on every dataset. Macro-F1 for Random Forest, XGBoost and hybrid: 97.7, 97.4, 97.2 on WSN-DS; 82.2, 82.9, 76.8 on CICIoT2023; 84.0, 83.9, 80.7 on Edge-IIoTset.
- Experiment 4: 16 attack-family hold-outs over five seeds, scored by one minus the top class probability.

### Closest prior work (verified)

Cross-dataset evaluation:

1. Cantone, Marrocco, Bria. "Machine Learning in Network Intrusion Detection: A Cross-Dataset Generalization Study." IEEE Access 12:144489-144508, 2024. https://arxiv.org/abs/2402.10974. Four classifiers on four CIC-family datasets: near-perfect on the training dataset, close to random chance on the others.
2. Layeghy, Portmann. "On Generalisability of Machine Learning-based Network Intrusion Detection Systems." arXiv 2205.04112, 2022. https://arxiv.org/abs/2205.04112. Seven models, four datasets, none generalises. Already cited in the draft.
3. D'hooge, Verkerken, Wauters, De Turck, Volckaert. Sensors 23(4):1846, 2023. https://www.mdpi.com/1424-8220/23/4/1846. Twelve classifiers trained on one CIC dataset and tested on three others, scored by balanced accuracy. Already cited.
4. Bilal, Islam, Idrees, Qasim, Khan, Khan. "Dataset-centric evaluation of federated intrusion detection models in IoT networks." Scientific Reports 16:2683, 2026. https://pmc.ncbi.nlm.nih.gov/articles/PMC12824137/. Edge-IIoTset, CIC-IoT2023 and TII-SSRC-23 on the 40 numeric flow features they share, with the scaler fitted on the source. Up to 30 points of macro-F1 lost. Already cited, and cited accurately.
5. Bhilwarawala, Rongmei, Sharma, Jena, Singh, Piri, Dey. "BRIDGE and TCH-Net: Heterogeneous Benchmark and Multi-Branch Baseline for Cross-Domain IoT Botnet Detection." arXiv 2604.11324, April 2026 (preprint). https://arxiv.org/abs/2604.11324. Five datasets, including CIC-IoT-2023 and Edge-IIoTset, mapped to a 46-feature shared vocabulary with stated coverage per dataset. Five architectures reach a mean F1 of 0.39 to 0.47 when one dataset is held out.
6. Elangovan, Parthasarathy, Jawahar, Kaliyaperumal, Balusamy, Yogarayan, Venkatesan. "Cross-Dataset Temporal and Semantic Generalization of Intrusion Detection Models for the Future Internet." Future Internet 18(4):194, 2026. https://www.mdpi.com/1999-5903/18/4/194. Four CIC datasets including CICIoT2023, five seeds. Macro-F1 of 0.84 to 0.96 inside a dataset, 0.69 to 0.78 across.
7. Jin, Lee. "Benchmark-Shift-Aware Intrusion Detection for Evolving Network Traffic: Cross-Dataset Generalization, Calibrated Alerting, and Score-Orientation Diagnostics." Electronics 15(17):3761, 2026. https://www.mdpi.com/2079-9292/15/17/3761. Subtracts the target's attack prevalence from the precision-recall area. With CICIoT2023 as the unseen target the result is negative (-0.052) and recall is zero at a threshold set on the source. Also reports calibration under shift. Single seed.
8. Hakim, Uddin, Anis. "Cross-Domain Generalization Failure in Lightweight Intrusion Detection Models for IIoT Networks." arXiv 2607.00553, July 2026. https://arxiv.org/abs/2607.00553. Four lightweight models trained on one industrial IoT dataset and tested on two others without retraining. Points to a port-category feature that is far more frequent in the source's attack traffic than in the targets.
9. Silva, Vitorino, Pinto, Amorim, Maia, Praça. "Generalizing Across Networks: Evaluating Model Transferability for Intrusion Detection." SECRYPT 2026. https://arxiv.org/abs/2612.17143. Tree ensembles and an LSTM on datasets rebuilt from packet captures with one extraction tool.
10. Li, Tao, Qu. "FT-Transformer-Based IoT Network Attack Detection and Cross-Dataset Generalization Analysis." Electronics 15(12):2516, 2026. https://www.mdpi.com/2079-9292/15/12/2516. Cross-dataset detection stays hard even on standardized NetFlow features.
11. Guerra-Manzanares, Huang. "Exploring Robust Intrusion Detection: A Benchmark Study of Feature Transferability in IoT Botnet Attack Detection." ICISSP 2026, pp. 620-631. https://arxiv.org/abs/2602.23874. Bibliographic details read; not analysed further.
12. Yonbawi, Afzal, Yasir, Rizwan, Kryvinska. "Transferability Evaluation in Wi-Fi Intrusion Detection Systems Through Machine Learning and Deep Learning Approaches." IEEE Access, 2025 (IEEE Xplore document 10836233). Read through a library catalogue record: https://library.kab.ac.ug/Record/doaj-art-573916f56a9c423d99a1ab3111fa3246/Description. Same finding for wireless traffic on AWID and AWID3: F1 of 0.98 to 1.00 on the training dataset does not carry over.
13. Ouhmi, Ait Temghart, Marwan, Housni. "Extended Analysis of PSO-Optimized Majority Voting for Wireless Sensor Network (WSN) Intrusion Detection: Cross-Dataset Validation and Deployment Considerations." Journal of Communications 21(4):493-507, 2026. https://www.jocm.us/2026/JCM-V21N4-493.pdf. The closest WSN-DS study found. Its "cross-dataset validation" trains and tests separately on WSN-DS, NSL-KDD, UNSW-NB15 and IoT-23 (70/30 split each). It contains no train-on-one, test-on-another result.

Shortcut and leakage audits of the same two IoT datasets:

14. Galal. "Provenance, Not Behaviour: A Serialisation Artifact in Edge-IIoTset and a Leakage-Free Benchmark for Precision-Agriculture Intrusion Detection." arXiv 2608.15761, August 2026. https://arxiv.org/abs/2608.15761. In Edge-IIoTset the spelling of the empty value ("0" or "0.0") separates attack from normal in four of seven text columns.
15. Kim. "Beyond Shortcuts: A Leakage-Aware Audit and Benchmark of Intrusion Detectors for Smart-Factory IIoT Gateways." Manuscript under review, 2026; read from the public repository only. https://github.com/homyungkim/leakage-aware-iiot-ids. Edge-IIoTset: session identifiers (acknowledgement numbers, checksums, stream indices) are the only difference between 77% of apparently distinct records, and coarsening `tcp.seq` and `tcp.ack` lowers Random Forest from 87.96 to 73.46. CICIoT2023: `IAT` alone gives 59.2% macro-F1 over 34 classes, and a strict split without it lowers LightGBM from 85.0 to 71.1.
16. Aziz, Makiyah, Oragwu. "Leakage-Controlled Attack Classification with Cyber Kill Chain Stage Mapping for IoT Devices in SOHO Environments." Electronics 15(22):5421, 2026. https://www.mdpi.com/2079-9292/15/22/5421. One six-class CICIoT2023 release has 39.0% exact duplicates. Macro-F1 falls from 0.803 on a random split to 0.720 when test capture files are kept out of training. Treats `IAT` as a capture-time proxy (the figure of 87.4% accuracy from `IAT` alone comes from a search result, not the page).
17. Noura, Salman. "IoT-PRISM: CICIoT2023, CICIoMT2024 and CIC IIoT 2025 Rebuilt from Their Packet Captures, with Sender-Derived Labels, Leakage-Controlled Splits and Flow Features for Intrusion Detection." arXiv 2612.10484, December 2026. https://arxiv.org/abs/2612.10484, data at https://zenodo.org/records/24382005. Rebuilds CICIoT2023 from 4.48 billion packets into 27.8 million one-second flow records with 209 features, fixed temporal splits and gaps between them.
18. Roy, Minu. "Unmasking Shortcut Learning in IoT Intrusion Detection: A Forensic, Multi-Paradigm Evaluation of Feature Dependence and Data Leakage." arXiv 2609.28725, September 2026 (under review). https://arxiv.org/abs/2609.28725. On a different benchmark (CyberFlowIoT-GICAP): raw timestamps give tree models 99.28% macro-F1, and a random flow split raises attack recall by up to 14% over a capture-disjoint split.
19. Arp et al. "Dos and Don'ts of Machine Learning in Computer Security." USENIX Security 2022. https://arxiv.org/abs/2010.09470.
20. Apruzzese, Laskov, Schneider. "SoK: Pragmatic Assessment of Machine Learning for Network Intrusion Detection." arXiv 2305.00550, 2023. https://arxiv.org/abs/2305.00550.
21. Flood, Engelen, Aspinall, Desmet. "Bad Design Smells in Benchmark NIDS Datasets." IEEE EuroS&P 2024, pp. 658-675. https://ieeexplore.ieee.org/document/10629000. Details confirmed through search results and dblp; the page itself did not load.

Unknown attack families:

22. Wu, Wang, Song, Wang. "OpenTriIDS: Confidence-Guided Open-Set Intrusion Triage for Unknown Attack Detection in IoT Devices." Sensors 26(20):6369, 2026. https://pmc.ncbi.nlm.nih.gov/articles/PMC13709266. Edge-IIoTset and CICIoT2023, three seeds. A Random Forest that rejects on confidence alone reaches 61.1% and 50.7% macro-F1. Compares against maximum-probability, OpenMax, energy and Mahalanobis scores.
23. Alalawi. "When Calibrated Detectors Meet New Attacks: Per-Category Reliability of Machine-Learning Intrusion Detection Under Distribution Shift." IJACSA 17(8), 2026. https://thesai.org/Downloads/Volume17No8/Paper_12-When_Calibrated_Detectors_Meet_New_Attacks.pdf. Leave-one-attack-out on NSL-KDD: unfamiliar attacks are labelled normal with high confidence, and calibration error rises from at most 0.03 to about 0.17 to 0.21 under shift.
24. Setiawan. "Ensemble Disagreement Versus Softmax Confidence for Rejecting Unseen Attack Families in IoT Intrusion Detection: A Leave-One-Group-Out Study on Three Public Datasets." Unpublished manuscript with public code, 2026. https://github.com/andisetiawan-dev/iot-ids-unseen-attack-rejection. Edge-IIoTset, CICIoT2023 and TON_IoT, tree classifiers, seeds 0 to 4, ten rejection scores. This is almost the design of experiment 4.
25. Keskin. "Reliability-Aware Lightweight Network-Flow Intrusion Detection for IoT and IIoT Edge Communication Networks." Manuscript with public code, 2026. https://github.com/fesihkeskin/reliable-edge-iot-ids. CICIoT2023 and Edge-IIoTset with a held-out attack test, calibration, pruning and int8.

Unverified leads: Fawaz et al., IEEE TNSM 2026 (leave-one-attack-out; page blocked). "Flow Exporter Provenance as a Major Confounder in Cross-Dataset IoT Intrusion Detection" (ResearchGate; blocked). Aljughaiman, "Cross-dataset generalization in intrusion detection systems using transfer learning", IEEE Access 2026 (seen in a reference list only). Onuorah and Sun, IEEE Access 14:46085-46101, 2026 (search result only).

### What is already done

- The finding itself. Sources 1 to 3 established it. Sources 4 and 5 show it for CICIoT2023 with Edge-IIoTset, with features aligned more carefully than the draft's hand-mapped slots. Source 12 shows it for wireless traffic in IEEE Access.
- Comparison against a trivial predictor. Source 1 describes cross-dataset scores as close to chance, source 3 uses balanced accuracy, and source 7 subtracts target prevalence and reports a negative value for CICIoT2023.
- Several seeds and a single protocol: sources 6 and 22.
- The shortcut features this project found by itself (`IAT`, stream indices) are documented in sources 15, 16 and 17. The finding is corroborated, not new.
- Family hold-outs with a confidence score on tree models: sources 22, 23 and 24.
- Tree ensembles ahead of deep sequence models on tabular intrusion data: source 37 finds a class-balanced Random Forest the most robust model on CIC-IDS2017.

### Remaining gap

- My searches found no study that places WSN-DS in a train-on-one, test-on-another matrix with IP-based IoT datasets. Source 13 is the nearest and does not do it. Source 32, which appeared in a WSN-DS search, uses other datasets.
- This gap is thin. WSN-DS records LEACH routing counters per node, and the other two record IP traffic. They share no measurement, so a WSN-DS transfer score tests the hand-written slot mapping more than the detector. A reviewer will call that failure built in. It is defensible as a negative control. The CICIoT2023 and Edge-IIoTset pair is the meaningful test, and sources 4 and 5 cover it.
- A per-pair comparison of accuracy with the target's majority share is uncommon. Source 7 is the closest.
- Two exp4 observations are useful framing, though sources 22 and 23 report related behaviour. Unseen flood families in CICIoT2023 score near chance on the unknown score (AUROC 0.56 to 0.65, at most 13.5% detected at 5% false positives) yet are almost always labelled as an attack, because a sibling flood class absorbs them. Unseen flooding in WSN-DS is labelled Normal more than 99% of the time. No family hold-out study on WSN-DS surfaced, but I ran no search aimed at one.

To make the item defensible: rerun the transfer matrix over five seeds with one scoring rule for all models, macro-F1 and balanced accuracy next to accuracy, the majority share for every target, a scaler fitted on the source (as in source 4), and the leak-prone slots removed (`IAT`, `udp.stream`, the `tcp.seq` over `tcp.ack` ratio and the checksum slot at `src/data/dataset_loader.py:170`, `:260`, `:263`, `:253`).

Rating: low to medium, leaning low. It is a careful replication on a new dataset combination.

## 2. Learned common feature space

### Closest prior work (verified)

26. Wu, Wang, Dai, Xu, Kent. "Adaptive Bi-Recommendation and Self-Improving Network for Heterogeneous Domain Adaptation-Assisted IoT Intrusion Detection." Accepted by IEEE Internet of Things Journal; arXiv 2303.14317, 2023. https://arxiv.org/abs/2303.14317. Source and target have different feature sets and the target has no labels. Transfers from three general network datasets to four IoT targets. Average accuracy over nine tasks: 63.03%, against 53.81% for the best baseline.
27. Wu, Dai, Kent, Yen, Xu, Wang. "Open Set Dandelion Network for IoT Intrusion Detection." Accepted by ACM Transactions on Internet Technology; arXiv 2311.11249. https://arxiv.org/abs/2311.11249. The same setting, extended to attack classes absent from the source.
28. Wu, Dai, Wang, Ye, Xu. "Heterogeneous Domain Adaptation for IoT Intrusion Detection: A Geometric Graph Alignment Approach." Accepted by IEEE Internet of Things Journal; arXiv 2301.09801. https://arxiv.org/abs/2301.09801. Different feature sets, a few target labels.
29. Chizari, Mirza, Alam, Chizari. "Closed-Set Heterogeneous Domain Adaptation for IoT Intrusion Detection: An Anchor-Based Benchmark Across Single- and Multi-Source Transfer." Sensors 26(11):3610, 2026. https://www.mdpi.com/1424-8220/26/11/3610. Edge-IIoTset as target, four adaptation methods, 20 seeds. Compared against a source-only model, CORAL, a target-only model trained on the same few labels, and a fully supervised upper bound. The adaptation methods do not win consistently.
30. Kamal, Mashaly. "Shared Autoencoder-Based Unified Intrusion Detection Across Heterogeneous Datasets for Binary and Multi-Class Classification Using a Hybrid CNN-DNN Model." Machine Learning and Knowledge Extraction 8(2):53, 2026. https://www.mdpi.com/2504-4990/8/2/53. One projection layer per dataset into a shared encoder, which is the proposed architecture. As far as the page shows, no dataset is held out and no train-on-one, test-on-another result is reported.
31. Yuan, Zhai, Li. "Unsupervised cross domain adaptive anomaly detection network for Internet of Things traffic." PLOS ONE 21(4):e0344009, 2026. https://journals.plos.org/plosone/article?id=10.1371%2Fjournal.pone.0344009. Contrastive learning plus distribution alignment, adapted on unlabeled normal target traffic. Reports a Matthews correlation of 0.77 to 0.80 on two transfers.
32. Francis, Akyokus. "Enhanced Scalable, Generalizable, and Transferrable Cross-Domain Invariant Network Analysis and Intrusion Detection System Using Deep Learning." arXiv 2612.17175, December 2026. https://arxiv.org/abs/2612.17175. DANN across CICIDS_2017, MQTT_IDS_2020 and Wustl_IIoT_2021. Transfer was meaningful in two source-target pairs.
33. Sarhan, Layeghy, Portmann. "Towards a Standard Feature Set for Network Intrusion Detection System Datasets." DOI 10.1007/s11036-021-01843-0. https://arxiv.org/abs/2101.11315. A common feature set by re-extraction instead of learning. Already cited in the draft.
34. Vitorino, Pinto, Maia, Amorim, Praça. "Revisiting Network Traffic Analysis: Compatible network flows for ML models." FPS 2025. https://arxiv.org/abs/2511.08345. Re-extracts three IoT datasets, CICIoT2023 among them, from packet captures with one tool.
35. Butt, Hotho, Schlör. "Evaluating Tabular Representation Learning for Network Intrusion Detection." IEEE CSR 2026. https://arxiv.org/abs/2605.02519. Bibliographic details read; not analysed further.

Unverified leads: AlignAD-VAE (repository page), TriFusion-IDS (AAAI, blocked), "Multimodal contrastive learning-based network intrusion detection" (ScienceDirect, blocked), GRIDS (IEEE Xplore page empty), "Prototype contrastive and adversarial alignment for heterogeneous domain adaptation" (Scientific Reports, general method).

### What is already done

Every part of the proposal has a published counterpart: different feature sets with an unlabeled target (26, 27), per-dataset projections into a shared encoder (30), contrastive alignment with an unlabeled target (31), and a benchmark that measures such methods against honest reference points on Edge-IIoTset (29). The simpler route of extracting the same features from the raw captures is also published (5, 33, 34).

### Remaining gap

This recipe on this dataset triple is not published as far as I found. Five reasons it is still unlikely to be a contribution:

- Source 26 is a purpose-built method in a leading IoT journal and averages 63% accuracy. A simpler variant is unlikely to do better.
- Source 29 shows that such methods often lose to a small model trained on a handful of target labels. A result without that comparison will not be believed.
- With no shared features and no paired samples, nothing tells the model which target cluster matches which source class. The class mixes also differ sharply (Normal is 90.8% of WSN-DS, DoS is 95.8% of the CICIoT2023 test set), so forcing the two latent distributions to look alike pushes different classes together. This is my own reasoning, not a citation.
- CICIoT2023 and Edge-IIoTset both ship packet captures, so a common feature space can be built directly. `data/processed/temporal/edge_flows.csv` already holds Edge-IIoTset captures in the CICIoT2023 column set. A learned alignment has to beat that baseline. The extractor port must first be shown to match the official CSV.
- The first log under `data/processed/learned_space/` points the same way. For seed 3 with WSN-DS as the source, which is the least favourable case, six variants score between 0.6% and 32.6% macro-F1 on the two targets, where the largest class is 66 to 97% of the test rows, and one variant is marked as collapsed.

The defensible version is one more row in a benchmark, reported whichever way it comes out: source-only, capture-derived common features, CORAL or DANN, the contrastive model, a target-only model on the same label budget, and the fully supervised upper bound, over at least five seeds, with one dataset held out entirely. DANN trained with labels from both datasets, as in the current drafts, is not part of this literature's setting and should not be listed as a contribution.

Rating: low. It rises to low to medium only as an anchored benchmark result.

## 3. Real temporal windows against shuffled-row windows

### Closest prior work (verified)

36. Corsini, Yang, Apruzzese. "On the Evaluation of Sequential Machine Learning for Network Intrusion Detection." 2021, DOI 10.1145/3465481.3470065. https://arxiv.org/abs/2106.07961. Sets out how to build real flow sequences. An LSTM matches a feed-forward network on CICIDS2017 and beats it on CTU-13 (95.7% against 91.5% F1).
37. Moczkodan, Ragab and two co-authors. "Do Transformers Actually Help Intrusion Detection? A Temporal Sequence Evaluation on CIC-IDS2017." arXiv 2606.11098, 2026. https://arxiv.org/abs/2606.11098. Many studies give their temporal layers no genuine sequence. With genuine sequences, the padding convention drives the Transformer results and a class-balanced Random Forest is the most robust model.
38. Shah, Ikram, Kaafar, Zhou. "Beyond Model Scaling: Rethinking Sequence Construction for Transformer-based Network Intrusion Detection." arXiv 2610.17725, 2026. https://arxiv.org/abs/2610.17725. Sequences built per session more than double macro-F1 over windows cut by timestamp. Gains across datasets are modest.
39. Othman, Ab Razak, Firdaus, Tahaei, Gheisari. "A Hybrid CNN-LSTM Model for IoT Intrusion Detection: A Robustness Analysis Across Datasets." Future Internet 18(7):345, 2026. https://www.mdpi.com/1999-5903/18/7/345. States that its sequence length is 1, so the recurrent layer sees a pseudo-sequence. Single run.
40. Aslan, Özüpak, Ari, Burukanli. "Imbalance-Aware Evaluation of CNN, LSTM, and CNN-LSTM Detectors of False Data Injection on Smart Grid Stability Data Against a Physics-Based Reference." Electronics 15(22):5328, 2026. https://www.mdpi.com/2079-9292/15/22/5328. A different domain, the same test: shuffling rows inside windows barely moves a CNN-LSTM (Matthews correlation 0.719 to 0.687), so row order was contributing nothing.
41. Parkar, Pandey, Prajapati, Suganeshwari, Syed Ibrahim. "ST-GAT: A Leakage-Free Spatio-Temporal Graph Attention Framework [...]." arXiv 2611.19109, November 2026. https://arxiv.org/abs/2611.19109. Overlapping windows leak between training and test data.
42. Luay, Layeghy, Hosseininoorbin, Sarhan, Moustafa, Portmann. "Temporal Analysis of NetFlow Datasets for Network Intrusion Detection Systems." arXiv 2503.04404. https://arxiv.org/abs/2503.04404.
43. El Mahdaouy, Ait Yahia, Oualil, Berrada. "Deep Learning for Contextualized NetFlow-Based Network Intrusion Detection: Methods, Data, Evaluation and Deployment." arXiv 2602.05594, 2026. https://arxiv.org/abs/2602.05594. Survey.
44. Mirsky, Doitshman, Elovici, Shabtai. "Kitsune: An Ensemble of Autoencoders for Online Network Intrusion Detection." NDSS 2018. https://arxiv.org/abs/1802.09089. An online, unsupervised detector whose feature extractor tracks traffic patterns per network channel. The standard reference for this kind of feature.
45. Panopoulos et al. "A-THENA: Early Intrusion Detection for IoT with Time-Aware Hybrid Encoding and Network-Specific Augmentation." ACM Transactions on AI Security and Privacy, DOI 10.1145/3811033. https://arxiv.org/abs/2604.21623. Uses packet timestamps and runs on a Raspberry Pi Zero 2 W.

Source 17 (IoT-PRISM) belongs here as well: it already supplies per-host, per-source and per-pair history over 1, 10 and 60 seconds for CICIoT2023, with temporal splits.

Unverified leads: "Time Matters: Temporal NetFlow Features [...]" (IEEE Xplore page empty); a paper in Computer Networks (ScienceDirect, blocked).

### What is already done

- The criticism: sources 37, 39 and 40 say that recurrent layers are often fed rows with no time order.
- The correct method: sources 36, 38 and 41.
- Rebuilt data with real history for CICIoT2023: source 17. "Temporal features from the CICIoT2023 captures" cannot be claimed as a data contribution.
- The likely outcome: little or no gain where single-flow features already separate the classes (36 on CICIDS2017, 37), a gain for slower attacks (36 on CTU-13).

### Remaining gap

I found no paper that runs the direct comparison on CICIoT2023 or Edge-IIoTset: the same network on the same rows, once with per-host chronological windows and once with shuffled-row windows, with single-row and repeated-row controls. That comparison would turn the weakest point of the current drafts (a BiLSTM over shuffled rows, `paper/w-sentry-paper-ieee.tex:357`) into a measured result.

Three facts from this repo limit what it can show:

- Edge-IIoTset is at the ceiling. In the partial results under `data/processed/temporal/` (one fold each), a Random Forest on single rows already reaches 99.92% macro-F1 on five classes, against 99.93% with real windows. On the 14 attack labels it is 99.28% against 99.61%. The run's own single-feature probe lists `Tot size` at 0.949 macro-F1. With no headroom, "order made no difference" would not show that order is useless.
- Edge-IIoTset has one capture per attack, and the folds appear to be time blocks inside each capture (the results call them blocked folds). Test captures cannot be kept out of training, so attack behaviour cannot be separated from the fingerprint of one recording session (compare source 15).
- WSN-DS can take part without packet captures. In `data/raw/WSN-DS.csv` the file is 139 time-ordered segments, `id` modulo 1000 takes exactly 100 values, every one of them appears in every segment, and each has a median of 21 rows per segment. That reading of `id` as a node number is inferred from the data, not confirmed against the dataset paper. A single label covers 74.1% of these node sequences, so the split has to be by segment. A row-level split would leak.

The comparison can be informative on CICIoT2023. Step-0 macro-F1 there is 77 to 83%, and source 16 measures a drop from 0.80 to 0.72 once test capture files are kept out of training, so there is headroom.

Rating: low to medium. It is an ablation that corrects the draft, and the expected result is small or null.

## 4. Distilled int8 detector with firewall on the Arduino UNO Q

### What the plan contains

`docs/ARDUINO_UNOQ_PLAN.md` runs the existing 32-bit float PyTorch checkpoint unchanged on the board's Linux processor (`:126`, `:208`). The microcontroller draws the status display (`:165`). Blocking is an iptables chain with one DROP rule per source (`:186-192`) at confidence 0.85 or higher (`:149`). The demo replays held-out feature records over HTTP (`:178`). The plan's own check of the live processing chain on two CICIoT2023 captures flagged 61% of windows correctly at blocking confidence for a ping sweep and 29% for an upload attack (`:1967-1968`), and the plan names the capture-time problem in `IAT` as a risk (`:2220`). The plan has no distillation, quantization or int8 step, so this item is a proposal.

### Closest prior work (verified)

46. Bertoli, Fernandes, Monici, Guibo, Pereira Jr., Santos. "Design and implementation of intelligent packet filtering in IoT microcontroller-based devices." arXiv 2305.19214 (journal version DOI 10.5753/jisa.2024.3835). https://arxiv.org/abs/2305.19214. A machine-learning packet filter on an ESP32 that drops malicious traffic on the device.
47. Javed, Awais, Qureshi, Jawad, Arshad, Larijani. "Embedding Tree-Based Intrusion Detection System in Smart Thermostats for Enhanced IoT Security." Sensors 24(22):7320, 2024. https://pmc.ncbi.nlm.nih.gov/articles/PMC11598800/. Quantized CatBoost on an ESP32, 276 microseconds per inference. Detection only.
48. Bachl, Fabini, Zseby. "A flow-based IDS using Machine Learning in eBPF." arXiv 2102.09980. https://arxiv.org/abs/2102.09980. A decision tree that runs entirely inside the Linux kernel.
49. Tolay. "eBPF-Based Real-Time DDoS Mitigation for IoT Edge Devices." arXiv 2508.00851. https://arxiv.org/abs/2508.00851. Rate-based detection with in-kernel dropping on a Raspberry Pi 4; over 97% of attack traffic mitigated at 100 Mbps. A second paper by the same author, arXiv 2606.10508, is a framework without measurements.
50. Park, Bae, Prabhu, Saha, Li. "Reliable Federated TinyML Deployment for IoT Security." arXiv 2609.27202. https://arxiv.org/abs/2609.27202. Distillation, pruning and quantization for microcontroller-class devices.
51. Benaddi, Jouhari, Laamech, Motii, Ibrahimi. "Lightweight Intrusion Detection in IoT via SHAP-Guided Feature Pruning and Knowledge-Distilled Kronecker Networks." CommNet 2025. https://arxiv.org/abs/2512.19488.
52. Jouhari, Guizani. "Lightweight CNN-BiLSTM based Intrusion Detection Systems for Resource-Constrained IoT Devices." DOI 10.1109/IWCMC61514.2024.10592352. https://arxiv.org/abs/2406.02768. The same model family, already slimmed for constrained devices.
53. Lundqvist et al. "Lightweight Machine Learning Models for Intrusion Detection on IoT Devices." NIKT conference, Norway (year not captured). https://www.ntnu.no/ojs/index.php/nikt/article/download/6513/5844/25587. A 31 KB network with F1 0.976 at about 120,000 packets per second on a Raspberry Pi 4.
54. Han, Xu, Liu, Tian, Zhou. "Energy-Aware Intrusion Detection Granularity for IoT Gateways." arXiv 2612.02529. https://arxiv.org/abs/2612.02529. Energy measurements on Raspberry Pi 4B and 5.
55. Jaiswal, Andersen, Cenkeramaddi, Jiao, Granmo. "On-Device Interpretable Tsetlin Machine-Based Intrusion Detection for Secure IoMT." IEEE ISI 2026. https://arxiv.org/abs/2605.16707. On a Raspberry Pi.
56. Gupta. "IoT-NIDS-Generalization-Benchmark." Undergraduate project repository, no paper. https://github.com/VedantGupta-DTU/IoT-NIDS-Generalization-Benchmark. A cross-dataset benchmark in which dynamic int8 quantization costs 6 to 10 points of macro-F1. Peer-level work already measures this.
57. Arduino UNO Q product page. https://www.arduino.cc/product-uno-q/. Qualcomm QRB2210 (four Cortex-A53 cores at 2.0 GHz, 2 or 4 GB RAM, Debian) beside an STM32U585 microcontroller.

Source 25 also covers pruning and int8 with reliability metrics on these two datasets.

Unverified leads: a tinyML intrusion detector tuned by architecture search (ScienceDirect, blocked); a Raspberry Pi plus iptables blocker in the SITEKIN journal (blocked); two GitHub gateway projects; a Frontiers in AI survey whose text I could open but in which I could not confirm the statement that per-class int8 results on real hardware are missing.

### What is already done

Detection with on-device dropping exists on a microcontroller (46), inside the kernel (48) and on Raspberry Pi boards (49). Distillation and quantization for intrusion detectors are routine (50, 51, 52, 25, 56). Throughput and energy on Linux boards of the same class as the UNO Q's main processor are measured (53, 54).

### Remaining gap

- My searches found no published intrusion detection or firewall work on the UNO Q, only maker projects. That makes it a first on a new board and nothing more.
- The plan routes packets through the Linux processor and uses the microcontroller for the display. An int8 model would in practice run on a four-core Linux processor with gigabytes of memory, where the float model already fits. Reviewers will ask why it needs quantizing. Only a measured table answers that: per-class accuracy, latency, throughput, memory and power for the float model, the int8 model, a distilled student and a Random Forest, all on the board.
- The detector is not validated on live traffic (61% and 29% above, measured on capture files), and the demo is driven by replayed dataset records. Wording such as "on-device intrusion prevention" has to say so.
- One block rule per source address does not stop spoofed floods. The capture metadata in `data/processed/temporal/edge_flows_extraction.json` lists 1.2 to 2.9 million distinct hosts in three of the four Edge-IIoTset DDoS captures.

Rating: low. For the plan as written (float model, replayed features): none.

## Claims in the drafts that prior work or the repo's own data undercut

Draft A is `paper/w-sentry-paper-ieee.tex`. Draft B is `conference_paper_draft.tex` in the zip. Draft C is the working copy `paper/conference/conference_paper_draft.tex` as it stood at 21:04 on 2026-12-16; another session was still editing it, so its line numbers may move. Factual errors in draft B are in `paper/CLAIM_CHECK_2026-12-16.md` and are not repeated here.

| Draft and line | Claim | What undercuts it | Suggested handling |
|---|---|---|---|
| A:357, A:369; B:216 | The hybrid model leads on Edge-IIoTset (94.39% against 92.06%) | Step 0, five seeds, same features: Random Forest 95.20 ± 0.10 and XGBoost 94.99 ± 0.13 against hybrid 91.25 ± 0.37 accuracy; macro-F1 84.0 against 80.7 (`data/processed/step0/summary.md`). Source 37 agrees. | Replace with the step-0 table. Say the trees match or beat the hybrid everywhere. Draft C already does (C:67, C:389). |
| A:79; C:119 | "We add a wireless sensor network dataset and compare each RF transfer score with the target's majority-class share" as the stated novelty. Draft C adds the withheld-family test to the same sentence. | Sources 1, 5, 6, 7, 8, 9, 10 and 12 are missing from related work. Source 7 already scores against prevalence. Sources 22 to 24 already run withheld-family tests on the two IoT datasets. The WSN-DS addition is real but has no shared measurement behind it. | Cite them. Present WSN-DS as a negative control and the whole as a replication. |
| A:232, A:344; C:198, C:386 (transfer matrix) | Transfer scores as evidence about the detectors. Draft C removes `IAT` from its new pipeline as a capture-time column (C:191) but does not say that the transfer pipeline still uses it. | The CICIoT2023 timing slot is `IAT` (`src/data/dataset_loader.py:170`), a capture-time artifact per `src/data/full_features.py:27-29` and sources 15, 16, 17. A source model that leans on capture time cannot transfer, whatever else it learned. | Rerun without leak-prone slots over five seeds before claiming it. Until then, say in the limitations that the transfer pipeline keeps `IAT` and the session identifiers. |
| A:134, A:150; C:198, C:214 | Edge-IIoTset native track with "sequence and acknowledgement values"; "energy" slot filled from `udp.stream` | Source 15 identifies sequence and acknowledgement numbers, checksums and stream indices as shortcut features. Step 0 drops `udp.stream` but keeps the others (saved feature list). | Drop or ablate them and report both numbers. |
| A:84; C:386 (not listed among the limitations) | Random 70/10/20 split by row | Sources 15, 16 and 18: row-level random splits inflate scores (0.803 to 0.720 on CICIoT2023 in source 16). The older CICIoT2023 file also stops at Excel's row limit (`src/data/full_features.py:24`). | State it as a limit. Add one capture-disjoint result for CICIoT2023 if the captures are available. |
| A:232 | Target scaled with the target's own scaler | Source 4 fits the scaler on the source. The draft concedes the point at A:357. | Use a source-fitted scaler in the rerun. |
| A:347, A:363 | Calibration measured on the training distribution | Sources 7 and 23 show the failure appears under shift, where recalibration on training-distribution data does not hold. | Report calibration on the transfer and hold-out tests, or drop the experiment. |
| A:384; C:404 | Reference phalaagae2025 lists the fifth author as "S. Rajalakshmi" | dblp lists Rajalakshmi Selvaraj (https://dblp.org/rec/journals/access/PhalaagaeZYSS25). | Check against the paper; probably "R. Selvaraj". |
| B:24, B:61, B:84-85 | Title and abstract present a proposed model and DANN as what closes the gap | Not supported by any experiment (claim check items B and D). Sources 26 to 29 are purpose-built for this problem and still report modest, unreliable gains. Sources 39 and 52 use the same model family. | Return to draft A's framing. |
| B:90 | DANN "remains underexplored" for wireless and industrial IoT; prior work "rarely" evaluates cross-dataset transfer | Sources 26, 27, 28, 29 and 32 for the first; sources 1 to 12 for the second. | Delete both statements. |
| B:83 | "20-slot protocol-agnostic schema" as a contribution | Only slot names are shared (claim check item N). Sources 5, 33 and 34 build common features with stated coverage or by re-extraction. | Call it a hand mapping, as draft A does at A:81. |

One Edge-IIoTset artifact probably does not affect step 0. Source 14's "0" against "0.0" spelling cannot reach a model that reads numeric columns only (`src/data/full_features.py:53-54`). I did not check whether the local copy carries the artifact.

## Strongest defensible contribution statement

This paper proposes no new detector. It re-evaluates four standard detectors on three public datasets that, to our knowledge, have not been examined together: a simulated wireless sensor network (WSN-DS) and two IoT testbeds (CICIoT2023 and Edge-IIoTset). Under one protocol repeated over five seeds, with timestamp and capture-order columns removed, Random Forest and XGBoost match or exceed a CNN-BiLSTM-attention network on all three datasets, and accuracy exceeds macro-F1 by roughly 11 to 22 points on the two IoT datasets. When one attack family is withheld from training (16 hold-outs), a confidence threshold set at 5% false positives detects at most 13.5% of unseen flooding variants in CICIoT2023, although the classifier still labels them as attacks, and unseen flooding in WSN-DS is labelled normal more than 99% of the time. When a model trained on one dataset is applied to another through a hand-mapped feature schema, every Random Forest score falls below a constant prediction of the target's largest class. These results replicate, on a new dataset combination that includes a non-IP wireless dataset, the generalization and shortcut problems that recent audits report for IoT intrusion datasets. The contribution is the matched protocol, the documented exclusions and the per-family evidence, not a method.

The transfer sentence is the only one that still rests on single-run numbers from the older pipeline. Rerun it as described under item 1 before submission, or soften it to "in a single run". The board demonstration belongs in the paper as a system description, with replay stated, and not as a result.

## Recommended venue

IEEE CONECCT 2027.

- The novelty fits. A careful replication with a negative result on a new dataset combination suits a regional IEEE conference. IEEE Access has already published the same message (sources 1 and 12), so a submission there would be judged against those papers and would need more than a new dataset combination.
- The timing fits. The official page (https://ieee-conecct.org/, read 2026-12-16) lists 24 to 26 August 2027 in Bangalore, submission by 30 April 2027, notification on 15 June and camera-ready on 15 July. Four and a half months is enough for the matched transfer rerun and the temporal comparison on CICIoT2023.
- The scope fits. The page lists focus areas for communication systems, computing and software systems, and embedded systems, which also gives the board demonstration a place.
- Caveats. The site is unfinished: its Call for Papers and Tracks pages returned "page not found", and its IEEE Xplore link is a placeholder. I could not verify the page limit, the review model or the Xplore statement. One third-party listing shows different dates (deadline 2026-12-15, conference in March 2027). Trust the official page and check it again in January.

ICCCNT 2027: keep as a backup only. I found no 2027 call. The 2025 edition (IIT Indore) went to IEEE Xplore. The 2026 call on EasyChair names a different host and proceedings series and makes no IEEE Xplore statement. Confirm indexing before submitting anything.

IEEE Access: not with the current content. It charges USD 2,160 plus tax per article, decides accept or reject without a major-revision round, and reports an acceptance rate of about 20%. Reviewers there can compare directly with source 1, which covers four datasets and four classifiers, and with source 12 on wireless traffic. It becomes reasonable once the paper has a transfer matrix on common features extracted from the captures for CICIoT2023 and Edge-IIoTset, splits that keep test captures out of training, the temporal comparison where there is headroom, and reference points in the style of source 29 for any adaptation method.

## 5. Candidate high-novelty directions (prior-work check, 2026-12-16)

Six further ideas, A to F, checked against 2023 to 2026 work and the general ML papers on each technique. Same rules as above: a numbered source is one whose page (arXiv, publisher, repository or full-text PDF) I opened in this session; numbering continues from 57. About 25 searches and 40 page or PDF reads. I trained no model and changed no file except this one.

### Verdict

| Idea | Novelty | Closest prior work | Why |
|---|---|---|---|
| A. Label-free performance estimation and self-monitoring under shift | Low to medium | 58 | A 2026 audit already runs ATC, model agreement and conformal abstention on a NIDS temporal shift and finds ATC scores a zero-recall model as perfect. Open: IoT datasets, cross-dataset and withheld-family shift, per-class estimates, edge cost. |
| B. Label-budget crossover (transfer against target-only) | Low | 29, 66, 67 | Matched-budget crossovers are published on Edge-IIoTset over 20 seeds (29); budget sweeps from 10 to 2,000 target labels exist for CICIoT2023 sources (67). |
| C. WSN-DS as per-node time series | Medium (narrow) | 68, 69 | No per-node sequence study found. Published WSN-DS "temporal" models window consecutive rows and then shuffle-split (69), or sequence over features (71). Limited by the 97.7% single-row ceiling. |
| D. Predicting which unseen families will be detectable | Medium | 73, 76 | Only post-hoc, single-dataset explanations exist (Wasserstein distance to other attack classes in 73; SHAP proximity to benign in 76). No a-priori score that predicts both detectability and failure mode across datasets. |
| E. Spoofed floods against per-source blocking on edge devices | Medium for an edge-systems paper, low for this paper | 77, 49, 78 | The closest edge eBPF/XDP evaluation states that spoofing was not evaluated (77). Rule-count scaling is measured, but not on IoT boards under dataset-derived spoofed sources. Needs hardware work. |
| F. Cost-weighted evaluation | Low | 79, 80, 81 | Asymmetric-cost and expected-cost evaluation of IDS is established, including a 2026 metric (81). |

Top pick: D, with A as its second half. The ranking and the venue are at the end of this section.

### A. Label-free performance estimation and self-monitoring

Closest prior work (verified):

58. Ahmed, Rahaman, Roy, Alam. "The dashboard says 'perfect': a systematic audit of label-free model monitoring and test-time adaptation under temporal distribution shift in network intrusion detection." Frontiers in Artificial Intelligence 9:1928858, October 2026. https://pmc.ncbi.nlm.nih.gov/articles/PMC13689841. CIC-IDS2017 and CSE-CIC-IDS2018 (77 shared features, seven classes, both directions, three seeds), gradient boosting and an MLP. ATC matched the oracle choice in 0 of 12 model-selection trials and picked a degenerate model in 6; model agreement matched in 2 of 12. ATC gives a zero-attack-recall model a predicted accuracy of 1.000. Conformal coverage fell from 0.90 to as low as 0.016, and the abstention rate was the only label-free statistic that behaved correctly in every trial. Reports per-family recall. No IoT dataset, no edge hardware; the authors say an extension with a second shift pair and five seeds is in progress.
59. Barbero, Pendlebury, Pierazzi, Cavallaro. "Transcending Transcend: Revisiting Malware Classification in the Presence of Concept Drift." IEEE S&P 2022. https://arxiv.org/abs/2010.03856. Conformal rejection of individual drifting samples; malware, not network traffic; does not estimate overall accuracy.
60. Yang, Guo, Hao, Ciptadi, Ahmadzadeh, Xing, Wang. "CADE: Detecting and Explaining Concept Drift Samples for Security Applications." USENIX Security 2021, pp. 2327-2344. https://www.usenix.org/conference/usenixsecurity21/presentation/yang-limin. Contrastive distance to training classes flags samples from unseen families; evaluated on Android malware and network intrusion detection (the repository uses one-family-out on IDS2018, per a search result).
61. Han, Wang, Chen et al. "Anomaly Detection in the Open World: Normality Shift Detection, Explanation, and Adaptation" (OWAD). NDSS 2023. https://www.ndss-symposium.org/ndss-paper/anomaly-detection-in-the-open-world-normality-shift-detection-explanation-and-adaptation. Unsupervised detection of shift in normal traffic for zero-positive anomaly detectors.
62. Mousavipour, Dimanchev, Ghaderi. "Shift Detection and Adaptation for Network Intrusion Detection" (NetSight). arXiv 2508.15100, revised May 2026. https://arxiv.org/abs/2508.15100. Online shift detection and pseudo-label adaptation on three long-term datasets.
63. Bai, Fossaceca. "EM-AUC: A Novel Algorithm for Evaluating Anomaly Based Network Intrusion Detection Systems." Sensors 25(1):78, 2025. https://www.mdpi.com/1424-8220/25/1/78. Estimates ROC and PR area without labels for binary anomaly scores on NSL-KDD and UNSW-NB15; no multiclass, no shift.
64. Flühmann, Bissoto, Hoang, Koch. "Towards reliable label-free performance estimation under distribution shift." arXiv 2612.18660, December 2026. https://arxiv.org/abs/2612.18660. Medical imaging, not NIDS. Confidence-based estimators are biased under prevalence and acquisition shift, and accurate aggregate estimates hide large per-class errors. This is the general-ML reason a macro-F1 estimate is harder than an accuracy estimate.
65. Khudhair, Noori. "A Label-Free Distribution-Overlap-Guided Intrusion Detection Framework for Cross-Dataset Generalization in Industrial IoT Networks." Future Internet 18(12):678, 2026. https://www.mdpi.com/1999-5903/18/12/678. "Label-free" here means feature reweighting from unlabeled target traffic; it does not estimate the deployed model's performance.

How the idea differs: Transcendent, CADE and OWAD flag samples or detect that a shift happened; they do not say how good the detector still is. Source 58 is the one that does, and it already delivers the main negative message. What it leaves: IoT datasets, cross-dataset and withheld-family shift (where class priors move sharply: Normal is 90.8% of WSN-DS, DoS 95.8% of the CICIoT2023 test set), macro-F1 and per-class estimates rather than accuracy (64 shows why they diverge), and the cost of running the monitor on a board. No label-free estimate of IoT IDS performance on an edge device surfaced.

Minimal experiment on existing data: for the 16 exp4 hold-outs and the step-0 test sets, compute label-free estimates (ATC, difference of confidences, RF against XGBoost agreement, abstention rate at the known-data threshold) of accuracy and macro-F1 and compare them with the true values. The case to show is WSN-DS flooding: if the estimators stay near the in-distribution score while more than 99% of flooding is labelled Normal, the detector fails silently. Needs per-row probabilities saved from exp4; the current JSON files hold only summary metrics, so exp4 has to be rerun with probability output (five seeds, CPU only).

Rating: low to medium. Alone it is an IoT replication of 58. It is stronger as the second half of D.

### B. Label-budget crossover

Closest prior work (verified):

- Source 29 (Chizari et al., Sensors 2026), reread for this question: Edge-IIoTset as target, labelled-target ratios 1:50, 1:10 and 1:5, 20 seeds, the same target rows given to the adaptation method and to a matched-budget target-only model. It names the crossovers: in one context the adapted model wins at 1:50, ties at 1:10 and loses at 1:5; in several contexts target-only wins at every ratio. Source-only and CORAL stay below target-only everywhere.
66. Joshitha N, Deepanramkumar, Helen Sharmila. "Learning-curve forecasts underestimate how much labelled source traffic intrusion detectors need for unseen attack variants." Manuscript, 2026, read from the public repository only. https://github.com/Deepan777/learning-curve-forecasts-nids. 99 source-target scenarios (UNSW-NB15, CICIDS2017, CICIoT2023, NSL-KDD), five classifiers, about 77,000 model fits; asks whether a small labelled pilot can forecast the labels needed.
67. Günay, Yağcı. "DEA-IDS: Drift-Aware Feature Selection and Few-Shot Adaptation for Cross-Domain IoT-IoMT Intrusion Detection." Sensors 26(19):6200, 2026. https://pmc.ncbi.nlm.nih.gov/articles/PMC13667627. CICIoT2023 to CICIoMT2024, few-shot set swept from 10 to 2,000 labelled target samples over 10 seeds.

Remaining gap: only the dataset combination. A WSN-DS source shares no measurement with the IP datasets (item 1), so its crossover will be "zero labels" and says nothing. The CICIoT2023 and Edge-IIoTset pair is the one that matters, and 29 and 67 sit next to it.

Minimal experiment: on the step-0 features, train a target-only RF on k labelled target rows (k = 10, 100, 1,000, 10,000, stratified, five seeds) against the source RF fine-tuned or stacked with the same k rows, and report the k where the curves cross. Rating: low. It is useful as one figure that turns "transfer fails" into "transfer is worth fewer than k labels", not as a contribution.

### C. WSN-DS as per-node time series

Closest prior work (verified):

68. Almomani, Al-Kasasbeh, Al-Akhras. "WSN-DS: A Dataset for Intrusion Detection Systems in Wireless Sensor Networks." Journal of Sensors 2016, Article ID 4731953. Read from https://pdfs.semanticscholar.org/cec5/0957fe8ae37006ac7890d693856beaed4ac9.pdf. Defines Node ID as round, stage and node number (node 25 in round 3, stage 1 is 001003025) and Time as the node's simulation time. This confirms the reading of `id` modulo 1000 as the node number that item 3 inferred from the data.
69. Al-araji, Hasan, Ahmed, Luay, Farhood. "An SDN-Oriented Fuzzy CNN-LSTM Framework for Intrusion Detection in Wireless Sensor Networks." Jordan Journal of Electrical Engineering 12(2):345-371, June 2026. https://jjee.ttu.edu.jo/docs/vol12no2/21_JJEE-2025-12-494-V12N2-26.pdf. WSN-DS sequences are windows of 10 consecutive records (sec. 3.1.5), and the data is then "randomly shuffled and split" 70/15/15 (sec. 3.1.7). This is the row-window design item 3 criticises, published on this dataset.
70. Al-Khatib, Heilat, Qudah, Alhatamleh, Al-Khateeb. "A novel improved deep learning model based on Bi-LSTM algorithm for intrusion detection in WSN." Networks and Heterogeneous Media 20(2):532-565, 2025. https://www.aimspress.com/aimspress-data/nhm/2025/2/PDF/nhm-20-02-024.pdf. Bi-LSTM on WSN-DS, 100% accuracy, 80% training data; no per-node sequence construction described.
71. Baniata, ALDabbas, Atwan, Alahmer, Elmasri, Bunterngchit. "A Dual-Attention CNN-GCN-BiLSTM Framework for Intelligent Intrusion Detection in Wireless Sensor Networks." Future Internet 18(1):5, 2026. https://www.mdpi.com/1999-5903/18/1/5. Each record is reshaped into a 16-feature vector, so the BiLSTM runs over features, not time; 80:20 split with random validation carve-out; 98.0% accuracy.
72. Tabbaa, Ifzarne, Hafidi. "An Online Ensemble Learning Model for Detecting Attacks in Wireless Sensor Networks." Computing and Informatics 42(4), 2023; arXiv 2204.13814. https://arxiv.org/abs/2204.13814. Streaming ensembles (adaptive random forest, Hoeffding trees) on WSN-DS; the abstract does not say whether row order or node order is used.

Source 36 (Corsini et al.) and source 38 (per-session sequences) give the method for IP traffic.

Remaining gap: no WSN-DS study surfaced that orders each node's rows by Time, splits by simulation segment, and compares with shuffled-row windows. Two caveats. Single rows already reach 97.7% macro-F1 (step 0), so the closed-set gain will be small. The more interesting question is whether a node's history makes unseen flooding visible, since exp4 shows a single-row model labels it Normal more than 99% of the time. That is not shown anywhere and could fail.

Minimal experiment: build per-node sequences from `id` modulo 1000 within each of the 139 segments, split by segment, and compare (i) RF on single rows, (ii) RF on single rows plus lagged and differenced features from the same node, (iii) a small GRU on per-node sequences, (iv) the same GRU on shuffled-row windows, five seeds. Then repeat the flooding hold-out of exp4 with (ii) and (iii). Rating: medium for the WSN-DS finding, low as a method.

### D. Predicting which unseen families will be detectable

Closest prior work (verified):

73. Sarhan, Layeghy, Gallagher, Portmann. "From Zero-Shot Machine Learning to Zero-Day Attack Detection." arXiv 2109.14868 (2021); the arXiv page lists DOI 10.1007/s10207-023-00676-0 (journal version, 2023; journal name not shown on the page). https://arxiv.org/abs/2109.14868. Leave-one-attack-out with tree models; a further, post-hoc analysis finds that attacks with low zero-day detection have a feature distribution with a larger Wasserstein distance from the attack classes used in training. The datasets (UNSW-NB15 and its NetFlow version) came from a search result, not the page.
74. Zaro. "Adversarial Robustness Is Not Zero-Day Generalization: A Controlled Evaluation of Flow-Based Intrusion Detectors on Corrected CIC-IDS2017." arXiv 2611.00713, October 2026. https://arxiv.org/abs/2611.00713. Leave-one-family-out detection at 1% FPR over five seeds: 76.2% RF, 40.2% XGBoost, 25.8% 1D-CNN, 22.8% FT-Transformer; robustness does not predict it. No geometric predictor.
75. Himeur, Oulefki, Atalla et al. "ZeroSphere: Multi-Evidence Open-Set Recognition for Wi-Fi Intrusion Detection." arXiv 2612.03530, December 2026. https://arxiv.org/abs/2612.03530. Leave-one-family-out over 13 AWID3 families, distance-based novelty scores; per-family detectability is not explained.
76. Repository "Do Supervised Intrusion Detectors Recognise Zero-Day Attacks? A Leave-One-Family-Out and Cross-Tool Evaluation with TreeSHAP Diagnostics." Under review, 2026, authors not listed. https://github.com/ravishankarjha87/XAI_TreeSHAP. CICIDS2017, seven families, three seeds, 1% FPR on benign validation. Per-family detection from 0.7% (Botnet) to 94.9% (Web). Missed flows have TreeSHAP explanations close to benign (cosine 0.67 to 0.85). None of six novelty scores beats the supervised baseline.

Sources 22, 23 and 24 (section 1) run withheld-family tests on Edge-IIoTset and CICIoT2023 without predicting which families fail. CADE (60) uses distance to training classes per sample, not per family and not in advance.

Remaining gap: 73 and 76 explain failures after the fact, each on one dataset, and each with one reference set (other attacks in 73, benign in 76). Exp4 shows that the two references give different failure modes. CICIoT2023 DoS and DDoS floods are near the seen flood classes: they score near chance as novel (AUROC 0.56 to 0.65) but are alerted as attacks 99.9% of the time. WSN-DS flooding is near Normal and is labelled Normal more than 99% of the time. A score with two axes, distance to Normal and distance to the nearest seen family, computed before training the detector, could predict both whether a family will be flagged as novel and how it will fail. I found no study that does this, or that validates such a score across datasets.

Minimal experiment (no retraining for the first half): in the standardized step-0 feature space, compute for each of the 16 withheld families (a) the distance to Normal and (b) the distance to the nearest remaining family, using one simple measure (median k-nearest-neighbour distance, or the AUC of a classifier two-sample test). Correlate them (Spearman) with the saved exp4 AUROC, detection at 5% FPR, and alerted-as-attack rate for RF and XGBoost, and check prediction leave-one-dataset-out. Caveats: 16 points per model, so report rank correlations with bootstrap intervals and no stronger claim; the leak-prone Edge-IIoTset columns (section 1) must be removed first or they will dominate the distances.

Rating: medium. It is the only idea here that is a new kind of result and not a replication, and the repo already holds the outcome side.

### E. Spoofed-source floods against per-source blocking

Closest prior work (verified):

77. Tolay. "Resource-Aware eBPF/XDP-Assisted DDoS Mitigation for IoT Edge Systems: Design and Management Trade-Offs." Research Square preprint, 16 September 2026, DOI 10.21203/rs.3.rs-10908211/v1. https://assets-eu.researchsquare.com/files/rs-10908211/v1_covered_1f769ed3-19e5-4675-b7e7-173e144139be.pdf. XDP per-source rate detection with a user-space controller that adds source-blocking iptables rules, on Docker and a Raspberry Pi 4 under UDP floods: about 85% of one core and 3 to 4 ms added latency on the Pi. Its threat model says source-address spoofing and distributed sources below the threshold "are not evaluated", and its limitations name spoofing, rotation and per-source state pressure as open. Same author as source 49.
78. Scholz, Raumer, Emmerich, Kurtz, Lesiak, Carle. "Performance Implications of Packet Filtering with Linux eBPF." ITC 30, 2018 (older than the 2023 window; included as the measurement reference). https://www.net.in.tum.de/fileadmin/bibtex/publications/papers/ITC30-Packet-Filtering-eBPF-XDP.pdf. iptables and nftables reach about 1.5 Mpps with few rules and decline as non-matching rules grow; with 3,000 rules iptables raises latency about five times over no filter. Single-flow test on a 3.2 GHz core, not an IoT board.

Sources 46, 48 and 49 (section 4) cover on-device dropping. `docs/ARDUINO_UNOQ_PLAN.md:186-192` uses one DROP rule per source, and `data/processed/temporal/edge_flows_extraction.json` already lists 1.2 to 2.9 million distinct hosts in three of the four Edge-IIoTset DDoS captures.

Remaining gap: no study surfaced that measures, on an IoT gateway, how a detector-driven per-source block list behaves under the spoofed sources of a public IoT dataset (rule count over time, memory, lookup latency, fraction of attack packets dropped), against prefix aggregation, rate limiting, and hash-set enforcement (ipset, nftables sets, XDP maps).

Minimal experiment: the first half runs on existing data. From the Edge-IIoTset and CICIoT2023 DDoS captures, replay the source addresses in time order and simulate per-source blocking after a detection delay d: rules needed over time, share of attack packets dropped, and benign collateral if /24 or /16 prefixes are blocked instead. The second half needs the board: forwarding rate and added latency with N = 10 to 10^6 entries for an iptables chain, an ipset or nftables set, and an XDP hash map. Rating: medium as an edge-systems negative result ("per-source blocking cannot keep up with spoofed floods"), low for this paper, and outside the four-month plan unless the board work is already scheduled.

### F. Cost-weighted evaluation

Closest prior work (verified):

79. Hafid, Rahouti, Aledhari. "Optimizing Intrusion Detection in IoMT Networks Through Interpretable and Cost-Aware Machine Learning." Mathematics 13(10):1574, 2025. https://www.mdpi.com/2227-7390/13/10/1574. CIC IoMT 2024; USD 10,000 per missed attack and USD 100 per false alarm; the cheapest model differs from the most accurate.
80. Telikani, Rudbardeh, Soleymanpour, Shahbahrami, Shen, Gaydadjiev, Hassanpour. "A Cost-Sensitive Machine Learning Model With Multitask Learning for Intrusion Detection in IoT." IEEE Transactions on Industrial Informatics 20(3):3880-3890 (online 2023). https://repository.tudelft.nl/record/uuid:6d6ff82b-962e-4323-9785-43097a2d86f7. Cost-sensitive training loss; evaluation is not cost-weighted.
81. Quincozes, Quincozes, Albuquerque, Passos, Mossé. "WOCI: Weighted Operational Cost Index: A New Evaluation Metric for Intrusion Detection." SBSeg 2026, pp. 1340-1355. https://sol.sbc.org.br/index.php/sbseg/article/download/44362/44125/. Binary post-hoc metric with one global cost ratio swept from 1 to 100; no multiclass or per-attack costs.

Remaining gap: per-class or hierarchy-aware costs on these three datasets were not found. That is a reporting choice, not a contribution. One use does fit this paper: a cost in which "unseen flood labelled as another flood" is cheap and "unseen flood labelled Normal" is expensive turns the exp4 contrast between CICIoT2023 and WSN-DS into one number. Minimal experiment: two or three cost matrices applied to the saved confusion counts, with a sweep of the miss-to-false-alarm ratio. Rating: low.

### Unverified leads (not opened; no rating depends on them)

- Mitrokotsa, Dimitrakakis, Douligeris, "Intrusion Detection Using Cost-Sensitive Classification", arXiv 0807.2043 (2008), and Lee and Fan, cost-sensitive modelling for intrusion detection and response (search results only).
- Singla et al., "Overcoming the Lack of Labeled Data: Training Intrusion Detection Models Using Transfer Learning", IEEE 2019 (search result only).
- "Federated learning with LSTM for intrusion detection in IoT-based wireless sensor networks: a multi-dataset analysis", PeerJ Computer Science (blocked, HTTP 403), and a ResearchGate paper on federated WSN intrusion detection under non-IID node data. Either might build per-node WSN-DS partitions; check before claiming C.
- Kinvolk egress-filtering benchmark and a University of Maribor study of iptables, nftables and ipset at thousands of rules (search results only).

### Ranked recommendation

1. D, then A, as one study. D predicts before deployment which unseen families will be missed and how (absorbed by a sibling attack class or labelled Normal); A tests whether label-free monitors notice after deployment. Both use the exp4 hold-outs. D needs no retraining; A needs exp4 rerun with saved probabilities. The claim "blind spots can be predicted from feature geometry, and label-free monitors do not see them" is new on all three datasets as far as I found, it rests on the paper's strongest existing result, and it does not depend on the weak transfer matrix. Main risk: 16 points per model. Report rank correlations with intervals and accept a null result as a result.
2. C, as a WSN-DS section. Worth it mainly if node history recovers unseen flooding; a closed-set gain alone will be within noise.
3. B and F as one figure and one table respectively, inside the evaluation; not as contributions.
4. E only if the board work goes ahead anyway. Then it is the system section's measured result in place of the current per-source DROP design, which it would show to be unsafe under spoofed floods.

Venue: with D and A done properly (five seeds, leak-prone columns removed, the section 1 transfer rerun), the paper stays a strong fit for IEEE CONECCT 2027 and becomes a reasonable IEEE Access submission, because D gives a reviewer something sources 1 and 12 do not have. A machine-learning-for-security workshop is a third option; I did not check any workshop's 2027 call in this session.

## 6. First blind-spot score result (2026-12-16)

Script `run_blindspot.py`; outputs `data/processed/blindspot/summary_exp4feats.md` (same features as exp4) and `summary_noleaky.md` (six Edge-IIoTset shortcut columns dropped). No model is trained: each score uses only the data, with the withheld family removed from a 20,000-row reference pool (2,000-row probes, one sampling seed). Correlated with the saved exp4 means over the 16 families.

| Score | Predicts | Spearman, all 16 (RF) | Within datasets |
|---|---|---|---|
| `nn_normal`: share of the family's rows whose nearest known neighbour is Normal | alerted as attack (negative) | -0.97 [-1.00, -0.88]; -0.98 without shortcut columns | -0.7 to -0.9 in all three for RF; XGBoost flips sign on Edge-IIoTset |
| `novelty`: nearest-neighbour distance of the family over that of known rows | AUROC of the unknown score | +0.56 [+0.05, +0.78]; +0.51 without | WSN +0.80, CIC +0.36, Edge -0.20 |

Reading:
- `nn_normal` predicts in advance which families will pass silently as Normal (WSN-DS Flooding: 0.966, alerted 0.2%). This holds on all three datasets and survives removing the shortcut columns. Caveat: a Random Forest behaves partly like a nearest-neighbour classifier, so part of the agreement may be built in. Check it against the hybrid network, which is not a neighbour method.
- `novelty` is weak. The pooled correlation is driven mostly by scale differences between datasets (CICIoT2023 values run into the thousands). Within a dataset it is unstable (n = 4 to 7), and it misses the CICIoT2023 DDoS and DoS failures: those families sit near a sibling flood class, not far from everything. Edge-IIoTset MITM scores 0.00 because of duplicate rows. A third score, closeness to the nearest *remaining attack family*, is the obvious next step for the absorption failure.
- Status: one sampling seed, 16 families, no leave-one-dataset-out prediction yet. Rating for idea D stays medium; the silent-as-Normal half now has supporting evidence.
