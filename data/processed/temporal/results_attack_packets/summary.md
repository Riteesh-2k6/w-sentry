Temporal windows on Edge-IIoTset, label=attack, percent, mean ± sample std over 5 blocked folds.

| model | folds | macro_f1 | balanced_accuracy | roc_auc | accuracy | far |
| --- | --- | --- | --- | --- | --- | --- |
| rf_row | 5 | 96.17 ± 2.62 | 96.72 ± 1.45 | 99.62 ± 0.44 | 96.71 ± 3.63 | 3.21 ± 6.95 |
| rf_real | 5 | 98.06 ± 2.22 | 98.39 ± 1.47 | 99.83 ± 0.26 | 98.52 ± 1.95 | 1.19 ± 2.61 |
| hybrid_repeat | 5 | 91.76 ± 3.73 | 92.95 ± 2.36 | 99.63 ± 0.41 | 92.71 ± 7.08 | 7.24 ± 14.94 |
| hybrid_real | 5 | 92.50 ± 6.49 | 93.82 ± 5.22 | 99.52 ± 0.63 | 92.37 ± 9.49 | 9.36 ± 20.10 |
| hybrid_random | 5 | 92.91 ± 8.12 | 94.42 ± 6.53 | 99.14 ± 1.64 | 92.44 ± 10.74 | 10.08 ± 22.25 |

Paired by fold (macro-F1, percentage points):

| comparison | folds won | mean macro-F1 diff | per fold |
| --- | --- | --- | --- |
| hybrid_real vs hybrid_repeat | 4/5 | +0.74 | +3.57, +3.23, +2.64, -6.00, +0.27 |
| hybrid_real vs hybrid_random | 1/5 | -0.41 | -2.11, -0.49, -1.87, +2.99, -0.58 |
| rf_real vs rf_row | 5/5 | +1.88 | +2.05, +1.71, +1.75, +1.36, +2.54 |
| hybrid_real vs rf_row | 2/5 | -3.67 | +0.49, +0.13, -0.24, -13.02, -5.72 |
