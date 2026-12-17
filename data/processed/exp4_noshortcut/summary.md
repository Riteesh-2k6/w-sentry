Experiment 4: unknown-family detection, mean ± sample std over seeds.

| dataset | held-out family | model | seeds | AUROC | detected at 5% FPR | alerted as attack |
| --- | --- | --- | --- | --- | --- | --- |
| edge | DDoS | rf | 5 | 0.826 ± 0.013 | 0.035 ± 0.002 | 0.982 ± 0.001 |
| edge | DDoS | xgb | 5 | 0.741 ± 0.018 | 0.008 ± 0.001 | 0.981 ± 0.001 |
| edge | Injection | rf | 5 | 0.596 ± 0.003 | 0.069 ± 0.004 | 0.889 ± 0.005 |
| edge | Injection | xgb | 5 | 0.649 ± 0.005 | 0.147 ± 0.016 | 0.858 ± 0.005 |
| edge | MITM | rf | 5 | 0.733 ± 0.024 | 0.026 ± 0.045 | 0.706 ± 0.023 |
| edge | MITM | xgb | 5 | 0.535 ± 0.040 | 0.000 ± 0.000 | 1.000 ± 0.000 |
| edge | Malware | rf | 5 | 0.498 ± 0.053 | 0.129 ± 0.080 | 0.913 ± 0.046 |
| edge | Malware | xgb | 5 | 0.590 ± 0.007 | 0.147 ± 0.050 | 0.894 ± 0.005 |
| edge | Scanning | rf | 5 | 0.660 ± 0.008 | 0.069 ± 0.090 | 0.981 ± 0.002 |
| edge | Scanning | xgb | 5 | 0.570 ± 0.025 | 0.178 ± 0.096 | 0.970 ± 0.002 |
