# Handover: WS3 shortcut audit (`v2-ws3-shortcut-audit`)

Date: 2026-12-21. Owner: Member 3. Decisions: D2, D3.3, D3.4 (ADR-009).

## What is on the branch

| Path | What |
|---|---|
| `models/audit/identity.py` | Identity guard: schema roles `identifier`/`time` and forbidden names (ip, port, mac, ids, timestamps, labels) can never be model features; `CATEGORICAL_IDENTITY_RISK` = proto, dst_port_category |
| `models/audit/identity_explains_labels.py` + `experiments/configs/audit_identity.json` | E-AUDIT-1: identity-only decision tree per training split |
| `models/audit/dae_shortcut_audit.py` + `experiments/configs/audit_dae_shortcut.json` + `experiments/splits/audit_dae_shortcut.json` | E-AUDIT-2: DAE shortcut audit, pre-registered criteria in the config |
| `models/autoencoder/train.py` | `fit()` and `pick_threshold()` extracted; behaviour unchanged (E-SMOKE-2 byte-identical) |
| `models/tests/test_audit.py` | 6 tests: feature-role columns carry no identity (both schemas), loader features = feature role, guard raises on identity columns, no config feeds a device embedding, scaler / matrix width = len(FEATURES), identity does not explain labels (xfail strict) |
| `docs/model-cards/dae_shortcut_audit.md` | Verdict and evidence |
| `experiments/results/E-AUDIT-1/`, `experiments/results/E-AUDIT-2/` | All numbers quoted anywhere |

## Verdict in one line

The DAE reconstructs device identity (held-out devices are flagged; held-out CoAP looks like an
attack). It does not use proto or port to detect attacks; it uses the attacker tool's SYN/RST
counts, and identity alone explains every label. Not a validated anomaly detector.

## To pick up

1. When `v2-ws1-attacks` lands, extract and label the new captures, add them to the splits listed in
   `audit_identity.json` (or a new split) and to `audit_dae_shortcut.json`'s captures/folds, rerun
   both commands. If `test_identity_alone_does_not_explain_labels` then XPASSes, strict mode fails
   the suite: remove the xfail marker.
2. The loader (`models/common/data.py`) still reads schema 0.1.0 and the 0.1.0 flows (E-SMOKE
   counts: 2001 scan_port). Member 2's flows are 0.1.1. Moving to 0.1.1 changes counts by the
   one-packet ACK flows. Do it together with the time-bin change, not inside the audit.
3. An unregistered second benign all-devices capture exists locally (`exp_20261221T112957Z`,
   manifest git-dirty, not in `dataset/manifests/` on v2). It would be a second unseen benign
   session for the false-positive test once Member 1 registers it.
4. The threshold is the training-score quantile (no benign validation set covers every device).
   Per-device thresholds (model-plan H-B2) are the next DAE change, after the identity controls.
