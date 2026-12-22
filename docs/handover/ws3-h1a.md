# Hand-over: confirmatory test of H1a' (`v2-ws3-h1a`)

Date: 2026-12-22. Owner: Member 3. Registry: E-M3-TCN-8 (done 2026-12-22: H1a' and H1b' supported, see the row), E-M3-TCN-8-pilot (done). Protocol:
`experiments/configs/m3_tcn_h1a_protocol.md`, commit `9784181`, 2026-12-22T11:26:06Z.

## State

Everything is ready except the eight seed-17 captures. The confirmatory test has not been run and no seed-17 packet has been read.
The pilot shows that early stopping now ends at a trained model. **The pilot is not evidence for H1a'**: its numbers are on the captures that
chose the epoch, and those captures had been scored in M3 before.

## Run the confirmatory test

Needed in one worktree: `v2-ws3-h1a` merged with `v2-ws1-seed17` (manifests and attacker logs), the 24 phase-3b PCAPs and their
`dataset/processed/<exp_id>/`, and the eight seed-17 PCAPs at `dataset/raw/<exp_id>/<exp_id>.pcap`. Member 3's worktree
(`w-sentry/.claude/worktrees/agent-ad09a20b805753e93`) already has the phase-3b files.

1. Read Member 1's integrity report. All eight captures must pass. A failed one is captured again before anything below.
2. Merge, and link the new PCAPs from wherever Member 1 stored them (here the main V2 checkout), in Git Bash from the repo root:

```
git merge origin/v2-ws1-seed17
for d in dataset/raw/*_s17; do e=$(basename $d); [ -f $d/$e.pcap ] || ln /c/Users/Riteesh/Programming/iot-edge-firewall-v2/dataset/raw/$e/$e.pcap $d/$e.pcap; done
```

3. The one command, with the models venv (`w-sentry/.claude/worktrees/temporal-windows-b269c8/.venv`), about 10 minutes:

```
OMP_NUM_THREADS=1 <venv>/Scripts/python.exe -m models.tcn.h1a
```

It fills the placeholders in `experiments/splits/identity_phase3b_h1a.json`, checks each PCAP hash, extracts and labels the captures if needed, trains the
six runs, and writes `experiments/results/E-M3-TCN-8/{summary,verdicts}.json`. The verdicts are printed.

4. Commit the resolved split, any manifest whose `labels` block changed, and `experiments/results/E-M3-TCN-8/`. Fill the registry row E-M3-TCN-8.

It stops with an error, before training, if a family has no or more than one seed-17 capture, the attacker is not attacker-01, a hash differs, or a (capture, device)
pair is in two parts. If a rejected capture's manifest is also there, pass `--exclude <exp_id>` and put the reason in the registry row. `--resolve-only` does step
one alone. A finished run is never repeated; after a crash run the same command again. Do not delete results to run it twice.

## Check in `verdicts.json`

| Field | Expected | If not |
|---|---|---|
| `test_captures_recorded_after_registration` | true | a capture predates the protocol: say so, and do not call the test pre-registered for it |
| `history_equals_pilot` | true for all six | train and validation parts and seeds are those of the pilot, so the models should be too; find the difference before reporting |
| `training_rule_failed` | false | a seed kept epoch 0 or 1; report it, the verdict stands |
| `at_ceiling` | false | report "at ceiling", no ranking |

FPR on benign bins, attack recall, ECE, PR-AUC, confusion matrices and per-class values are in `summary.json`; counts per capture and device are in each `metrics.json`.

## Pilot (not confirmatory)

Train and validation parts as registered, no test part. Mean +- std over seeds 0, 1, 2; validation is 4653 benign and 61 attack bins.

| Task | Epochs run | Best epoch | Validation macro-F1 at epochs 0, 10, 20, 40 (seed 0) | Best validation macro-F1 | Train macro-F1 |
|---|---|---|---|---|---|
| binary | 69, 79, 70 | 43, 53, 44 | 0.567, 0.938, 0.938, 0.958 | 0.977 +- 0.006 | 0.986 +- 0.006 |
| multi-class | 88, 100, 97 | 62, 84, 71 | 0.318, 0.557, 0.592, 0.826 | 0.926 +- 0.019 | 0.939 +- 0.020 |

- In M3 the kept epoch was 0 or 1 and train macro-F1 was 0.572. That failure is gone.
- The multi-class curve jumps by up to 0.3 between epochs, and one seed used all 100 epochs. The rule stays as registered.
- mqtt_topic_abuse is again the weakest class (validation F1 0.67: all bins found, with false calls). Expect it to decide H1b'.

## Know before reading the result

- Train has 6 flood_icmp and 3 scan_port bins, and validation has neither family. Those two are the likely misses. scan_port in train is the poller against the PLC; in test it is
  attacker-01 against the broker. `exp_20261222T042651Z_attack_port_scan_v3` could have closed that gap but is in no part, as registered.
- Identity alone does not explain the training labels of the new split (ADR-009 item 3, method of E-AUDIT-7): binary macro-F1 0.460, limit 0.7.
- The procedure was run end to end in a throwaway copy with old captures as stand-ins for seed 17 and two epochs, to test the code. Those numbers were deleted.

## What changed

| Path | Change |
|---|---|
| `models/common/data.py` | `read_split`: refuses `UNRESOLVED:` placeholders in both representations; optional `data.parts` for runs without a test part |
| `models/tcn/train.py` | `early_stopping: "val_macro_f1"`; `best_epoch` in the results. Older configs behave as before |
| `models/tcn/m3.py` | summaries work without a test part |
| `models/tcn/h1a.py` | resolver, runner, verdicts |
| `models/tests/test_m3_h1a.py` | 8 tests: refusal, disjoint parts, families in validation, config equal to E-M3-TCN-1, resolver, stopping rule |
