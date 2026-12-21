# iot-edge-firewall-v2

Deep learning-based, device-aware and temporally contextual IoT intrusion detection
for resource-constrained edge gateways, built on a software-defined IoT testbed.

V2 starts from a clean architecture. V1 (`../w-sentry`, W-SENTRY) is kept only as a
source of lessons; its results are not a foundation here. See `docs/decisions/ADR-001`.

## Pipeline

```
virtual IoT devices -> traffic generation -> virtual gateway -> packet capture
  -> shared feature extractor -> device-aware temporal representation
  -> deep-learning detection -> risk assessment -> firewall policy engine
  -> enforcement and logging
```

## Layout

| Path | What lives there | Owner |
|---|---|---|
| `testbed/` | virtual devices, broker, network, attackers, scenarios, orchestrator | Member 1 |
| `dataset/` | registry, manifests, schemas; raw PCAPs (not in git) | Members 1 and 2 |
| `feature-extractor/` | versioned flow schema, reference extractor, tests, future C++ port | Member 2 |
| `models/` | TCN, denoising autoencoder, transformer, classical baselines | Member 3 |
| `experiments/` | configs, split manifests, results, reports | Member 3 |
| `gateway/` | capture, inference, policy, enforcement, monitoring | Member 4 |
| `deployment/` | docker, WSL, Arduino UNO Q | Members 1 and 4 |
| `paper/` | IEEE manuscript, figures, tables, references | Member 4 (all contribute) |

Status, decisions and experiments are tracked in `PROJECT_STATUS.md`, `DECISIONS.md`
and `EXPERIMENT_REGISTRY.md` at the root. The full plan is in
`docs/architecture/overview.md`.

## Where it lives on GitHub

V2 is hosted inside the V1 repository, https://github.com/Riteesh-2k6/w-sentry, as
branches that share no history with `master`:

| GitHub branch | Local branch in this checkout | Owner |
|---|---|---|
| `v2` | `main` | integration branch; everything merges here |
| `v2-ws1-testbed` | `ws1-testbed` | Member 1 |
| `v2-ws2-features` | `ws2-features` | Member 2 |
| `v2-ws3-models` | `ws3-models` | Member 3 |
| `v2-ws4-gateway-paper` | `ws4-gateway-paper` | Member 4 |

To work on V2 from a fresh clone:

```powershell
git clone -b v2 https://github.com/Riteesh-2k6/w-sentry.git iot-edge-firewall-v2
```

then check out your workstream branch (`git checkout v2-ws1-testbed`, and so on).
Workstream branches merge into `v2` through pull requests; nothing from V2 is ever
merged into `master`. Do not commit PCAPs or checkpoints (see `.gitignore`).

## Quick start (vertical slice)

Requires Docker Desktop (WSL2 backend) and Python 3.11+ on the host.

```powershell
python testbed/orchestration/run_experiment.py --scenario benign_temp_sensor --duration 60
```

This builds and starts the broker, one virtual temperature sensor and the virtual
gateway, captures the sensor's traffic at the gateway's LAN interface with tcpdump,
stops everything, copies the PCAP to `dataset/raw/<exp_id>/`, extracts flow features
to `dataset/processed/<exp_id>/flows.csv`, and writes `dataset/manifests/<exp_id>.json`.

Run the extractor's self-check without Docker:

```powershell
python feature-extractor/tests/test_flowmeter.py
```

## Research quality rules

No fabricated results or citations. Macro-F1 and per-class metrics always. Splits at
capture, session, device or network level before windows are cut. Raw PCAPs are
immutable. Ground truth comes from the experiment controller and application logs,
never from model predictions. Full list: `docs/architecture/overview.md`, section 9.
