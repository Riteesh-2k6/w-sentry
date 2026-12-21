# ADR-001: V2 starts from a clean architecture; V1 is a source of lessons only

Date: 2026-12-21. Status: accepted.

## Context

V1 (W-SENTRY, `../w-sentry`) trained Random Forest, XGBoost and a CNN-BiLSTM-Attention
hybrid on WSN-DS, CICIoT2023 and Edge-IIoTset through a hand-mapped 20-slot feature schema.
Its claim check (`w-sentry/paper/CLAIM_CHECK_2026-12-16.md`) and the V2 brief list the
methodological problems: semantically incompatible features across datasets, label
shortcuts (seven Edge-IIoTset session fields inflated accuracy by 4.8 to 8.6 points),
random row splits, "temporal" windows cut from shuffled rows, weak cross-dataset
generalization (RF 0.2% to 67.6%), domain adaptation never tested on a held-out domain,
temperature scaling with inconsistent effect, WSN-DS not being IP traffic, and no measured
live latency, memory or false-block rate.

## Decision

1. V2 is a new repository with the layout in `README.md`. No V1 code is copied; anything
   reused is rewritten against the V2 schema and cited as reused in its docstring.
2. The primary contribution is a supervised temporal deep-learning detector (TCN first)
   over chronological device-level flow sequences from our own software-defined testbed,
   with a denoising autoencoder as a complementary behavioural signal and a transformer
   as an experimental branch. Classical ML stays as baselines.
3. Public datasets are for external validation only, and only where original PCAPs and
   ground truth are available or the feature definitions can be reconciled (ADR-002).
4. WSN-DS and jamming are out of scope for the IP firewall; wireless sensing is future work.
5. Every V1 lesson maps to a V2 rule (see `docs/architecture/overview.md`, section 9).

## Consequences

- Nothing from V1's results is cited as a V2 result. V1 is cited in the paper as prior
  work by the same team, with its negative generalization findings as motivation.
- Early experiments on CICIoT2023 (Member 3) must use capture-level splits, not rows.
- The team loses V1's working demo until the V2 gateway reaches M4; the UNO Q demo path
  from V1 (`w-sentry/docs/ARDUINO_UNOQ_PLAN.md`) remains the reference for board setup.
