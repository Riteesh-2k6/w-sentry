# ADR-005: Detection, risk assessment and enforcement are separate layers; the model never calls the firewall

Date: 2026-12-21. Status: accepted.

Layers: capture -> flow extraction and device attribution -> inference -> risk assessment
and policy -> enforcement and monitoring. Inference emits `DetectionEvent`s (see
`gateway/INTERFACES.md`). The policy engine combines deterministic rules (allowlists,
hard protocol violations, rate thresholds) with model evidence accumulated over time per
device and emits `PolicyDecision`s with a duration and a reason. Only the enforcement
layer touches nftables, from a fixed menu of actions (rate-limit, temporary block,
isolate device, log). A single confident prediction never blocks a source. Every decision
is logged with the evidence that produced it, so the policy engine is replayable and
testable without a model.
