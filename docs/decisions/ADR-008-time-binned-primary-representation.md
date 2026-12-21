# ADR-008: Time-binned device-level observations are the primary temporal representation

Date: 2026-12-21. Status: accepted.

## Context

Benign devices hold one or two long-lived flows per capture, so the eight-flow sequence
(WS2, `sequences.py`) is mostly padding for them and covers little of each capture; WS2 and
WS3 both reported it. Attack traffic, by contrast, produces thousands of short flows.

## Decision

Fixed-duration time bins per device are the primary temporal unit for the next experiments:
for each device and each bin, aggregate the packets and flows active in the bin into one
observation vector, with an explicit activity mask (empty bins stay in the sequence as masked
zeros, they are not dropped). Long-lived flows contribute to every bin they span, by the packets
that fall in the bin. The bin duration is chosen by controlled ablation, not assumed.

The eight-flow sequence stays as a comparison baseline. Flow churn is never introduced into
the testbed to make sequences look fuller.

## Consequences

A new builder beside `sequences.py`; the WS3 loader gains a second representation; splits stay
at capture/device level (ADR-004) and bins are cut inside a split.
