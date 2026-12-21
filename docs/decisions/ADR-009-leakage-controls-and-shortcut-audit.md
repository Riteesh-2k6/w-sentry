# ADR-009: Attacker-identity leakage is a blocking validity issue; a shortcut audit gates every anomaly-detection claim

Date: 2026-12-21. Status: accepted.

## Context

In every attack capture so far the attacker is one container with one address, so its identity
coincides with the label. WS3 found the DAE's largest reconstruction errors on `proto` and
`dst_port_category`: it may be reconstructing device and protocol identity, not behaviour.

## Decision

1. The attacker container also produces benign traffic under its own identity, and attacks are
   also launched from a simulated benign device, so neither address nor role predicts the label.
2. IP, MAC and other identity-bearing fields are never model inputs; the feature schema marks
   them `identifier`, and a test asserts no identifier reaches a model.
3. A test shows that device identity alone cannot explain the labels in any training split.
4. Before any DAE (or other anomaly detector) result is reported, a shortcut audit compares: the
   full feature set; protocol and port categories removed; each categorical feature ablated;
   device-held-out evaluation; benign versus malicious error distributions; and false positives
   under legitimate device variation. The audit states whether the model learned behaviour or
   identity.

## Consequences

Testbed scenarios, the dataset methodology section and the model cards all carry these controls.
No generalisation claim is made until they are in place.
