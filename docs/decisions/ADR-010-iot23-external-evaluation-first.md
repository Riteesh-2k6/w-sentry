# ADR-010: IoT-23 is audited independently and used for external evaluation before any training

Date: 2026-12-21. Status: accepted.

## Context

The public-dataset track needs a labelled IoT attack corpus with raw PCAPs. The dataset audit
(`docs/dataset-documentation/dataset-audit.md`) found IoT-23 (Stratosphere, CC BY 4.0) one of
three fully verified candidates.

## Decision

Download the official IoT-23 release (approved 2026-12-21). First run an independent audit: PCAP
availability per scenario, label granularity (conn.log labels vs packets), scenario metadata,
protocols, capture organisation, licence, and compatibility with our extractor and schema. The
result goes into the dataset registry. IoT-23 is used first as an external evaluation set; it is
not merged into training until the audit and a leakage review say how.

## Consequences

Download and audit happen in their own branch; nothing in training changes until the audit lands.
