# Member 2 hand-over: flow schema 0.2.0 (ICMP) and results-writer schema version

Date 2026-12-21, branch `v2-ws2-schema-0.2.0`. Approved decision: ICMP schema 0.2.0 and the results-writer change.

## ICMP schema 0.2.0

- Added `icmp_type`, `icmp_code` (role feature) and `icmp_id`, `icmp_seq_first`, `icmp_seq_last` (role identifier). All are -1 on non-ICMP flows. Identifiers are never model input (ADR-009; `models/audit/identity.py` and `models/tests/test_audit.py` unchanged and passing).
- ICMP flow key: echo request/reply -> (IP pair, echo id); other types -> (IP pair, type, code). Rule in `feature-extractor/schema/flow_schema_v0.2.0.json` and the README "Schema changes".
- Finding for Members 1 and 3: the ICMP flood randomises the echo id per packet (517 distinct ids in 519 requests). Keyed by id, the flood becomes 517 two-packet flows instead of one 519-packet flow, so its signal moves from "one huge flow" to "many tiny ICMP flows"; packet totals are identical (519 fwd, 519 bwd). The time bins already counted packets per bin and are unaffected. `icmp_type` is a new near-perfect proxy for this family (benign ICMP is rare), like `proto`; ablate it with the port features.
- Compatibility: 0.1.1 flows.csv and manifests still load. `FlowTable(icmp_keying=False)` is the 0.1.x key; `timebins.py` chooses it from `extraction.schema_version`; `sequences.py` reads missing `icmp_*` as -1. `models/common/data.py` still takes its feature list from the 0.1.0 file, so no model sees the new columns yet.
- Tests: `feature-extractor/tests/test_icmp.py` (roles, two ids -> two flows, request+reply in one flow, packet counting, non-echo keying, -1 for non-ICMP, 0.1.1 keying and missing columns).

## Scope expansion: results writer

`models/common/results.py` used to write `schema_version` with a hard-coded "0.1.0" fallback, and the flow loader never set it, so every flow run said "0.1.0" whatever the data. The writer now records `data["schema_version"]` (time-bin runs: "timebin 0.1.0", set by the time-bin loader) and the flow loader sets it from the schema file its feature list comes from (`SCHEMA["version"]`, 0.1.0). This went beyond the schema task; regression test `models/tests/test_results_schema.py` checks a flow and a time-bin results record each carry their own version. Note the flow value is the feature-list schema, not the schema of flows.csv (a manifest's `extraction.schema_version` says that).
