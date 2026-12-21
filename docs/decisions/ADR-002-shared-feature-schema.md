# ADR-002: One shared, versioned feature schema and one extractor for offline and live use

Date: 2026-12-21. Status: accepted.

Training-serving skew was invisible in V1 because features came from dataset CSVs, not
from packets. In V2 every feature vector, offline or live, is produced by the same
extractor from packets, against a schema file with a semantic version
(`feature-extractor/schema/flow_schema_v0.1.0.json`). Each field declares name, type,
unit, role (`identifier`, `time`, `feature`, `label`) and missing-value convention.
Identifiers (IPs, MACs, ports as raw numbers, sequence numbers, transaction ids) are
`identifier`, never `feature`; models receive only `feature` columns. A schema change
bumps the version; manifests record the version; results are only comparable within a
version. Public datasets enter only through the same extractor from their PCAPs, or are
confined to external evaluation with an explicit mapping document.
