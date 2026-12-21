# ADR-003: Raw PCAPs are immutable, hashed and kept out of git; manifests are the unit of provenance

Date: 2026-12-21. Status: accepted.

Each experiment run produces `dataset/raw/<exp_id>/<exp_id>.pcap` plus a SHA-256 file,
application logs, and `dataset/manifests/<exp_id>.json` (experiment id, scenario, device
inventory with ids and addresses, start and end timestamps in UTC, attack family and
windows, capture location, generator configuration, git commit, extractor and schema
versions, pcap hash, the capture's first and last packet timestamps, and absolute label
windows resolved from the attacker's log events; `start_utc` is the orchestrator's wall
clock and is never the reference for offsets). PCAPs are never edited; derived files are regenerated. PCAPs and
checkpoints are git-ignored and stored on shared storage (location to be decided; a
Hugging Face dataset repo is the current candidate, as V1 used one). Manifests,
checksums and logs are committed.
