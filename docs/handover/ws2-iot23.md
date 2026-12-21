# Handover: WS2 IoT-23 audit (2026-12-21)

Branch `v2-ws2-iot23-audit`. Full audit: `docs/dataset-documentation/iot23-audit.md`. Evidence: `docs/dataset-documentation/iot23_audit_data/`. Download log: `dataset/registry/iot23_download_log.json`.

- Data lives outside the repo in `C:\Users\Riteesh\Programming\datasets\iot-23\` (light package 9.4 GB, nine PCAPs, per-scenario conn logs and READMEs). Never copy it into the repo.
- Not done: full 21.5 GB package (disk had 19 GB free), PCAPs for scenarios other than 1-1, 8-1, 20-1, 34-1, 42-1, Hue 4-1, Echo 5-1, Somfy-01/02.
- Open: licence conflict (CC BY 4.0 on Zenodo vs "You need authorization" in 20 READMEs); ICMP needs a port-less join rule; IPv6 is skipped by the extractor; PCAPs over 1 GB need a streaming extractor before use.
- Next for the coordinator: decide the family-level eval split, then write the `iot23` split manifest (shape in section 9 of the audit) under `experiments/splits/` (not touched here).
