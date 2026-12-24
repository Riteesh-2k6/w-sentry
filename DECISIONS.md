# DECISIONS.md

Significant architectural and methodological decisions. One ADR per file in `docs/decisions/`;
this file is the index. Status: proposed | accepted | superseded.

| ID | Date | Title | Status |
|---|---|---|---|
| ADR-001 | 2026-12-21 | V2 starts from a clean architecture; V1 is a source of lessons only | accepted |
| ADR-002 | 2026-12-21 | One shared, versioned feature schema and one extractor for offline and live use | accepted |
| ADR-003 | 2026-12-21 | Raw PCAPs are immutable, hashed and kept out of git; manifests are the unit of provenance | accepted |
| ADR-004 | 2026-12-21 | Splits are made at capture/session/device/network level before any windowing | accepted |
| ADR-005 | 2026-12-21 | Detection, risk assessment and enforcement are separate layers; the model never calls the firewall | accepted |
| ADR-006 | 2026-12-21 | Reference extractor in stdlib Python first; C++ port only after the schema stabilises | accepted |
| ADR-007 | 2026-12-21 | Virtual gateway is a routing container between an IoT LAN and an upstream network | accepted |
| ADR-008 | 2026-12-21 | Time-binned device-level observations are the primary temporal representation; eight-flow sequences kept as baseline | accepted |
| ADR-009 | 2026-12-21 | Attacker-identity leakage is blocking; a shortcut audit gates every anomaly-detection claim | accepted |
| ADR-010 | 2026-12-21 | IoT-23 is audited independently and used for external evaluation before any training | accepted |
| ADR-011 | 2026-12-22 | Model evidence counts once per disjoint window; enforcement stays dry run | accepted |
| ADR-012 | 2026-12-23 | A topic outside the device's own MQTT namespace is a protocol fact, answered with a 300 s block (dry run) | accepted |
| ADR-014 | 2026-12-24 | Five refused MQTT logins in 60 s are a protocol fact, answered with a 300 s block (dry run) | accepted |
| ADR-015 | 2026-12-24 | A false claim to the gateway's address in ARP isolates the sender; to another device's address, alert only (dry run) | accepted |
