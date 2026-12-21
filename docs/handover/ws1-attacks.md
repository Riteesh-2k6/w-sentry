# WS1 hand-over: attack scenarios and identity controls (2026-12-21)

All runs: `python testbed/orchestration/run_experiment.py --scenario <name> --duration 90` inside WSL
(see deployment/wsl/README.md). Labels come from the attacker's own `*_begin/_end` log events and
are in each manifest's `label_windows` (absolute `start_ts/end_ts`). Join:
`python feature-extractor/python/label_join.py dataset/manifests/<exp>.json`; recount with
`python testbed/orchestration/summarize_run.py <manifest>`. Registry rows: `E-WS1-01..07`.

| Scenario | exp_id | Label | Attack flows | Benign flows | Note |
|---|---|---|---|---|---|
| attack_syn_flood (D5 re-run) | exp_20261221T143210Z | flood_tcp | 465 | 15 | no attacker benign phase |
| attack_flood_udp | exp_20261221T143914Z | flood_udp | 519 (518 UDP + 1 ICMP reply flow) | 37 | UDP/9999 |
| attack_flood_icmp | exp_20261221T144333Z | flood_icmp | 1 | 39 | whole flood = ONE flow |
| attack_scan_host | exp_20261221T145833Z | scan_host | 254 (253 ARP + 1 ICMP) | 38 | target is a CIDR list; `-fail` run 144703Z |
| attack_mqtt_auth_abuse | exp_20261221T145001Z | mqtt_auth_abuse | 185 | 37 | broker :1884; 185 refused |
| attack_mqtt_topic_abuse | exp_20261221T145255Z | mqtt_topic_abuse | 15 | 38 | 30 denied PUBLISH in broker log |
| attack_from_plug_syn_flood | exp_20261221T145533Z | flood_tcp | 467 | 13 | attacker identity = smart-plug-01 (10.10.1.12) |

Each attack_* scenario except syn_flood/port_scan has the attacker publishing benign MQTT as
`attacker-01` before and after the window.

## Open issues

- **Member 2**: (1) ICMP flood is a single flow; the flow schema has no ICMP type/id/seq, and
  flows are keyed without ICMP identifiers. Time bins must count packets per bin. (2) `label_join`
  is pair-based: a long benign session between the attacker and the target would be labelled
  attack. Avoided by the benign phase using short sessions that close before the window. (3)
  `label_join.py` was edited: `pair_matches` (CIDR-list targets) and `reconnect_*` skip, with a test
  in `feature-extractor/tests/test_pipeline.py`. (4) ARP flows have port 0 and ip from the ARP
  sender/target; IGMP from 10.10.1.1 appears as device `unknown`.
- **Member 3**: port/protocol still proxy the label (UDP/9999, TCP/1884, ICMP); ablate them in the
  shortcut audit. Attack payload sizes are fixed per family. All attack captures have one attack
  window and one seed (7); more seeds and randomised parameters are needed before a generalisation claim.
- **Orchestrator**: manifests record `git.commit = none` when run from a git worktree under WSL; run from a normal checkout.
  A 90 s request yields a 115-170 s capture (build time counts).
