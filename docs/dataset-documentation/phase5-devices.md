# Phase 5 devices and captures (E-P5-1)

Binding text: `experiments/configs/p5_protocol.md`. Files: `testbed/network/docker-compose.p5.yml`, `testbed/orchestration/make_p5_eval.py`.

## smart-plug-03 (10.10.1.16)
New in Phase 5, `smart_plug.py` (the program of `smart-plug-01`) on its own schedule: report every 1.0 s (jitter 0.3, the program default that `smart-plug-01` uses), reconnect after 0.7 of the reports with a gap of 0.2 to 1.0 s, command to itself 0.3. No host discovery, no attack code. Client id `smart-plug-03`, topics `home/smart-plug-03/#` (the broker's anonymous ACL pattern). Always benign.

`smart-plug-02` (10.10.1.13) is taken from `docker-compose.p4.yml` with `extends`, unchanged, and is always benign here.

## Captures
Per seed (37, 41): `benign_r1`, `benign_r2` (900 s) and `flood_tcp`, `flood_udp`, `scan_port`, `mqtt_auth_abuse`, `mqtt_topic_abuse`, each `r1`, `r2` (450 s, `smart-plug-01` attacks from 340 s after its start for 20 s). The devices of condition D work in every capture, with `smart-plug-02` and `smart-plug-03`; no `attacker-01`. Rates, targets and ports: those of `smart-plug-01` or of the Phase 4 unseen devices for the same family (scan: ports 1700-2699).

## Seeds
Capture number `n` of a set counts 1 to 12 in generator order (benign r1, r2, then the families in the order above, r1 before r2). Device seed = `10 * seed + i + 1000 * n`, with `i` = 1 temp-sensor, 2 smart-plug-01, 3 plc, 4 poller, 5 CoAP sensor, 6 CoAP client, 7 smart-plug-02, 10 smart-plug-03. Attack seed = `seed + 100 * (r - 1)`; the attack process of `smart-plug-01` draws from that plug's device seed, so it differs in every capture. The rule was fixed before any schedule was looked at.

## Smoke
`smoke_p5_<family>`, seed 99, 150 s, attack at 60 s. Plumbing only, not data.
