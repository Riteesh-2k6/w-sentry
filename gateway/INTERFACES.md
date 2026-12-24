# Gateway interfaces (0.2, 2026-12-22; 0.1 of 2026-12-21 is still accepted)

Five layers; each talks to the next only through these JSON records, so each is
testable alone (ADR-005). Field names are frozen per `iface_version`.

## L2 -> L3: FlowObservation
One flow record in schema order (`feature-extractor/schema/flow_schema_v0.1.0.json`) plus
`device_id` (from the inventory, by IP) and `seq_index` (position in that device's
chronological stream).

## L3 -> L4: DetectionEvent
```json
{"iface_version": "0.1", "ts": 1766300000.123, "device_id": "temp-sensor-01",
 "flow_ids": [412, 413, 414], "window": {"n": 32, "stride": 8},
 "model": {"name": "tcn", "version": "0.1.0", "checkpoint_sha256": "..."},
 "binary": {"p_attack": 0.91},
 "multiclass": {"flood_tcp": 0.88, "scan_port": 0.03, "benign": 0.09},
 "anomaly": {"model": "dae", "score": 3.4, "threshold": 2.0},
 "uncertainty": {"ece_bucket": 0.9, "calibrated": true},
 "latency_ms": {"features": 1.2, "inference": 4.8}}
```
The model emits evidence only. No field names an action.

0.2 only adds fields. `gateway/inference/tcn_adapter.py` writes them:
```json
{"iface_version": "0.2", "ts": 1797939022.0, "device_id": "plc-01", "flow_ids": [],
 "window": {"n": 8, "stride": 1, "unit": "bins", "bin_s": 2.0, "start_ts": 1797939006.0, "end_ts": 1797939022.0,
            "bins_seen": 8, "active_bins": 6},
 "model": {"name": "tcn", "version": "E-M3-TCN-8", "id": "E-M3-TCN-8/h1a_multiclass_s0", "checkpoint_sha256": "...",
           "schema_version": "timebin 0.1.0", "task": "multiclass"},
 "uncertainty": {"calibrated": false},
 "binary": {"p_attack": 0.91}, "multiclass": {"benign": 0.09, "flood_tcp": 0.88}}
```
`ts` is the end of the last bin. When the model abstains, `binary` and `multiclass` are absent and `"abstain": {"reason", "detail"}` is there. Reasons:
`unknown_device`, `no_active_bin_at_end`, `malformed_input`, `bin_gap`, `non_finite_output`. A 0.1 consumer reads such an event as no evidence.
An event without `window.start_ts` can raise an alert but never a restriction, since nothing shows that it is separate evidence.

`device_id` decides which address a decision acts on, through the inventory. `src_ip` is optional and only compared: if it is not in canonical form, or belongs
to another device, or to no device while `device_id` is known, the record is refused.

`PolicyEngine.handle(record, now)` takes the arrival time (Unix seconds) from the caller's own clock.

- **Live input must pass `now`.** Engine time is then `now` only. A record whose `ts` is more than 5 s (`clock_jitter_s`) before or after it is refused and moves nothing.
  Once an arrival time was given, also before a restart, a record without one is refused.
- **Without `now` is for replaying recorded files only and is not safe for live input.** The records are then their own clock, so one record dated ahead
  moves engine time and every correct record after it is dropped as late. The command line of `engine.py` works this way.

The engine answers every record:

| Record | Rule of the decision | Effect |
|---|---|---|
| malformed, not JSON, too deep, too long, a number out of range | `R-MALFORMED` | none |
| `src_ip` contradicts the inventory | `R-ADDRESS` | none |
| live: more than 5 s behind its arrival; replay: more than 5 s older than the newest record. Inside the 5 s, records may come in any order | `R-LATE` | none |
| live: more than 5 s ahead of its arrival, or without one; replay: more than 3600 s ahead of the newest record | `R-CLOCK` | none; in replay, after a real outage of that length, start a new log |
| one of these, or an abstention for `malformed_input`, when within 60 s at least 5 records and 10% of all input, or of one device of the inventory, were refused | `R-IMPAIRED`, severity high | none; warns that detection is impaired, once in each 60 s while it lasts. No alert does not mean no attack. In replay without `now` time can stand still, and then it warns once |
| arrival time more than 5 s before the previous one | the usual rule, severity high, `ARRIVAL CLOCK SET BACK` in the reason | all evidence is dropped, restrictions stay |
| the decision cannot be written to the log | `R-LOG-FAILED`, `decision_id` null | none; says which action was not taken |

## L4 -> L5: PolicyDecision
```json
{"iface_version": "0.1", "ts": 1766300001.0, "device_id": "temp-sensor-01", "src_ip": "10.10.1.11",
 "action": "rate_limit | block_temp | isolate_device | log_only | allow",
 "duration_s": 60, "severity": "low | medium | high",
 "reason": "9 consecutive flood_tcp event(s) with p_attack>=0.85; 2 disjoint window(s); device not on allowlist",
 "evidence": ["<DetectionEvent ids>"], "rule": "R-EVID-LIMIT", "deterministic_only": false,
 "enforce": true, "release": true}
```
Actions come from a fixed menu; the enforcement layer refuses anything else. Every
decision is appended to `gateway/monitoring/decisions.jsonl` with its evidence, so the
policy engine can be replayed from a log without a model. The engine adds `decision_id`
(`d00000001`, sequential per run) so `EnforcementResult` can refer back to it. The log's
first line is a header with the engine configuration; every later line is
`{"decision": PolicyDecision, "record": <the input record>, "now": <arrival time, if one was given>}`. One decision is emitted per
input record, `allow` (rule `R-NONE`) when nothing fired, so the log is a complete trace.
`enforce` (0.2) is true when the firewall state changes; a repeat of a live restriction has `enforce: false` and the seconds left in `duration_s`.
`release` (0.2) is present only on an operator rollback that releases an address. A record is written and flushed before the engine changes its state or returns the decision.
Opening an existing log rebuilds the state from it. The configuration always comes from the caller; if the log was written by another engine version or with another
configuration, or has a damaged complete line, it is refused. Nothing is ever removed from a log. A line left incomplete
by a crash or a full disk stays, gets the mark ` #incomplete` before the next line is written, and is skipped when reading. An engine holds `LOG.lock` while it runs; a second engine on the same log does not start.
Implementation: `gateway/policy/engine.py`; replay: `gateway/monitoring/replay.py`.

## L2/L3 -> L4: ProtocolObservation (deterministic rules input)
Hard protocol facts do not come from the model. A record with a `protocol` object and
the usual `ts`, `device_id`, `src_ip` carries one of: `{"mqtt_connect_rate": 25.0}`
(CONNECTs per second from one source), `{"mqtt_topic_violation": {"operation": "publish" or "subscribe"}}`
(a topic outside the device's own namespace; the topic text, which the sender chooses, is not passed on; rule `R-MQTT-TOPIC`, ADR-012),
`{"mqtt_login_failures": 5}` (logins of one source that the broker refused for their credentials in the last 60 s; rule `R-MQTT-LOGIN` above 4, ADR-014),
`{"mqtt_unreadable": {"reason": "..."}}` (a connection whose topics cannot be checked; rule `R-MQTT-UNREADABLE`, alert only), `{"modbus_write": {"function": 6}}`,
`{"arp_spoof": {"claimed_ip": "10.10.1.254", "src_mac": "..."}}` (an ARP message claims an address its sender does not own; `device_id` is the sender, `unknown` if it is not clear; rule `R-ARP-SPOOF`, ADR-015),
`{"arp_reply": {"claimed_ip": "10.10.1.254", "src_mac": "..."}}` (older form, no producer).

## Operator -> L4: OperatorCommand (0.2)
`{"ts": ..., "device_id": "plc-01", "operator": {"command": "rollback", "by": "<name>", "reason": "..."}}`. Rollback is the only command.
It works at engine time whatever its `ts` says, and needs no arrival time. A device without an inventory address gives `R-ROLLBACK-FAILED`, without `release`: nothing was released.

## L5: Enforcement
nftables table `inet iotv2` with one set per action (`logged`, `limited`, `blocked`,
`isolated`, all `flags timeout`) and a `forward` chain that matches them; a decision is
a set element whose timeout equals `duration_s`, so recovery is done by the kernel.
`gateway/enforcement/nft_dryrun.py` renders these commands and executes nothing (ADR-011; `gateway/enforcement/check_nft.sh`
loads them in a throwaway network namespace). Allowlisted devices and the gateway's own management traffic are never
blocked. Enforcement writes `EnforcementResult` (`decision_id`, `applied`, `rule_handle`,
`error`) back to monitoring.

## Deterministic rules (L4, always on)
Hard protocol violations (Modbus write from a non-engineering host; MQTT CONNECT storm
over N per second from one source; MQTT topic outside the device's namespace; five refused MQTT logins within 60 s; ARP reply claiming the gateway's IP from a non-gateway
MAC) act without model evidence. Model evidence can double their duration;
a single event never produces `rate_limit`, `block_temp` or `isolate_device`. The evidence ladder is in ADR-011.

Order when rules conflict: allowlist, then the stronger of the live restriction and the new action, then the cap on restricted devices.
The operator hold applies to model evidence only, the inventory check to every rule. `R-ARP-SPOOF` isolates only for the gateway's address, otherwise it alerts. `R-ARP-GW-CLAIM` isolates only if the gateway's MAC is configured, otherwise it alerts.
