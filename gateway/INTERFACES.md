# Gateway interfaces (v0, 2026-12-21)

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

## L4 -> L5: PolicyDecision
```json
{"iface_version": "0.1", "ts": 1766300001.0, "device_id": "temp-sensor-01", "src_ip": "10.10.1.11",
 "action": "rate_limit | block_temp | isolate_device | log_only | allow",
 "duration_s": 60, "severity": "low | medium | high",
 "reason": "3 consecutive flood_tcp events p>0.85 within 10 s; device not on allowlist",
 "evidence": ["<DetectionEvent ids>"], "rule": "R-FLOOD-3IN10", "deterministic_only": false}
```
Actions come from a fixed menu; the enforcement layer refuses anything else. Every
decision is appended to `gateway/monitoring/decisions.jsonl` with its evidence, so the
policy engine can be replayed from a log without a model. The engine adds `decision_id`
(`d00000001`, sequential per run) so `EnforcementResult` can refer back to it. The log's
first line is a header with the engine configuration; every later line is
`{"decision": PolicyDecision, "record": <the input record>}`. One decision is emitted per
input record, `allow` (rule `R-NONE`) when nothing fired, so the log is a complete trace.
Implementation: `gateway/policy/engine.py`; replay: `gateway/monitoring/replay.py`.

## L2/L3 -> L4: ProtocolObservation (deterministic rules input)
Hard protocol facts do not come from the model. A record with a `protocol` object and
the usual `ts`, `device_id`, `src_ip` carries one of: `{"mqtt_connect_rate": 25.0}`
(CONNECTs per second from one source), `{"modbus_write": {"function": 6}}`,
`{"arp_reply": {"claimed_ip": "10.10.1.254", "src_mac": "..."}}`.

## L5: Enforcement
nftables table `inet iotv2` with one set per action (`logged`, `limited`, `blocked`,
`isolated`, all `flags timeout`) and a `forward` chain that matches them; a decision is
a set element whose timeout equals `duration_s`, so recovery is done by the kernel.
`gateway/enforcement/nft_dryrun.py` renders these commands and executes nothing (the
board is not on hand; the script is checked with `nft -c`). Allowlisted devices and the gateway's own management traffic are never
blocked. Enforcement writes `EnforcementResult` (`decision_id`, `applied`, `rule_handle`,
`error`) back to monitoring.

## Deterministic rules (L4, always on)
Hard protocol violations (Modbus write from a non-engineering host; MQTT CONNECT storm
over N per second from one source; ARP reply claiming the gateway's IP from a non-gateway
MAC) act without model evidence. Model evidence raises or lowers severity and duration;
a single event never produces `block_temp` or `isolate_device`.
