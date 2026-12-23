# MQTT-aware detection: results of E-MQTT-1 and E-MQTT-2

Protocol: `experiments/configs/m3_mqtt_protocol.md` (committed in 426f38b, before training). Exploratory: seeds 13 and 17
had been used before. Values are means over training seeds 0, 1, 2; 11 topic-abuse bins in each part.

| Detector | Macro-F1 seed 13 (validation) | Macro-F1 seed 17 | Topic-abuse false positives, 13 / 17 | Topic-abuse bins found, 13 / 17 |
|---|---|---|---|---|
| TCN, flow features (E-M3-TCN-8, frozen) | 0.926 | 0.934 | 11.7 / 14.0 | 11 / 11 |
| TCN, flow + rule (hybrid) | 0.974 | 0.975 | 0 / 0 | 10 / 10 |
| TCN, flow + all MQTT features | 0.971 | 0.968 | 1.3 / 2.0 | 11 / 11 |
| TCN, flow + MQTT behaviour features only | 0.984 | 0.980 | 0.7 / 1.3 | 11 / 11 |
| Forest, flow features | 0.958 | 0.915 | 2.0 / 4.3 | 10 / 9.7 |
| Forest, flow + rule (hybrid) | 0.972 | 0.937 | 0 / 0 | 10 / 10 |
| Forest, flow + all MQTT features | 0.964 | 0.917 | 2.7 / 3.7 | 11 / 11 |
| Forest, flow + MQTT behaviour features only | 0.964 | 0.921 | 2.7 / 3.3 | 11 / 11 |
| TCN, all MQTT features, MQTT hidden at test time | 0.607 | 0.702 | 0 / 0 | 0 / 0 |

## Decisions under the protocol
- **HQ1 (both model types improve): not supported.** The TCN improves on both seeds; the forest does not on seed 13.
- **HQ2 (behaviour features alone suffice): supported for the TCN, not for the forest on seed 13.**
- **Architecture gate: closed.** TCN with all MQTT features is 0.003 and 0.006 below the best simpler detector, where 0.01
  above was required. The two-branch gated TCN is not built. The behaviour-only TCN scores higher, but the gate was
  registered on the other variant and is not moved after the fact.

## Reading the result
- The missing information was the problem: the same 30 KB class of network loses most of its false alarms once it sees MQTT.
- The rule does the same without training, and it says why it fired. It is the recommended form, with the TCN unchanged.
- Hiding MQTT is dangerous for the MQTT-aware TCN: it falls well below the flow-only TCN, missing about 18 attack bins and
  raising 25 to 28 false alarms. It must not be used where MQTT may be encrypted. The hybrid only loses the rule.

## Limits
- One attack script, 11 bins per part. It always leaves its namespace and always subscribes to a wildcard, which no benign
  device here does, so `mqtt_wildcards` alone may explain the behaviour-only result. This is not evidence of learned MQTT
  behaviour in general.
- Abuse inside the device's own namespace is invisible to the rule and untested for the models.
- Seed 13 was used for early stopping of the TCN, which favours the TCN there.
- A connection with lost TCP segments, and TLS, cannot be read. Since mqttbins 0.2.0 this is reported instead of passed over.

## Check of the parser
mqttbins 0.2.0 gives the same bins as 0.1.0, which E-MQTT-1 and -2 used, in all 31 captures (6444 rows compared).
In all 31 captures, CONNECTs parsed minus CONNACK refusals equals the broker log's count of connected clients. The rule
fired 236 times, always from the attacker inside a topic-abuse window, and never on benign traffic.

## In the policy engine
Engine 0.8.0 has the rule as `R-MQTT-TOPIC` (300 s block, dry run): ADR-012, E-MQTT-3.
