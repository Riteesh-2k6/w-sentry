# ADR-012: A topic outside the device's own namespace is a protocol fact, answered with a 300 s block

Date: 2026-12-23. Status: accepted for dry run. Extends ADR-005 and ADR-011. Implementation: policy engine 0.7.0 (0.6.0 answered with a rate limit).

## Context

The model's mqtt_topic_abuse label is too imprecise to restrict a device (ADR-011, item 3). A written rule on the topic names had no false alarm on
the used captures (E-MQTT-1). `feature-extractor/python/mqttbins.py --facts` reports each PUBLISH or SUBSCRIBE outside the namespace that belongs
to the client's inventory address. The claimed client id is not used, so claiming another device's id does not help.

## Decision

1. The fact `mqtt_topic_violation` fires `R-MQTT-TOPIC`: `block_temp`, 300 s, on the first violation, without model evidence.
2. The same action as for a Modbus write from the wrong host. A rate limit (60 s) came first, as the mildest restriction, and was replaced on the project owner's
   decision: `nft_dryrun.py` drops above 10 packets/s and the attacker sends 6.8 to 7.6 packets/s on average, at most 11 in a second, so it would hardly be slowed.
3. Every existing safeguard applies: allowlist, inventory, cap, no extension while it runs. As for all deterministic rules, an operator rollback does not hold it off.
4. The model's own topic-abuse label still only alerts.

## Consequences

- E-MQTT-3 (dry run, used captures): all 4 topic-abuse attacks blocked 0.005 to 0.032 s after their start, no restriction in the other 27 captures.
- The replay shows decisions, not containment: the recorded packets go on whatever the engine decides. How many packets still pass has to be measured live.
- **One wrong topic cuts a device off for 300 s**, 600 s if the model already has two disjoint windows of evidence. The attack lasts about 20 s, so most of the block falls on
  what follows it. A misconfigured device is blocked again at its next wrong topic, also right after an operator rollback; the way out is the allowlist or `NAMESPACE`.
- Blind to abuse inside the device's own topics, to TLS, and to a connection after a lost TCP segment. A device that legitimately needs another topic must get it in
  `NAMESPACE` (`mqttbins.py`), which mirrors the broker ACL by hand.
- A spoofed source address can get the owner of that address blocked, as with every rule keyed on addresses.
- The facts come from recorded files. There is no live producer yet.
