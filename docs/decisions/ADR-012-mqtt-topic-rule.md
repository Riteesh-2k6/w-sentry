# ADR-012: A topic outside the device's own namespace is a protocol fact, answered with a 300 s block

Date: 2026-12-23. Status: accepted for dry run. Extends ADR-005 and ADR-011. Implementation: policy engine 0.8.0 and mqttbins 0.2.0 (engine 0.6.0 answered with a rate limit; the parser of 0.7.0 failed its review).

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
5. A block needs proof that the broker took part. A client byte counts once the broker's TCP acknowledged it (or the client reset the connection right after it), and a
   violation counts only on a connection opened within the capture and accepted by the CONNACK. The first version trusted any segment: one forged packet blocked its supposed sender.
6. What cannot be followed is said. `mqtt_unreadable` fires `R-MQTT-UNREADABLE`, `log_only`, once per connection: bytes missing, two versions of the same bytes, IP fragments,
   urgent data, not MQTT (TLS too), no CONNACK, opened before the capture, too many connections. It never restricts, because it is no proof of abuse.
7. If one record carries several facts, the strongest rule decides. `ops/` on port 1884 needs the login `operator`, as in the broker's ACL.

## Consequences

- E-MQTT-3 (dry run, used captures): all 4 topic-abuse attacks blocked 0.005 to 0.032 s after their start, no restriction in the other 27 captures.
- The replay shows decisions, not containment: the recorded packets go on whatever the engine decides. How many packets still pass has to be measured live.
- **One wrong topic cuts a device off for 300 s**, 600 s if the model already has two disjoint windows of evidence. The attack lasts about 20 s, so most of the block falls on
  what follows it. A misconfigured device is blocked again at its next wrong topic, also right after an operator rollback; the way out is the allowlist or `NAMESPACE`.
- Blind to abuse inside the device's own topics. TLS and lost segments make the rule blind too, but are reported. A device that legitimately needs another topic must get it in
  `NAMESPACE` (`mqttbins.py`), which mirrors the broker ACL by hand.
- One forged packet no longer blocks anyone. Someone who can forge both directions of a connection, or takes over the address, still can: that needs a check of MAC
  address or interface at the gateway.
- **The cap of 2 restricted devices can shield an attacker**: with two devices blocked, every rule on a third gives only `log_only` with `R-CAP`. This holds for all rules and is
  older than this one (ADR-011, item 4). Open: a cap that lets facts pass, or that counts model evidence only.
- State is bounded at 256 followed and 256 unconfirmed connections, about 0.3 GB in the worst case, which is too much for the board and has to be measured there.
- The facts come from recorded files. There is no live producer yet.
