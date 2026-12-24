# ADR-014: Five refused MQTT logins in 60 s are a protocol fact, answered with a 300 s block

Date: 2026-12-24. Status: accepted for dry run (project lead, `docs/coverage/plan.md`, COV-1). Extends ADR-011 and ADR-012. Implementation: policy engine 0.9.0, mqttbins 0.3.0.

## Context

Password guessing against the broker had no written rule. The broker's answer (CONNACK) states the failure, so no model has to guess it. A person or a device can mistype a password, so one failure proves nothing.

## Decision

1. `mqttbins.py --facts` reports `mqtt_login_failures` at every refused login: how many of this source in the last 60 s.
2. More than 4 fire `R-MQTT-LOGIN`: `block_temp`, 300 s, without model evidence. The setting is `mqtt_login_failures_max`.
3. **Only refusals of the credentials count:** 4 and 5 (MQTT 3.1.1), 0x86 and 0x87 (MQTT 5). "Server unavailable", "busy" and a refused client id do not. Otherwise a broker that is down would turn all its clients into attackers.
4. **The broker's refusal is the proof, once per connection.** The client's own bytes need not be readable: the first version asked for a readable CONNECT, so one extra packet per login
   hid the guessing (found in review). An answer before the broker acknowledged anything from the client is ignored, because a broker never speaks first.
5. A good login does not reset the count. Someone who knows one password could otherwise go on guessing others.
6. Names and passwords are not passed on. All other safeguards of ADR-011 and ADR-012 apply.

## Consequences

- E-MQTT-4 (dry run, used captures): all 4 password attacks blocked 0.43 to 0.46 s after their start, no other device restricted, the topic decisions of E-MQTT-3 unchanged.
- **No benign device mistypes a password in these captures.** That four mistakes stay free is shown by unit tests only. COV-1's evaluation needs captures with benign mistakes.
- **A device with an outdated password that retries more than 4 times a minute is blocked again and again,** for instance after a password change. The way out is to correct it, or the allowlist.
- Guessing at up to 4 per minute, or from many devices at once, is not seen by this rule.
- **Someone who can send packets with the broker's address and wins the race against the real answer can add a false refusal or hide a real one.** Five won races within a minute block a device that did
  nothing. The gateway can rule this out by the interface a packet arrives on; that check does not exist yet and belongs to live use.
- Code 5 is also what a broker may answer when its password backend is down, or when a login has no user name. Our broker has no such backend.
- A broker that closes without any answer leaves nothing to count.
- Encrypted MQTT hides the answer; the connection is reported as unreadable (`R-MQTT-UNREADABLE`).
- The cap of two restricted devices holds here too (ADR-011).
- The facts come from recorded files. Containment is not measured and there is no live producer.
