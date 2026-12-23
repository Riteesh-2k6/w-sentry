# Addendum to `m3_same_device_protocol.md`: later attack start in two captures of D19

Registered: this file's first commit. Date: 2026-12-23. The protocol (204ed2f) is not edited. **No hypothesis, bound, metric, unit rule, verdict rule or rejection rule changes.** This is a deviation from the capture plan and is reported as one.

**State when written.** No condition D capture has been scored by any model. The independent campaign (E-M3-CMP-2, conditions A to C) has been scored and its result is known: HA, HB and HC supported in both sets.
The decision below uses only the times at which the sensor starts sessions, no model output.

**Problem.** Section 2 asks that at least one benign flow of the attacking device starts inside the attack window. With device seed 191 temp-sensor-01 opens a session at about 57 s, goes idle, and opens the next one at 87 to 91 s
after capture start. The attack windows of `flood_icmp` (about 62 to 73 s) and `mqtt_auth_abuse` (about 62 to 82 s) hold no session start. The schedule is seeded, so a repeat fails again: 205401Z, 205701Z, 210620Z and 210930Z
were rejected for this reason. They stay in the registry and are not scored in the registered evaluation.

**Change.** In D19 only, for `flood_icmp` and `mqtt_auth_abuse` from temp-sensor-01 only, the attack starts 80 s after the attacker process starts, not 60 s, and the requested capture duration is 20 s longer, so the 60 s after the
attack stay. Everything else is as registered: device seed, attack seed, target, rate, attack duration, ports.

**Why 20 s.** It is the smallest multiple of 10 s that puts a session start at least 3 s inside both windows; 10 s is enough for `mqtt_auth_abuse` but not for `flood_icmp`, and both get the same shift.

**D23 is unchanged.** With device seed 231 the sensor starts a session at least 3 s inside each window in all 16 recorded captures of A23 and B23.

**Rejected alternatives.** Another device seed would break the seed rule of both protocols. Counting packets of a session that is already open would weaken the overlap rule. Leaving the pairs out would remove two of the three captures of
the hardest device.

**Consequence for reading the result.** These two captures have about 80 s of normal work before the attack, the others 60 s, so slightly more benign host units. The other captures of temp-sensor-01 in D19 overlap an idle stretch in part.
If a shifted capture fails the overlap rule again, the pair is reported as missing and D19 is not complete; it is not shifted a second time.
