# ADR-011: Model evidence counts once per disjoint window; enforcement stays dry run

Date: 2026-12-22. Status: accepted. Refines ADR-005. Implementation: policy engine 0.5.0 (0.2.0 until the safety review of the same day), interface 0.2.

## Context

The time-bin TCN scores a 16 s window every 2 s, so neighbouring windows share 7 of 8 bins. Engine 0.1.0 counted every
hit and restricted after 3, which is 6 s of traffic seen three times. A device absent from training has 88% of its benign bins
called attacks (E-M3-TCN-2). mqtt_topic_abuse has precision 0.33 to 0.55 (E-M3-TCN-8). All evidence is from one network.

## Decision

1. A hit is new evidence only if its window starts after the last counted window ended. Overlapping hits can raise an alert, no more.
   Ladder: observe (first hit), alert (3 hits in a row), rate limit 60 s (2 disjoint windows), isolation 600 s (4). A benign window or
   10 s without a hit takes one unit back. The engine refuses settings under which one window could restrict a device.
   An event that does not say which time it covers can alert and no more.
2. The adapter abstains on devices absent from training, on windows whose last bin is empty, and on malformed input.
   The engine never restricts a device outside the inventory, not on a deterministic rule either. The address to restrict comes from the inventory only.
3. The unvalidated anomaly model (E-AUDIT-6) can alert and no more. So can mqtt_topic_abuse, but only when the multi-class head names it.
   The binary head names no family, so topic abuse seen by it counts like any other attack and does lead to a rate limit: on seed 17 in 2 of 3
   training seeds (E-M4-1). This is left open on purpose. Closing it means that evidence without a family never restricts, which takes the binary head out
   of enforcement; that needs its own test. The low precision was measured for the multi-class label, not for the binary head.
4. A restriction has a fixed length and is not extended while it runs. At most 2 devices are restricted at once. Gateway, broker and management
   hosts never are. An operator rollback lifts everything and blocks new restrictions on model evidence for one hour.
   No restriction lasts longer than one hour, whatever the settings say.
5. Live, engine time is the arrival time from the gateway's own clock, never the time in the record being judged. Too large a share of refused records raises a
   warning that detection is impaired, again and again while it lasts. Record time as the clock is for replay of files only.
6. No code path applies rules to a real firewall. Live enforcement needs a new ADR, explicit operator approval and the evidence below.

The numbers were set before the replay and not tuned on it, except item 3, which follows from errors seen on seeds 13 and 17.

## Consequences

- Model evidence cannot restrict before about 16 s. On the seed-17 captures all 7 attacks raise an alert after 4.6 to 11.9 s, 3 or 4 are rate limited
  after about 17 s, none is isolated: attacks of 10 s are over by then (E-M4-1). Fast reaction has to come from deterministic rules.
- The replay hardly shows that item 1 prevents wrong restrictions. Counting every hit limited all 7 seed-17 attacks and made no wrong restriction there; over all 32
  captures and six models it made one, which items 2 and 3 also prevent (E-M4-3). Item 1 rests on the overlap argument. The clear measured benefit is that of item 2 (E-M4-2).
- Before live enforcement: results on other networks and devices, `check_nft.sh` passed, protocol fact producers, a review of false restrictions.

## Alternatives

Counting every hit (faster, but not independent evidence). Half-overlapping windows (6 of 7 attacks limited in the sensitivity table; choosing it on these
captures would be tuning, so it needs its own pre-registered test).
