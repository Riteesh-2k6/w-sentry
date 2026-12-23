# Hand-over: TCN inference to policy engine (`v2-ws4-m4-integration`)

Date: 2026-12-22. Owner: Member 4. Registry: E-M4-1..4. Decision: ADR-011. Record formats: `gateway/INTERFACES.md`.

**Safety review.** An independent review of `dd06ffa` (engine 0.2.0) reproduced eight defects. Engine 0.3.0 fixed them; 0.4.0 takes time from the arrival, because in 0.3.0 one record dated ahead could switch detection off; 0.5.0 closes five defects a second review found in those fixes. See "What the review found".

**State.** Recorded captures run through bins, TCN, policy and nftables text in dry run. Nothing here can change a real firewall.
Only attacking devices were restricted in 32 captures, and only during their attack. The policy is slow: model evidence needs about 17 s to rate limit, so attacks of 10 s only raise an alert.

## Run

```
OMP_NUM_THREADS=1 <venv>/Scripts/python.exe -m pytest gateway/tests
OMP_NUM_THREADS=1 <venv>/Scripts/python.exe gateway/monitoring/replay_captures.py --jobs 4     # about 90 s, writes E-M4-1..3
```

The replay needs the PCAPs, `flows_labelled.csv` and the checkpoints of E-M3-TCN-2 and E-M3-TCN-8 in this checkout (all git-ignored). It checks their hashes
and refuses captures after 2026-12-22T12:40Z. It also checks that the stream gives the scores of the batch evaluation, that the saved
confusion counts come out again, and that every decision log replays without a difference.

## Dry-run results (exploratory; captures already scored; simulated clock)

Seed 17, 8 captures, 7 attacks, E-M3-TCN-8, training seeds 0 / 1 / 2:

| | Binary head | Multi-class head |
|---|---|---|
| Attacks with an alert | 7 / 7 / 7 | 7 / 7 / 7 |
| Attacks rate limited | 3 / 4 / 4 | 3 / 3 / 3 |
| Attacks isolated | 0 / 0 / 0 | 0 / 0 / 0 |
| Decisions: allow | 5457 / 5450 / 5449 | 5448 / 5448 / 5450 |
| Decisions: log only | 47 / 50 / 51 | 57 / 55 / 55 |
| Decisions: rate limit (mostly repeats) | 15 / 19 / 19 | 14 / 16 / 14 |
| Abstentions, all for an empty last bin | 2376 | 2376 |
| Hits on other devices, of 4922 benign bins | 0 / 1 / 1 | 1 / 1 / 1 |
| Alerts in benign bins of the attacking device, of 533 | 0 / 1 / 0 | 3 / 2 / 4 |
| Restrictions started by a benign bin | 0 / 0 / 0 | 0 / 0 / 0 |
| Benign seconds of the attacking device under a rate limit | 152 / 206 / 206 | 152 / 152 / 152 |

Seconds from attack start to each level (one value where all runs agree):

| Attack (length) | Observe | Alert | Rate limit |
|---|---|---|---|
| flood_tcp (10 s) | 0.6 | 4.6 | not reached |
| flood_icmp (10 s) | 0.7 | 4.7 | not reached |
| scan_port (5 s) | 1.9 | 5.9 | not reached |
| flood_udp (20 s) | 1.2 | 5.2 | 17.2 |
| mqtt_auth_abuse (20 s) | 1.4 | 5.4 | 17.4 |
| scan_host (30 s) | 1.1 | 5.1 | 17.1 |
| mqtt_topic_abuse (20 s), binary | 7.9 / 1.9 / 1.9 | 11.9 / 5.9 / 5.9 | not reached / 17.9 / 17.9 |
| mqtt_topic_abuse (20 s), multi-class | 1.9 / 3.9 / 3.9 | 5.9 / 7.9 / 7.9 | not reached (can only alert) |

Times are bin ends, without inference or firewall delay. Train and validation captures are in `E-M4-1/summary.json` and are not test evidence.

**Device absent from training** (E-M4-2, 23 captures, plug unseen). With the unknown-device rule the plug is never restricted; its 3 attacks go unnoticed too.
With the rule removed, the binary model restricts the benign plug 40 / 40 / 40 times, half of them isolations, for 2890 / 2842 / 2870 of 3438 s. The multi-class model does it 6 / 0 / 1 times,
because it calls most of these bins mqtt_topic_abuse, which can only alert. The disjoint-window rule does not help here: the false positives do not stop.

**Sensitivity** (E-M4-3, seed 17, binary, p >= 0.85; not used to choose anything):

| What counts as new evidence | Limit / isolate after | Attacks limited | Attacks isolated | Benign seconds of the attacking device restricted |
|---|---|---|---|---|
| every bin (engine 0.1.0) | 3 / 6 | 7 / 7 / 7 | 6 / 6 / 6 | 596 / 596 / 596 |
| every 8 s | 2 / 4 | 6 / 6 / 6 | 1 / 1 / 1 | 344 / 338 / 338 |
| disjoint, 16 s (default) | 2 / 4 | 3 / 4 / 4 | 0 / 0 / 0 | 152 / 206 / 206 |
| disjoint, 16 s | 3 / 6 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |

Thresholds 0.5 and 0.95 change little. At 0.5 a few settings start a restriction in a benign bin of the attacking device. No setting restricted another device.
The file also tests each safeguard alone (`safeguard: ...`). With none of them, one wrong restriction appears in all 32 captures and six models (port scan capture
042651Z, multi-class seed 0), and each safeguard alone prevents it. So these captures show the price of the disjoint rule and very little of its benefit.
They are easy: known devices, known network.

## What the old engine got wrong

| Found in 0.1.0 | Now |
|---|---|
| Overlapping windows counted as separate evidence; restriction after 3 bins | disjoint windows only |
| Every hit renewed the restriction, so constant positives never let it expire | fixed length, evidence starts from zero afterwards |
| The same nftables command again for every hit | `enforce` only on a change; delete and add in one transaction |
| A restart lost all state, repeated decision ids and appended without a header | state rebuilt from the log; torn last line dropped |
| No rollback | operator command, all sets cleared, one hour hold |
| Gateway not protected unless listed; the renderer's command line ignored the allowlist | gateway always; roles gateway, mqtt_broker, management from the manifest |
| No cap on restricted devices | 2 |
| A clock set back held a restriction for the length of the step | engine time never runs backwards; evidence is dropped on a jump |
| NaN read as benign, 1.7 or infinity as a hit, wrong types crashed | refused, logged as `R-MALFORMED`, no state change |
| A harmless protocol fact erased model evidence | leaves it alone |
| The unvalidated anomaly model could restrict | alert only |
| Log buffered, so a crash lost entries | flushed before the decision is returned |
| Running the setup script twice doubled the rules | chain flushed first |

A policy test also called `nft` through WSL on its own. It now does so only with `IOTV2_NFT_WSL=1`.

## What the review found

Tests are in `gateway/tests/test_controlled.py`; each fails on `dd06ffa`.

| Defect in 0.2.0 | Now | Test |
|---|---|---|
| 1. `src_ip` of an event was trusted, so evidence for one device could restrict another; `10.10.02.10` passed the allowlist | address from the inventory only, canonical text only, a contradiction is refused; unknown devices alert only | `test_address_that_contradicts_the_inventory_is_refused`, `test_only_canonical_addresses`, `test_unknown_device_with_constant_positives` |
| 2. A late record erased all evidence and moved engine time forward | logged and ignored | `test_late_record_changes_nothing`, `test_late_records_cannot_hide_an_attack` |
| 3. Huge numbers and deep nesting crashed the engine without an audit line | one `R-MALFORMED` line, the engine carries on | `test_hostile_line_gives_one_rejection_and_the_engine_carries_on`, `test_hostile_python_objects_and_internal_faults` |
| 4. A far future `ts` ended all restrictions and the cap | a step over 3600 s is refused | `test_forward_step_is_bounded` |
| 5. A rollback could claim a release that did not happen | `R-ROLLBACK-FAILED`; one device has one address, so a release covers all its restrictions | `test_rollback_that_releases_nothing_says_so` |
| 6. Events without window times counted as separate evidence | alert only | `test_event_without_window_times_can_only_alert` |
| 7. State changed before the audit line was written; a damaged last line was dropped | written first; a damaged complete line stops the start | `test_no_restriction_without_an_audit_line`, `test_state_changes_only_after_the_line_is_on_disk`, `test_rollback_after_restart` |
| 8. `--resume` took settings and allowlist from the log | flag removed, a mismatch is refused; no duration above 3600 s | `test_settings_come_from_the_caller_never_from_the_log`, `test_hard_limit_on_durations` |

**Found in 0.3.0:** the records under judgement were also the clock, so one record dated less than an hour ahead made every correct record after it late, without
an alert. Now `handle(record, now)` takes the arrival time, and refused records give `R-IMPAIRED`. Tests: `test_live_*`,
`test_restart_with_arrival_times_gives_the_same_state`. Replaying a file without `now` still has the weakness, but warns.

**Found in 0.4.0** (second review, of `8d3d47c`; every test fails there):

| Defect | Now | Test |
|---|---|---|
| Any accepted record reset the count behind `R-IMPAIRED`, and it warned once only | share of refused records in 60 s, per device and over all input, abstentions for malformed input included, repeated each 60 s | `test_accepted_records_do_not_hide_refused_ones` |
| Of two producers for one device, the one with the slower clock was not heard | any order inside the 5 s; a unit of evidence also needs 16 s of engine time, so clock errors do not count one stretch twice | `test_producers_with_different_clocks_are_both_heard`, `test_wandering_clock_does_not_make_evidence_disjoint` |
| A second engine on the same log deleted lines of the first | lock file; a log is only ever appended to | `test_second_engine_on_a_log_is_refused`, `test_log_is_never_truncated` |
| The switch to arrival times was kept although its line was not written | kept with the rest of the state, after the write | `test_live_flag_needs_its_line` |
| Renderer showed the full duration; states of unknown devices piled up; settings without limits | time left at the end of the log; 256 unknown devices at most; `RANGES` | `test_renderer_uses_arrival_times`, `test_unknown_devices_do_not_accumulate`, `test_settings_have_limits` |

Still true: a benign event of one producer takes back evidence of the other. If one of two models never sees the attack, the hits of the other are accepted
but do not reach an alert. Run one scoring producer per device.

Also: the command line needs `--manifest` or `--allow`; `nft_dryrun.py` prints one decision that is still in force, never a whole log; the adapter compares all labels
with `metrics.json`; an allowlist entry that matches nothing is an error.

## Failure modes

| Failure | Behaviour |
|---|---|
| Wrong checkpoint, feature order, scaler, window or schema version | the adapter does not start (`CheckpointMismatch`) |
| Unknown device, empty last bin, malformed or missing bin | abstention, logged; neither adds nor removes evidence |
| Log cannot be written | `R-LOG-FAILED` and a message on stderr; no new restriction, no rollback, state unchanged; a half-written line stays and is marked |
| A second engine is started on the same log | it refuses to start |
| Restart with the same settings | restrictions and holds come back; after more than 60 s without records evidence is dropped |
| Restart with other settings, or a damaged log | refused; check the live restrictions by hand, then start a new log |
| Firewall table lost (reboot) while a restriction is live | the engine thinks it is active and does not issue it again until it expires |
| Live: a device clock is off by more than 5 s | its records are refused; `R-IMPAIRED` after five and then every 60 s; the other devices are judged as usual |
| Live: the gateway's clock jumps forward | taken as an outage: evidence is dropped, restrictions and holds end early in the engine; the kernel keeps its own timeout |
| Live: the gateway's clock is set back by more than 5 s | evidence of all devices is dropped, reported with severity high (`ARRIVAL CLOCK SET BACK`); engine time stands still for the step and goes on; restrictions are not shortened |
| Live: the gateway's clock and the capture's clock disagree by more than 5 s | every record is refused; `R-IMPAIRED` after five and then every 60 s |
| Replay: forward jump up to 3600 s | taken as an outage, as above; correct records after a wrong one are late |
| Replay: larger forward jump | every record is refused (`R-CLOCK`) until the clock is right or a new log is started |
| Replay: first record of a log with a wrong future time | accepted, as there is nothing to compare it with; all later records are then late. Start a new log |
| Replay: clock set back by more than 5 s | every record is late (`R-LATE`) until the clock has caught up; `R-IMPAIRED` after five |
| More than 2 devices look hostile | alert with severity high (`R-CAP`), an operator has to decide |

## Where a benign device can still be restricted

1. **A known device that changes** (firmware, role, another network). The adapter knows devices by name only. Lasting false positives give a rate limit after 16 s, isolation after
   48 s, and the same again after each expiry until an operator rolls back. E-M4-2 with the rule removed is this case.
2. **After its own attack.** A compromised device stays limited for the rest of the 60 s, about 50 s of normal traffic per attack here.
3. **Forged source address on the wire.** The capture maps packets to a device by IP. An attacker sending with a victim's address can get the victim restricted, and can use up the cap.
   The engine only stops a record whose device and address disagree.
4. **Deterministic rules with a wrong list**, for example an engineering host missing from `--engineering`.
5. **Shared rate limit.** `limit rate over 10/second` is one bucket for the whole `limited` set, so a benign device in it competes with the attacker. A limit per address is
   needed before live use. Not changed, because it could not be tested without nft.

The `forward` hook sees only routed traffic: devices on the same LAN still reach each other, and traffic to the gateway itself is not filtered.

## Operator procedure

1. See what is restricted: the last lines of the log with `"enforce": true`. Rules `R-CAP` and `R-ABSTAIN` with `unknown_device` need a person.
2. Roll back. With a running engine, send the OperatorCommand on its input. With a stopped one:
   `echo '{"ts": <now>, "device_id": "plc-01", "operator": {"command": "rollback", "by": "<name>", "reason": "<why>"}}' | python gateway/policy/engine.py - --log LOG --manifest MANIFEST`,
   with the same flags the engine was started with. The answer must have `"release": true`; `R-ROLLBACK-FAILED` or `R-LOG-FAILED` means nothing was released.
   Stop the running engine first: two engines cannot use one log.
3. `python gateway/enforcement/nft_dryrun.py LOG --decision ID` prints the commands of that decision with the time that is left at the end of the log, if it is still in force there. In dry run nobody applies them.
   `gateway/monitoring/replay.py LOG --render` lists the whole history as comments.
4. The hold ends after one hour. If the alerts are still false, put the device on the allowlist and start a new log: a changed configuration is refused on an old one.

## Conditions for live use

None of these is built. Each is needed before a decision may reach a real firewall, together with the ADR and approval that ADR-011 asks for.

- An authenticated operator channel. Anyone who can write to the engine's input can send a rollback; `by` is only text.
- A live entry point that passes `now`, the arrival time from the gateway's own clock, to `handle` for every record. The present command line does not and is for files only.
- The delay from the end of a bin to its score, measured under attack load, against the limit of 5 s. A flood that slows scoring down would otherwise get every
  record refused just while it runs. `R-IMPAIRED` would show it, but nothing would be detected.
- A gateway clock that is not stepped while the engine runs (slewed instead). A step back of more than 5 s drops all evidence; it is reported, not prevented.
- Reconciliation with the kernel: read the live sets at start and after each change, and report what was really applied.
- A rate limit per address instead of one shared bucket.
- The log on storage that survives a power cut (no `fsync` now), with rotation, and an alarm on `R-LOG-FAILED` and `R-IMPAIRED`.
- `check_nft.sh` passed on the target kernel. (Passed on the WSL2 test kernel with nftables 1.1.6 on 2026-12-23; the gateway board has not been tried.)

## Open

- Done 2026-12-23: `sh gateway/enforcement/check_nft.sh` on WSL2 Ubuntu, nftables 1.1.6, in a throwaway network namespace: all checks pass, and the host's rule set is the same before and after. The rules were loaded, not tested with traffic. The Linux log lock (`fcntl`) also refuses a second engine, from the same and from another process, and is free after a close.
- Producers for protocol facts (MQTT CONNECT rate, Modbus writes, ARP). Without them the fast deterministic rules never fire on recorded traffic.
- Live capture to time bins. `timebins.py` reads a finished capture; the adapter already takes one bin at a time.
- B001 measured engine 0.1.0. Engine 0.5.0 writes every line unbuffered and works on copies; measure again with the latency benchmarks.
- The adapter imports pandas and scikit-learn through `models/common/data.py`. Too heavy for the board; split `bin_windows` out before deployment.
- The policy on the independent captures, after their registered test is scored.
