# Flood intensity: requested, sent, captured (E-QC-5)

Date: 2026-12-22. Question: why do the seed-17 UDP and ICMP floods hold fewer packets than earlier seeds?

**Answer.** The attacker sent fewer packets. Nothing was lost between the attacker, the gateway capture and the
bins. The sender never reaches its requested rate in any seed, and during two seed-17 captures it was slower still.
What slowed it in those minutes is **not identified**.

| Capture (seed) | Requested pps | Requested total | Sent | At gateway | In attack bins | Achieved pps | Median gap ms | Attack bins | Capture s | Kernel drops |
|---|---|---|---|---|---|---|---|---|---|---|
| flood_udp 054051Z (7) | 100 | 2000 | 510 | 510 | 510 | 25.5 | 38.8 | 11 | 171.7 | 0 |
| flood_udp 055524Z (11) | 100 | 2000 | 500 | 500 | 500 | 25.0 | 39.7 | 11 | 172.3 | 0 |
| flood_udp 055845Z (13) | 100 | 2000 | 492 | 492 | 492 | 24.6 | 39.6 | 11 | 162.6 | 0 |
| **flood_udp 113350Z (17)** | 100 | 2000 | **388** | 388 | 390 | **19.4** | 51.3 | 11 | 172.2 | 0 |
| flood_icmp 043017Z (7) | 50 | 500 | 220 | 220 | 440 | 22.0 | 44.0 | 6 | 161.7 | 0 |
| **flood_icmp 113715Z (17)** | 50 | 500 | **179** | 179 | 358 | **17.9** | 53.3 | 6 | 162.9 | 0 |
| syn_flood 040908Z (7) | 50 | 500 | 227 | see note | | 22.7 | 40.6 | | 159.0 | 0 |
| syn_flood 044005Z (11) | 50 | 500 | 207 | see note | | 20.6 | 44.4 | | 168.9 | 0 |
| syn_flood 044337Z (13) | 50 | 500 | 213 | see note | | 21.2 | 44.1 | | 161.7 | 0 |
| syn_flood 113031Z (17) | 50 | 500 | 210 | see note | | 20.9 | 44.5 | | 164.8 | 0 |

"In attack bins" counts `udp_pkts` or `icmp_pkts` over the attacker's labelled 2 s bins, both directions: ICMP is
request plus reply (2 x 179 = 358), and the UDP seed-17 bins hold two datagrams that are not the flood. The SYN flood
targets the MQTT port, so its on-wire count (15 to 16 above the sent count) also contains other SYNs to that port and
is not a loss check.

## Cause of the general shortfall (measured)
The loop calls Scapy `send()` and then sleeps `1/rate`. One `send()` costs about 27 ms, so the period is
`1/rate + 27 ms`: 100 pps requested gives about 26 pps. `RATE_PPS` has never been the achieved rate in this dataset.

## Cause of the extra seed-17 slowdown (open)
- Same attacker image, code, rate, duration and target; the scenarios differ only in seeds.
- The slow captures ran at 11:35 and 11:38 UTC. The seed-17 SYN flood at 11:31 and every paced attack from 11:56 on ran at normal speed.
- TCN pilot training ran on the same laptop until 11:36, which suggested CPU contention. **A controlled test does not support it:**
  the same loop, three interleaved repeats of 4 s each, gave 26.0 to 27.0 pps idle, 26.5 to 27.0 with 2 busy processes and
  25.2 to 26.0 with 8, about 3 % slower on average against the 22 % seen. The SYN flood also overlapped training and was not slowed.
- Not tested: disk activity, memory pressure in the WSL virtual machine, thermal or power limits.

## Consequences
- The seed-17 UDP and ICMP floods are **about 22 % and 19 % less intense** than the captures of the same family in training or
  validation. They are not repeats at equal intensity. The E-M3-TCN-8 recall on them (11 of 11 and 6 of 6 bins in each multi-class seed) is recall at the lower intensity.
- The time covered, and so the number of attack bins, is unchanged.
- The sender is being changed to absolute deadlines, with a check that the achieved rate is within 5 % of the requested one. New
  scenarios request the rates that earlier seeds achieved, not the nominal ones.
- Existing captures are not edited or replaced.

Reproduce: `python testbed/orchestration/trace_flood_counts.py`, `python testbed/orchestration/bench_flood_sender.py`.
