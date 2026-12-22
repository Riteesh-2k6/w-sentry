# feature-extractor

Member 2's pipeline: PCAP -> flows.csv -> flows_labelled.csv -> per-split sequences, plus
quality checks. Everything under `python/` is stdlib-only (ADR-006); `sequences.py`
uses numpy for `.npz` output when it is importable and falls back to JSON.

| file | in | out |
|---|---|---|
| `python/flowmeter.py` | `dataset/raw/<exp>/<exp>.pcap` | `dataset/processed/<exp>/flows.csv` (schema `schema/flow_schema_v0.2.0.json`) |
| `python/label_join.py` | manifest + flows.csv | `flows_labelled.csv` (+ `device_id`, `label`, `attack_family`, `exp_id`, `scenario_id`); writes `labels` into the manifest |
| `python/sequences.py` | split manifest (`experiments/splits/`) + labelled flows | `dataset/processed/sequences/<split>/{train,val,test}.npz`, `summary.json` |
| `python/timebins.py` | split manifest + PCAP + labelled flows + manifests | per-device time bins (schema `schema/timebin_schema_v0.1.0.json`), `dataset/processed/timebins/<split>_bin<s>/{train,val,test}.npz`, `summary.json`; `--ablate` writes bin-size statistics (`docs/dataset-documentation/temporal-representation.md`) |
| `python/quality_checks.py` | manifests (+ split manifest) | pass/fail table on stdout, optional Markdown report |

## From four manifests to sequence files

PCAPs are not in git (ADR-003). Put each `<exp_id>.pcap` in `dataset/raw/<exp_id>/` next
to its `.sha256`, then from the repo root:

```powershell
python feature-extractor/tests/test_flowmeter.py
python feature-extractor/tests/test_pipeline.py
```

```powershell
foreach ($e in "exp_20261221T103433Z_benign_temp_sensor","exp_20261221T111528Z_benign_all_devices","exp_20261221T111852Z_attack_syn_flood","exp_20261221T112217Z_attack_port_scan") { New-Item -ItemType Directory -Force dataset/processed/$e | Out-Null; python feature-extractor/python/flowmeter.py dataset/raw/$e/$e.pcap dataset/processed/$e/flows.csv; python feature-extractor/python/label_join.py dataset/manifests/$e.json }
```

```powershell
python feature-extractor/python/sequences.py experiments/splits/example_unseen_family.json
```

```powershell
python feature-extractor/python/quality_checks.py dataset/manifests/exp_20261221T111528Z_benign_all_devices.json dataset/manifests/exp_20261221T111852Z_attack_syn_flood.json dataset/manifests/exp_20261221T112217Z_attack_port_scan.json --split experiments/splits/example_unseen_family.json --report docs/dataset-documentation/quality_report_2026-12-21.md
```

Expected (schema 0.1.1, extractor 0.1.1; the 0.2.0 extractor adds five columns, so its files hash differently: 0f908090ef84, d3b3f3582477, ac31c60919e1, 5326b9aeec81 for E000-E003 with the same flow counts): flows.csv sha256 prefixes befcc1affdff (E000,
4 flows), 1c29862f9d25 (E001, 13), 5854152c5227 (E002, 452), 77514f08e7b9 (E003, 2015);
re-running is byte-identical. Label counts land in each manifest under `labels.counts`.

## Large captures

`flowmeter.py IN.pcap OUT.csv [--timeout 120] [--max-open-flows 1000000] [--progress N]`

- Packets are read one at a time. A flow idle for longer than the timeout (plus 10 s for out-of-order
  timestamps) leaves the table as capture time advances and is spilled to a temporary on-disk SQLite table
  (in the system temp directory). `flows.csv` is written in one final pass sorted into flow_id order, because
  an id depends on packets that come later (whether an idle flow's 5-tuple is used again). The output is
  byte-identical to keeping every flow in RAM, so the schema stays 0.2.0.
- Memory grows with flows open at once (about 1.3 KB each) and, within an open flow, 13 bytes per packet
  (statistics are computed when it ends), not with capture size. A single never-idle flow of very many
  packets is the remaining ceiling.
- `--max-open-flows`: at the limit the least recently seen flow is expired early, with one warning and a
  `forced_evictions` count. Only then can flows split differently from an unlimited run.
- `--progress N` prints packets, flows and open flows to stderr every N packets.
- The summary adds `ipv6` (skipped frames, also counted in `other`), `peak_open_flows`, `forced_evictions`
  and `late_packets` (more than 10 s behind the newest timestamp).

## Performance

Benchmark B002, 2026-12-22: Intel i5-13450HX, 24 GB, Windows 11, Python 3.14.7, one thread. Median of 3
alternating runs of `extract()`; peak RSS is the process peak working set. Before = the 0.2.0 extractor at
b9adf66. The laptop was not idle, and single runs of one version vary by up to 1.5x.

| IoT-23 PCAP | size | packets | flows | peak open | before | after |
|---|---:|---:|---:|---:|---|---|
| Malware 1-1 (scan-heavy) | 146 MB | 1,686,291 | 626,224 | 347 | 42 s, 1,459 MB | 57 s, 40 MB |
| Honeypot Echo 5-1 (largest downloaded) | 381 MB | 398,313 | 1,404 | 272 | 4.7 s, 85 MB | 5.2 s, 72 MB |

Memory no longer scales with the capture; the scan-heavy case is about a third slower (spill and final sort).
The 1,459 MB before was every flow record held until the end. At 1-1's rate (about 3 MB/s) a 21 GB capture
of that kind would take about 2 hours and need temporary disk of a few times its flows.csv; neither has been
run (no capture over 381 MB is downloaded).

Byte-identity: `flows.csv` equals the before version on all 37 manifest captures and all 9 IoT-23 PCAPs;
`timebins.packets()` output is identical on the 37 captures under both ICMP keyings.

Echo 5-1 end to end against its Zeek `conn.log.labeled` (`scripts/iot23_compare_flows.py`): 1,404 flows vs
1,374 rows; 1,203 rows matched, including all 1,203 IPv4 TCP and UDP rows. The 171 unmatched are 111 IPv6
rows (not modelled) and 60 ICMPv4 rows (the script matches ICMP on ports, which Zeek fills with type/code).
The PCAP has 413 IPv6 frames; the audit's "1,068 IPv6" for this file was the whole `other` count.

## Label rule (label_join v0.1.0)

- `device_id`: inventory device whose `ip` equals `ip_a` (the initiator); else `unknown`.
- `label` is `attack` iff `{ip_a, ip_b} == {attacker_ip, target_ip}` of a window and the
  flow's closed interval `[start_ts, end_ts]` overlaps the window's `[start, end]`.
  Edge cases: a flow that starts before the window and ends inside it, or ends exactly at
  the boundary, is attack (it carried attack packets); an attacker-target flow that ends
  before or starts after the window keeps `label_default`, and `quality_checks.py`
  reports how many such flows exist. ARP and any flow not between the two IPs is never
  attack. `attack_family` is the window label, or `none`.
- Window source: offsets in `label_windows` are relative to capture start (first
  `start_ts` in flows.csv). When `dataset/raw/<exp>/logs/<attacker device_id>.log`
  has `*_begin`/`*_end` events, their absolute timestamps replace the offsets (the
  attacker container starts ~2.4 s after the gateway; with the declared 20-40 s window
  E002 would lose 53 of 437 flood flows). `--windows manifest` forces the offsets. The
  effective windows and their source are recorded in the manifest.

## Schema changes

0.1.0 -> 0.1.1: a flow that has seen FIN from both sides is held until the next SYN on
its 5-tuple, the idle timeout or the end of the capture, so the final ACK joins it.
E000 went from 5 flows (one being the lone ACK) to 4; no one-packet flows remain in
E000-E003. flow_id order changes for FIN-closed flows; fields are unchanged.

Effect on recorded counts: E003 has 2001 `scan_port` flows on 0.1.0 and 2000 on 0.1.1 (one
final-ACK flow merged); E002 stays at 437. Registry rows E001-E003 were recorded on 0.1.0 and
E004-E007 on 0.1.1; `models/tests/test_common.py` pins the 0.1.1 counts. Every experiment from
2026-12-21 onward uses 0.1.1; a manifest's `extraction.schema_version` says which one a file has.

0.1.1 -> 0.2.0 (ICMP): five columns added before `expiry_reason`: `icmp_type`, `icmp_code` (role
feature) and `icmp_id`, `icmp_seq_first`, `icmp_seq_last` (role identifier: never a model input,
attacker tools randomise them). They are -1 on every non-ICMP flow (never empty); `icmp_id` and the
seq columns are also -1 on non-echo ICMP. ICMP flow keys, which had no ports and so merged every packet
between two hosts into one flow: echo request/reply (types 8 and 0) -> `(ip pair, "echo", icmp_id)`, so
a request and its reply are one bidirectional flow, one id is one flow however many requests use it, and
distinct ids are distinct flows; every other ICMP type -> `(ip pair, icmp_type, icmp_code)`.
`icmp_type`/`icmp_code` are the first packet's. Because the key follows the id, a tool that randomises the
id per packet (the testbed's flood) yields one flow per id: the flood is no longer a rate in one flow but
many two-packet flows, and its identifier collisions merge. Packet totals are conserved either way.
`FlowTable(icmp_keying=False)` reproduces 0.1.x keying; `timebins.py` picks it from the manifest's
`extraction.schema_version`, so existing 0.1.x flows.csv and manifests still load (timebins packet
conservation checked on the ICMP flood under both). `sequences.py` reads missing `icmp_*` columns as -1, so
a 0.2.0 split can use 0.1.1 flows. `models/common/data.py` still derives its features from the 0.1.0
file, so model input is unchanged until the feature list is switched deliberately.

Effect on counts (every PCAP in `dataset/raw/` re-extracted, 0.1.1 -> 0.2.0, 15 captures): only
`exp_20261221T144333Z_attack_flood_icmp` changes, 40 -> 556 flows. Its ICMP traffic, 519 echo requests
and 519 replies, was 1 flow (519 fwd, 519 bwd) and is now 517 flows (515 with 1+1 packets, 2 with 2+2
where the random 16-bit id repeated): 519 fwd and 519 bwd in total, nothing lost. The 15 ICMP flows of
the scan_host runs (one per target host) and the 1 ICMP unreachable flow of the UDP flood are unchanged, as
is every non-ICMP flow (row-for-row identical apart from flow_id and the new columns). Manifests keep
`extraction.schema_version` 0.1.1 until their flows are re-extracted; the label counts of the ICMP flood
manifest (1 attack, 39 benign) therefore stay at their 0.1.1 values until `label_join` is rerun on 0.2.0
flows.

