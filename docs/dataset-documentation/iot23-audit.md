# IoT-23 independent audit (ADR-010, Decision 6)

Audit date 2026-12-21. Auditor: dataset-audit engineer (workstream 2). Scope: read-only audit of the official release; nothing was merged into training, and `models/` and `experiments/` were not touched. IoT-23 stays an **external-evaluation candidate** until the leakage review in ADR-004/ADR-009 says otherwise.

## 0. What was downloaded (all in `C:\Users\Riteesh\Programming\datasets\iot-23`, outside the repo)

| Item | Source | Size | sha256 / checksum |
|---|---|---|---|
| Light package `small.tar.gz` (labelled conn logs only) | https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/iot_23_datasets_small.tar.gz | 9,373,916,249 B (8.73 GiB), `gzip -t` OK, streamed end to end | sha256 `44ee6b64...e3e0` (no official checksum published for it) |
| 9 individual PCAPs from `IndividualScenarios/` | same host | 1-1 146 MB, 8-1 2.1 MB, 20-1 4.1 MB, 34-1 126 MB, 42-1 2.9 MB, Hue 4-1 (.xz 377 kB), Somfy-01 2.1 MB, Somfy-02 33 MB, Echo 5-1 381 MB | in `dataset/registry/iot23_download_log.json` |
| Individual `conn.log.labeled` for the same scenarios, 23 scenario READMEs, the Stratosphere page, the Zenodo record JSON | same host, https://www.stratosphereips.org/datasets-iot23, https://zenodo.org/api/records/4743746 | about 0.7 GB with the 1-1 conn log (148 MB) | same log |
| Full package `iot_23_datasets_full.tar.gz` | **not downloaded** (21,510,801,277 B; md5 `7132e603f9750b8580b6cebdbcd43e9c` per Zenodo API) | 20.0 GiB | the disk had 19 GB free, and the light package plus per-scenario PCAPs answered the audit questions |

Total on disk about 9.7 GB. Every URL, file name, size and sha256 is in `dataset/registry/iot23_download_log.json` (no credentials). Scripts (kept in the repo, run with `python -I`, paths as arguments): `scripts/iot23_fetch.py`, `iot23_log_existing.py`, `iot23_label_stats.py`, `iot23_run_extractor.py`, `iot23_compare_flows.py`. Machine-readable evidence: `docs/dataset-documentation/iot23_audit_data/`.

## 1. Original PCAP availability per scenario

The light package contains **22** files, all `opt/Malware-Project/BigDataset/IoTScenarios/<scenario>/bro/conn.log.labeled`: the 20 malware scenarios, `CTU-Honeypot-Capture-5-1` and `CTU-Honeypot-Capture-7-1/Somfy-01`. It has **no PCAPs and no README.md** (the page says it has READMEs; it does not: `tar tzv` member list in `label_stats_small_package.json`, key `members`). It also lacks the Philips Hue scenario (`CTU-Honeypot-Capture-4-1`) and Somfy-02 to -06.

All 23 scenarios have PCAPs on the official host (`IndividualScenarios/` directory listings, saved under `pages/idx/`) except that `CTU-Honeypot-Capture-7-1` (Somfy) is split into six sub-captures, each with its own PCAP (2.0 MB first-start capture, then 16 to 32 MB daily files). Hue 4-1 is distributed as `.pcap.xz`. Sizes are in the last column of section 2. Large ones: 60-1 21 GB, 17-1 7.7 GB (plus a 1.1 GB `only15000000` cut), 43-1 5.9 GB, 39-1 5.2 GB, 52-1 4.6 GB, 33-1 3.9 GB, 35-1 3.5 GB.

Caveat I could not close: the full tarball is stated to be 21.5 GB while the per-scenario PCAPs on the host sum to far more than that (60-1 alone is 21 GB). So the full tarball must contain trimmed or different PCAPs. Its member list was not read (listing a gzip tar means streaming 21 GB). **Unverified: which PCAP bytes the full package ships; use the per-scenario files, which I hashed.**

Anomaly: 44-1 has a 1.7 GB PCAP but only 237 conn.log rows over 1.9 h. Either the PCAP is mostly unlabelled non-flow traffic or the conn.log is from a different cut. Not downloaded, so unverified.

## 2. Label granularity and vocabulary

- Ground truth is **per Zeek connection** (conn.log row), two columns appended: `label` (`Benign` / `Malicious`) and `detailed-label`. Assigned by analyst rules (Google spreadsheet) applied by the Flaber script, not by packet. **No packet-level labels, and no time-window ground-truth file, exist.** The only time information is the flow `ts` and `duration`.
- Measured vocabulary over the 20 malware conn logs (325,307,990 rows; 294,449,255 Malicious, 30,858,735 Benign), detailed labels: PartOfAHorizontalPortScan 213,852,924; Okiru 60,990,708; Benign 30,858,735; DDoS 19,538,713; C&C-HeartBeat 33,673; C&C 21,995; Attack 9,398; C&C-PartOfAHorizontalPortScan 888; C&C-HeartBeat-Attack 834; C&C-FileDownload 53; C&C-Torii 30; FileDownload 18; C&C-HeartBeat-FileDownload 11; PartOfAHorizontalPortScan-Attack 5; Okiru-Attack 3; C&C-Mirai 2. Per-scenario counts: `label_stats_small_package.json` (`detailed`). My totals for PartOfAHorizontalPortScan (213,852,924) and DDoS (19,538,713) equal the page's; the page's Okiru total (47,381,241) is 13,609,467 lower than the data because the page lists scenario 33-1 as `Okiru-Attack` while its conn log says `Okiru`.
- Format drift: `label`/`detailed-label` are three-space separated after `tunnel_parents` in most files, but 34-1 uses tabs and the header `label  det_label`; the benign captures use lowercase `benign`. A parser must normalise (our `iot23_label_stats.py` splits the tail on any whitespace).
- Within a malware scenario most rows are already Malicious (scan floods dominate: 39-1 99.99%, 17-1 99.94%), but benign flows from the **same infected host** are present in every one (3,193 in 20-1 up to 20.6 M in 43-1). That matters for identity-leakage control: the infected host's IP carries both labels.
- Mixed labels in our flows: our 120 s idle-timeout flows merge several Zeek rows when a 5-tuple repeats (scanners reuse source ports). In 1-1, 204 of our 626,223 flows overlap Zeek rows with both labels; in 42-1, 1 of 3,608; elsewhere 0. A flow-label rule (any-packet vs majority) must be fixed once, as the dataset audit already warned.

## 3. Scenario metadata (README.md per scenario, Stratosphere page)

Family, device and dates come from the scenario READMEs (fetched individually from the host) and the page; durations are mostly blank in the READMEs. Measured conn.log span is used instead.

| Scenario | Family (scenario README) | conn.log rows | Span h | Benign rows | Malicious rows | Device (top originator) | Original PCAP on host |
|---|---|---:|---:|---:|---:|---|---|
| CTU-IoT-Malware-Capture-1-1 | Hide and Seek | 1,008,748 | 111.9 | 469,275 | 539,473 | 192.168.100.103 | 139M |
| CTU-IoT-Malware-Capture-3-1 |  | 156,103 | 36.12 | 4,536 | 151,567 | 192.168.2.5 | 55M (+test.pcap 961K) |
| CTU-IoT-Malware-Capture-7-1 | Linux.Mirai | 11,454,714 | 24.0 | 75,955 | 11,378,759 | 192.168.100.108 | 897M |
| CTU-IoT-Malware-Capture-8-1 | Hakai | 10,403 | 24.0 | 2,181 | 8,222 | 192.168.100.113 | 2.0M |
| CTU-IoT-Malware-Capture-9-1 | Linux.Hajime | 6,378,293 | 23.99 | 22,548 | 6,355,745 | 192.168.100.111 | 472M (+telnet.pcap 275M, only5000 539K) |
| CTU-IoT-Malware-Capture-17-1 | Kenjiro | 54,659,855 | 24.0 | 31,438 | 54,628,417 | 192.168.100.111 | 7.7G (+only15000000 1.1G) |
| CTU-IoT-Malware-Capture-20-1 | Torii | 3,209 | 23.98 | 3,193 | 16 | 192.168.100.103 | 3.9M |
| CTU-IoT-Malware-Capture-21-1 | Torii | 3,286 | 23.9 | 3,272 | 14 | 192.168.100.113 | 3.9M |
| CTU-IoT-Malware-Capture-33-1 | Kenjiro | 54,454,591 | 24.0 | 1,380,791 | 53,073,800 | 192.168.1.197 | 3.9G |
| CTU-IoT-Malware-Capture-34-1 | Mirai | 23,145 | 24.0 | 1,923 | 21,222 | 192.168.1.195 | 120M |
| CTU-IoT-Malware-Capture-35-1 | Mirai | 10,447,787 | 24.0 | 8,262,389 | 2,185,398 | 192.168.1.196 | 3.5G (+port-23 1.4G, others) |
| CTU-IoT-Malware-Capture-36-1 | Okiru | 13,645,098 | 24.0 | 2,663 | 13,642,435 | 192.168.1.198 | 1.0G |
| CTU-IoT-Malware-Capture-39-1 | IRCBot | 73,568,981 | 7.58 | 7,337 | 73,561,644 | 192.168.1.194 | 5.2G |
| CTU-IoT-Malware-Capture-42-1 | Trojan | 4,426 | 8.35 | 4,420 | 6 | 192.168.1.197 | 2.8M |
| CTU-IoT-Malware-Capture-43-1 | Mirai | 67,321,809 | 1.09 | 20,574,934 | 46,746,875 | 192.168.1.198 | 5.9G |
| CTU-IoT-Malware-Capture-44-1 | Mirai | 237 | 1.91 | 211 | 26 | 192.168.1.199 | 1.7G |
| CTU-IoT-Malware-Capture-48-1 | Mirai | 3,394,338 | 9.77 | 3,734 | 3,390,604 | 192.168.1.200 | 1.1G |
| CTU-IoT-Malware-Capture-49-1 | Mirai | 5,410,561 | 7.33 | 3,665 | 5,406,896 | 192.168.1.193 | 1.3G |
| CTU-IoT-Malware-Capture-52-1 | Mirai | 19,781,378 | 14.74 | 1,794 | 19,779,584 | 192.168.1.197 | 4.6G |
| CTU-IoT-Malware-Capture-60-1 | Gafgyt | 3,581,028 | 23.99 | 2,476 | 3,578,552 | 192.168.1.195 | 21G |
| CTU-Honeypot-Capture-5-1 | benign | 1,374 | 5.49 | 1,374 | 0 | 192.168.2.3 | see text |
| Somfy-01 | benign | 130 | 1.38 | 130 | 0 | fe80::5bcc:698e:39d5:cdf | see text |

Notes: "Family" is the README's "Probable Malware Name" (the page spells Gafgyt as "Gagfyt"; 3-1's README names no family; the Hue 4-1 README has no family either). The page and the audit-doc entry give the benign devices as Philips HUE (4-1, README "Philips hue Bridge", infected-device field 192.168.1.132), Amazon Echo Dot (5-1, 192.168.2.3, factory reset 2018-09-21) and Somfy door lock (7-1, six sub-captures 2019-07-03 to 07, device 192.168.1.158). Hue's conn log has 452 rows (individual download); Somfy-01 is a first-start gateway capture, not steady-state use.

README quality problems that matter for provenance: 42-1's README says "Generic Dataset name: CTU-IoT-Malware-Capture-41" and start "2018/01/10" while PCAP and ts are 2019-01-10; 39-1, 43-1, 44-1, 48-1, 49-1, 52-1 carry "2018/..." start dates that disagree with their PCAP file names (2019-...); 17-1's infected host is "192.168.100.xx"; the Hue README contains a 2020-2021 maintenance timeline for a capture dated 2018-10-25. Capture dates in this audit are therefore taken from PCAP file names and first `ts`, not from README prose.

## 4. Protocols present

From the conn logs (all 20 malware scenarios): tcp 324,614,011, udp 639,219, icmp 54,760 rows. Zeek `service` is "-" for 99.9% of malware rows; named services are small: dns, http, dhcp, ssh, irc, ssl (e.g. 17-1: dns 11,902, http 4; 3-1: ssh 5,898, irc 6; 39-1: dns 2,308, irc 914, ssh 538; 34-1: irc 1,641, dns 192). Benign Echo 5-1: dns 521, http 157, dhcp 156, ssl 86 of 1,374 rows. **No MQTT, CoAP or Modbus appears in the Zeek service column of any scenario**, so IoT-23 is a poor test of our protocol-category features; it tests TCP/UDP/ICMP flow shape and scanning/DDoS/C&C behaviour. The page's Tables 1 to 4 (per-scenario packet counts and protocol breakdown) are images and could not be read, so those numbers are unverified; the row and protocol counts above are my own.

## 5. Capture organisation

- File layout per scenario (host directory): `README.md/.html`, `<date>-<ip>.pcap`, `.capinfos`, `.dnstop`, `.passivedns`, `.tcpdstat`, `.weblogng` (some), `miro_dashboard_analysis.jpg`, `bro/` (conn.log.labeled; Hue 4-1 and others also conn.log, dns/http/files/dhcp logs), `suricata/` (4-1, 34-1), `other-pcap/` (34-1). One scenario = one infected Raspberry Pi (or one benign device) = one capture, rotated at 24 h (some stopped earlier).
- Time: Zeek `ts` is Unix epoch (UTC). PCAP file names and README timelines use Central European local time (CEST/CET): 20-1's file name says 13-12-30, first epoch 1538478769 = 11:12:49 UTC = 13:12:49 CEST. Packet timestamps are therefore consistent with conn.log; only prose dates are local.
- Device identity: the only identifier is the infected host's private IP (README "Infected device"), which is **reused across scenarios**: 192.168.100.103 (1-1, 20-1), .113 (8-1, 21-1), 192.168.1.195 (34-1, 60-1), 192.168.1.197 (33-1, 42-1, 52-1), 192.168.1.198 (36-1, 43-1). Two lab subnets (192.168.100.x in 2018-05 to 2018-10; 192.168.1.x from 2018-12) plus 192.168.2.x for 3-1 and the Echo. PCAPs are Ethernet (link type 1) so MACs exist, but no MAC-to-device table is shipped.
- Our extractor sees one side only per row; Zeek's `id.orig_h` for the benign captures include IPv6 link-local and 0.0.0.0 (Somfy-01).

## 6. Licence

- Zenodo record 10.5281/zenodo.4743746 (API JSON, fetched 2026-12-21): `license: {id: "cc-by-4.0"}`, `access_right: open`, version 1.0.0, published 2020-01-20, creators S. Garcia, A. Parmisano, M. J. Erquiaga (CTU Prague). Licence URL: https://creativecommons.org/licenses/by/4.0/legalcode. Required citation (verbatim on the Stratosphere page): "Sebastian Garcia, Agustin Parmisano, & Maria Jose Erquiaga. (2020). IoT-23: A labeled dataset with malicious and benign IoT network traffic (Version 1.0.0) [Data set]. Zenodo. http://doi.org/10.5281/zenodo.4743746".
- **Conflict to resolve before publication:** the Stratosphere page states no licence, and **20 of the 23 per-scenario READMEs carry "You need authorization from the Stratosphere Lab to use these files."** (the READMEs of 3-1 and 5-1 lack it and 7-1 has none: the host returns 404). The Zenodo CC BY 4.0 record is the formal grant, but the READMEs say otherwise. Recommendation: cite the Zenodo grant in the paper, keep the data out of the repo (already the case), and email the Stratosphere Lab (contact in the READMEs) to confirm that the READMEs' sentence is a legacy of pre-release access. **Unverified: whether the authorisation sentence still has effect.**
- The malware samples named in READMEs are live binaries behind a zip password "infected"; we have not downloaded any and must not.

## 7. Extractor compatibility (feature-extractor/python/flowmeter.py 0.1.1, schema 0.1.1)

Every downloaded PCAP is classic libpcap, magic `0xa1b2c3d4` (microsecond), link type 1 (Ethernet), so the reader parses them unchanged; no pcapng. Hue 4-1 needed `xz` decompression first (stdlib `lzma`). Runs (`extractor_runs.jsonl`; laptop, Python 3.14, single thread):

| PCAP | Size | Packets | Our flows | Zeek rows | Time | Notes |
|---|---:|---:|---:|---:|---:|---|
| Malware 20-1 (Torii) | 4.1 MB | 50,156 | 1,455 | 3,209 | 1.5 s | all 3,209 Zeek rows matched |
| Malware 8-1 (Hakai) | 2.1 MB | 23,623 | 2,922 | 10,403 | 1.4 s | all matched |
| Malware 42-1 (Trojan) | 2.9 MB | 24,485 | 3,608 | 4,426 | 1.7 s | all matched, 1 mixed-label flow |
| Malware 34-1 (Mirai) | 126 MB | 233,865 | 5,307 | 23,145 | 6.4 s | all matched |
| Malware 1-1 (Hide and Seek) | 146 MB | 1,686,291 | 626,223 | 1,008,748 | 146.6 s | 991,327 matched; the 17,421 unmatched are all ICMP |
| Benign Hue 4-1 | 4.6 MB | 21,664 | 446 | 452 | 0.9 s | all matched |
| Benign Somfy-01 | 2.1 MB | 8,276 | 25 | 130 | 0.6 s | 1,474 IPv6 frames counted "other" and not modelled |
| Benign Somfy-02 | 33 MB | 119,638 | 53 | (conn log not fetched) | 2.6 s | |
| Benign Echo 5-1 | 381 MB | 398,313 | 1,404 | 1,374 | 12.8 s | 1,068 IPv6 "other" |

Why flow counts differ from Zeek's (evidence, not guesses):
1. **Aggregation**: our key is the 5-tuple with a 120 s idle timeout, Zeek splits on connection state, so repeated 5-tuples (scan retries, DNS retries from a fixed port, SYN floods from fixed source ports) are one flow for us and several rows for Zeek: 2,057 of our 2,922 flows in 8-1 and 2,786 of 5,307 in 34-1 overlap more than one Zeek row.
2. **ARP**: our table keeps ARP as protocol 2054 flows (2 to 7 per capture); Zeek has none.
3. **ICMP**: Zeek puts ICMP type/code in the port columns; we use ports 0. A tuple match fails for those, so ICMP needs a rule (match on addresses, protocol, time only). That is all 17,421 unmatched rows in 1-1.
4. **IPv6** is counted "other" and dropped (Somfy-01 and Echo); Zeek logs it (Somfy-01's top originator is an fe80:: address).
5. **Truncated captures**: 17-1's full PCAP is 7.7 GB and its conn log has 54.7 M rows; the extractor holds per-packet lists for every flow (see the `ponytail` note in `flowmeter.py`), so it will not finish such files in RAM. At 1-1's measured rate (about 11.5 k packets/s) 60-1's 21 GB would take about 6 h and exceed laptop RAM. Use the host's cut files (17-1 `only15000000`, 9-1 `only5000`) or split the PCAP by time before extraction.

The label join the dataset pipeline already has (tuple plus closed-interval overlap) transfers: **100% of Zeek rows in 20-1, 8-1, 42-1, 34-1 and Hue matched, and 98.3% in 1-1 (the remainder being the ICMP rule)**. Join output is a flow-level label with Zeek's own flow definition, so we would report per-flow metrics with the any-overlap-malicious rule and publish the mixed-label counts.

## 8. Leakage risks (ADR-004, ADR-009)

1. **Scenario == family == label.** Each malware scenario has one family and nearly all rows Malicious; the benign class comes from different hardware (Hue/Echo/Somfy), different subnets (192.168.2.x for the Echo, 192.168.1.x or 192.168.4.x for Somfy) and different months. Any capture-id, date, subnet or device-IP feature predicts the label. Splits must be by whole scenario and a scenario must never span two splits.
2. **Host identity does carry both labels inside a scenario** (the infected Pi also produces benign flows), which makes IoT-23 usable for the "attack from a benign device / benign from the attacker" control that Decision 3 asks for, but only within one scenario.
3. **Family repeats across scenarios** (Mirai in 7-1, 34-1, 35-1, 43-1, 44-1, 48-1, 49-1, 52-1; Kenjiro 17-1 and 33-1; Torii 20-1 and 21-1; same Pi and IP reused), so scenario-disjoint is not family-disjoint. For an "unseen family" test hold out all scenarios of a family.
4. **Trivial class structure**: scan flows dominate by volume (PartOfAHorizontalPortScan 213.9 M of 294.4 M malicious rows); an unweighted accuracy is meaningless. Report per-label recall and per-scenario results.
5. **C2 and victim IPs** are public addresses that recur within a family (e.g. external originator 197.13.3.22 appears in 17-1, 33-1, 43-1 and 49-1, 156.62.3.247 in 17-1 and 33-1; 185.244.25.x appears in 34-1 and 42-1). Strip addresses from model inputs and test an addresses-only classifier (must score near chance).
6. Timing leakage: absolute ts and the 24 h capture boundaries; use only relative features.

## 9. Recommendation: external evaluation only

- Do not merge into training (ADR-010). Run the V2 models, trained on our testbed data, on IoT-23 flow windows as an external set and report separately.
- Proposed evaluation-only scenarios (small, parse in seconds, cover three families and the benign side), exact PCAPs I hashed: **20-1 (Torii, C&C stealth, 16 malicious of 3,209), 8-1 (Hakai), 34-1 (Mirai, DDoS/C&C/scan), 42-1 (Trojan, 6 malicious flows), 1-1 (Hide and Seek, scan-heavy), plus benign Hue 4-1, Echo 5-1, Somfy-01/02** as a false-positive set. Add 7-1 (Mirai/Okiru) and 9-1 (Hajime) after cutting the PCAPs; do not use the 3.9 to 21 GB files without a streaming extractor.
- Because every scenario is a different family, report both per-scenario and per-family results, and treat any "unseen family" claim as scenario-level.
- Proposed split manifest shape (extends `experiments/splits/`):

```json
{
  "dataset": "iot23", "dataset_version": "zenodo-4743746-v1.0.0", "role": "external_eval_only",
  "feature_schema": "0.1.1", "label_rule": "any-overlap-malicious (closed interval)",
  "units": [
    {"scenario": "CTU-IoT-Malware-Capture-34-1", "family": "Mirai", "pcap_sha256": "92ec7e2f...e4695",
     "conn_log": "bro/conn.log.labeled", "split": "eval", "device_ip_dropped": true},
    {"scenario": "CTU-Honeypot-Capture-4-1", "family": null, "device": "Philips Hue", "split": "eval_benign"}
  ],
  "families_in_eval": ["Mirai", "Torii", "Hakai", "Trojan", "HideAndSeek"],
  "train_scenarios": [], "seed": null,
  "checks": ["no scenario in two splits", "address-only baseline near chance", "per-scenario and per-family metrics"]
}
```

## 10. Could not verify

- Per-scenario packet counts and Zeek protocol tables (page images); Table 1 to 4 values.
- Contents and member list of the full 21.5 GB package; whether its PCAPs equal the per-scenario PCAPs.
- The 44-1 PCAP versus its 237-row conn log; PCAPs of scenarios 3-1, 7-1, 9-1, 17-1, 33-1, 35-1, 36-1, 39-1, 43-1, 44-1, 48-1, 49-1, 52-1, 60-1, 21-1 and Somfy-03 to -06 (not downloaded, so extractor compatibility is shown only for nine PCAPs; larger ones are expected to parse but need a streaming extractor).
- Whether the README authorisation sentence limits use despite CC BY 4.0.
- The `34-1` conn log tar member is 3,019,311 B but the individual download is 2,926,718 B (same 23,145 rows); the byte difference was not explained.
- That the Zeek version/config used by the authors is documented; we compared against their conn.log, not a rerun.
- Our matching uses tuple plus time overlap, so a match proves compatibility, not label correctness; analyst label quality (rules, Flaber) was not audited.

## 11. Commands (reproducible)

```
python -I scripts/iot23_fetch.py URL DEST dataset/registry/iot23_download_log.json
python -I scripts/iot23_label_stats.py OUT.json --tar small.tar.gz README_DIR   # streams, never extracts
python -I scripts/iot23_run_extractor.py PCAP OUT_DIR
python -I scripts/iot23_compare_flows.py OURS.csv CONN.log.labeled
```
