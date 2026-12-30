# Dataset audit for external validation (V2)

Checked on 2026-12-21. Sources: official dataset pages, Zenodo/Dryad/IEEE DataPort records, and the papers where readable. Any field marked `unverified` was not confirmed from a page or paper we read. Machine-readable copy: `dataset/registry/datasets.json`.

Rules applied: no CSV treated as raw packets; feature definitions never assumed shared; a licence is stated only if read on a dataset or repository page. Pages that returned 503/403 are noted per dataset (UNSW Canberra BoT-IoT/ToN_IoT pages, Research Data Australia Deakin record).

Naming notes: the Gotham *dataset* is Belarbi et al. 2025; Saez-de-Camara et al. wrote the 2022 testbed paper. MU-IoT is from Manipur University (India); no Massey dataset found. Deakin IoT Traffic exists (benign only).

## Summary table

| Dataset | PCAPs | Labels | Attacks | Licence read? | Verified |
|---|---|---|---|---|---|
| UNSW IoT Analytics traces | yes | none | no | MIT-0 notice, scope unclear | partial |
| UNSW-IoTraffic | yes | none | no | not named | partial |
| CICIoT2023 | yes | category (granularity unverified) | yes | none stated | partial |
| Gotham Dataset 2025 | yes | per packet (address and port rules) | yes | CC BY 4.0 | yes |
| IoT-23 | yes (per scenario on host; not in light package) | per flow (Zeek) | yes (malware) | CC BY 4.0 (Zenodo); READMEs ask for authorisation | yes (audited 2026-12-21) |
| MU-IoT | yes | per flow row | yes | none stated | partial |
| Deakin IoT Traffic Dataset | yes (snippets) | none | no | unverified | partial |
| BoT-IoT | yes | flow-level | yes | CC BY 4.0 (DataPort); UNSW unverified | partial |
| ToN_IoT | yes (availability unstable) | unverified | yes | CC BY 4.0 (DataPort); UNSW unverified | partial |
| Edge-IIoTset | yes | row-level | yes | CC BY 4.0 | yes |

`Verified` = PCAP availability, label granularity and licence all read from primary pages.

## UNSW IoT Analytics traces (Sivanathan et al., IEEE TMC 2018)

- **1 Original source URL:** https://iotanalytics.unsw.edu.au/iottraces.html
- **2 Publication year:** 2018 (paper; capture Oct 2016 to Apr 2017 per paper; page lists 20 daily traces; page year: unverified)
- **3 Capture environment:** Physical campus lab (living-lab smart environment): IoT devices on LAN/WLAN of a TP-Link access point running OpenWrt, tcpdump on the gateway, WAN to the university network (TMC paper, read). Per-trace topology details on the page: unverified.
- **4 Devices:** 28 unique IoT devices (cameras, lights, plugs, motion/smoke/air sensors, voice assistants, etc.) plus several non-IoT devices (TMC paper, read). Page itself gives no count and links a separate device list that was not readable.
- **5 Protocols:** Not listed on the page (consumer IoT: TCP/UDP, DNS, DHCP, NTP, TLS, HTTP, SSDP likely, but unverified)
- **6 Attack families:** None stated on the page; the paper is about device classification. Treat as benign-only.
- **7 Original PCAPs:** yes (20 daily PCAP files); sizes: unverified (not on page)
- **8 Ground-truth labels and granularity:** No attack labels. Device identity is derivable from a MAC-to-device table (paper). Page describes processed packet metadata CSV; label columns: unverified.
- **9 Size:** 20 daily traces (PCAP + CSV). GB/rows: unverified
- **10 Capture methodology and labelling:** Passive tcpdump at the gateway, daily rotation at midnight via cron (paper). Ground truth is device MAC, not events.
- **11 Leakage risks:** Device identity = MAC/IP, so any device-classification label is trivially recoverable from addresses; daily file == date. Not an attack dataset, so mostly irrelevant to attack-label leakage.
- **12 Licence:** Page shows 'SPDX-License-Identifier: MIT-0' with 'Copyright 2021, IoT Traffic Analytics Research Group, School of EE&T, UNSW Sydney' and the standard 'Permission is hereby granted, free of charge' grant. It is unclear whether this covers the data or only the page's tools. Licence URL: not given on page (https://spdx.org/licenses/MIT-0.html is the SPDX identifier's page, not read).
- **13 Suitability for training:** Benign background only (device behaviour baselines); cannot train a detector alone.
- **14 Suitability for external evaluation:** Useful only as an out-of-distribution benign set for false-positive-rate measurement.
- **15 Processing our pipeline needs:** Run our PCAP extractor directly; restrict to LAN-side pre-NAT view; no label join needed (all benign).
- **Verified:** false (checked 2026-12-21)

## UNSW-IoTraffic (Wannigama, Sivanathan, Habibi Gharakheili; Dryad)

- **1 Original source URL:** https://datadryad.org/dataset/doi:10.5061/dryad.w0vt4b94b (also https://iotanalytics.unsw.edu.au/unsw-iotraffic.html)
- **2 Publication year:** 2025 (Dryad publication Aug 29, 2025)
- **3 Capture environment:** Physical lab testbed, about 203 days; tcpdump on the LAN side of a TP-Link Archer C7 v2 (OpenWrt) gateway before NAT; timestamps in UTC from the gateway clock.
- **4 Devices:** 27 consumer IoT devices (only AmazonEcho and AwairAirQuality named on the pages read); one PCAP/flow folder per device.
- **5 Protocols:** 25 distinct protocols detected via 55 protocol models; data models for TLS, HTTP, DNS, DHCP, SSDP, NTP.
- **6 Attack families:** None. Normal device activity (setup, idle, interactions).
- **7 Original PCAPs:** yes: pcaps.zip 13.92 GB (Dryad file list; the iotanalytics page says about 26.9 GB, so the two sources disagree); full headers and payloads
- **8 Ground-truth labels and granularity:** No ground-truth event annotations ('No ground-truth annotations of events or interactions are provided'). Flows carry an inferred protocol label only.
- **9 Size:** Dryad total 28.47 GB (UNSW-IoTraffic.zip 14.24 GB, flows.zip 95.51 MB, protocols.zip 186.96 MB); 95,543,405 packets; 4,944,041 flows. Download requires a Dryad login.
- **10 Capture methodology and labelling:** Bidirectional 5-tuple flows with 120 s inter-arrival gap rule, Java extraction scripts included; protocol labels from payload matching.
- **11 Leakage risks:** One file per device, so device == file. No attack labels, so no label leakage, but device-specific IP/MAC would leak identity.
- **12 Licence:** Dryad page says only 'Content on this site is licensed for reuse' and links https://datadryad.org/terms#copyright; the specific licence name was NOT shown on the page read. Licence: unverified.
- **13 Suitability for training:** Benign only; useful for benign-profile modelling and for validating our flow extractor (it ships flow CSVs to reconcile against).
- **14 Suitability for external evaluation:** Benign false-positive evaluation and extractor cross-check; no attack evaluation.
- **15 Processing our pipeline needs:** PCAP extractor directly. Reconcile our bidirectional flows against theirs (their 120 s idle gap and 5-tuple definition differ from ours until aligned). Confirm licence on Dryad before redistribution.
- **Verified:** false (checked 2026-12-21)

## CICIoT2023 (Neto et al., Sensors 2023)

- **1 Original source URL:** https://www.unb.ca/cic/datasets/iotdataset-2023.html (download: http://cicresearch.ca/IOTDataset/CIC_IOT_Dataset2023/)
- **2 Publication year:** 2023
- **3 Capture environment:** Physical lab: topology of 105 IoT devices at the CIC IoT lab; attacks launched by malicious IoT devices against other IoT devices.
- **4 Devices:** 105 devices; types/models not listed on the page.
- **5 Protocols:** Feature table lists HTTP, HTTPS, DNS, Telnet, SMTP, SSH, IRC, TCP, UDP, DHCP, ARP, ICMP, IPv, LLC.
- **6 Attack families:** Page says 33 attacks in 7 categories but lists 32: DDoS (11), DoS (4), Recon (5), Web-based (6), Spoofing (2), Brute force (1), Mirai (3), plus Benign.
- **7 Original PCAPs:** yes (PCAP subdirectory); sizes: unverified (not on page; download form returned a server error when fetched)
- **8 Ground-truth labels and granularity:** Attack category/type and benign/malicious; granularity not stated (CSV rows are aggregated feature windows per the paper, unverified). Mapping from label to PCAP file or time: unverified.
- **9 Size:** About 47 features in the page table; rows and GB: unverified.
- **10 Capture methodology and labelling:** Capture, then Mergecap, TCPDump split, PySpark and DPKT feature extraction (page). How labels were assigned: unverified (likely per-attack capture session).
- **11 Leakage risks:** Likely per-file or per-session labels (one attack per capture): unverified but plausible, treat as a trap. Features are windowed statistics, so a flow extractor cannot reproduce them exactly. Attackers are IoT devices with fixed addresses: class-correlated hosts, unverified.
- **12 Licence:** No licence or terms on the dataset page. The download page asks for name, email, organisation and says information is 'for internal CIC Statistical Purpose'. Licence: unverified.
- **13 Suitability for training:** Good candidate (many attack families, real devices) once labels can be tied to PCAP time windows.
- **14 Suitability for external evaluation:** Strong external test set if we can verify label provenance; use whole attack sessions held out.
- **15 Processing our pipeline needs:** Run extractor on PCAPs, then label by session/time window; do NOT use the CSV features (different definitions). Fetch PCAP index and licence by email/form first.
- **Verified:** false (checked 2026-12-21)

## Gotham Dataset 2025 (Belarbi et al.; built on the Gotham testbed of Saez-de-Camara et al. 2022)

- **1 Original source URL:** https://zenodo.org/records/14502760 (paper arXiv:2502.03134; testbed paper arXiv:2207.13981)
- **2 Publication year:** 2025 (Zenodo v1 Feb 5, 2025); testbed paper 2022
- **3 Capture environment:** Virtual: GNS3-based emulated smart city, four network segments; tcpdump per device at the device/gateway interface.
- **4 Devices:** 78 emulated IoT devices (MQTT, CoAP and RTSP device types such as air quality, building monitor, IP camera, predictive maintenance).
- **5 Protocols:** MQTT, CoAP, RTSP (application); plus Ethernet, IP, TCP, UDP. QUIC/HTTP3 appears via Merlin C2 per Zenodo.
- **6 Attack families:** Mirai (scan, Telnet brute force, infection, floods), Merlin C2, Masscan/Nmap recon, CoAP amplification, DoS (UDP/SYN/ACK, DNS water torture). 10 labels incl. Benign.
- **7 Original PCAPs:** yes: per-device PCAPs, benign and malicious folders. Zenodo zip 23.8 GB (md5 7ca78c05...). Note: the paper's table reports 3,134,004 packets / 3.45 GB for 78 devices, which does not match a 23.8 GB zip; a search snippet said 31.8M packets. Counts: unverified.
- **8 Ground-truth labels and granularity:** Per packet, by timestamp-window rule from orchestration metadata (start/stop, attacker IPs, types in a metadata folder). Also CSV with 23 Tshark features + label (paper).
- **9 Size:** GothamDataset2025.zip 23.8 GB; packet count disputed (see pcaps).
- **10 Capture methodology and labelling:** Scripted attacks run sequentially in 20 min to 2.5 h batches; packets in an attack window to/from attacker are malicious, rest benign; labelling code on GitHub.
- **11 Leakage risks:** Attack == fixed attacker IP and fixed time window; PCAP file per scenario and per device means file name encodes the label; emulated devices have identical stacks (low realism); some attacks resemble benign (paper's own FL results: infection F1 0.00).
- **12 Licence:** Creative Commons Attribution 4.0 International (CC BY 4.0), https://creativecommons.org/licenses/by/4.0/legalcode (as shown on the Zenodo record)
- **13 Suitability for training:** Good for training with device-level and scenario-level splits; per-packet labels let us label our own flows.
- **14 Suitability for external evaluation:** Good external set because emulated and distinct from our testbed; hold out whole scenarios/devices.
- **15 Processing our pipeline needs:** Run extractor per device PCAP; join metadata windows to flows (bidirectional flow label = majority/any-packet policy, documented); strip attacker IPs and scenario names before modelling.
- **Correction 2026-12-26 (items 8, 10, 11, 15):** the zip has no metadata folder; the label rules are in the authors' GitHub repository, and the published labelling code uses addresses, ports and protocol, no time windows. Details in `docs/external/plan.md`.
- **Verified:** true (checked 2026-12-21)

## IoT-23 (Garcia, Parmisano, Erquiaga; Stratosphere Lab)

- **1 Original source URL:** https://www.stratosphereips.org/datasets-iot23 (DOI 10.5281/zenodo.4743746)
- **2 Publication year:** 2020 release (captures 2018 to 2019)
- **3 Capture environment:** Physical: real benign IoT hardware plus malware executed on a Raspberry Pi in a controlled lab network with Internet access (CTU, Czech Republic).
- **4 Devices:** Benign: Philips HUE lamp, Amazon Echo, Somfy door lock. Malicious: a Raspberry Pi. 23 scenarios (20 malicious, 3 benign).
- **5 Protocols:** Measured (2026-12-21, see `iot23-audit.md`): tcp 324.6 M, udp 0.64 M, icmp 54.8 k conn.log rows over the 20 malware scenarios; Zeek service almost always "-", named: dns, http, dhcp, ssh, irc, ssl. No MQTT, CoAP or Modbus. IPv6 in the benign captures.
- **6 Attack families:** Malware families: Mirai, Torii, Trojan, Gagfyt, Kenjiro, Okiru, Hakai, IRCBot, Hajime, Muhstik, Hide and Seek. Labels: C&C, DDoS, PartOfAHorizontalPortScan, FileDownload, HeartBeat, Attack, Okiru, Torii, Mirai, Benign.
- **7 Original PCAPs:** Yes, one per scenario on the official host (1-1 139 MB ... 60-1 21 GB; Somfy six sub-captures; Hue .pcap.xz), per-scenario sizes in `iot23-audit.md` section 2. The 8.7 GB "small" archive (9,373,916,249 B, downloaded and read) has only 22 conn.log.labeled files: no PCAPs, no READMEs, no Hue, Somfy 01 only. Contents of the full 21.5 GB archive: unverified.
- **8 Ground-truth labels and granularity:** Per Zeek connection (flow): `label` (Benign/Malicious) plus `detailed-label` (16 values measured, e.g. PartOfAHorizontalPortScan, Okiru, DDoS, C&C-HeartBeat). No packet-level or time-window ground truth. File format drifts between scenarios (34-1 tab separated, lowercase `benign` in benign captures).
- **9 Size:** Full 21,510,801,277 B (Zenodo); light 9,373,916,249 B; 325,307,990 conn.log rows in the 20 malware scenarios (294.4 M Malicious, 30.9 M Benign).
- **10 Capture methodology and labelling:** Analysts reviewed PCAPs and wrote rules; Flaber applies them to Zeek flows.
- **11 Leakage risks:** One scenario == one family == nearly all one label, benign from different hardware, subnets and months; infected-host IPs reused across scenarios and families repeated across scenarios (scenario-disjoint is not family-disjoint); infected host also has benign flows in every scenario; scan floods are 72% of malicious rows; C2 and scanner IPs recur; Zeek-flow labels, not packet labels. Details `iot23-audit.md` section 8.
- **12 Licence:** Creative Commons Attribution 4.0 International, https://creativecommons.org/licenses/by/4.0/legalcode (Zenodo record API, read 2026-12-21; the Stratosphere page states no licence). Conflict: 20 of 23 scenario READMEs say "You need authorization from the Stratosphere Lab to use these files."; ask the lab.
- **13 Suitability for training:** Usable with scenario-level splits; benign side is thin (3 captures, 3 devices).
- **14 Suitability for external evaluation:** Evaluation only (ADR-010). Proposed: scenarios 20-1, 8-1, 34-1, 42-1, 1-1 plus benign Hue, Echo, Somfy as a false-positive set; report per scenario and per family.
- **15 Processing our pipeline needs:** Extractor 0.1.1 parses all nine fetched PCAPs unchanged (libpcap, Ethernet). Label join by tuple plus time overlap matched 100% of Zeek rows in five captures and 98.3% in 1-1 (ICMP needs a port-less rule). Our flows are coarser than Zeek rows; IPv6 skipped; PCAPs over 1 GB need streaming extraction.
- **Verified:** true (checked 2026-12-21)

## MU-IoT (Clinton and Hoque, IEEE Access 2024), Manipur University, India (not Massey)

- **1 Original source URL:** https://manipuruniv.ac.in/CSDmuIOTdataset/
- **2 Publication year:** 2024
- **3 Capture environment:** Physical: IoT Smart Lab, Manipur University; own testbed (diagram image not readable).
- **4 Devices:** unverified (page lists none)
- **5 Protocols:** 'Extensive IoT-specific application protocols' (names: unverified)
- **6 Attack families:** 16 attack scenarios at network and application layers (names not on page).
- **7 Original PCAPs:** yes (PCAP directory, 22.8 GB raw)
- **8 Ground-truth labels and granularity:** CSV has 121 flow-based features and 3 labels (label, category, type); granularity per flow row; labelling method: unverified.
- **9 Size:** 22.8 GB raw PCAP; 15.8 GB standardised CSV; 34,847,603 records
- **10 Capture methodology and labelling:** Labelling method not described on the page; paper not read.
- **11 Leakage risks:** unverified (not documented); standard risks apply: per-scenario capture, fixed attacker hosts.
- **12 Licence:** None stated; page shows only '(c) 2024 Department of Computer Science, Manipur University. All rights reserved.' Treat as no licence granted: unverified.
- **13 Suitability for training:** Candidate only after licence clarification.
- **14 Suitability for external evaluation:** Candidate for external test after licence and label provenance are confirmed (contact: nazrul AT manipuruniversity.ac.in).
- **15 Processing our pipeline needs:** Run extractor on PCAPs; label mapping needs the paper/authors; download is via Google Drive.
- **Verified:** false (checked 2026-12-21)

## Deakin IoT Traffic Dataset (Deakin University; data descriptor 2024)

- **1 Original source URL:** DOI 10.26187/deakin.28013234 (v2); Research Data Australia record https://researchdata.edu.au/deakin-iot-traffic-dataset/3473973 (403 to our fetcher)
- **2 Publication year:** 2024 (descriptor); dataset DOI v2: publication year unverified
- **3 Capture environment:** Physical IoT lab at Deakin; pre-NAT capture (from search snippets of the descriptor; primary pages not readable: 403/size limit).
- **4 Devices:** 24 IoT devices (19 distinct types) plus 36 non-IoT devices (snippets; unverified).
- **5 Protocols:** DHCP, ARP, DNS, HTTP, other TCP/UDP (snippets; unverified)
- **6 Attack families:** None reported: benign IoT traffic only (snippets; unverified).
- **7 Original PCAPs:** yes per snippets (PCAP files; about 110 to 112 million packets, 119 or 120 days: sources disagree); size in GB: unverified
- **8 Ground-truth labels and granularity:** Device-MAC CSV and 3 CSVs of device states over time; no attack labels (unverified).
- **9 Size:** Unverified
- **10 Capture methodology and labelling:** Unverified beyond the snippet summary.
- **11 Leakage risks:** Benign only; device identity via MAC.
- **12 Licence:** CC BY 4.0 reported by search-result snippets of the Research Data Australia record and descriptor, but we could not read the page: unverified.
- **13 Suitability for training:** Benign background only.
- **14 Suitability for external evaluation:** Benign false-positive set at scale.
- **15 Processing our pipeline needs:** Extractor on PCAPs; use state CSVs only for benign-behaviour stratification. Re-verify licence first.
- **Verified:** false (checked 2026-12-21)

## BoT-IoT (Koroniotis, Moustafa et al., FGCS 2019), UNSW Canberra

- **1 Original source URL:** https://research.unsw.edu.au/projects/bot-iot-dataset (503 when fetched); IEEE DataPort mirror https://ieee-dataport.org/documents/bot-iot-dataset (read)
- **2 Publication year:** 2018/2019 (paper FGCS 100, 2019; DataPort created Oct 16, 2019)
- **3 Capture environment:** Virtual/simulated network in the Cyber Range Lab of UNSW Canberra; simulated IoT services (details: unverified).
- **4 Devices:** Simulated IoT devices; count: unverified.
- **5 Protocols:** unverified (page read lists DDoS/DoS split by protocol: TCP, UDP, HTTP)
- **6 Attack families:** DDoS, DoS (by protocol), OS and service scan, keylogging, data exfiltration.
- **7 Original PCAPs:** yes: original PCAPs 69.3 GB (more than 72M records); Argus and CSV flows 16.7 GB; 5% extract about 1.07 GB. DataPort lists only a 259.72 MB CSV and needs login.
- **8 Ground-truth labels and granularity:** Flow-level (Argus) with category/subcategory columns; PCAP-to-label mapping: unverified.
- **9 Size:** 72M+ records, 69.3 GB PCAP, 16.7 GB CSV
- **10 Capture methodology and labelling:** Files separated by attack category and subcategory to assist labelling; exact procedure: unverified.
- **11 Leakage risks:** Known (from literature, not re-verified here): per-attack-file generation, fixed attacker IPs, sequence-number and start-time fields correlate with class; extreme class imbalance (DDoS/DoS dominate) and attack traffic being synthetic.
- **12 Licence:** IEEE DataPort page (read) shows CC BY 4.0, https://creativecommons.org/licenses/by/4.0/, with 'free use ... for academic research purposes is hereby granted in perpetuity'. The UNSW own page was unreadable (503): its terms are unverified.
- **13 Suitability for training:** Not recommended as a primary training set (synthetic, leakage-prone).
- **14 Suitability for external evaluation:** Poor external-validity signal; use only as a stress test with PCAP-derived flows.
- **15 Processing our pipeline needs:** Extractor on PCAPs; must recover labels by attacker IP and time window (Argus flows are not 1:1 with ours); drop seq/stime-like fields.
- **Verified:** false (checked 2026-12-21)

## ToN_IoT (Moustafa et al.), UNSW Canberra

- **1 Original source URL:** https://research.unsw.edu.au/projects/toniot-datasets (503 when fetched); IEEE DataPort https://ieee-dataport.org/documents/toniot-datasets (read)
- **2 Publication year:** 2019 (DataPort created Oct 16, 2019); associated papers 2020-2021
- **3 Capture environment:** Virtual/hybrid testbed at the IoT Lab, UNSW Canberra: VMs (Windows, Linux, Kali) across IIoT, cloud and edge/fog layers, with IoT/IIoT sensors.
- **4 Devices:** IoT/IIoT sensors, gateways, web apps, OS hosts; counts: unverified.
- **5 Protocols:** TLS and others (DataPort); full list: unverified.
- **6 Attack families:** DoS, DDoS, ransomware named on the DataPort page; the network set is known to include more (scanning, backdoor, injection, MITM, password, XSS) but that is unverified here.
- **7 Original PCAPs:** yes per page (formats .csv .pcap .log; Zeek logs); sizes: unverified; DataPort says 'Files have not been uploaded', links go to CloudStor; download availability unstable.
- **8 Ground-truth labels and granularity:** Network CSV with label and attack type columns (per the Windows paper's timestamp rule for host data; for network data: unverified).
- **9 Size:** Unverified
- **10 Capture methodology and labelling:** Host datasets labelled by attack timestamp windows (federated Windows paper read); network labelling: unverified.
- **11 Leakage risks:** Unverified; expected: attacker VM addresses and timestamps correlate with label, per-attack files.
- **12 Licence:** DataPort page (read) shows CC BY 4.0, https://creativecommons.org/licenses/by/4.0/. The UNSW project page was unreadable; its stated academic-use terms are unverified.
- **13 Suitability for training:** Possible after PCAP availability is confirmed; heavy leakage audit needed.
- **14 Suitability for external evaluation:** Possible external set (different testbed) if PCAPs and label windows exist.
- **15 Processing our pipeline needs:** Extractor on PCAPs; reconcile with Zeek conn.log labels by tuple+time; drop ip/port/ts identifier columns in CSV.
- **Verified:** false (checked 2026-12-21)

## Edge-IIoTset (Ferrag et al., IEEE Access 2022): V1 dataset, reference only

- **1 Original source URL:** https://ieee-dataport.org/documents/edge-iiotset-new-comprehensive-realistic-cyber-security-dataset-iot-and-iiot-applications (DOI 10.21227/mbc1-1h68)
- **2 Publication year:** 2022
- **3 Capture environment:** Physical/virtual seven-layer testbed (cloud, NFV, blockchain, fog, SDN, edge, IoT/IIoT perception).
- **4 Devices:** 10+ sensor types (ultrasonic, flame, heart rate, IR, Modbus, pH, soil moisture, sound, DHT11, water level).
- **5 Protocols:** unverified (not listed on the page read; Modbus and MQTT sensor traffic implied by folders)
- **6 Attack families:** 14 attacks in 5 categories: DoS/DDoS, information gathering, MITM, injection, malware.
- **7 Original PCAPs:** yes (normal per sensor and per attack); archive 1.48 GB; login required
- **8 Ground-truth labels and granularity:** Attack_type column in the ML/DNN CSVs (row-level); PCAP-to-row mapping unverified.
- **9 Size:** 1.48 GB archive (page); rows: unverified
- **10 Capture methodology and labelling:** Unverified from page; 61 selected features from 1,176.
- **11 Leakage risks:** Per project note: seven session fields in the CSV leak labels (not re-verified here); per-attack PCAP files.
- **12 Licence:** CC BY 4.0, https://creativecommons.org/licenses/by/4.0/ (shown on page; academic free use granted, commercial needs the lead author)
- **13 Suitability for training:** Only from PCAPs, never from the shipped CSV.
- **14 Suitability for external evaluation:** Retire as headline benchmark; keep for V1 comparison.
- **15 Processing our pipeline needs:** Extractor on PCAPs, label per attack file, drop leaked fields.
- **Verified:** true (checked 2026-12-21)

## Ranked recommendation: integrate first

1. **IoT-23** - PCAPs plus per-flow labels, CC BY 4.0 on its Zenodo record, real benign IoT hardware and real malware. Label join to our flows is a documented Zeek tuple+time reconcile. Weakness: thin benign side and scenario-per-family, so split by scenario.
2. **Gotham 2025** - PCAPs, per-packet labels reproducible from the authors' address and port rules, CC BY 4.0, 10 classes, different from our software testbed enough to count as external. Resolve the packet-count discrepancy (3.13M in paper vs 23.8 GB zip) before reporting numbers.
3. **CICIoT2023** - most attack families and real devices, PCAPs present; but licence unstated and label provenance unverified, so integrate only after emailing CIC and confirming how labels map to PCAPs. Fallback if that stalls: UNSW-IoTraffic 2025 as a benign false-positive set (after confirming its Dryad licence) and MU-IoT after licence clarification.

Not first: BoT-IoT and ToN_IoT (UNSW pages unreadable, synthetic, known leakage-prone), UNSW 2018 and Deakin (benign only), Edge-IIoTset (V1 baseline only).

## Top 3 leakage traps

1. **One capture/file/scenario per class** (IoT-23, Gotham, CICIoT2023 likely, BoT-IoT, Edge-IIoTset): the file name, date or capture session identifies the label. Split by whole scenario and never let a scenario span train and test.
2. **Class-correlated hosts and identifier fields** (attacker IP/MAC, ports, sequence numbers, start times; Edge-IIoTset's seven session fields): strip or hash addresses, drop absolute timestamps and sequence/ID fields, and test with an addresses-only baseline classifier that must score near chance.
3. **Vendor CSVs with incompatible feature definitions and unaligned labels**: never train on one dataset's CSV and test on another's. Always re-extract from PCAPs with our versioned schema and define the flow-label rule (any-packet vs majority) once.
