# Arduino UNO Q deployment constraints

What is known from V1 (`w-sentry/docs/ARDUINO_UNOQ_PLAN.md`, verified on the board in
V1's P2.3 unless marked), what V2 still has to verify on the board, and what has been
measured so far. The board was not on hand in the week of 2026-12-21, so the only
measured column is the development laptop. Laptop numbers bound nothing about the
board: a 13th-gen x86 laptop core is not a Cortex-A53. They exist to catch gross
problems early (an extractor that cannot keep up with a 50 pps flood on a laptop would
never run on the board) and to give the board run a baseline to compare against.
Nothing in the "to verify" column is assumed by the design until measured.

Source of the laptop column: `measurements/laptop_2026-12-21.json`, produced by
`python gateway/benchmarks/bench_laptop.py` (registry row B001). Fill the board column
by running `sh deployment/arduino-uno-q/verify_board.sh` on the UNO Q; it writes
`measurements/board_<date>.json` and touches nothing.

| Item | Known (V1) | V2 to verify / measure on the board | Measured on laptop 2026-12-21 (NOT the board) |
|---|---|---|---|
| SoC | Qualcomm QRB2210, 4x Cortex-A53 | sustained clock under load, thermal throttling | laptop: Intel Core i5-13450HX, 16 logical cores, Windows 11, Python 3.14.7 |
| OS | Debian 13 (Trixie) arm64, user `arduino` | kernel version, `CONFIG_NF_TABLES`, `nft --version` (`verify_board.sh` probes `kernel_release`, `kernel_config`, `nft_version`) | n/a (Windows host); the dry-run nft script was accepted by `nft -c` under nftables 1.1.6 in WSL2 Ubuntu |
| RAM / storage | 4 GB LPDDR4 / 32 GB eMMC | free RAM with desktop stopped; swap (`free_mb`, `swapon`, `desktop_running`) | benchmark process peak RSS 50.9 MB (interpreter + extractor + policy engine + 10k events in memory) |
| MCU | STM32U585 (Zephyr core), LED matrix, button via Bridge RPC | keep for status display only | n/a |
| Firewall | V1 used `iptables` chain WSENTRY (real kernel DROP, verified) | nftables native vs iptables-nft; conntrack module; `limit rate` (`nft_check_iotv2` probe runs the exact set/chain/rule shapes the dry run renders) | dry run only: `gateway/enforcement/nft_dryrun.py` renders set elements with timeouts; nothing executed |
| Capture | V1 used Scapy sniffing | tcpdump/libpcap present? AF_PACKET performance at 10 Mbit/s (`tcpdump_version`, `libpcap`) | offline extractor on E003 PCAP (4494 packets, 2019 flows): 34.4k packets/s median of 20 runs, 0.131 s per file; on E001 (830 packets, 16 flows): 0.006 s per file, too short to time reliably (132.8k packets/s median, 74.9k in an earlier run) |
| Policy engine | none in V1 (model called iptables directly) | events/s and p95 latency on the board with the JSONL log on eMMC | 10,000 synthetic DetectionEvents: 45.3k events/s, p50 19.5 us, p95 29.4 us, max 0.68 ms per event, JSONL log 9.6 MB (about 0.96 kB per decision) |
| Python / PyTorch | V1 ran a 0.83 M-parameter CNN-BiLSTM in PyTorch on the board (fp32 3.3 MB) | PyTorch arm64 CPU wheel for Debian 13's Python; ONNX Runtime as lighter alternative (`torch_import`, `torch_wheel_dryrun`, `onnxruntime_wheel_dryrun`) | not measured (no model checkpoint exists yet) |
| Network | `adb` over USB unaffected by firewall; Ethernet/Wi-Fi for the IoT LAN | two interfaces for gateway role (USB Ethernet?) (`interfaces`, `routes`, `ip_forward`) | n/a |
| Power | not measured in V1 | USB power meter at idle, capture-only, capture+inference | n/a |

Decision path: CPU inference in PyTorch first (baseline), then ONNX Runtime, then
int8 quantization, each measured for size, latency, RAM and macro-F1 delta. No claim
of real-time operation without the benchmark suite's numbers on the board (packet rate
sustained without drops, p50/p95 end-to-end latency, CPU %, peak RSS). The laptop column
is never quoted as an edge result.
