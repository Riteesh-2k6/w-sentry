# Arduino UNO Q deployment constraints

What is known from V1 (`w-sentry/docs/ARDUINO_UNOQ_PLAN.md`, verified on the board in
V1's P2.3 unless marked) and what V2 still has to verify. Nothing in the "to verify"
column is assumed by the design until measured.

| Item | Known (V1) | V2 to verify / measure |
|---|---|---|
| SoC | Qualcomm QRB2210, 4x Cortex-A53 | sustained clock under load, thermal throttling |
| OS | Debian 13 (Trixie) arm64, user `arduino` | kernel version, `CONFIG_NF_TABLES`, `nft --version` |
| RAM / storage | 4 GB LPDDR4 / 32 GB eMMC | free RAM with desktop stopped; swap |
| MCU | STM32U585 (Zephyr core), LED matrix, button via Bridge RPC | keep for status display only |
| Firewall | V1 used `iptables` chain WSENTRY (real kernel DROP, verified) | nftables native vs iptables-nft; conntrack module; rate limiting (`limit rate`) |
| Capture | V1 used Scapy sniffing | tcpdump/libpcap present? AF_PACKET performance at 10 Mbit/s |
| Python / PyTorch | V1 ran a 0.83 M-parameter CNN-BiLSTM in PyTorch on the board (fp32 3.3 MB) | PyTorch arm64 CPU wheel for Debian 13's Python; ONNX Runtime as lighter alternative |
| Network | `adb` over USB unaffected by firewall; Ethernet/Wi-Fi for the IoT LAN | two interfaces for gateway role (USB Ethernet?) |
| Power | not measured in V1 | USB power meter at idle, capture-only, capture+inference |

Decision path: CPU inference in PyTorch first (baseline), then ONNX Runtime, then
int8 quantization, each measured for size, latency, RAM and macro-F1 delta. No claim
of real-time operation without the benchmark suite's numbers (packet rate sustained
without drops, p50/p95 end-to-end latency, CPU %, peak RSS).
