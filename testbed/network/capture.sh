#!/bin/sh
# Capture every packet on the gateway's IoT-LAN interface (the one holding 10.10.1.x).
# -U flushes each packet to disk so a SIGTERM from `docker compose stop` loses nothing.
set -eu
: "${EXP_ID:?EXP_ID must be set}"
IF=$(ip -o -4 addr show | awk '/10\.10\.1\./{print $2}')
echo "gateway: capturing on $IF -> /captures/$EXP_ID.pcap (ip_forward=$(cat /proc/sys/net/ipv4/ip_forward))"
exec tcpdump -i "$IF" -s 0 -U -n -w "/captures/$EXP_ID.pcap"
