#!/bin/sh
# Capture every packet on the gateway's IoT-LAN interface (the one holding $LAN_PREFIX.x).
# -U flushes each packet to disk so a SIGTERM from `docker compose stop` loses nothing.
set -eu
: "${EXP_ID:?EXP_ID must be set}"
IF=$(ip -o -4 addr show | awk -v p="${LAN_PREFIX:-10.10.1}." 'index($4, p) == 1 {print $2}')
# Optional link impairment (docker-compose.independent.yml): egress delay +- jitter on both interfaces.
if [ -n "${NETEM_DELAY_MS:-}" ]; then
  for i in $(ip -o -4 addr show scope global | awk '{print $2}'); do
    tc qdisc add dev "$i" root netem delay "${NETEM_DELAY_MS}ms" "${NETEM_JITTER_MS:-0}ms"
    echo "gateway: netem on $i: $(tc qdisc show dev "$i")"
  done
fi
echo "gateway: capturing on $IF -> /captures/$EXP_ID.pcap (ip_forward=$(cat /proc/sys/net/ipv4/ip_forward))"
exec tcpdump -i "$IF" -s 0 -U -n -w "/captures/$EXP_ID.pcap"
