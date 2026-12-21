# ADR-007: Virtual gateway is a routing container between an IoT LAN and an upstream network

Date: 2026-12-21. Status: accepted.

Topology: devices on `iot_lan` (10.10.1.0/24) with their default route via the gateway
container (10.10.1.254); the broker and other services on `upstream` (10.10.2.0/24) with a
static route back; the gateway forwards (ip_forward=1) and captures on its LAN
interface. This matches a home or industrial gateway where the IDS sees every device
packet, keeps device IPs visible for attribution (no NAT in this phase), and gives
enforcement a single choke point. Docker Compose implements it today; the same
topology maps to Linux network namespaces and veth pairs for a Docker-free WSL2 run and
to the UNO Q's physical interfaces later. The attacker joins `iot_lan` only in attack
scenarios and has no route to anything outside the two networks.
