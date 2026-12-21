#!/usr/bin/env bash
# One-time setup of an Ubuntu WSL2 distro as the testbed host: Docker Engine (no Docker
# Desktop), compose v2 plugin, tcpdump and Python. Run as root or with sudo:
#   wsl -d Ubuntu -u root -- bash /mnt/c/Users/<you>/Programming/iot-edge-firewall-v2/deployment/wsl/setup_ubuntu.sh <linux-user>
# Requires systemd in WSL (default on Ubuntu 22.04+ images; see /etc/wsl.conf).
set -euo pipefail
USER_NAME="${1:-${SUDO_USER:-}}"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q --no-install-recommends docker.io docker-compose-v2 tcpdump python3 git ca-certificates
if ! grep -q '^\[boot\]' /etc/wsl.conf 2>/dev/null || ! grep -q 'systemd=true' /etc/wsl.conf; then
  printf '[boot]\nsystemd=true\n' >> /etc/wsl.conf
  echo "systemd enabled in /etc/wsl.conf; run 'wsl --shutdown' from Windows, then rerun this script"
fi
# The gateway container routes between two bridges. Docker 28+ host rules drop and NAT
# bridged frames whose source is outside the bridge subnet, which kills that second hop
# (ARP still passes, IP does not). Keep the host from filtering bridged frames at all.
mkdir -p /etc/systemd/system/docker.service.d
cat > /etc/systemd/system/docker.service.d/10-iotv2-bridge-nf.conf <<'UNIT'
[Service]
ExecStartPost=/usr/sbin/sysctl -q -w net.bridge.bridge-nf-call-iptables=0 net.bridge.bridge-nf-call-ip6tables=0
UNIT
systemctl daemon-reload
systemctl enable --now docker || service docker start
systemctl restart docker
[ -n "$USER_NAME" ] && usermod -aG docker "$USER_NAME" && echo "added $USER_NAME to docker group (re-login to apply)"
docker version --format 'docker engine {{.Server.Version}}'
docker compose version
echo "setup done"
