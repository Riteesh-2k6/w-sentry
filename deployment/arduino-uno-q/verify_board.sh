#!/bin/sh
# Verify what the Arduino UNO Q offers for the gateway role (task 9 in docs/architecture/overview.md).
# Run ON THE BOARD as the arduino user:  sh deployment/arduino-uno-q/verify_board.sh [out.json]
# Writes one JSON file (default deployment/arduino-uno-q/measurements/board_<date>.json) with the
# raw output of each probe, so CONSTRAINTS.md's "measured on board" column can be filled from it.
# Read-only: it loads no modules, changes no rules and installs nothing. The PyTorch probe asks pip
# for a resolution with --dry-run and downloads nothing larger than metadata.
set -u
OUT="${1:-$(dirname "$0")/measurements/board_$(date -u +%Y-%m-%d).json}"
mkdir -p "$(dirname "$OUT")"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

probe() {  # probe NAME COMMAND...  -> $TMP/NAME.out and $TMP/NAME.rc
    name="$1"; shift
    ( "$@" ) >"$TMP/$name.out" 2>&1
    echo $? >"$TMP/$name.rc"
}

probe hostname          hostname
probe uname             uname -a
probe kernel_release    uname -r
probe os_release        cat /etc/os-release
probe cpuinfo           sh -c 'grep -iE "model name|hardware|processor|cpu part|bogomips" /proc/cpuinfo | sort | uniq -c'
probe nproc             nproc
probe cpu_max_khz       sh -c 'cat /sys/devices/system/cpu/cpu*/cpufreq/cpuinfo_max_freq 2>/dev/null | sort -u'
probe cpu_cur_khz       sh -c 'cat /sys/devices/system/cpu/cpu*/cpufreq/scaling_cur_freq 2>/dev/null'
probe thermal           sh -c 'for z in /sys/class/thermal/thermal_zone*; do echo "$(cat $z/type 2>/dev/null) $(cat $z/temp 2>/dev/null)"; done'
probe free_mb           free -m
probe meminfo           sh -c 'grep -E "MemTotal|MemAvailable|SwapTotal|SwapFree" /proc/meminfo'
probe swapon            sh -c 'swapon --show 2>/dev/null || cat /proc/swaps'
probe disk              df -h /
probe uptime_load       sh -c 'uptime; cat /proc/loadavg'
probe desktop_running   sh -c 'ps -eo comm | grep -iE "Xorg|Xwayland|weston|gnome-shell|lxsession|wayfire|labwc" | sort | uniq -c; true'
probe nf_tables_loaded  sh -c 'lsmod | grep -E "^nf_tables|^nfnetlink|^nft_|^nf_conntrack|^xt_" ; true'
probe nf_tables_modinfo sh -c 'for m in nf_tables nfnetlink nf_conntrack nft_limit nft_log nft_ct nft_set_hash nft_set_rbtree; do printf "%s: " $m; modinfo -F filename $m 2>&1 | head -1; done'
probe kernel_config     sh -c 'for f in /proc/config.gz /boot/config-$(uname -r); do [ -r "$f" ] || continue; case $f in *.gz) zcat $f;; *) cat $f;; esac | grep -E "CONFIG_NF_TABLES|CONFIG_NFT_|CONFIG_NF_CONNTRACK=|CONFIG_NETFILTER_XT_MATCH_LIMIT|CONFIG_PACKET=" ; done; true'
probe nft_version       nft --version
probe nft_list_ruleset  sh -c 'nft list ruleset 2>&1 | head -50'
probe nft_check_iotv2   sh -c 'printf "add table inet iotv2_probe\nadd set inet iotv2_probe s { type ipv4_addr; flags timeout; }\nadd chain inet iotv2_probe f { type filter hook forward priority 0; policy accept; }\nadd rule inet iotv2_probe f ip saddr @s limit rate over 10/second drop\nadd element inet iotv2_probe s { 10.10.1.66 timeout 60s }\n" | nft -c -f -'
probe iptables_version  sh -c 'iptables --version; iptables-nft --version 2>/dev/null; true'
probe tcpdump_version   tcpdump --version
probe libpcap           sh -c 'ldconfig -p | grep -i libpcap; true'
probe interfaces        ip -br link
probe addresses         ip -br addr
probe routes            ip route
probe ip_forward        cat /proc/sys/net/ipv4/ip_forward
probe python3_version   python3 --version
probe python3_path      sh -c 'command -v python3'
probe pip_version       python3 -m pip --version
probe torch_import      python3 -c 'import torch, platform; print(torch.__version__, platform.machine())'
probe onnxruntime_import python3 -c 'import onnxruntime; print(onnxruntime.__version__)'
probe numpy_import      python3 -c 'import numpy; print(numpy.__version__)'
probe torch_wheel_dryrun sh -c 'timeout 300 python3 -m pip install --dry-run --no-deps --only-binary=:all: --break-system-packages torch 2>&1 | tail -5'
probe onnxruntime_wheel_dryrun sh -c 'timeout 300 python3 -m pip install --dry-run --no-deps --only-binary=:all: --break-system-packages onnxruntime 2>&1 | tail -5'
probe scapy_import      python3 -c 'import scapy; print(scapy.__version__)'
probe adb_usb           sh -c 'ls /dev/usb* /sys/class/android_usb 2>/dev/null; lsusb 2>/dev/null; true'
probe who_am_i          sh -c 'id; sudo -n true 2>&1 && echo "sudo: passwordless" || echo "sudo: needs password or unavailable"'

python3 - "$TMP" "$OUT" <<'PY'
import datetime, json, pathlib, sys
tmp, out = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
probes = {}
for rc in sorted(tmp.glob("*.rc")):
    name = rc.stem
    probes[name] = {"rc": int(rc.read_text().strip() or 1),
                    "out": (tmp / f"{name}.out").read_text(errors="replace").rstrip()}
mem = {}
for line in probes.get("meminfo", {}).get("out", "").splitlines():
    k, v = line.split(":", 1)
    mem[k] = int(v.split()[0]) // 1024
doc = {"label": "board", "measured_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
       "summary": {"kernel": probes.get("kernel_release", {}).get("out"),
                   "nft": probes.get("nft_version", {}).get("out") if probes.get("nft_version", {}).get("rc") == 0 else None,
                   "nft_check_iotv2_ok": probes.get("nft_check_iotv2", {}).get("rc") == 0,
                   "nf_tables_loaded": bool(probes.get("nf_tables_loaded", {}).get("out")),
                   "tcpdump": probes.get("tcpdump_version", {}).get("out", "").splitlines()[:1],
                   "python3": probes.get("python3_version", {}).get("out"),
                   "torch_importable": probes.get("torch_import", {}).get("rc") == 0,
                   "torch_wheel_resolves": probes.get("torch_wheel_dryrun", {}).get("rc") == 0,
                   "onnxruntime_importable": probes.get("onnxruntime_import", {}).get("rc") == 0,
                   "mem_total_mb": mem.get("MemTotal"), "mem_available_mb": mem.get("MemAvailable"),
                   "swap_total_mb": mem.get("SwapTotal"), "nproc": probes.get("nproc", {}).get("out")},
       "probes": probes}
out.write_text(json.dumps(doc, indent=2) + "\n")
print(json.dumps(doc["summary"], indent=2))
print(f"written {out}")
PY
