#!/bin/sh
# Load the generated nftables text into a kernel, inside a throwaway network namespace only.
# Linux with nft, python3 and unprivileged user namespaces (or run as root). NOT run yet: left for the coordinator,
# because the WSL testbed was capturing. Usage: sh gateway/enforcement/check_nft.sh
# The host's rules are never touched: everything runs after `unshare --net`, and the inner part stops if it sees any interface but lo.
set -eu
cd "$(dirname "$0")/../.."
if [ "${1:-}" != inner ]; then
    outer=$(readlink /proc/self/ns/net)
    exec unshare --user --map-root-user --net env OUTER_NS="$outer" sh gateway/enforcement/check_nft.sh inner
fi
[ "$(readlink /proc/self/ns/net)" != "${OUTER_NS:?}" ] || { echo "not in a new network namespace, stopping"; exit 1; }
[ "$(tail -n +3 /proc/net/dev | cut -d: -f1 | tr -d ' ' | sort -u)" = lo ] || { echo "interfaces other than lo, stopping"; exit 1; }

gen() { python3 -c "
import sys; sys.path.insert(0, 'gateway')
from enforcement.nft_dryrun import bootstrap, render
d = {'src_ip': '10.10.1.66'}
print('\n'.join({'boot': bootstrap, 'limit': lambda: render({**d, 'action': 'rate_limit', 'duration_s': 60}),
    'short': lambda: render({**d, 'action': 'isolate_device', 'duration_s': 2}),
    'log': lambda: render({**d, 'action': 'log_only', 'duration_s': 30}), 'block': lambda: render({**d, 'action': 'block_temp', 'duration_s': 300}),
    'release': lambda: render({**d, 'action': 'allow', 'release': True})}[sys.argv[1]]()))" "$1"; }
load() { gen "$1" | nft -c -f - && gen "$1" | nft -f -; }
count() { nft list set inet iotv2 "$1" | grep -c '10\.10\.1\.66' || true; }
want() { [ "$(count "$1")" = "$2" ] || { echo "FAIL $3"; nft list table inet iotv2; exit 1; }; echo "ok $3"; }

nft --version
load boot; load limit; load boot
[ "$(nft list chain inet iotv2 forward | grep -c 'saddr @limited')" = 1 ] || { echo "FAIL rules doubled"; exit 1; }
want limited 1 "a second bootstrap keeps the live restriction and does not double the rules"
load limit; want limited 1 "the same restriction twice is one element"
load log; load block; load release; load release
for s in logged limited blocked isolated; do want $s 0 "release empties $s, also when it was empty"; done
load short; want isolated 1 "isolation loaded"; sleep 4; want isolated 0 "the kernel lifts it after its timeout"
echo "all nftables checks passed"
