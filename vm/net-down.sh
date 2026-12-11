#!/usr/bin/env bash
# vm/net-down.sh: undo vm/net-up.sh: show the firewall counters, remove our firewall table and the tap device,
# put IP forwarding back as it was. Run it in a root shell, from the repo root. It does not touch any rule that is not ours.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run this in a root shell"; exit 1; }
cd "$(dirname "$0")/.."          # the repo root: the saved forwarding value is in build/

# The counters show how many packets the VM sent that we refused: proof the isolation rules were hit.
echo "== firewall counters (packets and bytes refused):"
nft list table inet rask 2>/dev/null | grep -E 'counter|drop' || echo "(no rask table)"

nft delete table inet rask 2>/dev/null || true    # only our table
ip link del tap0 2>/dev/null || true               # the cable; fine if it is already gone

# Put forwarding back to the value saved by vm/net-up.sh (0 if there is no saved value).
sysctl -q -w net.ipv4.ip_forward="$(cat build/ip_forward.prev 2>/dev/null || echo 0)"
rm -f build/ip_forward.prev

echo "== done. ip_forward is $(cat /proc/sys/net/ipv4/ip_forward); tap0 and the rask table are gone."
