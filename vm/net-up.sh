#!/usr/bin/env bash
# vm/net-up.sh: give VMs a network: a virtual cable (tap0), forwarding, NAT, and a firewall that keeps the VM
# off your LAN and off the host itself. Run it in a root shell, from the repo root:
#     vm/net-up.sh <the user that runs rask-host>
# Undo everything with vm/net-down.sh. Isolation rule: a VM may reach the public internet and nothing else.
# rask-host only checks that tap0 exists; it cannot see the firewall, so after a change here, or
# after `nft flush ruleset` or a restart of nftables, run this script again.
#
# The picture:   VM 172.16.0.2 -- tap0 172.16.0.1 (this host) -- forwarding + NAT -- uplink -- internet
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run this in a root shell"; exit 1; }
cd "$(dirname "$0")/.."          # the repo root: the saved forwarding value goes in build/
mkdir -p build

TAP=tap0
HOST_IP=172.16.0.1/30              # our end of the cable. /30 = a network of exactly two machines: this host and the VM (.2)
OWNER=${1:-}                       # the user that runs Firecracker (rask-host): it must be allowed to open the tap device
id -u "$OWNER" >/dev/null 2>&1 || { echo "ERROR: pass the name of the user that runs rask-host, for example: vm/net-up.sh $(logname 2>/dev/null || echo myuser)"; exit 1; }

# 1. Remember how IP forwarding was set, so vm/net-down.sh can put it back. Only the first time: running this script
#    twice must not overwrite the original value with our own "1".
[ -e build/ip_forward.prev ] || cat /proc/sys/net/ipv4/ip_forward > build/ip_forward.prev

# 2. The virtual cable. A tap device is a network port whose other end is a program (Firecracker), not a wire.
#    "user $OWNER" lets Firecracker, running as you and not as root, plug into it.
ip link del "$TAP" 2>/dev/null || true         # start clean if an old one is left over; fine if there is none
ip tuntap add dev "$TAP" mode tap user "$OWNER"
ip addr add "$HOST_IP" dev "$TAP"
ip link set dev "$TAP" up

# 3. Let this host pass packets between interfaces. Off by default: a packet that arrives on tap0 and is meant for
#    the internet would be dropped. With 1 the kernel routes it out through the wifi instead.
sysctl -q -w net.ipv4.ip_forward=1

# 4. The firewall, in our own table "rask" so it never mixes with your rules. Counters on the drop rules
#    let us prove afterwards that the VM really tried, and was refused.
nft delete table inet rask 2>/dev/null || true
nft -f - <<'EOF'
table inet rask {
    # Traffic from the VM to this host itself: refused. The VM has no business talking to the host.
    chain input {
        type filter hook input priority -10; policy accept;
        iifname "tap0" counter drop
    }
    # Traffic from the VM to other machines.
    # - IPv6 is refused (the VM has none).
    # - Anti-spoof: drop any packet leaving tap0 whose source IP is not the VM's own 172.16.0.2.
    # - Inbound: only replies to connections the VM opened may enter tap0.
    # - Private, link-local, loopback, and reserved ranges (LAN, router, cloud metadata at 169.254.x.x)
    #   are refused. The rest, the public internet, is allowed.
    chain forward {
        type filter hook forward priority -10; policy accept;
        iifname "tap0" meta nfproto ipv6 counter drop
        iifname "tap0" ip saddr != 172.16.0.2 counter drop
        oifname "tap0" ct state != { established, related } counter drop
        iifname "tap0" ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/4, 240.0.0.0/4 } counter drop
    }
    # NAT: the VM's address (172.16.0.2) is private, so the internet could not answer it. Rewrite the sender to this
    # host's own address on the way out; the kernel remembers and rewrites the replies back.
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        ip saddr 172.16.0.0/30 masquerade
    }
}
EOF

echo "== tap device:"; ip -br addr show "$TAP"
echo "== ip_forward now: $(cat /proc/sys/net/ipv4/ip_forward) (was: $(cat build/ip_forward.prev))"
echo "== firewall table:"; nft list table inet rask

# 5. ufw is installed on this machine. If it is active, its default is to block forwarded packets, and the VM would
#    get no internet. We only report it; changing your firewall settings is your decision.
if command -v ufw >/dev/null && ufw status | grep -q '^Status: active'; then
    echo
    echo "NOTE: ufw is active and blocks forwarded traffic by default. If the VM has no internet, allow it with:"
    echo "      ufw route allow in on $TAP"
    echo "(vm/net-down.sh does not undo that: remove it with: ufw route delete allow in on $TAP)"
else
    echo "== ufw is not active: nothing to allow"
fi
