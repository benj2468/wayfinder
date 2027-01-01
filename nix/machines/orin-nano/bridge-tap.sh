#!/usr/bin/env bash
# Put the node's TAP in the bridge with the Ethernet port. Run after every start
# of the node, which creates the TAP afresh.
#
#     bridge-tap <tap> <bridge>
set -euo pipefail
tap=$1
br=$2

# The bridge brings mesh members to this host's own sockets, which a RawL2Egress
# never did. Keep them off what trusts the cable: the dashboard, which asks for
# no password, and dnsmasq. Tagged frames go too, since `tcp dport` does not see
# into them and the bridge reads a priority tag. First, so that a kernel that
# refuses the rules never gets the TAP bridged.
nft -f - <<NFT
table bridge wayfinder_mesh
delete table bridge wayfinder_mesh
table bridge wayfinder_mesh {
  chain input {
    type filter hook input priority 0;
    iifname "$tap" ether type { 8021q, 8021ad } drop
    iifname "$tap" tcp dport { 53, 8080 } drop
    iifname "$tap" udp dport { 53, 67 } drop
  }
}
NFT

# Only this node's mesh address is sealed for end to end, so the host has to
# send from it, not from the Ethernet port's.
mac=$(ip -o link show dev "$tap" | sed 's/.*link\/ether \([0-9a-f:]*\).*/\1/')
ip link set dev "$br" address "$mac"
ip link set dev "$tap" master "$br" up

# A bridge port takes no traffic of its own, so the node's computed address
# (design 70 §3.6) moves to the bridge.
for old in $(ip -6 -o addr show dev "$br" | awk '$4 ~ /^fd21:a70d:469e:/ { print $4 }'); do
  ip addr del "$old" dev "$br"
done
for new in $(ip -6 -o addr show dev "$tap" | awk '$4 ~ /^fd21:a70d:469e:/ { print $4 }'); do
  ip addr del "$new" dev "$tap"
  ip addr add "$new" dev "$br" nodad
done
