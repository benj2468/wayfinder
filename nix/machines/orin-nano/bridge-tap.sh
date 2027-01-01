#!/usr/bin/env bash
# Put the node's TAP in the bridge with the Ethernet port. Run after every start
# of the node, which creates the TAP afresh.
#
#     bridge-tap <tap> <bridge>
set -euo pipefail
tap=$1
br=$2

# Only this node's mesh address is sealed for end to end, so the host has to
# send from it, not from the Ethernet port's.
mac=$(ip -o link show dev "$tap" | sed 's/.*link\/ether \([0-9a-f:]*\).*/\1/')

# First, so that a kernel that refuses the rules never gets the TAP bridged.
#
# prerouting: the node takes any frame from `mac` as the host's own and seals it
# as this node, so no other port may use that address, nor a computed one.
#
# input: the bridge brings mesh members to this host's own sockets, which a
# RawL2Egress never did. Keep them off what trusts the cable (the dashboard,
# which asks for no password, dnsmasq, and root's password login) and off its
# routes. Tagged frames go too, since `tcp dport` does not see into them and the
# bridge reads a priority tag.
nft -f - <<NFT
table bridge wayfinder_mesh
delete table bridge wayfinder_mesh
table bridge wayfinder_mesh {
  chain prerouting {
    type filter hook prerouting priority 0;
    iifname != "$tap" ether saddr $mac drop
    iifname != "$tap" ip6 saddr fd21:a70d:469e::/48 drop
  }
  chain input {
    type filter hook input priority 0;
    iifname "$tap" ether type { 8021q, 8021ad } drop
    iifname "$tap" tcp dport { 22, 53, 8080 } drop
    iifname "$tap" udp dport { 53, 67 } drop
    iifname "$tap" icmpv6 type { nd-router-advert, nd-redirect } drop
  }
}
NFT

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
