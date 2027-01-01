#!/usr/bin/env bash
# Checks bridge-tap.sh in a throwaway network namespace, with a veth standing in
# for the TAP so that a "mesh peer" can talk through it. Needs no root:
#     unshare -rnm bash nix/machines/orin-nano/bridge-tap-test.sh
# Wants ip, nft, python3 and curl on PATH.
set -euo pipefail
script=$(dirname "$0")/bridge-tap.sh

mount -t tmpfs tmpfs /run
ip link set lo up
ip netns add peer
ip link add br0 type bridge
ip link set br0 up
ip addr add 10.9.0.1/24 dev br0
ip link add wayfinder0 address 02:00:00:00:00:07 type veth peer name mesh netns peer
ip -n peer addr add 10.9.0.2/24 dev mesh
ip -n peer link set mesh up
ip addr add fd21:a70d:469e::7/48 dev wayfinder0 nodad
# Left by a run under another identity.
ip addr add fd21:a70d:469e::dead/48 dev br0 nodad

# Twice: it runs again on every restart of the node.
bash "$script" wayfinder0 br0
ip addr add fd21:a70d:469e::7/48 dev wayfinder0 nodad
bash "$script" wayfinder0 br0

fail() { echo "FAIL: $1" >&2; exit 1; }
ip -o link show dev wayfinder0 | grep -q 'master br0' || fail "not bridged"
ip -o link show dev br0 | grep -q '02:00:00:00:00:07' || fail "bridge has another MAC"
ip -6 -o addr show dev br0 | grep -q 'fd21:a70d:469e::7/48' || fail "computed address not on br0"
ip -6 -o addr show dev br0 | grep -q '::dead' && fail "stale address kept"
ip -6 -o addr show dev wayfinder0 | grep -q fd21 && fail "computed address left on the port"

for port in 8080 7700; do
  python3 -m http.server "$port" --bind 10.9.0.1 >/dev/null 2>&1 &
done
trap 'kill $(jobs -p) 2>/dev/null' EXIT
sleep 1
get() { ip netns exec peer curl -s -m 2 -o /dev/null "http://10.9.0.1:$1/"; }
get 7700 || fail "management API unreachable from the mesh"
get 8080 && fail "dashboard reachable from the mesh"
curl -s -m 2 -o /dev/null http://10.9.0.1:8080/ || fail "dashboard unreachable locally"
echo PASS
