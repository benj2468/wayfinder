W=/home/user/wayfinder/target/debug; cd /run
mkdir -p /var/lib 2>/dev/null
ip link set lo up
for n in a r b; do ip netns add $n; ip -n $n link set lo up; done
ip link add ea netns a type veth peer name era netns r
ip link add eb netns b type veth peer name erb netns r
for x in "a ea" "r era" "r erb" "b eb"; do set -- $x; ip netns exec $1 sysctl -qw net.ipv6.conf.$2.disable_ipv6=1; ip -n $1 link set $2 up; done
start(){ n=$1; shift; ip netns exec $n env RUST_LOG=info,wayfinder_wireguard=debug $W/wayfinder-tap --config /mnt/n/${1:-$n}.yml >> /mnt/log-$n${1:+-$1}.txt 2>&1 & eval P$n=$!; }
start r; start a; start b
for i in $(seq 25); do sleep 1; [ -n "$(ip netns exec a wg show wf0 peers 2>/dev/null)" ] && [ -n "$(ip netns exec b wg show wf0 peers 2>/dev/null)" ] && break; done; echo "peers after ${i}s"
[ -z "$(ip netns exec b wg show wf0 peers)" ] && { tail -30 /mnt/log-*.txt; exit; }
sleep 3
for n in a b; do echo "--- $n"; ip -n $n -d link show wf0 | head -5; ip -n $n -6 addr show dev wf0; ip -n $n -6 route show dev wf0; ip -n $n neigh show nud permanent; ip netns exec $n wg show wf0; done
sleep 2
BT=$(ip -n b -6 addr show dev wf0 | awk '/fd21/{print $2}' | cut -d/ -f1)
ip netns exec a ping -c 3 -i 0.3 $BT | tail -2
for n in a b; do echo "-- $n"; ip netns exec $n wg show wf0 allowed-ips;ip -n $n neigh show nud permanent; done
BM=$(ip -n b link show wayfinder0 | awk '/ether/{print $2}')
ip netns exec r $W/wayfinder-ctl --identity /mnt/n/r.seed provider revoke --mac $BM
for i in $(seq 25); do sleep 1; ip netns exec a wg show wf0 allowed-ips | grep -q $BT || { echo "B gone from A after ${i}s"; break; }; done
ip netns exec a wg show wf0 allowed-ips; ip netns exec a ping -c 2 -W1 $BT 2>&1
kill $Pa $Pb $Pr
