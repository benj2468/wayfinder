W=/home/user/wayfinder/target/debug; cd /run
mkdir -p /var/lib 2>/dev/null
ip link set lo up
for n in a r b; do ip netns add $n; ip -n $n link set lo up; done
ip link add ea netns a type veth peer name era netns r
ip link add eb netns b type veth peer name erb netns r
for x in "a ea" "r era" "r erb" "b eb"; do set -- $x; ip netns exec $1 sysctl -qw net.ipv6.conf.$2.disable_ipv6=1; ip -n $1 link set $2 up; done
start(){ n=$1; shift; ip netns exec $n env RUST_LOG=info,wayfinder_wireguard=debug $W/wayfinder-tap --config /mnt/n/${1:-$n}.yml > /mnt/log-$n${1:+-$1}.txt 2>&1 & eval P$n=$!; }
start r; start a; start b
for i in $(seq 25); do sleep 1; [ -n "$(ip netns exec a wg show wf0 peers 2>/dev/null)" ] && [ -n "$(ip netns exec b wg show wf0 peers 2>/dev/null)" ] && break; done; echo "peers after ${i}s"
[ -z "$(ip netns exec b wg show wf0 peers)" ] && { tail -30 /mnt/log-*.txt; exit; }
sleep 3
BT=$(ip -n b -6 addr show dev wf0 | awk '/fd21/{print $2}' | cut -d/ -f1); AT=$(ip -n a -6 addr show dev wf0 | awk '/fd21/{print $2}' | cut -d/ -f1)
AL=$(ip -n a -6 addr show dev wayfinder0 | awk '/fe80/{print $2}' | cut -d/ -f1)
ip netns exec b ping -c 3 -i 0.3 $AT | tail -2; ip netns exec b ping -c 3 -i 0.3 $AL%wayfinder0 | tail -2
sleep 25; kill $Pb; wait $Pb; date -s @$(( $(date +%s) - 3600 )) ; start b
S=$(cut -d. -f1 /proc/uptime)
for i in $(seq 11); do sleep 18; T=$(( $(cut -d. -f1 /proc/uptime)-S )); echo "t=$T tunnel $(ip netns exec b ping -c2 -W2 $AT 2>&1| grep -o '[0-9]* received\|.*rror.*') plain $(ip netns exec b ping -c2 -W2 $AL%wayfinder0 2>&1| grep -o '[0-9]* received')  a-route-b: $(ip netns exec a $W/wayfinder-ctl --identity /mnt/n/a.seed routes 2>&1 | tail -n +2 | tr '\n' ';' | cut -c1-300)"; done
ip netns exec a wg show wf0; ip netns exec b wg show wf0;
kill $Pa $Pb $Pr
