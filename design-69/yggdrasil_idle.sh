#!/bin/bash
# idle bytes: N yggdrasil nodes on one IPv4 segment, every pair peered over TCP (what LAN discovery would build)
N=$1; T=$2; t=a$N; cd /tmp/ygg
ip netns add ${t}s; ip -n ${t}s link add br0 type bridge; ip -n ${t}s link set br0 up
P=()
for i in $(seq $N); do n=$t$i; ip netns add $n; ip link add e0 netns $n type veth peer name p$i netns ${t}s
 ip -n ${t}s link set p$i master br0 up; ip -n $n link set lo up; ip -n $n addr add 10.9.0.$i/24 dev e0; ip -n $n link set e0 mtu 1420 up
 bin/yggdrasil -genconf -json | python3 -c "
import json,sys;c=json.load(sys.stdin);c.update(AdminListen='none',IfName='none',MulticastInterfaces=[],Listen=['tcp://0.0.0.0:9001'],Peers=['tcp://10.9.0.%d:9001'%j for j in range(1,$i)]);json.dump(c,open('$n.json','w'))"
done
for i in $(seq $N); do ip netns exec $t$i bin/yggdrasil -useconffile $t$i.json >$t$i.log 2>&1 & P+=($!); done
tot(){ s=0;p=0;for i in $(seq $N);do read a b < <(ip netns exec $t$i cat /sys/class/net/e0/statistics/tx_bytes /sys/class/net/e0/statistics/tx_packets|xargs);s=$((s+a));p=$((p+b));done;echo $s $p;}
sleep 30; a=($(tot)); sleep $T; b=($(tot))
echo "N=$N first30s=${a[0]}B then $(( (b[0]-a[0])/T )) B/s, $(( (b[1]-a[1])/T )) frames/s all nodes; peer connects logged: $(cat $t[0-9]*.log | grep -c 'Connected')"
kill "${P[@]}"; wait 2>/dev/null; for i in $(seq $N); do ip netns del $t$i; done; ip netns del ${t}s
