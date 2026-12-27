W=/home/user/wayfinder/target/release; cd /run
mkdir -p /var/lib 2>/dev/null
ip link set lo up
for n in a r b; do ip netns add $n; ip -n $n link set lo up; done
ip link add ea netns a type veth peer name era netns r
ip link add eb netns b type veth peer name erb netns r
for x in "a ea" "r era" "r erb" "b eb"; do set -- $x; ip netns exec $1 sysctl -qw net.ipv6.conf.$2.disable_ipv6=1; ip -n $1 link set $2 up; done
A6() { ip -n $1 -6 addr show dev $2 | awk '/fd21/{print $2}' | cut -d/ -f1; }
for mode in inline kernel; do
echo "=== $mode"; rm -f /run/ca*
if [ $mode = inline ]; then WG='{inline: true}'; D=wayfinder0; else WG='{}'; D=wfe0; fi
for x in "a 1" "b 2"; do set -- $x; sed "s/ip_address[^}]*wireguard: {inline: true}/ip_address: 10.9.0.$2, wireguard: $WG/; s#/tmp/it/n#/tmp/it/n#" /tmp/it/n/$1.yml > /run/$1.yml; done
sed 's/, wireguard: {inline: true}//; s#/tmp/it/ca.json#/run/ca.json#' /tmp/it/n/r.yml > /run/r.yml
grep egress /run/a.yml
for n in r a b; do ip netns exec $n env RUST_LOG=info $W/wayfinder-tap --config /run/$n.yml > /run/log-$n 2>&1 & eval P$n=$!; done
sleep 25
T=$(A6 b $D); echo "b is $T"
ip netns exec r tcpdump -i erb -w /run/$mode.pcap -U 2>/dev/null & TD=$!; sleep 2
ip netns exec a ping -c 3 $T | tail -3
[ $mode = inline ] && { ip netns exec a ping -c 3 10.9.0.2 | tail -2; ip netns exec a ip neigh show dev wayfinder0; }
kill $TD; sleep 1
python3 - /run/$mode.pcap <<'P'
import struct,sys,collections
d=open(sys.argv[1],'rb').read();o=24;c=collections.Counter()
while o<len(d):
    l=struct.unpack('<I',d[o+8:o+12])[0];p=d[o+16:o+16+l];o+=16+l
    if b'\x86\xdd' in p[14:60] and p.find(b'\x87\x00')>0 and l<200: c['neighbour lookup?']+=1
    c['frames']+=1
print(dict(c))
P
for i in 1 2; do ip netns exec b timeout 40 python3 /tmp/it/tcp.py s & S=$!; sleep 2; ip netns exec a timeout 30 python3 /tmp/it/tcp.py c $([ $mode = inline ] && echo 10.9.0.2 || echo $T) 6; wait $S; done
kill $Pa $Pb $Pr; sleep 3
done
