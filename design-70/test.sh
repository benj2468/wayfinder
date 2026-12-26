uname -r; cd /run; date
python3 - <<'P'
import hashlib,base64
for n,b in(("a",1),("b",2),("c",3)):
    k=hashlib.blake2s(b"wayfinder-x25519-v1"+bytes([b])*32).digest()
    open(n+".key","w").write(base64.b64encode(k).decode()+"\n")
P
for n in a b c; do wg pubkey < $n.key > $n.pub; echo "$n $(cat $n.pub)"; done
MACa=02:11:22:33:44:0a MACb=02:11:22:33:44:0b MACc=02:11:22:33:44:0c
LLa=fe80::11:22ff:fe33:440a LLb=fe80::11:22ff:fe33:440b LLc=fe80::11:22ff:fe33:440c
ip link add br0 type bridge mcast_snooping 0; ip link set br0 addrgenmode none up
mk(){ n=$1; m=MAC$n l=LL$n; ip netns add $n; ip link add tap$n type veth peer name tap netns $n; ip link set tap$n addrgenmode none
 [ -n "$2" ] || ip link set tap$n master br0; ip link set tap$n up
 ip -n $n link set lo up; ip -n $n link set tap addrgenmode none address ${!m} mtu 1411; ip -n $n link set tap up; ip -n $n addr add ${!l}/64 dev tap nodad; wgup $n; }
wgup(){ n=$1; ip -n $n link add wf type wireguard; ip netns exec $n wg set wf listen-port 51820 private-key $n.key; ip -n $n addr add fd00::$n/128 dev wf; ip -n $n link set wf mtu 1331 up; ip -n $n route add fd00::/8 dev wf; }
peer(){ p=$2 m=MAC$2 l=LL$2; ip -n $1 neigh replace ${!l} lladdr ${!m} dev tap nud permanent; ip netns exec $1 wg set wf peer $(cat $p.pub) endpoint "[${!l}%tap]:51820" allowed-ips fd00::$p/128; }
cap(){ timeout $1 tcpdump -nni br0 -e -w $2.pcap 2>/dev/null & sleep 2; }
show(){ echo "-- $1: $(tcpdump -nnr $1.pcap 2>/dev/null | wc -l) frames"; tcpdump -enr $1.pcap 2>/dev/null | sed -E 's/^\S+ //' | cut -c1-190 | head -${2:-12}; }
pg(){ ip netns exec $1 ping -6 -c ${3:-1} -W 4 -i 0.3 ${4:-} fd00::$2 2>&1 | grep -E "bytes from|loss|key|unreach" ; }
for n in a b c; do mk $n; done; sleep 5
for x in a b; do for y in a b; do [ $x = $y ] || peer $x $y; done; done
echo "=== T1 peers added, idle 30s"; cap 34 idle; for x in a b c; do for y in a b c; do [ $x = $y ] || peer $x $y; done; done; sleep 34; show idle
echo "=== T2 first contact"; cap 20 ping; pg a b 3 "-s 56"; sleep 19; show ping
for s in 1 100 1283; do cap 5 s$s; pg a b 1 "-s $s"; sleep 5; show s$s 2; done
echo "=== T3 no peer"; ip netns exec a wg set wf peer $(cat c.pub) remove; cap 6 nopeer; pg a c; sleep 5; show nopeer
echo "=== T4 revoke b at a only"; pg b a; ip netns exec a wg set wf peer $(cat b.pub) remove; cap 14 rev; pg b a 2; pg a b; sleep 8; show rev; peer a b
echo "=== T5 idle, then b restarts 1h in the past"
pg b a; sleep 14; ip -n b link del wf; date -s "-1 hour" >/dev/null; wgup b; peer b a
ip netns exec b ping -6 -c 30 -i 1 -W 1 fd00::a | grep loss
echo "a sends once:"; ip netns exec a ping -6 -c 3 -i 1 -W 1 fd00::b | grep loss; echo "b sends again:"; ip netns exec b ping -6 -c 3 -i 1 -W 1 fd00::a | grep loss
echo "=== T5b a drops and re-adds b"; ip netns exec a wg set wf peer $(cat b.pub) remove; peer a b; ip netns exec b ping -6 -c 10 -i 1 -W 1 fd00::a | grep loss
echo "=== T6 short headers"; for n in a b; do ip netns del $n; done; sleep 1; mk a x; mk b x; ip link set tapa mtu 1500; ip link set tapb mtu 1500; for n in a b; do ip netns exec $n ethtool -K tap tx off gso off >/dev/null 2>&1; done
python3 -u /mnt/elide.py tapa tapb > el.txt 2>&1 & sleep 4; peer a b; peer b a; pg a b 3; pg b a 1 "-s 1283"; pg a b 1 "-s 1283"; cat el.txt
