W=/home/user/wayfinder/target/release; cd /tmp/it; rm -f ca.json ca.sqlite3 ca.sqlite3-shm ca.sqlite3-wal log-*
for n in a r b; do ip netns add $n; ip -n $n link set lo up; done
ip link add ea netns a type veth peer name era netns r
ip link add eb netns b type veth peer name erb netns r
for x in "a ea" "r era" "r erb" "b eb"; do set -- $x; ip -n $1 link set $2 up; done
for n in r a b; do ip netns exec $n env RUST_LOG=${L:-info,wayfinder_tap=debug} $W/wayfinder-tap --config n/${n}.yml > log-$n.txt 2>&1 & echo $! > pid-$n; done
for i in $(seq 60); do sleep 1; [ $(grep -c "member added" log-a.txt) -ge 2 ] && [ $(grep -c "member added" log-b.txt) -ge 2 ] && break; done; echo "up after $i s"
