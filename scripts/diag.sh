#!/usr/bin/env bash
# TEMPORARY: repeat the zenoh half of ros-mesh-smoke.sh and keep evidence.
set -uo pipefail
cd "$(dirname "$0")/.."
mkdir -p evidence
receives() {
  docker exec wf-r1-ros ros-env timeout -k 5 "$1" ros2 topic echo --once /mesh_smoke std_msgs/msg/String 2>/dev/null | grep -q "over the mesh"
}
state() {
  for n in d1 m1 r1; do
    echo "--- $n $(date -u +%T.%N)"
    docker exec "wf-$n" sh -c 'ip neigh; tc -s qdisc show; ip -s link show wayfinder0' 2>&1
  done
}
for round in 1 2 3; do
  python3 scripts/topology.py up --ros zenoh >/tmp/up.log 2>&1
  for _ in $(seq 60); do docker exec wf-d1 ping -I wayfinder0 -c1 -W1 10.0.0.3 >/dev/null 2>&1 && break; sleep 1; done
  docker exec -d wf-d1-ros ros-env timeout 900 ros2 topic pub --rate 5 /mesh_smoke std_msgs/msg/String "{data: over the mesh}"
  receives 60 && echo "round $round delivered"
  for try in 1 2 3 4; do
    f=evidence/$round-$try
    docker pause wf-m1 >/dev/null; sleep 2; receives 10 && echo "HEARD WHILE PAUSED"; docker unpause wf-m1 >/dev/null
    receives 60 || echo "did not resume"
    state >"$f.before"
    timeout 25 sudo tcpdump -ni any -w "$f.pcap" -s 96 'icmp or arp or ether proto 0x4305' 2>/dev/null &
    sleep 0.3
    python3 scripts/topology.py shape m1-r1 --loss 20 --delay 5 >/dev/null
    docker exec wf-d1 ping -D -O -I wayfinder0 -c 200 -i 0.02 10.0.0.3 >"$f.ping" 2>&1
    state >"$f.after"
    lost=$(sed -nE 's/.* ([0-9.]+)% packet loss.*/\1/p' "$f.ping")
    echo "round $round try $try lost $lost% $(date -u +%T)"
    sudo pkill tcpdump; wait
    if awk "BEGIN{exit !($lost < 60 && $lost > 10)}"; then rm -f "$f.pcap"; else
      echo "CAUGHT"; docker exec wf-d1 ping -D -O -I wayfinder0 -c 500 -i 0.02 10.0.0.3 >"$f.ping2" 2>&1; state >"$f.after2"
    fi
    python3 scripts/topology.py shape m1-r1 --clear >/dev/null || python3 scripts/topology.py shape m1-r1 >/dev/null
    sleep 3
  done
  for n in d1 m1 r1; do docker logs "wf-$n" >"evidence/$round-$n.log" 2>&1; done
  python3 scripts/topology.py down >/dev/null 2>&1
done
sudo chown -R "$USER" evidence
