#!/usr/bin/env bash
# TEMPORARY: repeat the zenoh half of ros-mesh-smoke.sh and print evidence.
# Usage: diag.sh <copy>; odd copies shape the link, even ones leave it perfect.
set -uo pipefail
cd "$(dirname "$0")/.."
mkdir -p evidence
receives() {
  docker exec wf-r1-ros ros-env timeout -k 5 "$1" ros2 topic echo --once /mesh_smoke std_msgs/msg/String 2>/dev/null | grep -q "over the mesh"
}
for round in 1 2 3 4; do
  python3 scripts/topology.py up --ros zenoh >/tmp/up.log 2>&1
  for _ in $(seq 60); do docker exec wf-d1 ping -I wayfinder0 -c1 -W1 10.0.0.3 >/dev/null 2>&1 && break; sleep 1; done
  docker exec -d wf-d1-ros ros-env timeout 900 ros2 topic pub --rate 5 /mesh_smoke std_msgs/msg/String "{data: over the mesh}"
  receives 60
  for try in 1 2 3; do
    f=evidence/$round-$try
    t0=$(date -u +%FT%TZ)
    docker pause wf-m1 >/dev/null; sleep 2; receives 10 && echo "HEARD WHILE PAUSED"
    docker exec wf-d1 ping -D -O -I wayfinder0 -w 25 -i 0.05 10.0.0.3 >"$f.ping" 2>&1 &
    p=$!
    ( for _ in $(seq 24); do echo "$(date +%s.%N | cut -c1-14) d1:$(docker exec wf-d1 ip neigh show dev wayfinder0 | tr '\n' ';') r1:$(docker exec wf-r1 ip neigh show dev wayfinder0 | tr '\n' ';')"; sleep 0.7; done ) >"$f.neigh" 2>&1 &
    q=$!
    sleep 0.3
    u=$(date +%s.%N); docker unpause wf-m1 >/dev/null
    receives 60 || echo "did not resume"; r=$(date +%s.%N)
    [ $(($1 % 2)) = 1 ] && python3 scripts/topology.py shape m1-r1 --loss 20 --delay 5 >/dev/null
    wait $p $q
    if ! python3 - "$f.ping" "$u" "$r" "$round.$try" <<'P'
import re,sys
t=[float(m[1]) for m in re.finditer(r"\[([\d.]+)\] \d+ bytes from",open(sys.argv[1]).read())]
u,r=float(sys.argv[2]),float(sys.argv[3])
gaps=[(round(a-u,2),round(b-a,2)) for a,b in zip(t,t[1:]) if b-a>0.8]
print("trial",sys.argv[4],"first reply",round(t[0]-u,2) if t else None,"delivery",round(r-u,2),"replies",len(t),"gaps",gaps)
sys.exit(bool(gaps) or not t)
P
    then
      echo "CAUGHT unpause=$u resumed=$r"; cat "$f.neigh"
      for n in d1 m1 r1; do echo "--- $n"; docker logs --since "$t0" "wf-$n" 2>&1 | sed -E 's/\x1b\[[0-9;]*m//g; s/run_once\{now=([^ ]*) ident=[0-9a-f:]+\}/\1/' | cut -c1-260 | tail -60; done
    fi
    python3 scripts/topology.py shape m1-r1 >/dev/null
    sleep 2
  done
  python3 scripts/topology.py down >/dev/null 2>&1
done
