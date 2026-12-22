#!/usr/bin/env bash
# Check that ROS 2 really crosses the docker mesh, on each middleware.
#
#   scripts/ros-mesh-smoke.sh [fastdds] [zenoh]     # default: both
#
# Uses the default topology, d1 — m1 — r1, where m1 is the only mesh path
# between the ends. Delivery alone proves nothing, since the sim's management
# network joins every node directly; delivery that stops while m1 is paused
# does. Then checks that a shaped link loses frames.
#
# Needs what `topology.py up` needs, and a kernel with netem. Tears the stack
# down when it finishes, pass or fail.
set -euo pipefail
cd "$(dirname "$0")/.."

topology() { python3 scripts/topology.py "$@"; }
fail() {
  echo "FAIL: $*" >&2
  exit 1
}
trap 'topology down >/dev/null 2>&1' EXIT

ping_r1() { docker exec wf-d1 ping -I wayfinder0 "$@" 10.0.0.3; }

# Whether r1 receives one of d1's messages within $1 seconds. Judged on what was
# printed, not on the exit status: with the mesh down, a Zenoh process can hang
# on its way out and has to be killed. The timeout runs inside the container
# because killing `docker exec` would leave the subscriber there.
receives() {
  local heard
  heard=$(docker exec wf-r1-ros ros-env timeout -k 5 "$1" \
    ros2 topic echo --once /mesh_smoke std_msgs/msg/String 2>/dev/null) || true
  [[ $heard == *"over the mesh"* ]]
}

# The loss, in percent, of a burst of pings from d1 to r1: `burst <count>
# <interval>`. Empty if ping printed no summary.
burst() {
  ping_r1 -q -c "$1" -i "$2" -W 1 2>/dev/null |
    sed -nE 's/.* ([0-9.]+)% packet loss.*/\1/p' || true
}

[ $# -gt 0 ] || set -- fastdds zenoh
for rmw in "$@"; do
  echo "== $rmw"
  topology up --ros "$rmw"

  for _ in $(seq 60); do
    ping_r1 -c 1 -W 1 >/dev/null 2>&1 && break
    sleep 1
  done
  ping_r1 -c 1 -W 2 >/dev/null || fail "d1 never reached r1 over the mesh"

  docker exec -d wf-d1-ros ros-env timeout 300 \
    ros2 topic pub --rate 5 /mesh_smoke std_msgs/msg/String "{data: over the mesh}"
  receives 60 || fail "$rmw: r1 heard nothing from d1"
  echo "ok: delivered through the relay"

  docker pause wf-m1 >/dev/null
  # Whatever was in flight when the relay stopped.
  sleep 2
  if receives 10; then
    fail "$rmw: r1 heard d1 with the relay paused, so ROS is not using the mesh"
  fi
  docker unpause wf-m1 >/dev/null
  echo "ok: nothing delivered while the relay was paused"

  receives 60 || fail "$rmw: delivery did not resume with the relay"
  echo "ok: delivery resumed"

  # The loss check below measures the shape only if d1 already has its route
  # back. A ROS message getting through does not show that: Zenoh's TCP can
  # land a retransmission the moment one frame crosses, long before d1 and r1
  # have relearned m1, and a route still being relearned while the link loses
  # 20% of its OGMs drops nearly every ping. So wait for a 5 s burst to cross
  # the unshaped link without a loss, which spans several OGM rounds.
  settled=
  for try in $(seq 20); do
    if [[ $(burst 50 0.1) == 0 ]]; then
      settled=$try
      break
    fi
    sleep 1
  done
  [ -n "$settled" ] || fail "$rmw: d1's route to r1 never settled after the relay came back"
  echo "ok: the route settled (burst $settled)"

  # 20% each way loses 36% of round trips; 10% is far below chance.
  topology shape m1-r1 --loss 20 --delay 5
  lost=$(burst 200 0.02)
  awk -v lost="$lost" 'BEGIN { exit !(lost > 10 && lost < 90) }' ||
    fail "a link shaped to lose 20% each way lost ${lost:-?}% of pings"
  echo "ok: the shaped link lost $lost% of pings"

  topology down
done
