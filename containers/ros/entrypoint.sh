#!/bin/bash
# Hold a node's ROS 2 container open, running the Zenoh router if it needs one.
#
# MESH_IP is this node's address on the mesh; MESH_PEERS the addresses of the
# routers to join, space separated.
set -eu

# The node creates its TAP after this container can already have started. Errors
# are left visible: they stop within a second or two, or explain why not.
until ip -4 addr show dev wayfinder0 | grep -q "inet ${MESH_IP}/"; do
  sleep 0.2
done

if [ "$RMW_IMPLEMENTATION" != rmw_zenoh_cpp ]; then
  exec sleep infinity
fi

# ROS processes reach their own router over loopback, and routers reach each
# other over the mesh. Listening on the mesh address rather than on every one
# keeps the management network out of it.
peers=""
for ip in $MESH_PEERS; do
  peers="${peers:+$peers,}\"tcp/$ip:7447\""
done
export ZENOH_CONFIG_OVERRIDE="listen/endpoints=[\"tcp/127.0.0.1:7447\",\"tcp/$MESH_IP:7447\"];connect/endpoints=[$peers]"
exec ros-env ros2 run rmw_zenoh_cpp rmw_zenohd
