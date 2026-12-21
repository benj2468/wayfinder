# syntax=docker/dockerfile:1
#
# ROS 2 beside a mesh node, for `scripts/topology.py up --ros`.
#
# Runs in its node's network namespace, which holds two ways to every other
# node: the mesh (`wayfinder0`) and the sim's management network, a plain docker
# bridge. Both middlewares are configured onto the first, because over the second
# ROS works perfectly while Wayfinder carries nothing.
FROM ros:lyrical-ros-base

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        iproute2 \
        ros-lyrical-rmw-zenoh-cpp \
    && rm -rf /var/lib/apt/lists/*

COPY fastdds.xml /etc/wayfinder-ros/fastdds.xml
COPY --chmod=755 ros-env entrypoint.sh /usr/local/bin/

ENTRYPOINT ["entrypoint.sh"]
