"""`sim/scenarios/live_joined.py`: two meshes joined by two Linux routers
running keepalived (design 65 §2).

The scene and the keepalived settings are checked on the simulated clock. The
one test that pings across real kernel interfaces skips without root (or a
user namespace that gives it), `/dev/net/tun`, iproute2, ping and keepalived.
"""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

import pytest

pytest.importorskip("simpy")

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scenarios"))

import live_joined


@pytest.mark.parametrize("seed", range(3))
def test_each_host_reaches_both_routers_of_its_own_mesh_only(seed):
    sim = live_joined.build_simulation(seed)
    sim.run(until_s=live_joined.WARMUP_S)

    for host, mesh in (("a", "A"), ("b", "B")):
        for router in "xy":
            assert sim.route_path(host, f"{router}{mesh.lower()}") is not None
    # The meshes share no radio, so nothing crosses but IP through a router.
    assert sim.route_path("a", "xb") is None
    assert sim.route_path("b", "xa") is None


def test_cutting_a_router_takes_both_its_radios():
    sim = live_joined.build_simulation(0, cut_router_s=live_joined.WARMUP_S + 5.0)
    sim.run(until_s=live_joined.WARMUP_S + 25.0)

    assert sim.route_path("a", "xa") is None
    assert sim.route_path("b", "xb") is None
    assert sim.route_path("a", "ya") is not None
    assert sim.route_path("b", "yb") is not None


def test_keepalived_syncs_both_meshes_and_talks_unicast_to_its_peer():
    conf = live_joined.keepalived_conf("x")

    assert "vrrp_sync_group" in conf
    for mesh, interface in (("A", "mesh0"), ("B", "mesh1")):
        assert f"vrrp_instance {mesh} " in conf
        assert f"interface {interface}" in conf
    # Multicast adverts would be flooded to every radio; unicast reaches the
    # one peer.
    assert "unicast_peer { 10.1.0.3 }" in conf
    assert "unicast_peer { 10.2.0.3 }" in conf
    assert "virtual_ipaddress { 10.1.0.254/24 }" in conf
    assert "nopreempt" in conf
    assert "priority 150" in conf
    assert "priority 100" in live_joined.keepalived_conf("y")


needs_namespaces = pytest.mark.skipif(
    not (
        sys.platform == "linux"
        and os.geteuid() == 0
        and os.path.exists("/dev/net/tun")
        and shutil.which("ip")
        and shutil.which("ping")
        and shutil.which("keepalived")
    ),
    reason="needs root, /dev/net/tun, ip, ping and keepalived",
)


@needs_namespaces
def test_ping_crosses_and_survives_losing_the_active_router():
    result = live_joined.run_live(
        30.0, cut_router_s=12.0, prefix=f"wfj{os.getpid() % 10000}"
    )

    assert result.replies > 150, result
    assert result.ttl == 63, result  # one IP hop: it was routed, not bridged
    assert result.longest_gap_s < 10.0, result
    assert result.report.kept_up, result
