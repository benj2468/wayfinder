"""The docker mesh sim's shaped links and provider state (scripts/topology.py).

A shape applied to the wrong interface, or a bucket too small for a frame, fails
silently: the link stays perfect or carries only pings, and a measurement taken
over it looks plausible. So these tests check the commands, without docker.
"""

import importlib.util
import itertools
import sys
from pathlib import Path

import pytest

_SPEC = importlib.util.spec_from_file_location(
    "topology", Path(__file__).resolve().parent.parent / "topology.py"
)
topology = importlib.util.module_from_spec(_SPEC)
# `@dataclass` resolves its annotations through `sys.modules`.
sys.modules["topology"] = topology
_SPEC.loader.exec_module(topology)


# --- shaped links ------------------------------------------------------------


def test_shape_with_nothing_set_clears_the_link():
    assert topology.Shape().tc_commands("eth1") == []


def test_loss_and_delay_use_netem_alone():
    assert topology.Shape(loss_pct=5, delay_ms=20).tc_commands("eth1") == [
        "tc qdisc add dev eth1 root handle 1: netem delay 20ms loss 5%"
    ]


def test_jitter_is_spread_around_the_delay():
    assert topology.Shape(delay_ms=20, jitter_ms=5).tc_commands("eth1") == [
        "tc qdisc add dev eth1 root handle 1: netem delay 20ms 5ms"
    ]


def test_a_rate_alone_needs_no_netem():
    """A bandwidth cap works on a kernel built without netem."""
    (command,) = topology.Shape(rate_kbit=1000).tc_commands("eth1")
    assert command.startswith("tc qdisc add dev eth1 root handle 1: tbf rate 1000kbit")


def test_a_rate_with_loss_queues_behind_the_loss():
    netem, tbf = topology.Shape(loss_pct=5, rate_kbit=1000).tc_commands("eth1")
    assert netem == "tc qdisc add dev eth1 root handle 1: netem loss 5%"
    assert tbf.startswith("tc qdisc add dev eth1 parent 1:1 handle 10: tbf")


def test_a_rate_queues_a_bounded_time_not_a_bounded_count():
    """A radio drops when it is behind. An unbounded queue would turn
    congestion into seconds of delay instead of the loss it really is."""
    (command,) = topology.Shape(rate_kbit=1000).tc_commands("eth1")
    assert command.endswith(f"latency {topology.SHAPE_QUEUE_MS}ms")


@pytest.mark.parametrize("rate", [64, 1000, 50_000, 1_000_000])
def test_the_bucket_holds_a_whole_frame_at_every_rate(rate):
    """tbf silently drops every packet larger than its bucket, so a slow link
    with a small one carries pings and no data."""
    (command,) = topology.Shape(rate_kbit=rate).tc_commands("eth1")
    burst = int(command.split("burst ")[1].split()[0])
    assert burst >= topology.MAX_WIRE_FRAME


@pytest.mark.parametrize(
    "kwargs",
    [
        {"loss_pct": -1},
        {"loss_pct": 101},
        {"delay_ms": -1},
        {"rate_kbit": -5},
        {"jitter_ms": 5},
    ],
)
def test_impossible_shapes_are_refused(kwargs):
    with pytest.raises(ValueError):
        topology.Shape(**kwargs)


@pytest.mark.parametrize(
    ("text", "kbit"),
    [("500kbit", 500), ("2mbit", 2000), ("1.5mbit", 1500), ("1gbit", 1_000_000)],
)
def test_rates_are_read_in_tc_units(text, kbit):
    assert topology.parse_rate(text) == kbit


@pytest.mark.parametrize("text", ["", "fast", "10", "10mb", "0mbit"])
def test_a_rate_without_a_usable_unit_is_refused(text):
    """`10mb` is megabytes to tc: an eightfold surprise."""
    with pytest.raises(ValueError):
        topology.parse_rate(text)


def test_a_link_is_named_by_its_members_in_either_order():
    links = [["a", "b"], ["b", "c"]]
    assert topology.select_links("a-b", links) == [["a", "b"]]
    assert topology.select_links("c-b", links) == [["b", "c"]]
    assert topology.select_links("all", links) == links


def test_an_unknown_link_is_refused_with_the_ones_that_exist():
    with pytest.raises(ValueError, match="a-b, b-c"):
        topology.select_links("a-c", [["a", "b"], ["b", "c"]])


def test_a_segments_interface_is_found_by_mac_not_by_number():
    """docker numbers `eth*` in its own order, and one of them is the
    management network. Only the MAC ties an interface to a segment."""
    ip_link = (
        "1: lo: <LOOPBACK,UP> mtu 65536 link/loopback 00:00:00:00:00:00 brd 00\n"
        "2: eth0@if15: <BROADCAST,UP> mtu 1500 link/ether aa:00:00:00:00:01 brd ff\n"
        "3: eth1@if16: <BROADCAST,UP> mtu 1500 link/ether aa:00:00:00:00:02 brd ff\n"
    )
    assert topology.interface_with_mac(ip_link, "AA:00:00:00:00:02") == "eth1"
    assert topology.interface_with_mac(ip_link, "aa:00:00:00:00:09") is None


# --- tearing the stack down --------------------------------------------------


def test_the_providers_state_directory_exists_before_docker_mounts_it(
    monkeypatch, tmp_path
):
    """Docker creates a missing bind-mount source as root. The user who ran
    `up` then cannot delete what the provider wrote there, so `down` leaves the
    tree behind and the next `up` fails on it."""

    def ctl(*args, **kwargs):
        for flag, value in itertools.pairwise(args):
            if flag.startswith("--out-"):
                Path(value).write_text("minted")
        return ""

    monkeypatch.setattr(topology, "SIM_CA_DIR", tmp_path / "ca")
    monkeypatch.setattr(topology, "_ctl", ctl)
    monkeypatch.setattr(topology, "_ed_pubkey", lambda output: "key")
    ca_dir, _ = topology.make_identities(["a", "b"], [], "a")
    assert topology.provider_state_dir(ca_dir).is_dir()
