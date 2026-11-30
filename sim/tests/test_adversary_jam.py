"""An adversary can jam: a noise source with the adversary's position, name and
energy budget, rather than a free-standing `Jammer` that costs nothing."""

from __future__ import annotations

import pytest

pytest.importorskip("simpy")

import wayfinder_py as wf
from wayfinder_sim import forge
from wayfinder_sim.adversary import Adversary
from wayfinder_sim.channel import FreeSpacePathLoss
from wayfinder_sim.medium import FixedRate, Medium
from wayfinder_sim.mobility import Static, Vec3
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.topology import pair, shared_lan

FAST = (50, 500)
RADIO = FreeSpacePathLoss(tx_power_dbm=14.0, noise_sigma_db=0.0, delivery_steepness=5.0)
_BITRATE = 10_000
_MEDIUM = Medium(FixedRate(bitrate_bps=_BITRATE))
_GHOST = wf.PyMac(bytes((2, 0, 0, 0, 0, 0x66)))
_FRAME = forge.link_frame(wf.PyMac.BROADCAST, _GHOST, b"marker" * 20)
_AIRTIME_S = len(_FRAME) * 8 / _BITRATE


def _at(x: float) -> Static:
    return Static(Vec3(x, 0.0, 0.0))


def _pair_sim() -> Simulation:
    nodes = [
        Node("a", mobility=_at(0.0), trickle=FAST),
        Node("b", mobility=_at(200.0), trickle=FAST),
    ]
    return Simulation(nodes, shared_lan(["a", "b"], RADIO), seed=0)


def _quiet_pair() -> Simulation:
    """Two members on a contended link that leave the air empty."""
    nodes = [
        Node("a", mobility=_at(0.0), trickle=(60_000, 60_000)),
        Node("b", mobility=_at(100.0), trickle=(60_000, 60_000)),
    ]
    link = pair("a", "b", FreeSpacePathLoss(noise_sigma_db=0.0), medium=_MEDIUM)
    return Simulation(nodes, [link], seed=1)


def test_a_jamming_adversary_silences_a_link_while_it_jams():
    sim = _pair_sim()
    eve = Adversary("eve", _at(210.0))
    flow = sim.stream("a", "b", rate_hz=10, start_s=3.0, duration_s=12.0)
    sim.jam(eve, power_dbm=20.0, start_s=6.0, duration_s=4.0)
    sim.run(until_s=16.0)

    assert flow.delivery_ratio(3.0, 5.9) == 1.0
    assert flow.delivery_ratio(6.5, 9.9) == 0.0
    assert flow.delivery_ratio(12.0, 15.0) == 1.0
    assert sim.radio_stats("b").jammed > 0


def test_it_jams_from_where_it_stands():
    sim = _pair_sim()
    eve = Adversary("eve", _at(50_000.0))
    flow = sim.stream("a", "b", rate_hz=10, start_s=3.0, duration_s=5.0)
    sim.jam(eve, power_dbm=20.0)
    sim.run(until_s=9.0)
    assert flow.delivery_ratio() == 1.0


def test_its_antenna_gain_is_added_to_what_it_radiates():
    plain, loud = _pair_sim(), _pair_sim()
    plain.jam(Adversary("eve", _at(210.0)), power_dbm=20.0)
    loud.jam(Adversary("eve", _at(210.0), antenna_gain_db=6.0), power_dbm=20.0)
    plain.run(until_s=1.0)
    loud.run(until_s=1.0)
    assert loud.interference_dbm("b") - plain.interference_dbm("b") == pytest.approx(
        6.0
    )


def test_time_spent_jamming_is_counted_as_it_accrues():
    sim = _pair_sim()
    eve = Adversary("eve", _at(210.0))
    sim.jam(eve, power_dbm=20.0, start_s=2.0, duration_s=4.0)
    sim.run(until_s=3.5)
    assert sim.adversary_stats(eve).jam_s == pytest.approx(1.5)
    sim.run(until_s=10.0)
    assert sim.adversary_stats(eve).jam_s == pytest.approx(4.0)
    assert sim.adversary_stats(eve).tx_frames == 0


def test_jamming_stops_when_the_energy_budget_runs_out():
    sim = _pair_sim()
    # 100 mW for 2 s exhausts it, six seconds before the window would close.
    eve = Adversary("eve", _at(210.0), tx_mw=100.0, energy_budget_mj=200.0)
    flow = sim.stream("a", "b", rate_hz=10, start_s=3.0, duration_s=12.0)
    sim.jam(eve, power_dbm=20.0, start_s=6.0, duration_s=8.0)
    sim.run(until_s=16.0)

    assert flow.delivery_ratio(6.5, 7.9) == 0.0
    assert flow.delivery_ratio(9.5, 15.0) == 1.0
    assert sim.adversary_stats(eve).jam_s == pytest.approx(2.0)
    assert sim.interference_dbm("b") is None


def test_frames_and_jamming_draw_on_one_budget():
    sim = _quiet_pair()
    tx_mw = 200.0
    frame_mj = _AIRTIME_S * tx_mw
    eve = Adversary(
        "eve", _at(50.0), tx_mw=tx_mw, energy_budget_mj=2 * frame_mj + 100.0
    )
    sim.inject(eve, _FRAME, link="a-b", at_s=30.0)
    sim.inject(eve, _FRAME, link="a-b", at_s=30.0)
    sim.jam(eve, power_dbm=0.0, start_s=31.0)
    # Nothing left once the jammer has spent the rest.
    sim.inject(eve, _FRAME, link="a-b", at_s=33.0)
    sim.run(until_s=35.0)

    stats = sim.adversary_stats(eve)
    assert stats.tx_frames == 2
    assert stats.jam_s == pytest.approx(100.0 / tx_mw)
    assert stats.budget_drops == 1


def test_an_empty_budget_never_switches_the_jammer_on():
    sim = _pair_sim()
    eve = Adversary("eve", _at(210.0), tx_mw=100.0, energy_budget_mj=0.0)
    flow = sim.stream("a", "b", rate_hz=10, start_s=3.0, duration_s=5.0)
    sim.jam(eve, power_dbm=20.0, start_s=4.0)
    sim.run(until_s=9.0)
    assert flow.delivery_ratio() == 1.0
    assert sim.adversary_stats(eve).jam_s == 0.0


def test_a_jamming_adversary_cannot_hear_the_link_it_jams():
    sim = _quiet_pair()
    eve = Adversary("eve", _at(50.0))
    tap = sim.wiretap("a-b", at=eve)
    sim.jam(eve, power_dbm=0.0, start_s=29.0, duration_s=2.0)
    sim.inject("a", _FRAME, link="a-b", at_s=30.0)
    sim.inject("a", _FRAME, link="a-b", at_s=32.0)
    sim.run(until_s=35.0)

    assert [f.t_s for f in tap.frames if f.raw == _FRAME] == pytest.approx([32.0])
    assert tap.missed >= 1


def test_jam_is_validated():
    sim = _pair_sim()
    eve = Adversary("eve", _at(210.0))
    with pytest.raises(KeyError):
        sim.jam(eve, power_dbm=10.0, links=("nope",))
    with pytest.raises(ValueError):
        sim.jam(eve, power_dbm=10.0, duration_s=0.0)
    with pytest.raises(ValueError, match="start_s"):
        sim.jam(eve, power_dbm=10.0, start_s=-5.0)
    with pytest.raises(ValueError):
        sim.jam(Adversary("pulsed", _at(0.0), duty_cycle=0.5), power_dbm=10.0)
    sim.jam(eve, power_dbm=10.0, start_s=5.0, duration_s=5.0)
    with pytest.raises(ValueError, match="already jams"):
        sim.jam(eve, power_dbm=10.0, start_s=8.0)
    sim.jam(eve, power_dbm=10.0, start_s=10.0, duration_s=1.0)  # back to back
    with pytest.raises(ValueError, match="already in use"):
        sim.jam(Adversary("eve", _at(0.0)), power_dbm=10.0, start_s=20.0)


def test_a_frame_sent_while_jamming_brings_the_jammer_off_sooner():
    sim = _quiet_pair()
    tx_mw = 200.0
    frame_mj = _AIRTIME_S * tx_mw
    eve = Adversary("eve", _at(50.0), tx_mw=tx_mw, energy_budget_mj=frame_mj + 100.0)
    sim.jam(eve, power_dbm=0.0, start_s=30.0)
    sim.inject(eve, _FRAME, link="a-b", at_s=30.2)
    sim.run(until_s=35.0)

    stats = sim.adversary_stats(eve)
    assert stats.tx_frames == 1
    assert stats.jam_s == pytest.approx(100.0 / tx_mw)
