"""An adversary can jam in pulses (`Simulation.jam(..., pulse=...)`), as a bare
`Jammer` can: on for the first `on_s` of every `period_s`, paying its energy
budget only for the time on, and within its own duty cycle."""

from __future__ import annotations

import pytest

pytest.importorskip("simpy")

from wayfinder_sim.adversary import Adversary
from wayfinder_sim.channel import FreeSpacePathLoss
from wayfinder_sim.interference import Reaction
from wayfinder_sim.mobility import Static, Vec3
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.topology import shared_lan

FAST = (50, 500)
RADIO = FreeSpacePathLoss(tx_power_dbm=14.0, noise_sigma_db=0.0, delivery_steepness=5.0)


def _at(x: float) -> Static:
    return Static(Vec3(x, 0.0, 0.0))


def _pair_sim() -> Simulation:
    nodes = [
        Node("a", mobility=_at(0.0), trickle=FAST),
        Node("b", mobility=_at(200.0), trickle=FAST),
    ]
    return Simulation(nodes, shared_lan(["a", "b"], RADIO), seed=0)


def _on_at(sim: Simulation, t_s: float) -> bool:
    sim.run(until_s=t_s)
    return sim.interference_dbm("b") is not None


def test_a_pulsed_adversary_jams_only_inside_its_pulses():
    sim = _pair_sim()
    eve = Adversary("eve", _at(210.0))
    # On for the first 0.5 s of every second, counted from the window's start.
    sim.jam(eve, power_dbm=20.0, start_s=6.0, duration_s=4.0, pulse=(1.0, 0.5))

    assert not _on_at(sim, 5.9)
    assert _on_at(sim, 6.2)
    assert not _on_at(sim, 6.7)
    assert _on_at(sim, 7.1)
    assert not _on_at(sim, 10.2)


def test_a_pulsed_adversary_denies_about_its_on_share_of_frames():
    sim = _pair_sim()
    eve = Adversary("eve", _at(210.0))
    flow = sim.stream("a", "b", rate_hz=20, start_s=3.0, duration_s=12.0)
    sim.jam(eve, power_dbm=20.0, start_s=5.0, duration_s=8.0, pulse=(0.4, 0.1))
    sim.run(until_s=16.0)

    # An uncontended link denies the frames arriving inside a pulse: 1/4.
    assert flow.delivery_ratio(3.0, 4.9) == 1.0
    assert flow.delivery_ratio(5.0, 12.9) == pytest.approx(0.75, abs=0.1)


def test_only_its_time_on_counts_as_time_spent_jamming():
    sim = _pair_sim()
    eve = Adversary("eve", _at(210.0))
    sim.jam(eve, power_dbm=20.0, start_s=2.0, duration_s=4.0, pulse=(1.0, 0.25))
    sim.run(until_s=3.1)
    assert sim.adversary_stats(eve).jam_s == pytest.approx(0.25 + 0.1)
    sim.run(until_s=10.0)
    assert sim.adversary_stats(eve).jam_s == pytest.approx(1.0)


def test_its_budget_runs_out_after_its_time_on_not_its_time_in_the_window():
    sim = _pair_sim()
    # 100 mW for 1 s of time on: four 0.25 s pulses, the last ending at 5.25 s.
    eve = Adversary("eve", _at(210.0), tx_mw=100.0, energy_budget_mj=100.0)
    sim.jam(eve, power_dbm=20.0, start_s=2.0, pulse=(1.0, 0.25))

    assert _on_at(sim, 5.1)
    assert not _on_at(sim, 6.1)
    assert not _on_at(sim, 9.1)
    assert sim.adversary_stats(eve).jam_s == pytest.approx(1.0)


def test_a_budget_running_out_mid_pulse_cuts_the_pulse_there():
    sim = _pair_sim()
    # 0.6 s of time on: two whole 0.25 s pulses and 0.1 s of the third.
    eve = Adversary("eve", _at(210.0), tx_mw=100.0, energy_budget_mj=60.0)
    sim.jam(eve, power_dbm=20.0, start_s=2.0, pulse=(1.0, 0.25))

    assert _on_at(sim, 4.05)
    assert not _on_at(sim, 4.15)
    sim.run(until_s=8.0)
    assert sim.adversary_stats(eve).jam_s == pytest.approx(0.6)


def test_a_duty_cycled_adversary_may_pulse_within_its_duty_cycle():
    sim = _pair_sim()
    eve = Adversary("eve", _at(210.0), duty_cycle=0.1)
    sim.jam(eve, power_dbm=20.0, start_s=2.0, duration_s=2.0, pulse=(1.0, 0.1))
    sim.run(until_s=5.0)
    assert sim.adversary_stats(eve).jam_s == pytest.approx(0.2)


@pytest.mark.parametrize(
    ("duty_cycle", "pulse"),
    [(0.09, (10.0, 0.9)), (0.07, (100.0, 7.0)), (0.01, (1.0, 0.01))],
)
def test_a_pulse_exactly_at_the_duty_cycle_is_admitted(duty_cycle, pulse):
    # `0.09 * 10.0` is `0.8999999999999999` in binary: a bare float comparison
    # would refuse a pulse that keeps exactly to the rule.
    sim = _pair_sim()
    sim.jam(
        Adversary("eve", _at(210.0), duty_cycle=duty_cycle),
        power_dbm=20.0,
        pulse=pulse,
    )


def test_a_pulse_is_validated():
    sim = _pair_sim()
    with pytest.raises(ValueError, match="duty_cycle"):
        sim.jam(
            Adversary("over", _at(210.0), duty_cycle=0.1),
            power_dbm=20.0,
            pulse=(1.0, 0.2),
        )
    with pytest.raises(ValueError, match="duty_cycle"):
        # Continuous jamming is still beyond a duty-cycled adversary.
        sim.jam(Adversary("cont", _at(210.0), duty_cycle=0.5), power_dbm=20.0)
    with pytest.raises(ValueError, match="on_s"):
        sim.jam(Adversary("bad", _at(210.0)), power_dbm=20.0, pulse=(1.0, 1.0))
    with pytest.raises(ValueError, match="reactive"):
        sim.jam(
            Adversary("react", _at(210.0)),
            power_dbm=20.0,
            pulse=(1.0, 0.5),
            reactive=Reaction(),
        )


def test_a_jammer_says_when_it_will_have_been_on_for_a_given_time():
    from wayfinder_sim.interference import Jammer

    pulsed = Jammer("j", _at(0.0), 20.0, active=(2.0, 10.0), pulse=(1.0, 0.25))
    assert pulsed.when_on_for(2.0, 0.0) == 2.0
    assert pulsed.when_on_for(2.0, 0.6) == pytest.approx(4.1)
    # An exact number of pulses ends at the last one's end, not the next start.
    assert pulsed.when_on_for(2.0, 0.5) == pytest.approx(3.25)
    assert pulsed.when_on_for(2.1, 0.1) == pytest.approx(2.2)
    assert pulsed.when_on_for(2.5, 0.1) == pytest.approx(3.1)
    assert pulsed.when_on_for(0.0, 0.1) == pytest.approx(2.1)
    # Eight pulses fit in the window: 2 s on at most.
    assert pulsed.when_on_for(2.0, 2.0) == pytest.approx(9.25)
    assert pulsed.when_on_for(2.0, 2.01) == float("inf")

    # A whole number of pulses whose length is not exact in binary still ends
    # at the last pulse's end: `0.07 / 0.01` is `7.000000000000001`.
    tenth = Jammer("t", _at(0.0), 20.0, pulse=(1.0, 0.1))
    assert tenth.when_on_for(0.0, 0.3) == pytest.approx(2.1)
    hundredth = Jammer("h", _at(0.0), 20.0, pulse=(1.0, 0.01))
    assert hundredth.when_on_for(0.0, 0.07) == pytest.approx(6.01)

    continuous = Jammer("c", _at(0.0), 20.0)
    assert continuous.when_on_for(1.0, 2.0) == pytest.approx(3.0)
    windowed = Jammer("w", _at(0.0), 20.0, active=(1.0, 2.0))
    assert windowed.when_on_for(0.0, 0.5) == pytest.approx(1.5)
    assert windowed.when_on_for(0.0, 1.5) == float("inf")
