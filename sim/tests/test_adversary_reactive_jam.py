"""An adversary's jamming can be partial-band and reactive (roadmap 1.2/1.3).

`Simulation.jam` gives a jammer an owner: a position, an antenna and an
energy budget. These tests pin the two jammer kinds `add_jammer` already had
but `jam` could not field: a jammer whose power is spread over a `band`, and
a `Reaction`, which keys the adversary's jammer up only on hearing a frame and
so charges its budget for the bursts it fires rather than for its window.
"""

from __future__ import annotations

import pytest

pytest.importorskip("simpy")

from wayfinder_sim.adversary import Adversary
from wayfinder_sim.channel import FreeSpacePathLoss
from wayfinder_sim.interference import Reaction
from wayfinder_sim.medium import FixedRate, Medium
from wayfinder_sim.mobility import Static, Vec3
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import FIXED_MACS, Simulation
from wayfinder_sim.topology import shared_lan

F0 = 915.0e6
CHANNEL = (F0 - 62.5e3, F0 + 62.5e3)  # one 125 kHz LoRa channel
ISM = (902.0e6, 928.0e6)  # the US 915 MHz ISM band
NEXT_CHANNEL = (F0 + 62.5e3, F0 + 187.5e3)
TRICKLE = (200, 2000)
RADIO = FreeSpacePathLoss(
    freq_hz=F0, tx_power_dbm=14.0, noise_sigma_db=0.0, delivery_steepness=5.0
)
SLOW = Medium(phy=FixedRate(10_000))  # frames tens of milliseconds long
REACTION = Reaction(reaction_s=0.001, hold_s=0.005)

# 200 m past `b`: on the channel its noise arrives as strong as `a`'s signal
# (under the 6 dB capture margin); spread over the ISM band, 23 dB weaker.
PAST_B = Static(Vec3(400.0, 0.0, 0.0))


def _pair() -> tuple[Simulation, object]:
    """`a` streams to `b`, 200 m apart, over one 125 kHz channel on a
    contended link; returns the simulation and the stream's `Flow`."""
    nodes = [
        Node("a", mobility=Static(Vec3(0.0, 0.0, 0.0)), trickle=TRICKLE),
        Node("b", mobility=Static(Vec3(200.0, 0.0, 0.0)), trickle=TRICKLE),
    ]
    links = shared_lan(["a", "b"], RADIO, medium=SLOW, band=CHANNEL)
    sim = Simulation(nodes, links, seed=0, mac_seed=FIXED_MACS)
    flow = sim.stream("a", "b", rate_hz=2, start_s=3.0, duration_s=10.0)
    return sim, flow


def _jam(sim: Simulation, eve: Adversary, **kw) -> None:
    kw.setdefault("power_dbm", 14.0)
    kw.setdefault("start_s", 6.0)
    kw.setdefault("duration_s", 4.0)
    sim.jam(eve, freq_hz=F0, **kw)


# --- partial band -------------------------------------------------------------


def test_an_adversary_on_the_channel_denies_what_it_cannot_spread_over_the_band():
    on_channel, flow_on = _pair()
    _jam(on_channel, Adversary("eve", PAST_B), band=CHANNEL)
    on_channel.run(until_s=14.0)

    spread, flow_spread = _pair()
    _jam(spread, Adversary("eve", PAST_B), band=ISM)
    spread.run(until_s=14.0)

    assert flow_on.delivery_ratio(3.0, 5.9) == 1.0
    assert flow_on.delivery_ratio(6.5, 9.9) == 0.0
    assert flow_spread.delivery_ratio(6.5, 9.9) == 1.0
    # The same time on the air, whatever the band: spreading costs no less.
    assert on_channel.adversary_stats(Adversary("eve", PAST_B)).jam_s == pytest.approx(
        4.0
    )


def test_its_band_must_hold_its_frequency():
    sim, _ = _pair()
    with pytest.raises(ValueError):
        sim.jam(Adversary("eve", PAST_B), power_dbm=14.0, freq_hz=2.4e9, band=ISM)


# --- reactive -----------------------------------------------------------------


def test_a_reactive_adversary_denies_the_stream_while_jamming_only_in_bursts():
    sim, flow = _pair()
    eve = Adversary("eve", PAST_B)
    _jam(sim, eve, band=CHANNEL, reactive=REACTION)
    sim.run(until_s=14.0)

    assert flow.delivery_ratio(3.0, 5.9) == 1.0
    assert flow.delivery_ratio(6.5, 9.9) == 0.0
    jam_s = sim.adversary_stats(eve).jam_s
    # Each burst is `hold_s` long, and it fires one per frame it hears.
    assert jam_s > 0.0
    assert jam_s < 0.05 * 4.0
    assert (jam_s / REACTION.hold_s) == pytest.approx(round(jam_s / REACTION.hold_s))
    assert flow.delivery_ratio(10.5, 13.0) == 1.0


def test_a_reactive_adversary_off_the_channel_never_keys_up():
    sim, flow = _pair()
    eve = Adversary("eve", PAST_B)
    sim.jam(
        eve,
        power_dbm=14.0,
        freq_hz=NEXT_CHANNEL[0] + 62.5e3,
        band=NEXT_CHANNEL,
        reactive=REACTION,
    )
    sim.run(until_s=14.0)
    assert sim.adversary_stats(eve).jam_s == 0.0
    assert flow.delivery_ratio() == 1.0


def test_a_reactive_adversary_does_not_key_up_on_its_own_frames():
    def run(injections: int) -> float:
        nodes = [
            Node("a", mobility=Static(Vec3(0.0, 0.0, 0.0)), trickle=TRICKLE),
            Node("b", mobility=Static(Vec3(200.0, 0.0, 0.0)), trickle=TRICKLE),
        ]
        links = shared_lan(["a", "b"], RADIO, medium=SLOW, band=CHANNEL)
        sim = Simulation(nodes, links, seed=0)
        eve = Adversary("eve", PAST_B)
        _jam(sim, eve, band=CHANNEL, reactive=REACTION, start_s=6.0, duration_s=4.0)
        for k in range(injections):
            sim.inject(eve, bytes(40), at_s=6.5 + 0.5 * k, link=links[0].name)
        sim.run(until_s=12.0)
        return sim.adversary_stats(eve).jam_s

    # Its own injections are not frames it is listening for: like its
    # wiretaps, its reactive jammer skips them, so they cost it nothing.
    assert run(5) == pytest.approx(run(0))


def test_it_fires_no_burst_its_budget_cannot_pay_for_whole():
    sim, flow = _pair()
    tx_mw = 100.0
    burst_mj = REACTION.hold_s * tx_mw
    # Three bursts and most of a fourth.
    eve = Adversary("eve", PAST_B, tx_mw=tx_mw, energy_budget_mj=3.9 * burst_mj)
    _jam(sim, eve, band=CHANNEL, reactive=REACTION, duration_s=None)
    sim.run(until_s=14.0)

    assert sim.adversary_stats(eve).jam_s == pytest.approx(3 * REACTION.hold_s)
    # Broke after its first few bursts, it lets the rest of the stream by.
    assert flow.delivery_ratio(9.0, 13.0) == 1.0


def test_a_later_continuous_window_is_not_charged_before_it_opens():
    sim, _ = _pair()
    tx_mw = 100.0
    burst_mj = REACTION.hold_s * tx_mw
    eve = Adversary("eve", PAST_B, tx_mw=tx_mw, energy_budget_mj=3.9 * burst_mj + 50.0)
    _jam(sim, eve, band=CHANNEL, reactive=REACTION, start_s=6.0, duration_s=2.0)
    # Booked for a full second, it can pay for only half of one by then.
    _jam(sim, eve, band=CHANNEL, start_s=11.0, duration_s=1.0)
    sim.run(until_s=14.0)

    left_mj = 3.9 * burst_mj + 50.0 - 3 * burst_mj
    assert sim.adversary_stats(eve).jam_s == pytest.approx(
        3 * REACTION.hold_s + left_mj / tx_mw
    )


def test_its_antenna_gain_helps_it_hear():
    def run(gain_db: float) -> float:
        sim, _ = _pair()
        eve = Adversary("eve", PAST_B, antenna_gain_db=gain_db)
        # `b`'s frames reach PAST_B at about -64 dBm and `a`'s at -70 dBm:
        # too weak for this sensitivity without the 10 dB of antenna gain.
        deaf = Reaction(reaction_s=0.001, hold_s=0.005, sense_dbm=-60.0)
        _jam(sim, eve, band=CHANNEL, reactive=deaf)
        sim.run(until_s=14.0)
        return sim.adversary_stats(eve).jam_s

    assert run(0.0) == 0.0
    assert run(10.0) > 0.0


def test_reaction_is_validated():
    for bad in ({"reaction_s": -0.001}, {"hold_s": 0.0}):
        with pytest.raises(ValueError):
            Reaction(**bad)
    sim, _ = _pair()
    with pytest.raises(ValueError):
        sim.jam(
            Adversary("pulsed", PAST_B, duty_cycle=0.5),
            power_dbm=14.0,
            freq_hz=F0,
            reactive=REACTION,
        )
    eve = Adversary("eve", PAST_B)
    _jam(sim, eve, reactive=REACTION)
    with pytest.raises(ValueError, match="already jams"):
        _jam(sim, eve, start_s=8.0)
