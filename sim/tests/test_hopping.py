"""A frequency-hopping channel model (roadmap 1.3).

A hopping link retunes every `dwell_s` to the next channel of a pseudo-random
sequence over its hop set, and every member follows it in lockstep. A
jammer then couples into a frame through the channel in use when the frame
started (`Link.band_at`), so a noise jammer parked on one channel hits only
the frames sent while the link sits there, about 1/N of them over N
channels, and pays for the rest of its energy for nothing. Spread over the
whole hop set it hits every frame, but with its power divided by the span's
width over a channel's: hopping does not beat a full-band jammer, it makes
one cost more. These tests pin the sequence and what it does to a link.

Not modelled: time sync and rendezvous. Every member knows the sequence and
the clock, and so hops in perfect step. That is the hard part of hopping on a
mesh (see roadmap, "Frequency hopping"), and it is left to the design doc
this model feeds.
"""

from __future__ import annotations

import itertools
import math
from collections import Counter

import pytest

pytest.importorskip("simpy")

from wayfinder_sim.channel import FreeSpacePathLoss
from wayfinder_sim.hopping import Hopping
from wayfinder_sim.interference import Jammer, ReactiveJammer
from wayfinder_sim.link import Link
from wayfinder_sim.medium import FixedRate, Medium
from wayfinder_sim.mobility import Static, Vec3
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.topology import pair, shared_lan

F0 = 915.0e6
ISM = (902.0e6, 928.0e6)
WIDTH = 125e3
N = 8
DWELL_S = 0.2
HOPS = Hopping.evenly_spaced(ISM, count=N, width_hz=WIDTH, dwell_s=DWELL_S, seed=7)
FIXED = HOPS.channels[0]  # the non-hopping link sits on the first channel

TRICKLE = (200, 2000)
RADIO = FreeSpacePathLoss(
    freq_hz=F0, tx_power_dbm=14.0, noise_sigma_db=0.0, delivery_steepness=5.0
)
# Fast enough that a 10 pkt/s stream never meets an OGM half-duplex, and
# every frame (~6 ms) fits well inside a dwell.
CONTENDED = Medium(phy=FixedRate(50_000))
WINDOW = (6.0, 46.0)
# 200 m past `b`, as far from it as `a` is: on the channel its noise arrives
# as strong as the signal (SIR 0 dB, under the 6 dB capture margin).
PAST_B = Static(Vec3(400.0, 0.0, 0.0))


def _centre(band):
    return (band[0] + band[1]) / 2.0


# --- the sequence -------------------------------------------------------------


def test_evenly_spaced_channels_are_the_stated_width_inside_the_span():
    assert len(HOPS.channels) == N
    for low, high in HOPS.channels:
        assert high - low == pytest.approx(WIDTH)
        assert ISM[0] <= low < high <= ISM[1]
    centres = [_centre(c) for c in HOPS.channels]
    assert centres == sorted(centres)
    gaps = {round(b - a) for a, b in itertools.pairwise(centres)}
    assert gaps == {round((ISM[1] - ISM[0]) / N)}


def test_the_channel_holds_for_a_dwell_and_then_moves():
    assert HOPS.band_at(0.0) == HOPS.band_at(DWELL_S * 0.999)
    seq = [HOPS.channel_index(k * DWELL_S + 1e-9) for k in range(4 * N)]
    # Never stays put across a hop.
    assert all(a != b for a, b in itertools.pairwise(seq))


def test_each_cycle_of_n_dwells_visits_every_channel_once():
    # Equal use of the hop set, which FCC 15.247 requires on average.
    for cycle in range(5):
        seen = [HOPS.channel_index((cycle * N + k) * DWELL_S + 1e-9) for k in range(N)]
        assert sorted(seen) == list(range(N))


def test_the_sequence_is_fixed_by_its_seed():
    again = Hopping.evenly_spaced(ISM, count=N, width_hz=WIDTH, dwell_s=DWELL_S, seed=7)
    other = Hopping.evenly_spaced(ISM, count=N, width_hz=WIDTH, dwell_s=DWELL_S, seed=8)
    times = [k * DWELL_S + 1e-9 for k in range(3 * N)]
    assert [HOPS.band_at(t) for t in times] == [again.band_at(t) for t in times]
    assert [HOPS.band_at(t) for t in times] != [other.band_at(t) for t in times]


def test_hopping_rejects_what_it_cannot_hop_over():
    with pytest.raises(ValueError):
        Hopping(channels=(FIXED,), dwell_s=DWELL_S)  # one channel is not hopping
    with pytest.raises(ValueError):
        Hopping(channels=HOPS.channels, dwell_s=0.0)
    with pytest.raises(ValueError):
        Hopping(channels=(FIXED, (F0, F0)), dwell_s=DWELL_S)
    overlapping = (FIXED, (FIXED[0] + 1e3, FIXED[1] + 1e3))
    with pytest.raises(ValueError):
        Hopping(channels=overlapping, dwell_s=DWELL_S)
    with pytest.raises(ValueError):  # channels wider than their spacing
        Hopping.evenly_spaced(ISM, count=N, width_hz=4e6, dwell_s=DWELL_S)


def test_a_link_hops_or_sits_on_a_band_but_not_both():
    with pytest.raises(ValueError):
        Link(("a", "b"), RADIO, band=FIXED, hopping=HOPS)
    hopping = Link(("a", "b"), RADIO, hopping=HOPS)
    assert hopping.band_at(1.0) == HOPS.band_at(1.0)
    fixed = Link(("a", "b"), RADIO, band=FIXED)
    assert fixed.band_at(1.0) == FIXED
    assert Link(("a", "b"), RADIO).band_at(1.0) is None


def test_the_topology_builders_pass_hopping_through():
    assert pair("a", "b", RADIO, hopping=HOPS).hopping is HOPS
    assert shared_lan(["a", "b"], RADIO, hopping=HOPS)[0].hopping is HOPS


# --- against a mesh -----------------------------------------------------------


def _run_pair(jammer, *, hopping: bool, medium: Medium | None = CONTENDED):
    """`a` streams to `b` 200 m away at 10 pkt/s, on `FIXED` or hopping over
    `HOPS`, with `jammer` added; returns `(flow, sim)`, the flow checked clean
    before the jamming window."""
    nodes = [
        Node("a", mobility=Static(Vec3(0.0, 0.0, 0.0)), trickle=TRICKLE),
        Node("b", mobility=Static(Vec3(200.0, 0.0, 0.0)), trickle=TRICKLE),
    ]
    links = shared_lan(
        ["a", "b"],
        RADIO,
        medium=medium,
        band=None if hopping else FIXED,
        hopping=HOPS if hopping else None,
    )
    sim = Simulation(nodes, links, seed=0)
    flow = sim.stream("a", "b", rate_hz=10, start_s=3.0, duration_s=WINDOW[1] - 3.0)
    sim.add_jammer(jammer)
    sim.run(until_s=WINDOW[1] + 1.0)
    assert flow.delivery_ratio(3.0, 5.9) == 1.0
    return flow, sim


def _denied(flow) -> int:
    return sum(
        1
        for seq, t in flow.sent
        if WINDOW[0] + 0.5 <= t <= WINDOW[1] - 0.5 and seq not in flow.received
    )


def _on_channel(band=FIXED, active=WINDOW) -> Jammer:
    return Jammer(
        "c",
        mobility=PAST_B,
        power_dbm=14.0,
        freq_hz=_centre(band),
        band=band,
        active=active,
    )


@pytest.mark.parametrize("medium", [CONTENDED, None], ids=["contended", "uncontended"])
def test_a_jammer_on_one_channel_denies_a_fixed_link_but_about_1_in_n_hops(medium):
    fixed, _ = _run_pair(_on_channel(), hopping=False, medium=medium)
    assert fixed.delivery_ratio(WINDOW[0] + 0.5, WINDOW[1] - 0.5) == 0.0

    hopped, sim = _run_pair(_on_channel(), hopping=True, medium=medium)
    lost = 1.0 - hopped.delivery_ratio(WINDOW[0] + 0.5, WINDOW[1] - 0.5)
    assert lost == pytest.approx(1.0 / N, abs=0.06)
    assert sim.radio_stats("b").jammed > 0


def test_hopping_multiplies_the_energy_a_jammer_pays_per_denied_packet():
    # Roadmap 1.3's metric. The same jammer, the same energy: hopping leaves
    # it denying about 1/N as many packets, so each costs about N times more.
    jammer = _on_channel()
    energy_j = jammer.energy_j(WINDOW[0] + 0.5, WINDOW[1] - 0.5)
    fixed, _ = _run_pair(jammer, hopping=False)
    hopped, _ = _run_pair(jammer, hopping=True)
    ratio = (energy_j / _denied(hopped)) / (energy_j / _denied(fixed))
    assert ratio == pytest.approx(N, rel=0.4)


def test_spread_over_the_hop_set_it_needs_the_bandwidth_ratio_to_deny_every_hop():
    # Hopping does not beat a full-band jammer: it only makes it pay
    # 10*log10(26 MHz / 125 kHz) = 23.2 dB more than a fixed channel costs.
    boost_db = 10.0 * math.log10((ISM[1] - ISM[0]) / WIDTH)
    spread = Jammer(
        "w",
        mobility=PAST_B,
        power_dbm=14.0 + boost_db,
        freq_hz=F0,
        band=ISM,
        active=WINDOW,
    )
    hopped, _ = _run_pair(spread, hopping=True)
    assert hopped.delivery_ratio(WINDOW[0] + 0.5, WINDOW[1] - 0.5) == 0.0
    weak = Jammer(
        "w", mobility=PAST_B, power_dbm=14.0, freq_hz=F0, band=ISM, active=WINDOW
    )
    hopped, _ = _run_pair(weak, hopping=True)
    assert hopped.delivery_ratio(WINDOW[0] + 0.5, WINDOW[1] - 0.5) == 1.0


def test_a_reactive_jammer_on_one_channel_hears_only_the_frames_sent_there():
    reactive = ReactiveJammer(
        "r",
        mobility=PAST_B,
        power_dbm=14.0,
        freq_hz=_centre(FIXED),
        band=FIXED,
        active=WINDOW,
        reaction_s=0.001,
        hold_s=0.050,
    )
    hopped, _ = _run_pair(reactive, hopping=True)
    assert reactive.triggers > 0
    # Every burst it fired started while the link sat on its channel.
    on_its_channel = Counter(HOPS.band_at(start) for start, _ in reactive.bursts)
    assert set(on_its_channel) == {FIXED}
    lost = 1.0 - hopped.delivery_ratio(WINDOW[0] + 0.5, WINDOW[1] - 0.5)
    assert lost == pytest.approx(1.0 / N, abs=0.06)


def test_a_nodes_reported_interference_follows_the_hop():
    nodes = [
        Node("a", mobility=Static(Vec3(0.0, 0.0, 0.0)), trickle=TRICKLE),
        Node("b", mobility=Static(Vec3(200.0, 0.0, 0.0)), trickle=TRICKLE),
    ]
    sim = Simulation(nodes, shared_lan(["a", "b"], RADIO, hopping=HOPS), seed=0)
    sim.add_jammer(_on_channel(active=None))
    heard = []
    for k in range(2 * N):
        sim.run(until_s=k * DWELL_S + DWELL_S / 2.0)
        heard.append(
            (HOPS.band_at(k * DWELL_S + DWELL_S / 2.0), sim.interference_dbm("b"))
        )
    for band, level in heard:
        assert (level is not None) == (band == FIXED)
