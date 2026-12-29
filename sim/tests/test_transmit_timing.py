"""When a simulated node puts a frame on the air (design 50, PR 1).

`Simulation(timing="arrival")` processes a received frame the instant it
arrives (§3.1) and sends each frame after a per-radio random delay drawn at
the head of its radio's queue (§3.2). `timing="tick"`, the default until PR 2
moves the scenarios, is the old model: a frame waits for its node's next tick.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

pytest.importorskip("simpy")

from wayfinder_sim.channel import PerfectWire
from wayfinder_sim.insider import Insider
from wayfinder_sim.link import Link
from wayfinder_sim.medium import FixedRate, Medium
from wayfinder_sim.node import Node
from wayfinder_sim.sandbox import parse
from wayfinder_sim.scenario import FIXED_MACS, Simulation
from wayfinder_sim.traffic import find_payload

PRESETS = Path(__file__).resolve().parents[2] / "www" / "sim" / "sandbox" / "presets"

START_S = 5.0
END_S = 15.0
RATE_HZ = 20.0


def line(
    timing: str,
    tx_delay_s: float = 0.010,
    insider: Insider | None = None,
    medium: Medium | None = None,
    seed: int = 0,
    others_s: list[float] | None = None,
):
    """`team — relay — hq` over perfect wires, streaming team → hq from 5 s.
    `others_s` collects when each frame that is not the stream's lands at hq."""
    nodes = [Node(n) for n in ("hq", "relay", "team")]
    links = [
        Link(("hq", "relay"), PerfectWire(), tx_delay_s=tx_delay_s, medium=medium),
        Link(("relay", "team"), PerfectWire(), tx_delay_s=tx_delay_s, medium=medium),
    ]
    sim = Simulation(nodes, links, seed=seed, timing=timing)
    flow = sim.stream("team", "hq", rate_hz=RATE_HZ, start_s=START_S, duration_s=9.0)
    if insider is not None:
        sim.misbehave("relay", insider)
    if others_s is not None:

        def note(_link: str, frame: bytes) -> bool:
            if find_payload(frame) is None:
                others_s.append(sim.env.now / 1000.0)
            return False

        sim.on_frame("hq", note)
    sim.run(until_s=END_S)
    return sim, flow


def relay_waits(flow) -> list[float]:
    """For each delivered packet, seconds from the source staging it to the
    relay staging its forward: what the relay held it for."""
    waits = []
    for seq in flow.received:
        hops = flow.hops(seq)
        assert [h.sender for h in hops] == ["team", "relay"]
        waits.append(hops[1].t_s - hops[0].t_s)
    return waits


def own_waits(flow, others_s: list[float]) -> list[float]:
    """`arrival_waits` of the packets that found the relay's radio idle.

    `others_s` is when each of the relay's other frames landed at hq. One that
    landed between a packet's staging and its arrival was ahead of it in the
    queue, so that packet waited for two delays.
    """
    waits = []
    for seq, received_s in flow.received.items():
        staged_s = flow.hops(seq)[1].t_s
        if not any(staged_s <= t < received_s for t in others_s):
            waits.append(received_s - staged_s)
    return waits


def arrival_waits(flow) -> list[float]:
    """For each delivered packet, seconds from the relay staging its forward
    to the destination's application receiving it."""
    return [flow.received[seq] - flow.hops(seq)[1].t_s for seq in flow.received]


# --- the switch --------------------------------------------------------------


def test_an_unknown_timing_is_refused():
    with pytest.raises(ValueError, match="timing"):
        Simulation(
            [Node("a"), Node("b")], [Link(("a", "b"), PerfectWire())], timing="soon"
        )


def test_a_link_sends_after_up_to_10_ms_by_default():
    assert Link(("a", "b"), PerfectWire()).tx_delay_s == 0.010


@pytest.mark.parametrize("bad", [-0.001, float("nan"), float("inf")])
def test_a_link_refuses_a_delay_that_is_not_a_finite_time(bad):
    with pytest.raises(ValueError, match="tx_delay_s"):
        Link(("a", "b"), PerfectWire(), tx_delay_s=bad)


def test_an_insider_forwards_with_no_delay_by_default():
    assert Insider(frozenset()).tx_delay_ms == 0.0


@pytest.mark.parametrize("bad", [-1.0, float("nan")])
def test_an_insider_refuses_a_delay_that_is_not_a_finite_time(bad):
    with pytest.raises(ValueError, match="tx_delay_ms"):
        Insider(frozenset(), tx_delay_ms=bad)


# --- §3.1: process a reception when it ends -----------------------------------


def test_under_tick_timing_a_relay_holds_a_frame_until_its_next_tick():
    _, flow = line("tick")
    waits = relay_waits(flow)
    assert len(waits) == round(9.0 * RATE_HZ)
    # A 50 ms tick grid, so a forward waits up to 50 ms: some packets wait.
    assert max(waits) > 0.005


def test_under_arrival_timing_with_no_delay_a_relay_forwards_on_arrival():
    _, flow = line("arrival", tx_delay_s=0.0)
    assert len(flow.received) == round(9.0 * RATE_HZ)
    assert relay_waits(flow) == pytest.approx([0.0] * len(flow.received), abs=1e-9)
    # And the destination hands the packet up the instant it lands.
    assert arrival_waits(flow) == pytest.approx([0.0] * len(flow.received), abs=1e-9)


# --- §3.2: a transmit delay per radio ----------------------------------------


@pytest.mark.parametrize(
    "medium", [None, Medium(FixedRate(10e6))], ids=["wire", "medium"]
)
def test_each_transmission_waits_a_random_delay_up_to_the_links(medium):
    others_s: list[float] = []
    _, flow = line("arrival", tx_delay_s=0.010, medium=medium, others_s=others_s)
    assert len(flow.received) == round(9.0 * RATE_HZ)
    waits = own_waits(flow, others_s)
    assert len(waits) > 0.8 * len(flow.received)
    # Its own draw, plus, on a medium, well under a millisecond of airtime at
    # 10 Mb/s.
    airtime_s = 0.0 if medium is None else 0.001
    assert min(waits) >= 0.0
    assert max(waits) <= 0.010 + airtime_s + 1e-9
    # Drawn per transmission, not fixed: the waits spread over the range.
    assert max(waits) - min(waits) > 0.005


def test_the_delay_is_drawn_from_the_seed():
    _, a = line("arrival", seed=3)
    _, b = line("arrival", seed=3)
    _, c = line("arrival", seed=4)
    assert arrival_waits(a) == arrival_waits(b)
    assert arrival_waits(a) != arrival_waits(c)


def test_under_tick_timing_the_delay_is_not_applied():
    _, slow = line("tick", tx_delay_s=0.010)
    _, none = line("tick", tx_delay_s=0.0)
    assert relay_waits(slow) == relay_waits(none)
    assert arrival_waits(slow) == arrival_waits(none)


def test_a_captured_node_sends_with_its_own_delay_not_its_links():
    # The relay's links ask for up to 10 ms, but its firmware sends at once
    # (§3.2: an attacker's delay is the attacker's, worst case 0).
    _, flow = line("arrival", tx_delay_s=0.010, insider=Insider(frozenset()))
    waits = arrival_waits(flow)
    assert waits == pytest.approx([0.0] * len(waits), abs=1e-9)


def test_a_polite_insider_waits_up_to_its_own_delay():
    insider = Insider(frozenset(), tx_delay_ms=30.0)
    others_s: list[float] = []
    _, flow = line("arrival", tx_delay_s=0.0, insider=insider, others_s=others_s)
    waits = own_waits(flow, others_s)
    assert len(waits) > 0.8 * len(flow.received)
    assert min(waits) >= 0.0
    assert max(waits) <= 0.030 + 1e-9
    assert max(waits) > 0.010


def test_a_radio_never_reorders_its_own_frames():
    # The delay sits at the head of the queue (§3.2): a frame waits for the
    # one ahead of it to leave, then draws its own delay. Drawn per frame
    # instead, a 60 ms delay on packets 50 ms apart would let a later packet
    # overtake an earlier one.
    _, flow = line("arrival", tx_delay_s=0.060)
    assert len(flow.received) == round(9.0 * RATE_HZ)
    arrivals = [flow.received[seq] for seq in sorted(flow.received)]
    assert arrivals == sorted(arrivals)
    assert max(arrival_waits(flow)) > 0.010


# --- §5: a kill or reboot during the wait ------------------------------------

FAIL_S = 10.0


def busy_pair(medium: Medium | None, recover_s: float | None):
    """`a` streaming to `b` at 50 Hz under a 100 ms transmit delay, so `a`'s
    radio is nearly always waiting when it is powered off at `FAIL_S`. On a
    wire the backlog grows without bound (a 50 ms mean wait per 20 ms packet).
    Returns the simulation and a tap on the link."""
    sim = Simulation(
        [Node("a"), Node("b")],
        [Link(("a", "b"), PerfectWire(), name="ab", tx_delay_s=0.100, medium=medium)],
        seed=1,
        mac_seed=FIXED_MACS,
        timing="arrival",
    )
    tap = sim.wiretap("ab")
    sim.stream("a", "b", rate_hz=50.0, start_s=2.0, duration_s=20.0)
    sim.fail_node("a", at_s=FAIL_S, recover_s=recover_s)
    sim.run(until_s=FAIL_S + 2.0)
    return sim, tap


MEDIA = pytest.mark.parametrize(
    "medium", [None, Medium(FixedRate(10e6))], ids=["wire", "medium"]
)


@MEDIA
def test_a_node_killed_while_its_frame_waits_sends_nothing(medium):
    sim, tap = busy_pair(medium, recover_s=None)
    a = sim.mac("a")
    before = [f for f in tap.by_source(a) if f.t_s <= FAIL_S]
    after = [f for f in tap.by_source(a) if f.t_s > FAIL_S]
    assert before, "a sent nothing before the kill"
    assert after == [], f"a dead node sent {len(after)} frames"


@MEDIA
def test_a_reboot_drops_what_the_old_life_was_waiting_to_send(medium):
    # Back up 50 ms after power-off, inside the 100 ms an old frame could
    # still be waiting. The fresh router has no route to `b` yet, so a stream
    # packet on the air in the next 200 ms can only come from the old life.
    recover_s = FAIL_S + 0.050
    sim, tap = busy_pair(medium, recover_s=recover_s)
    a = sim.mac("a")
    window = [f for f in tap.by_source(a) if FAIL_S < f.t_s <= recover_s + 0.200]
    stale = [f for f in window if find_payload(f.raw) is not None]
    assert stale == [], f"{len(stale)} stream packets outlived the reboot"
    # The new life does transmit, and its first frame waits only its own draw,
    # not the old life's backlog.
    assert window, "the rebooted node sent nothing"
    assert window[0].t_s <= recover_s + 0.100 + 0.001


# --- §5: seed independence ------------------------------------------------------


GRID_SEEDS = range(8)


def grid(seed: int) -> dict:
    """§1's grid: the kill-a-relay preset's 12 nodes at 1 Mb/s, routers only,
    for 30 s, with the range cut from the preset's 700 m to §1's 600 m so a
    node hears only its row and column neighbours (the diagonal is 636 m)."""
    doc = json.loads((PRESETS / "kill-a-relay.json").read_text())
    doc["seed"] = seed
    doc["duration_s"] = 30.0
    doc["radio"]["bitrate_bps"] = 1e6
    doc["radio"]["max_range_m"] = 600.0
    doc["streams"] = []
    doc["events"] = []
    return doc


def test_on_the_grid_no_seed_collides_far_more_than_another():
    # §5 asks for the worst seed within 3x the median; this bounds it by the
    # best seed, which is stricter. Under tick timing this engine's counts on
    # seeds 0-7 run 4 to 577 and fail either rule; under arrival timing they
    # run 644 to 850.
    collisions = []
    for seed in GRID_SEEDS:
        run = parse(grid(seed))
        run.run()
        sim = run.simulation
        collisions.append(sum(sim.radio_stats(n).collisions for n in sim.node_names))
    assert min(collisions) > 0, collisions
    assert max(collisions) <= 3 * min(collisions), collisions


# --- the sandbox loader -------------------------------------------------------


def test_a_sandbox_file_runs_under_arrival_timing():
    assert parse(grid(0)).simulation.timing == "arrival"


def test_a_sandbox_radio_sends_after_up_to_10_ms_unless_it_says_otherwise():
    doc = grid(0)
    doc["radio"].pop("tx_delay_ms", None)
    assert all(link.tx_delay_s == 0.010 for link in parse(doc).simulation.links)
    doc["radio"]["tx_delay_ms"] = 2.5
    assert all(link.tx_delay_s == 0.0025 for link in parse(doc).simulation.links)


@pytest.mark.parametrize("bad", [-1.0, 100.5])
def test_a_sandbox_radio_refuses_a_delay_outside_0_to_100_ms(bad):
    doc = grid(0)
    doc["radio"]["tx_delay_ms"] = bad
    with pytest.raises(ValueError, match="tx_delay_ms"):
        parse(doc)
