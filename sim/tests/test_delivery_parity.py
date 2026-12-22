"""Design 46 §7.1: the ledger inside the real router and the reference in
`wayfinder_sim.delivery` judge the same run alike. The numbers in design 46
§3.5 come from the reference, so this is what lets them speak for the router."""

from __future__ import annotations

import pytest
import wayfinder_py as wf
from wayfinder_sim import delivery, forge
from wayfinder_sim.channel import PerfectWire
from wayfinder_sim.insider import Insider
from wayfinder_sim.link import Link
from wayfinder_sim.mobility import Static, Vec3
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation

RATE_HZ = 10.0
START_S = 10.0
ATTACK_AT_S = 40.0
END_S = 100.0
JUDGED_BY_S = END_S + 10.0


def wire(a: str, b: str) -> Link:
    return Link((a, b), PerfectWire())


def run(insider: Insider | None, seed: int = 0, *, track: bool = True):
    """`team` streams to `hq` through `relay`, which turns `insider` at
    `ATTACK_AT_S`. The run outlasts the stream by enough to judge every frame."""
    nodes = [
        Node(name, mobility=Static(Vec3(50.0 * i, 0, 0)), track_data=track)
        for i, name in enumerate(("team", "relay", "hq"))
    ]
    sim = Simulation(nodes, [wire("team", "relay"), wire("relay", "hq")], seed=seed)
    tap = sim.wiretap("team-relay")
    flow = sim.stream(
        "team", "hq", rate_hz=RATE_HZ, start_s=START_S, duration_s=END_S - START_S
    )
    if insider is not None:
        sim.misbehave("relay", insider, at_s=ATTACK_AT_S)
    sim.run(until_s=JUDGED_BY_S)
    return sim, flow, tap


def rows(sim: Simulation, node: str) -> dict[tuple[bytes, bytes], tuple]:
    return {
        (bytes(dest.bytes), bytes(hop.bytes)): (ratio, judged)
        for dest, hop, ratio, judged in sim.driver(node).delivery_ratios()
    }


@pytest.mark.parametrize(
    "insider",
    [None, Insider.grayhole(0.5), Insider.selective_forwarding()],
    ids=["honest", "half dropped", "all dropped"],
)
@pytest.mark.parametrize("seed", range(3))
def test_the_router_and_the_reference_judge_a_run_alike(insider, seed):
    sim, flow, _ = run(insider, seed)
    ledger = delivery.judge(flow)
    real = rows(sim, "team")
    ratio, judged = real[(bytes(sim.mac("hq").bytes), bytes(sim.mac("relay").bytes))]
    assert len(real) == 1

    assert judged == len(ledger.verdicts) == len(flow.sent)
    last = ledger.windows[-1]
    half_lives = (JUDGED_BY_S - last.t_s) * 1000 / delivery.RATIO_HALF_LIFE_MS
    assert ratio == pytest.approx(1 - (1 - last.ratio) * 0.5**half_lives, abs=0.05)


def test_a_node_that_does_not_track_sends_plain_data():
    sim, _, tap = run(None, track=False)
    assert sim.driver("team").delivery_ratios() == []
    assert tap.of_type(forge.PACKET_UNICAST)
    assert not tap.of_type(forge.PACKET_UNICAST_TRACKED_OPEN)


def test_a_rebooted_node_starts_a_new_epoch():
    # A destination refuses an epoch it has seen before, so a reboot that
    # reused one would read as a relay dropping everything.
    nodes = [
        Node(name, mobility=Static(Vec3(50.0 * i, 0, 0)), track_data=True)
        for i, name in enumerate(("team", "hq"))
    ]
    sim = Simulation(nodes, [wire("team", "hq")])
    sim.stream("team", "hq", rate_hz=RATE_HZ, start_s=5.0, duration_s=55.0)
    sim.fail_node("team", at_s=20.0, recover_s=22.0)
    sim.run(until_s=60.0)
    ((ratio, judged),) = rows(sim, "team").values()
    assert judged > 100
    assert ratio is not None and ratio > 0.95


def test_the_binding_refuses_a_second_epoch():
    driver = wf.PyDriver(wf.PyMac(bytes([2, 0, 0, 0, 0, 1])), [(50, 500)])
    driver.set_boot_epoch(7)
    with pytest.raises(ValueError, match="already set"):
        driver.set_boot_epoch(8)
