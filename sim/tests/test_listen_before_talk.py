"""Radios that listen before talking and resend what is not acknowledged
(design 56): `Medium(csma=...)`."""

from __future__ import annotations

import dataclasses
import itertools
import math
from collections.abc import Callable
from random import Random

import pytest

pytest.importorskip("simpy")

import wayfinder_py as wf
from wayfinder_sim.adversary import Adversary
from wayfinder_sim.channel import ChannelSample, FreeSpacePathLoss
from wayfinder_sim.interference import Jammer
from wayfinder_sim.link import Link
from wayfinder_sim.medium import ESP_NOW, WIFI_6M, Csma, FixedRate, Medium
from wayfinder_sim.mobility import Static, Vec3
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation

QUIET = (600_000, 600_000)
"""A Trickle interval that keeps adverts out of a test's first seconds."""
PHY = FixedRate(6e6, overhead_bytes=30)
NO_BACKOFF = dataclasses.replace(WIFI_6M, cw_min=0, cw_max=0)
"""Sends exactly one DIFS after the channel goes quiet."""
SIFS_MS = 0.016
DIFS_MS = 0.034
ACK_MS = 0.044


@dataclasses.dataclass(frozen=True)
class Scripted:
    """A channel where `arrives(tx_x, rx_x, t_ms)` says whether a frame gets
    through and `heard(tx_x, rx_x)` at what level it is heard (`None`: not at
    all)."""

    arrives: Callable[[float, float, float], bool] = lambda tx, rx, t: True
    heard: Callable[[float, float], int | None] = lambda tx, rx: -50

    def evaluate(self, tx: Vec3, rx: Vec3, t_s: float, rng: Random) -> ChannelSample:
        rssi = self.heard(tx.x, rx.x)
        ok = rssi is not None and self.arrives(tx.x, rx.x, t_s * 1000.0)
        return ChannelSample(
            metrics=wf.PyLinkMetrics(rssi_dbm=rssi, quality=200),
            delivery_probability=1.0 if ok else 0.0,
        )


def segment(
    names: str,
    channel: object | None = None,
    csma: Csma | None = NO_BACKOFF,
    seed: int = 0,
    **medium: object,
) -> Simulation:
    """One shared segment, node `i` at `x = i`."""
    nodes = [
        Node(n, mobility=Static(Vec3(float(i), 0.0, 0.0)), trickle=QUIET)
        for i, n in enumerate(names)
    ]
    shared = Medium(PHY, csma=csma, **medium)  # type: ignore[arg-type]
    link = Link(
        tuple(names),
        channel or Scripted(),  # type: ignore[arg-type]
        name="air",
        medium=shared,
        tx_delay_s=0.0,
    )
    return Simulation(nodes, [link], seed=seed, timing="arrival")


def frame(sim: Simulation, src: str, dst: str | None, size: int = 100) -> bytes:
    """A frame the routers drop as malformed: it only occupies the air."""
    to = wf.PyMac.BROADCAST if dst is None else sim.mac(dst)
    return bytes(to.bytes) + bytes(sim.mac(src).bytes) + b"\xff\xff" + bytes(size - 14)


def heard_by(sim: Simulation, node: str) -> list[bytes]:
    """Every frame `node`'s radio hands up from now on. Kept from its router."""
    out: list[bytes] = []

    def hook(_link: str, raw: bytes) -> bool:
        out.append(raw)
        return True

    sim.on_frame(node, hook)
    return out


def sent_at(tap) -> list[float]:
    return [f.t_s * 1000.0 for f in tap.frames]


# --- the settings -----------------------------------------------------------


def test_the_presets_match_their_sources():
    # ns-3's wifi-standard-constants.h and wifi-mac.cc; the ACK is 14 bytes
    # plus its preamble at the preset's rate.
    assert (WIFI_6M.sifs_s, WIFI_6M.slot_s) == (16e-6, 9e-6)
    assert WIFI_6M.difs_s == pytest.approx(34e-6)
    assert (WIFI_6M.cw_min, WIFI_6M.cw_max, WIFI_6M.attempts) == (15, 1023, 7)
    assert WIFI_6M.ack_s == pytest.approx(44e-6)
    assert (ESP_NOW.sifs_s, ESP_NOW.slot_s) == (10e-6, 20e-6)
    assert ESP_NOW.difs_s == pytest.approx(50e-6)
    assert (ESP_NOW.cw_min, ESP_NOW.cw_max, ESP_NOW.attempts) == (31, 1023, 7)
    assert ESP_NOW.ack_s == pytest.approx(304e-6)


def test_it_is_off_unless_asked_for():
    assert Medium(PHY).csma is None


@pytest.mark.parametrize(
    "bad",
    [
        {"slot_s": 0.0},
        {"sifs_s": -1e-6},
        {"ack_s": 0.0},
        {"cw_min": -1},
        {"cw_min": 31, "cw_max": 15},
        {"attempts": 0},
        {"slot_s": math.nan},
    ],
)
def test_nonsense_settings_are_refused(bad: dict[str, float]):
    with pytest.raises(ValueError):
        dataclasses.replace(WIFI_6M, **bad)


def test_the_backoff_replaces_the_random_transmit_delay():
    with pytest.raises(ValueError, match="tx_delay_s"):
        Link(("a", "b"), Scripted(), medium=Medium(PHY, csma=WIFI_6M))


def test_it_is_an_alternative_to_a_duty_cycle():
    with pytest.raises(ValueError, match="duty_cycle"):
        Medium(PHY, csma=WIFI_6M, duty_cycle=0.01)


# --- listening --------------------------------------------------------------


def test_a_lone_sender_waits_difs_and_its_backoff():
    sim = segment("ab")
    tap = sim.wiretap("air")
    sim.inject("a", frame(sim, "a", None), at_s=1.0)
    sim.run(until_s=1.1)
    assert sent_at(tap) == [pytest.approx(1000.0 + DIFS_MS)]


def test_the_backoff_is_a_whole_number_of_slots_within_the_window():
    slots = set()
    for seed in range(40):
        sim = segment("ab", csma=dataclasses.replace(WIFI_6M, cw_min=3), seed=seed)
        tap = sim.wiretap("air")
        sim.inject("a", frame(sim, "a", None), at_s=1.0)
        sim.run(until_s=1.1)
        drawn = (sent_at(tap)[0] - 1000.0 - DIFS_MS) / 0.009
        assert drawn == pytest.approx(round(drawn), abs=1e-6)
        slots.add(round(drawn))
    assert slots == {0, 1, 2, 3}


def test_a_radio_waits_for_a_frame_it_can_hear():
    sim = segment("abc")
    tap = sim.wiretap("air")
    first = frame(sim, "a", None, 1000)
    sim.inject("a", first, at_s=1.0)
    sim.inject("b", frame(sim, "b", None), at_s=1.0005)
    sim.run(until_s=1.1)
    airtime_ms = PHY.airtime_s(len(first)) * 1000.0
    assert sent_at(tap) == [
        pytest.approx(1000.0 + DIFS_MS),
        pytest.approx(1000.0 + DIFS_MS + airtime_ms + DIFS_MS),
    ]
    assert sim.radio_stats("c").rx_frames == 2


def test_the_countdown_pauses_while_the_channel_is_busy():
    # `a` counts from t = 0; a frame from `b` interrupts it. `a` keeps the
    # slots it already counted and resumes one DIFS after `b` finishes.
    fixed = dataclasses.replace(WIFI_6M, cw_min=1023, cw_max=1023)
    seen = 0
    for seed in range(5):
        alone = segment("abc", csma=fixed, seed=seed)
        tap = alone.wiretap("air")
        alone.inject("a", frame(alone, "a", None), at_s=1.0)
        alone.run(until_s=1.1)
        total = sent_at(tap)[0] - 1000.0 - DIFS_MS
        if total < 1.0:
            continue
        seen += 1
        sim = segment("abc", csma=fixed, seed=seed)
        tap = sim.wiretap("air")
        # An attacker's radio does not listen first, so it cuts in on time.
        eve = Adversary("eve", Static(Vec3(9.0, 0.0, 0.0)))
        burst = frame(sim, "b", None, 200)
        sim.inject("a", frame(sim, "a", None), at_s=1.0)
        sim.inject(eve, burst, at_s=1.0005, link="air")
        sim.run(until_s=1.1)
        counted = math.floor((0.5 - DIFS_MS) / 0.009) * 0.009
        burst_end = 1000.5 + PHY.airtime_s(len(burst)) * 1000.0
        assert sent_at(tap) == [
            pytest.approx(1000.5),
            pytest.approx(burst_end + DIFS_MS + total - counted, abs=1e-6),
        ]
    assert seen


def test_a_signal_below_the_threshold_does_not_hold_a_radio_back():
    sim = segment("abc", Scripted(heard=lambda tx, rx: -90))
    tap = sim.wiretap("air")
    sim.inject("a", frame(sim, "a", None, 1000), at_s=1.0)
    sim.inject("b", frame(sim, "b", None), at_s=1.0005)
    sim.run(until_s=1.1)
    assert sent_at(tap)[1] == pytest.approx(1000.5 + DIFS_MS)


def test_senders_that_cannot_hear_each_other_still_collide():
    # a and c both reach b, but not each other.
    hidden = Scripted(heard=lambda tx, rx: None if abs(tx - rx) > 1.5 else -50)
    sim = segment("abc", hidden)
    sim.inject("a", frame(sim, "a", None, 1000), at_s=1.0)
    sim.inject("c", frame(sim, "c", None, 1000), at_s=1.0005)
    sim.run(until_s=1.1)
    assert sim.radio_stats("b").collisions == 2


# --- acknowledgements and retries -------------------------------------------


def test_a_unicast_is_acknowledged_and_sent_once():
    sim = segment("ab")
    got = heard_by(sim, "b")
    tap = sim.wiretap("air")
    sent = frame(sim, "a", "b")
    sim.inject("a", sent, at_s=1.0)
    sim.run(until_s=1.1)
    assert got == [sent]
    assert len(tap.frames) == 1
    a, b = sim.radio_stats("a"), sim.radio_stats("b")
    assert (a.tx_frames, a.retries, a.gave_up) == (1, 0, 0)
    # The ACK is airtime, not a frame.
    assert (b.tx_frames, b.tx_airtime_s) == (0, pytest.approx(ACK_MS / 1000.0))


def test_a_broadcast_is_never_resent():
    sim = segment("ab", Scripted(arrives=lambda tx, rx, t: False))
    sim.inject("a", frame(sim, "a", None), at_s=1.0)
    sim.run(until_s=1.1)
    a = sim.radio_stats("a")
    assert (a.tx_frames, a.retries, a.gave_up) == (1, 0, 0)


def test_a_lost_frame_is_resent_until_it_arrives():
    sim = segment("ab", Scripted(arrives=lambda tx, rx, t: t > 1001.0))
    got = heard_by(sim, "b")
    sent = frame(sim, "a", "b", 1000)
    sim.inject("a", sent, at_s=1.0)
    sim.run(until_s=1.1)
    assert got == [sent]
    assert sim.radio_stats("a").retries == 1


def test_a_lost_ack_costs_a_retry_but_not_a_second_delivery():
    # Frames from a (x = 0) arrive; b's first ACK does not.
    sim = segment("abc", Scripted(arrives=lambda tx, rx, t: tx == 0.0 or t > 1001.1))
    got, overheard = heard_by(sim, "b"), heard_by(sim, "c")
    sent = frame(sim, "a", "b", 700)
    sim.inject("a", sent, at_s=1.0)
    sim.run(until_s=1.1)
    a, b = sim.radio_stats("a"), sim.radio_stats("b")
    assert (a.tx_frames, a.retries, a.gave_up) == (2, 1, 0)
    assert (b.rx_frames, b.duplicates) == (1, 1)
    assert got == [sent]
    assert overheard == [sent]


def test_a_sender_gives_up_after_its_last_attempt_and_moves_on():
    sim = segment("abc", Scripted(arrives=lambda tx, rx, t: rx != 1.0))
    got = heard_by(sim, "c")
    after = frame(sim, "a", "c")
    sim.inject("a", frame(sim, "a", "b"), at_s=1.0)
    sim.inject("a", after, at_s=1.0)
    sim.run(until_s=1.5)
    a = sim.radio_stats("a")
    assert (a.tx_frames, a.retries, a.gave_up) == (8, 6, 1)
    assert got[-1] == after


def test_the_window_doubles_with_each_attempt():
    csma = dataclasses.replace(WIFI_6M, cw_min=1, cw_max=7)
    longest = [0.0] * 7
    for seed in range(80):
        sim = segment(
            "ab", Scripted(arrives=lambda tx, rx, t: False), csma=csma, seed=seed
        )
        tap = sim.wiretap("air")
        sent = frame(sim, "a", "b")
        sim.inject("a", sent, at_s=1.0)
        sim.run(until_s=1.1)
        times = sent_at(tap)
        attempt_ms = PHY.airtime_s(len(sent)) * 1000.0 + csma.ack_timeout_s * 1000.0
        waits = [times[0] - 1000.0] + [
            later - earlier - attempt_ms for earlier, later in itertools.pairwise(times)
        ]
        longest = [
            max(m, (w - DIFS_MS) / 0.009) for m, w in zip(longest, waits, strict=True)
        ]
    assert [round(s) for s in longest] == [1, 3, 7, 7, 7, 7, 7]


def test_nobody_starts_during_anothers_acknowledgement():
    # c hears a's frame but not b, so only the time a's frame reserves keeps
    # it off b's ACK. A SIFS + ACK longer than DIFS makes that matter.
    deaf = Scripted(heard=lambda tx, rx: None if {tx, rx} == {1.0, 2.0} else -50)
    sim = segment("abc", deaf)
    tap = sim.wiretap("air")
    first = frame(sim, "a", "b", 1000)
    sim.inject("a", first, at_s=1.0)
    sim.inject("c", frame(sim, "c", None), at_s=1.0005)
    sim.run(until_s=1.1)
    ack_end = 1000.0 + DIFS_MS + PHY.airtime_s(1000) * 1000.0 + SIFS_MS + ACK_MS
    assert sent_at(tap)[1] == pytest.approx(ack_end + DIFS_MS)


def test_a_radio_leaves_room_for_an_ack_after_a_frame_it_could_not_decode():
    # As above, but c only sees that a's frame was there.
    deaf = Scripted(
        arrives=lambda tx, rx, t: rx != 2.0,
        heard=lambda tx, rx: None if {tx, rx} == {1.0, 2.0} else -50,
    )
    sim = segment("abc", deaf)
    tap = sim.wiretap("air")
    sim.inject("a", frame(sim, "a", "b", 1000), at_s=1.0)
    sim.inject("c", frame(sim, "c", None), at_s=1.0005)
    sim.run(until_s=1.1)
    ack_end = 1000.0 + DIFS_MS + PHY.airtime_s(1000) * 1000.0 + SIFS_MS + ACK_MS
    assert sent_at(tap)[1] == pytest.approx(ack_end + DIFS_MS)


def test_a_node_does_not_talk_over_its_own_acknowledgement():
    sim = segment("ab")
    tap = sim.wiretap("air")
    sim.inject("a", frame(sim, "a", "b", 1000), at_s=1.0)
    sim.inject("b", frame(sim, "b", "a", 1000), at_s=1.0005)
    sim.run(until_s=1.1)
    ack_end = 1000.0 + DIFS_MS + PHY.airtime_s(1000) * 1000.0 + SIFS_MS + ACK_MS
    assert sent_at(tap)[1] == pytest.approx(ack_end + DIFS_MS)
    for node in "ab":
        stats = sim.radio_stats(node)
        assert (stats.retries, stats.half_duplex_losses) == (0, 0)


def test_a_receiver_that_dies_stops_acknowledging():
    sim = segment("ab")
    sim.fail_node("b", at_s=1.0)
    sim.inject("a", frame(sim, "a", "b"), at_s=2.0)
    sim.run(until_s=2.2)
    assert sim.radio_stats("a").gave_up == 1


def test_a_sender_that_dies_between_attempts_sends_no_more():
    sim = segment("ab", Scripted(arrives=lambda tx, rx, t: False))
    sim.inject("a", frame(sim, "a", "b", 1000), at_s=1.0)
    sim.fail_node("a", at_s=1.0025)
    sim.run(until_s=1.2)
    a = sim.radio_stats("a")
    assert a.tx_frames == 2
    assert (a.gave_up, a.outage_losses) == (0, 1)


# --- jammers ----------------------------------------------------------------


def _jammer(power_dbm: float, **kw: object) -> Jammer:
    return Jammer("noise", Static(Vec3(0.0, 1.0, 0.0)), power_dbm, **kw)  # type: ignore[arg-type]


def test_strong_noise_holds_a_radio_silent_until_it_stops():
    sim = segment("ab")
    sim.add_jammer(_jammer(20.0, active=(0.5, 2.0)))
    tap = sim.wiretap("air")
    sim.inject("a", frame(sim, "a", None), at_s=1.0)
    sim.run(until_s=2.1)
    assert len(tap.frames) == 1
    assert 2000.0 + DIFS_MS <= sent_at(tap)[0] <= 2002.0


def test_weak_noise_does_not_hold_a_radio_back():
    sim = segment("ab")
    sim.add_jammer(_jammer(-60.0))  # about -100 dBm at 1 m
    tap = sim.wiretap("air")
    sim.inject("a", frame(sim, "a", None), at_s=1.0)
    sim.run(until_s=1.1)
    assert sent_at(tap) == [pytest.approx(1000.0 + DIFS_MS)]


def test_a_radio_finds_the_gaps_between_pulses():
    sim = segment("ab", csma=dataclasses.replace(WIFI_6M, cw_min=63))
    sim.add_jammer(_jammer(20.0, pulse=(0.002, 0.0015)))
    sim.inject("a", frame(sim, "a", None), at_s=1.0)
    sim.run(until_s=1.5)
    assert sim.radio_stats("a").tx_frames == 1


def test_a_node_held_silent_can_still_be_switched_off():
    sim = segment("ab")
    sim.add_jammer(_jammer(20.0))
    sim.inject("a", frame(sim, "a", None), at_s=1.0)
    sim.fail_node("a", at_s=1.5)
    sim.run(until_s=2.0)
    a = sim.radio_stats("a")
    assert (a.tx_frames, a.outage_losses) == (0, 1)


# --- against published theory -----------------------------------------------


def bianchi(stations: int, window: int, doublings: int) -> float:
    """The chance an attempt collides when `stations` always have a frame to
    send (Bianchi, "Performance analysis of the IEEE 802.11 distributed
    coordination function", IEEE JSAC 18(3), 2000): the fixed point of
    `p = 1 - (1 - tau)**(stations - 1)`."""
    lo, hi = 0.0, 1.0
    for _ in range(60):
        p = (lo + hi) / 2
        tau = 2 / (
            1 + window + p * window * sum((2 * p) ** i for i in range(doublings))
        )
        if 1 - (1 - tau) ** (stations - 1) > p:
            lo = p
        else:
            hi = p
    return lo


@pytest.mark.parametrize("stations", [2, 5, 10])
def test_saturated_stations_collide_as_often_as_theory_says(stations: int):
    names = "abcdefghij"[:stations]
    # A capture margin nothing meets: Bianchi has no capture effect.
    sim = segment(names, csma=WIFI_6M, seed=1, capture_db=200.0)
    for i, src in enumerate(names):
        raw = frame(sim, src, names[(i + 1) % stations], 1000)
        sim.flood(
            src,
            lambda raw=raw: raw,
            rate_hz=1500 / stations,
            start_s=0.0,
            duration_s=4.0,
        )
    sim.run(until_s=1.0)
    before = [sim.radio_stats(n) for n in names]
    sim.run(until_s=4.0)
    ran = [sim.radio_stats(n) - b for n, b in zip(names, before, strict=True)]
    attempts = sum(r.tx_frames for r in ran)
    failed = sum(r.retries + r.gave_up for r in ran)
    assert attempts > 1500
    assert failed / attempts == pytest.approx(bianchi(stations, 16, 6), abs=0.03)


def test_two_way_traffic_that_used_to_be_lost_arrives():
    """Design 56 §1's first row: two nodes streaming at each other."""

    def delivered(csma: Csma | None, tx_delay_s: float) -> float:
        nodes = [Node("a"), Node("b", mobility=Static(Vec3(200.0, 0.0, 0.0)))]
        link = Link(
            ("a", "b"),
            FreeSpacePathLoss(tx_power_dbm=30.0),
            medium=Medium(PHY, csma=csma),
            tx_delay_s=tx_delay_s,
        )
        sim = Simulation(nodes, [link], seed=0, timing="arrival")
        flows = [
            sim.stream(s, d, rate_hz=300, start_s=10.0, duration_s=2.0)
            for s, d in (("a", "b"), ("b", "a"))
        ]
        sim.run(until_s=12.5)
        return min(f.delivery_ratio() for f in flows)

    assert delivered(WIFI_6M, 0.0) == 1.0
    assert delivered(None, 0.0002) < 0.8
