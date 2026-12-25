"""The channel-change state machine a mesh uses to leave a jammed channel
together (`wayfinder_sim.agility`, design 53).

Each radio runs one `ChannelAgent`: plain owned state, told what it heard and
when, answering with what to do. These tests drive it on an explicit clock.
The last few run it on a real simulated mesh.
"""

from __future__ import annotations

import dataclasses
import statistics
from random import Random

import pytest

pytest.importorskip("simpy")

from wayfinder_sim.agility import (
    ChannelAgent,
    ChannelPlan,
    ChannelState,
    Phase,
    Policy,
    Send,
    Tune,
    attach,
)
from wayfinder_sim.channel import FreeSpacePathLoss
from wayfinder_sim.interference import Jammer
from wayfinder_sim.medium import FixedRate, Medium
from wayfinder_sim.mobility import Static, Vec3
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.topology import shared_lan

SPAN = (902.0e6, 928.0e6)
PLAN = ChannelPlan.evenly_spaced(SPAN, count=16, width_hz=500e3, seed=3)
P = Policy()
STEP_S = 0.05


def _agent(**changes) -> ChannelAgent:
    return ChannelAgent(PLAN, Policy(**changes), Random(1), now_s=0.0)


def _drive(agent: ChannelAgent, start_s: float, end_s: float, hears=(), says=None):
    """Poll every `STEP_S` over `[start_s, end_s)`, hearing one frame from
    each of `hears` a second. The first of them answers any question asked at
    home with `says`, if given. Returns `(t_s, action)` for every action."""
    out = []
    steps = round((end_s - start_s) / STEP_S)
    for i in range(steps):
        t = start_s + i * STEP_S
        if i % round(1.0 / STEP_S) == 0:
            for src in hears:
                agent.heard(t, src)
        new = [(t, a) for a in agent.poll(t)]
        out += new
        if says and agent.phase is Phase.SETTLED:
            for state in _sends(new):
                if state.probe:
                    answer = dataclasses.replace(says, nonce=state.nonce)
                    agent.heard_state(t, hears[0], answer)
    return out


def _tunes(actions):
    return [a.epoch for _, a in actions if isinstance(a, Tune)]


def _sends(actions):
    return [a.state for _, a in actions if isinstance(a, Send)]


def _guessing(epoch: int) -> ChannelAgent:
    """A radio on `epoch`'s channel that does not know the mesh's count."""
    return ChannelAgent(PLAN, P, Random(1), now_s=0.0, epoch=epoch, sure=False)


def _question(actions) -> int:
    """The nonce of the last question asked."""
    return [s.nonce for s in _sends(actions) if s.probe][-1]


# --- the plan ---------------------------------------------------------------


def test_every_channel_comes_up_once_a_cycle_and_the_seed_sets_the_order():
    bands = [PLAN.band(e) for e in range(16)]
    assert len(set(bands)) == 16
    assert PLAN.band(16) == PLAN.band(0)
    other = ChannelPlan.evenly_spaced(SPAN, count=16, width_hz=500e3, seed=4)
    assert [other.band(e) for e in range(16)] != bands


def test_a_state_survives_the_wire_and_rubbish_does_not():
    for s in (
        ChannelState(epoch=70_000, probe=True),
        ChannelState(epoch=3, sure=False),
        ChannelState(epoch=3, sure=False, searching=True),
        ChannelState(epoch=3, nonce=0xDEADBEEF_0BADCAFE),
    ):
        assert ChannelState.decode(s.encode()) == s
    assert ChannelState.decode(b"") is None
    assert ChannelState.decode(b"\x07" + s.encode()[1:]) is None
    assert ChannelState.decode(s.encode()[:-1]) is None


def test_a_state_is_the_size_of_the_packet_in_design_53():
    # type, version, flags, group, epoch, nonce, Ed25519 signature
    assert len(ChannelState(0).encode()) == 1 + 1 + 1 + 1 + 4 + 8 + 64


# --- the alarm --------------------------------------------------------------


def test_a_radio_that_hears_its_neighbours_never_moves_or_sends():
    agent = _agent()
    assert _drive(agent, 0.0, 60.0, hears="ab") == []
    assert (agent.phase, agent.epoch) == (Phase.SETTLED, 0)


def test_one_neighbour_of_two_going_quiet_is_not_a_jammer():
    agent = _agent()
    _drive(agent, 0.0, 10.0, hears="ab")
    assert _drive(agent, 10.0, 60.0, hears="a") == []


def test_every_neighbour_going_quiet_announces_then_moves():
    agent = _agent()
    _drive(agent, 0.0, 10.0, hears="ab")  # last heard at 9 s
    acts = _drive(agent, 10.0, 16.0)
    assert [s.epoch for s in _sends(acts)[: P.announce_count]] == [1] * P.announce_count
    assert _tunes(acts) == [1]
    first_send = next(t for t, a in acts if isinstance(a, Send))
    moved = next(t for t, a in acts if isinstance(a, Tune))
    assert first_send == pytest.approx(9.0 + P.silence_s, abs=0.11)
    assert first_send < moved < first_send + 1.5


def test_losing_the_only_neighbour_searches_without_dragging_anyone():
    # With one neighbour, jamming and its power-off look the same, so the
    # radio may cost itself a search but must not move the mesh.
    agent = _agent()
    _drive(agent, 0.0, 10.0, hears="a")
    acts = _drive(agent, 10.0, 40.0)
    assert agent.phase is Phase.SEARCHING
    tuned = 0
    for _, a in acts:
        if isinstance(a, Tune):
            tuned = a.epoch
        else:
            assert a.state.epoch == tuned


# --- following --------------------------------------------------------------


def test_an_announcement_is_passed_on_before_it_is_followed():
    agent = _agent()
    _drive(agent, 0.0, 10.0, hears="ab")
    agent.heard_state(10.0, "a", ChannelState(1))
    acts = _drive(agent, 10.0, 12.0, hears="b")
    kinds = [type(a) for _, a in acts]
    assert kinds.index(Tune) == P.announce_count
    assert {s.epoch for s in _sends(acts)} == {1}
    assert agent.epoch == 1


def test_an_old_announcement_moves_nobody_and_is_answered():
    agent = _agent()
    _drive(agent, 0.0, 10.0, hears="ab")
    agent.heard_state(10.0, "a", ChannelState(3))
    _drive(agent, 10.0, 20.0, hears="ab")
    agent.heard_state(20.0, "a", ChannelState(1))
    acts = _drive(agent, 20.0, 25.0, hears="ab")
    assert _tunes(acts) == []
    assert _sends(acts) == [ChannelState(3)]


def test_only_one_radio_need_answer_a_question():
    agent = _agent()
    _drive(agent, 0.0, 10.0, hears="ab")
    agent.heard_state(10.0, "z", ChannelState(0, probe=True))
    agent.heard_state(10.0, "a", ChannelState(0))  # a answered first
    assert _sends(_drive(agent, 10.0, 12.0, hears="ab")) == []


def test_every_question_gets_its_own_answer():
    agent = _agent()
    _drive(agent, 0.0, 10.0, hears="ab")
    agent.heard_state(10.0, "y", ChannelState(0, probe=True, sure=False, nonce=7))
    agent.heard_state(10.0, "z", ChannelState(0, probe=True, sure=False, nonce=8))
    agent.heard_state(10.0, "a", ChannelState(0, nonce=7))  # a answered y
    acts = _drive(agent, 10.0, 12.0, hears="ab")
    assert _sends(acts) == [ChannelState(0, nonce=8)]


def test_a_radio_about_to_leave_answers_with_where_it_is_going():
    agent = _agent()
    _drive(agent, 0.0, 10.0, hears="ab")
    agent.heard_state(10.0, "a", ChannelState(1))
    agent.heard_state(10.0, "z", ChannelState(0, probe=True, sure=False, nonce=7))
    acts = _drive(agent, 10.0, 10.5, hears="ab")
    assert ChannelState(1, nonce=7) in _sends(acts)


def test_a_settled_radio_refuses_a_jump_past_the_limit():
    agent = _agent()
    _drive(agent, 0.0, 10.0, hears="ab")
    agent.heard_state(10.0, "a", ChannelState(P.max_jump + 1))
    assert _tunes(_drive(agent, 10.0, 20.0, hears="ab")) == []


# --- searching and regrouping -----------------------------------------------


def test_a_move_nobody_followed_turns_into_a_search_that_calls_from_the_old_channel():
    agent = _agent()
    _drive(agent, 0.0, 10.0, hears="ab")
    acts = _drive(agent, 10.0, 80.0)
    assert agent.phase is Phase.SEARCHING
    assert {0, 1, 2} <= set(_tunes(acts))
    # Back on the old channel, still deaf there, it says where to go.
    on, called = 0, False
    for _, a in acts:
        if isinstance(a, Tune):
            on = a.epoch
        elif on == 0 and a.state.epoch == 1:
            called = True
    assert called


def test_a_move_that_worked_clears_the_jam():
    # Later losing its only neighbour must not call the mesh anywhere.
    agent = _agent()
    _drive(agent, 0.0, 10.0, hears="ab")
    _drive(agent, 10.0, 16.0)
    assert agent.epoch == 1
    _drive(agent, 16.0, 30.0, hears="a")
    on = 1
    for _, a in _drive(agent, 30.0, 80.0):
        if isinstance(a, Tune):
            on = a.epoch
        else:
            assert a.state.epoch == on


def _searching(epoch: int) -> tuple[ChannelAgent, float, int]:
    """A radio that lost its only neighbour on epoch 0, just come to `epoch`'s
    channel in its search, with the time and its question there."""
    agent = _agent()
    _drive(agent, 0.0, 10.0, hears="a")
    t, acts = 10.0, []
    while not (agent.phase is Phase.SEARCHING and agent.epoch == epoch):
        acts = _drive(agent, t, t + STEP_S)
        t += STEP_S
    return agent, t, _question(acts)


@pytest.mark.parametrize("sure", [True, False])
@pytest.mark.parametrize("epoch", [0, 1])
def test_a_searcher_settles_where_a_settled_radio_answers(epoch, sure):
    agent, t, asked = _searching(epoch)
    agent.heard_state(t, "b", ChannelState(epoch, sure=sure, nonce=asked))
    assert (agent.phase, agent.epoch) == (Phase.SETTLED, epoch)


def test_a_frame_alone_does_not_end_a_search():
    # It may be a recording, or another radio only passing through.
    agent, t, _ = _searching(1)
    acts = _drive(agent, t, t + 30.0, hears="a")
    assert agent.phase is Phase.SEARCHING
    assert len(set(_tunes(acts))) > 3


def test_two_searchers_settle_together_only_on_the_last_channel_that_worked():
    # Anywhere else they would found a second mesh, and stop looking for the
    # first. Every radio the jammer scattered comes back to that channel.
    for epoch, phase in ((1, Phase.SEARCHING), (0, Phase.SETTLED)):
        agent, t, asked = _searching(epoch)
        other = ChannelState(epoch, sure=False, searching=True, nonce=asked)
        agent.heard_state(t, "b", other)
        assert (agent.phase, agent.epoch) == (phase, epoch)


def test_a_searcher_that_is_answered_stays():
    agent = _agent()
    _drive(agent, 0.0, 10.0, hears="a")
    t = 10.0
    while not (agent.phase is Phase.SEARCHING and agent.epoch == 1):
        _drive(agent, t, t + STEP_S)
        t += STEP_S
    _drive(agent, t, t + 60.0, hears="a", says=ChannelState(1))
    assert (agent.phase, agent.epoch, agent.searches) == (Phase.SETTLED, 1, 1)


def test_a_searcher_adopts_the_epoch_it_is_told_on_the_same_channel():
    agent = _agent()
    _drive(agent, 0.0, 10.0, hears="a")
    t, acts = 10.0, []
    while not (agent.phase is Phase.SEARCHING and agent.epoch == 1):
        acts = _drive(agent, t, t + STEP_S)
        t += STEP_S
    asked = _question(acts)
    agent.heard_state(t, "z", ChannelState(1 + 16 * 5, nonce=asked))
    assert agent.epoch == 81
    assert _tunes(_drive(agent, t, t + 2.0, hears="z")) == []


def test_nobody_who_knows_the_epoch_follows_one_who_is_guessing():
    agent = _agent()
    _drive(agent, 0.0, 10.0, hears="ab")
    agent.heard_state(10.0, "z", ChannelState(5, probe=True, sure=False))
    acts = _drive(agent, 10.0, 12.0, hears="ab")
    assert (_tunes(acts), _sends(acts)) == ([], [ChannelState(0)])


def test_a_radio_that_is_guessing_gives_way_even_to_a_lower_epoch():
    agent = _guessing(11)
    asked = _question(_drive(agent, 0.0, 1.0, hears="a"))
    agent.heard_state(1.0, "b", ChannelState(2, nonce=asked))
    acts = _drive(agent, 1.0, 3.0, hears="a")
    assert _tunes(acts) == [2]
    assert _sends(acts)[0] == ChannelState(2)  # and it brings its company
    assert agent.sure


def test_a_radio_that_is_guessing_keeps_looking_over_the_whole_plan():
    agent = _guessing(11)
    acts = _drive(agent, 0.0, 200.0, hears="ab", says=ChannelState(11, sure=False))
    tunes = _tunes(acts)
    assert tunes[:6:2] == [12, 13, 14]  # onward from where it last was, first
    assert len({e % 16 for e in tunes}) > 10
    assert acts[-1][0] > 190.0


def test_a_radio_that_is_guessing_takes_the_count_from_one_on_its_channel():
    agent = _guessing(19)
    asked = _question(_drive(agent, 0.0, 1.0, hears="a"))
    agent.heard_state(1.0, "b", ChannelState(3, nonce=asked))
    assert _tunes(_drive(agent, 1.0, 5.0, hears="a")) == []
    assert (agent.epoch, agent.sure) == (3, True)


def test_a_recording_does_not_move_a_radio_that_is_guessing():
    # A recorded announcement is signed and genuine, and may be of any epoch
    # the mesh has been through. Only an answer to the radio's own question
    # shows that somebody is saying it now.
    agent = _guessing(5)
    _drive(agent, 0.0, 1.0, hears="ab")
    for recorded in (
        ChannelState(3),
        ChannelState(3, nonce=12345),
        ChannelState(3, probe=True, nonce=12345),
        ChannelState(9, sure=False),
    ):
        agent.heard_state(1.0, "a", recorded)
        assert (agent.phase, agent.epoch, agent.sure) == (Phase.SETTLED, 5, False)
    # It asks instead, so that an announcement that is real is soon followed.
    acts = _drive(agent, 1.0, 2.0, hears="ab")
    assert _tunes(acts) == []
    agent.heard_state(2.0, "a", ChannelState(6, nonce=_question(acts)))
    assert _tunes(_drive(agent, 2.0, 4.0, hears="ab")) == [6]


def test_a_recording_does_not_move_a_radio_that_is_searching():
    agent = _agent()
    _drive(agent, 0.0, 10.0, hears="a")
    t = 10.0
    while not (agent.phase is Phase.SEARCHING and agent.epoch == 1):
        _drive(agent, t, t + STEP_S)
        t += STEP_S
    for epoch in (12, 2, 2):
        agent.heard_state(t, "a", ChannelState(epoch))
    # Nor does it end the search: it does not show that anybody is here.
    assert (agent.phase, agent.epoch) == (Phase.SEARCHING, 1)
    assert 12 not in _tunes(_drive(agent, t, t + 3.0))


def test_recordings_do_not_pass_for_neighbours():
    # Or a jammer could play them to keep the alarm quiet.
    agent = _agent()
    _drive(agent, 0.0, 10.0, hears="ab")
    for i in range(10):
        t = 10.0 + i
        agent.heard_state(t, "a", ChannelState(0))
        agent.heard_state(t, "b", ChannelState(0, nonce=9))
        _drive(agent, t, t + 1.0)
    assert agent.epoch == 1


def test_a_searcher_answers_another_without_claiming_to_be_sure():
    agent = _agent()
    _drive(agent, 0.0, 10.0, hears="a")
    t = 10.0
    while not (agent.phase is Phase.SEARCHING and agent.epoch == 0):
        _drive(agent, t, t + STEP_S)
        t += STEP_S
    ask = ChannelState(0, probe=True, sure=False, nonce=7)
    agent.heard_state(t, "z", ask)
    sent = _sends(_drive(agent, t, t + 0.5))
    assert ChannelState(0, sure=False, searching=True, nonce=7) in sent


def test_a_radio_that_boots_on_the_right_channel_stops_looking_once_told():
    # It used to ask only on other channels, and so scouted for ever.
    agent = _guessing(5)
    asked = _question(_drive(agent, 0.0, 0.5, hears="ab"))
    agent.heard_state(0.5, "a", ChannelState(5, nonce=asked))
    assert agent.sure
    assert _tunes(_drive(agent, 0.5, 200.0, hears="ab")) == []


def test_an_answer_is_good_for_a_second():
    # Or a recording of it would work until the next question.
    agent = _guessing(5)
    asked = _question(_drive(agent, 0.0, STEP_S, hears="ab"))
    agent.heard_state(P.answer_s + 0.1, "a", ChannelState(3, nonce=asked))
    assert (agent.epoch, agent.sure) == (5, False)


def _away_s(seed: int, *, boots_at: int, replays: bool) -> float:
    """Seconds of 300 that a radio which boots on `boots_at`'s channel spends
    off the channel of a mesh of four, on epoch 5. Every frame arrives. If
    `replays`, somebody follows it from channel to channel, replaying a
    recorded announcement of epoch 3 to it every 5 s."""
    rng = Random(seed)
    agents = {
        n: ChannelAgent(PLAN, P, Random(f"{seed}:{n}"), now_s=0.0, epoch=5)
        for n in "abcd"
    }
    agents["late"] = ChannelAgent(
        PLAN, P, Random(f"{seed}:late"), now_s=0.0, epoch=boots_at, sure=False
    )
    on = {n: a.epoch % 16 for n, a in agents.items()}
    ogm_s = {n: rng.uniform(0.0, 2.0) for n in agents}
    away = 0
    for step in range(round(300.0 / STEP_S)):
        t = step * STEP_S
        air: list[tuple[str, int, ChannelState | None]] = []
        for n, agent in agents.items():
            for action in agent.poll(t):
                if isinstance(action, Tune):
                    on[n] = action.epoch % 16
                else:
                    air.append((n, on[n], action.state))
            if t >= ogm_s[n]:
                air.append((n, on[n], None))
                ogm_s[n] += rng.uniform(1.5, 2.5)
        for src, channel, state in air:
            for n, agent in agents.items():
                if n == src or on[n] != channel:
                    continue
                if state is None:
                    agent.heard(t, src)
                else:
                    agent.heard_state(t, src, state)
        if replays and step % round(5.0 / STEP_S) == round(1.0 / STEP_S):
            agents["late"].heard_state(t, "a", ChannelState(3))
        away += on["late"] != 5
    assert {agents[n].epoch for n in "abcd"} == {5}  # nobody dragged them off
    return away * STEP_S


def test_a_radio_that_boots_beside_the_mesh_stays_there_whatever_is_replayed():
    for replays in (False, True):
        assert max(_away_s(s, boots_at=5, replays=replays) for s in range(40)) == 0.0


def test_a_replayer_that_follows_a_searching_radio_does_not_hold_it_up():
    # Design 53 §6.1 quotes these.
    alone = [_away_s(s, boots_at=0, replays=False) for s in range(40)]
    followed = [_away_s(s, boots_at=0, replays=True) for s in range(40)]
    assert statistics.median(followed) < 1.25 * statistics.median(alone)
    assert max(followed) < 120.0


def test_a_radio_missing_neighbours_after_a_move_scouts_and_comes_home():
    agent = _agent()
    _drive(agent, 0.0, 10.0, hears="abc")
    agent.heard_state(10.0, "a", ChannelState(1))
    acts = _drive(agent, 10.0, 80.0, hears="a")  # b and c never turn up
    tunes = _tunes(acts)
    assert tunes[0] == 1
    assert len(tunes) > 2
    assert set(tunes[2::2]) == {1}  # every trip ends at home
    assert all(s.epoch == 1 for s in _sends(acts))


def test_a_radio_most_of_whose_neighbours_vanish_looks_on_the_next_channel():
    # Two radios close together can still hear each other through a jammer
    # that has driven everyone else off. Neither is ever wholly silenced, so
    # neither raises the alarm; one has to go and look.
    agent = _agent()
    _drive(agent, 0.0, 10.0, hears="abcd")
    acts = _drive(agent, 10.0, 25.0, hears="a")
    assert _tunes(acts)[:2] == [1, 0]
    t = 25.0
    while agent.phase is not Phase.SCOUTING:
        _drive(agent, t, t + STEP_S, hears="a")
        t += STEP_S
    agent.heard_state(t, "b", ChannelState(1))  # they are there
    acts = _drive(agent, t, t + 5.0, hears="a")
    # Home first, to fetch the radio still there.
    assert _tunes(acts) == [0, 1]
    assert ChannelState(1) in _sends(acts)


def test_a_search_keeps_coming_back_to_the_last_channel_that_worked():
    # Where a mesh scattered by a jammer on every channel finds itself again.
    agent = _agent()
    _drive(agent, 0.0, 10.0, hears="ab")
    _drive(agent, 10.0, 30.0)
    stayed = {}
    for i in range(round(120.0 / STEP_S)):
        _drive(agent, 30.0 + i * STEP_S, 30.0 + (i + 1) * STEP_S)
        stayed[agent.epoch] = stayed.get(agent.epoch, 0.0) + STEP_S
    assert agent.phase is Phase.SEARCHING
    assert stayed[0] > 40.0
    assert {e % 16 for e in stayed} == set(range(16))


def test_an_undisturbed_radio_does_not_scout_for_a_dead_neighbour():
    agent = _agent()
    _drive(agent, 0.0, 10.0, hears="abc")
    assert _drive(agent, 10.0, 200.0, hears="ab") == []


# --- on a mesh --------------------------------------------------------------


def _mesh(policy: Policy):
    """Four radios in a square 300 m across, and a jammer on the home channel
    beside `a` from 20 s that only `a` cannot hear through."""
    radio = FreeSpacePathLoss(
        freq_hz=915e6, tx_power_dbm=14.0, noise_sigma_db=0.0, delivery_steepness=5.0
    )
    at = {"a": (0, 0), "b": (300, 0), "c": (0, 300), "d": (300, 300)}
    (link,) = shared_lan(list(at), radio)
    link.name, link.medium = "air", Medium(phy=FixedRate(250_000))
    nodes = [Node(n, mobility=Static(Vec3(x, y, 2.0))) for n, (x, y) in at.items()]
    sim = Simulation(nodes, [link], seed=1, timing="arrival")
    band = PLAN.band(0)
    sim.add_jammer(
        Jammer(
            "j",
            mobility=Static(Vec3(-5.0, 0.0, 2.0)),
            power_dbm=0.0,
            freq_hz=sum(band) / 2,
            band=band,
            active=(20.0, 200.0),
        )
    )
    return sim, attach(sim, "air", PLAN, policy)


def test_the_mesh_follows_a_radio_that_cannot_hear_it():
    sim, agents = _mesh(Policy())
    sim.run(until_s=19.0)
    assert {a.epoch for a in agents.values()} == {0}
    sim.run(until_s=30.0)
    assert {a.epoch for a in agents.values()} == {1}
    assert {sim.band_of(n, "air") for n in agents} == {PLAN.band(1)}
    assert sim.interference_dbm("a") is None
    sim.run(until_s=60.0)
    assert sim.has_route("a", "d")
    assert {a.moves for a in agents.values()} == {1}


def test_without_announcements_the_jammed_radio_leaves_alone():
    sim, agents = _mesh(Policy(announce=False, search=False))
    sim.run(until_s=60.0)
    assert agents["a"].epoch != 0
    assert {agents[n].epoch for n in "bcd"} == {0}
