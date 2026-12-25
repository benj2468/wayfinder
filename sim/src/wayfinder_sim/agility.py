"""Channel agility: a mesh leaving a jammed channel together (design 53).

A `ChannelAgent` runs beside one radio's router. It is told what the radio
heard (`heard`, `heard_state`) and asked what to do (`poll`), and answers with
`Tune` and `Send`. It is plain owned state with an explicit clock, so the rule
can be tested without a simulation and ported to a `no_std` router as it is.
`attach` runs one on every member of a simulated link.

**Epochs.** The mesh shares a `ChannelPlan`, an ordered list of channels. An
epoch counts moves, and epoch `e` means channel `e mod N`. The highest epoch
wins, so two halves of a mesh that meet always agree which of them moves.

**Leaving.** A radio that held two or more neighbours and has heard none of
them for `silence_s` takes itself to be jammed. It announces the next epoch a
few times on the channel it is on, then goes. It cannot hear whether anyone
heard it, but jamming a receiver does not stop it transmitting, so neighbours
outside the jammer's reach do hear. Each passes the announcement on the same
way before following it. A neighbour the jammer also reaches raises its own
alarm about the same moment.

**Searching.** A radio that hears nobody where it went, or that lost its only
neighbour, visits the channels around the last one that worked, and one from
the rest of the plan each time round, starting each round with that last one.
On each it first asks (`probe`) and listens; only if it is jammed out and still
hears nothing does it repeat the announcement. It settles where somebody answers,
but beside another searcher only on that last channel. Two that settled together
anywhere else would be a second mesh, and neither would go on looking for the
first (wf-7bj6).

**Being sure.** A channel comes round every `N` epochs, so finding the mesh on
some far channel says where it is but not how often it has moved. Such a radio
is not `sure`, always gives way to one that is, and scouts until it meets one.
In a mesh that boots all at once nobody ever is, and every radio goes on
scouting: safe, and wasteful.

**Fresh answers.** A recorded `ChannelState` is genuine, so one replayed later
would send a radio that does not know the epoch wherever the replayer liked. A
question therefore carries a random `nonce` and its answer repeats it, and a
radio that is searching or not `sure` follows nothing but an answer to its own
last question, within `answer_s`. Hearing anything else worth following, it
asks. A settled radio that is `sure` needs none of this: it only ever goes
forward. Nor does any other `ChannelState` count as hearing its sender, or a
jammer could play recordings to hold off the alarm.

**Scouting.** A radio that has moved and is missing neighbours it was hearing
when it left makes short trips to other channels, nearest first, to ask for
them, so that two groups that settled apart find each other. So does one that
still hears somebody but has lost most of its neighbours at once: a jammer that
cannot drown out two radios side by side has driven the rest away.

What it does not model: `ChannelState` is taken as authentic. On a real mesh
it is signed (its size here includes the signature).
"""

from __future__ import annotations

import dataclasses
import enum
import math
from collections.abc import Callable, Hashable
from random import Random
from typing import TYPE_CHECKING

from .forge import LINK_HEADER_LEN, link_frame
from .hopping import Hopping
from .interference import Band

if TYPE_CHECKING:
    from .scenario import Simulation

__all__ = [
    "CHANNEL_STATE_PROTOCOL",
    "Action",
    "ChannelAgent",
    "ChannelPlan",
    "ChannelState",
    "Phase",
    "Policy",
    "Send",
    "Tune",
    "attach",
]

CHANNEL_STATE_PROTOCOL = 0x88B5
"""The EtherType `attach` sends `ChannelState` under: the one the router
reserves for experiments and drops."""


@dataclasses.dataclass(frozen=True)
class ChannelPlan:
    """The channels a mesh may use, in the order it uses them. `channels` are
    `(low_hz, high_hz)` passbands, two or more, none overlapping."""

    channels: tuple[Band, ...]

    @classmethod
    def evenly_spaced(
        cls, span: Band, *, count: int, width_hz: float, seed: int
    ) -> ChannelPlan:
        """`count` channels of `width_hz` evenly across `span`, in an order
        drawn from `seed` (`Hopping.evenly_spaced`'s channels and order)."""
        hops = Hopping.evenly_spaced(
            span, count=count, width_hz=width_hz, dwell_s=1.0, seed=seed
        )
        return cls(tuple(hops.band_at(float(i)) for i in range(count)))

    def __len__(self) -> int:
        return len(self.channels)

    def band(self, epoch: int) -> Band:
        """The channel epoch `epoch` is on."""
        return self.channels[epoch % len(self.channels)]


_STATE_VERSION = 1
_STATE_TYPE = 0x0F
_STATE_LEN = 1 + 1 + 1 + 1 + 4 + 8 + 64
"""Type, version, flags, group, epoch, nonce and signature (design 53 §4.6)."""


@dataclasses.dataclass(frozen=True)
class ChannelState:
    """The one message: "the mesh is, or is going to, `epoch`". A receiver
    behind it follows; one ahead of it answers with its own. `probe` asks for
    an answer from a receiver at the same epoch too. `sure` is whether the
    sender knows the mesh's epoch. A searcher asking on some channel does not,
    and nobody who does know follows it. `searching` is whether the sender is only
    passing through this channel in a search. `nonce` is drawn at random in a
    `probe`, repeated in the answer to it, and 0 in anything else."""

    epoch: int
    probe: bool = False
    sure: bool = True
    nonce: int = 0
    searching: bool = False

    def encode(self) -> bytes:
        """Its bytes on the wire, with the group and signature zeroed."""
        flags = int(self.probe) | int(self.sure) << 1 | int(self.searching) << 2
        head = bytes((_STATE_TYPE, _STATE_VERSION, flags, 0))
        head += self.epoch.to_bytes(4, "big") + self.nonce.to_bytes(8, "big")
        return head.ljust(_STATE_LEN, b"\0")

    @classmethod
    def decode(cls, body: bytes) -> ChannelState | None:
        """The state in `body`, or `None` if it holds none."""
        if len(body) != _STATE_LEN or body[:2] != bytes((_STATE_TYPE, _STATE_VERSION)):
            return None
        return cls(
            int.from_bytes(body[4:8], "big"),
            probe=bool(body[2] & 1),
            sure=bool(body[2] & 2),
            nonce=int.from_bytes(body[8:16], "big"),
            searching=bool(body[2] & 4),
        )


@dataclasses.dataclass(frozen=True)
class Policy:
    """The rule's timings. The defaults suit routers announcing themselves at
    least every 2 s (Trickle's default `i_max`); a slower schedule needs
    `silence_s`, `settle_s` and `base_s` stretched with it."""

    silence_s: float = 5.0
    """How long every neighbour must be silent to count as jammed or lost:
    2.5 `i_max`, `jam_detect_sweep`'s setting."""
    min_neighbours: int = 2
    """Fewest neighbours whose silence may move the mesh. With one, a jammer
    and that neighbour powering off look the same."""
    announce_count: int = 4
    announce_every_s: float = 0.25
    """How many times, and how often, a radio announces before it leaves."""
    settle_s: float = 5.0
    """How long after moving a radio waits to hear somebody."""
    base_s: float = 3.0
    """How long a search stays on the last channel that worked, which it comes
    back to every round. Every radio thrown off the same channel shares it, so
    it is where a scattered mesh gathers once the jamming stops."""
    visit_s: float = 1.0
    """How long a search stays on each other channel: long enough to ask twice
    and be answered. Both stays vary by a quarter either way, so that two
    searchers do not chase each other in step."""
    look_ahead: int = 2
    """How many epochs past the last one announced a search tries each time
    round."""
    scout_every_s: float = 20.0
    scout_s: float = 1.0
    """How often a scouting radio leaves (varied by half), and for how long.
    One that has just lost most of its neighbours, or has just been found by
    one after a search, first goes five times as soon, and one that is not
    `sure` goes that often until it is."""
    remember_s: float = 120.0
    """How long after a move a radio goes on looking for whom it left
    behind."""
    answer_s: float = 1.0
    """How long after a question an answer to it counts."""
    max_answers: int = 4
    """The most questions it answers at once. The rest ask again."""
    max_jump: int = 8
    """The most epochs ahead a settled radio follows an announcement."""
    announce: bool = True
    """Whether it sends and follows announcements at all. Off, each radio
    moves on its own alarm alone: a baseline, not a setting to use."""
    search: bool = True
    """Whether it searches and scouts. Off for the same baseline."""


class Phase(enum.Enum):
    """What a `ChannelAgent` is doing."""

    SETTLED = "settled"
    LEAVING = "leaving"
    """Announcing on the old channel, about to go."""
    SEARCHING = "searching"
    SCOUTING = "scouting"
    """Away from its own channel for a moment, looking for others."""


@dataclasses.dataclass(frozen=True)
class Tune:
    """Move the radio to `epoch`'s channel."""

    epoch: int


@dataclasses.dataclass(frozen=True)
class Send:
    """Broadcast `state` on the channel the radio is on."""

    state: ChannelState


Action = Tune | Send


class ChannelAgent:
    """One radio's channel-change state machine (see the module docstring).
    `rng` varies its timings. Calls must come in time order."""

    def __init__(
        self,
        plan: ChannelPlan,
        policy: Policy,
        rng: Random,
        *,
        now_s: float,
        epoch: int = 0,
        sure: bool = True,
    ) -> None:
        """`epoch` is where it starts. `sure` is whether that is known to be
        the mesh's: false for a radio that has been off and only remembers."""
        self.plan = plan
        self.policy = policy
        self.phase = Phase.SETTLED
        self.epoch = epoch
        """The epoch whose channel the radio is on; while scouting, the one it
        will come back to."""
        self.sure = sure
        """Whether `epoch` is the mesh's own count. A search that ends on a
        channel far down the plan knows the channel, not how many times the
        mesh has moved to reach it."""
        self.moves = 0
        """How many times it has moved with the mesh, searches and scouting
        trips aside."""
        self.searches = 0
        """How many times it has had to go looking for the mesh."""
        self.sent = 0
        """How many `ChannelState`s it has sent."""
        self._rng = rng
        self._here: dict[Hashable, float] = {}
        """When it last heard each neighbour on this channel."""
        self._missing: set[Hashable] = set()
        """Neighbours it was hearing when it last left a channel and has not
        heard since it settled on another."""
        self._arrived_s = now_s
        self._moved_s = -math.inf
        self._told = sure
        """Whether anyone has answered it since it last had to search."""
        self._reply_s: float | None = None
        self._replied_s = -math.inf
        self._askers: list[int] = []
        """The nonces of the questions its next reply answers."""
        self._ask_s: float | None = None if sure else now_s
        """When to ask on its own channel what the epoch is."""
        self._asked_s = -math.inf
        self._question = 0
        """The nonce of the last question it asked, and when it last sent it."""
        self._question_s = -math.inf
        # Leaving.
        self._target = epoch
        self._left = 0
        self._next_s = 0.0
        # Searching.
        self._jammed = False
        self._base = epoch
        self._itinerary: list[int] = []
        # Each radio starts the rest of the plan somewhere of its own, or a
        # mesh scattered at one instant would all meet on some far channel.
        self._far = rng.randrange(len(plan))
        self._visit_end_s = 0.0
        self._calls: list[tuple[float, ChannelState]] = []
        # Scouting.
        self._scout_s = math.inf
        self._scout_turn = 0
        self._fetch: tuple[int, bool] | None = None
        """The epoch a scouting trip was told to come to, and whether whoever
        said so was sure."""
        if not sure:
            self._plan_scout(now_s)

    # --- what it heard ------------------------------------------------------

    def heard(self, now_s: float, src: Hashable) -> None:
        """A frame that is neighbour `src`'s own and current, on the channel
        the radio is on. Not a `ChannelState`: those are for `heard_state`."""
        if self.phase is Phase.SEARCHING and self.policy.announce:
            return  # it may be a searcher's too; the question asked here tells
        self._found(now_s, src)

    def _found(self, now_s: float, src: Hashable) -> None:
        if self.phase is Phase.SCOUTING:
            return  # not a neighbour on our own channel
        if self.phase is Phase.SEARCHING:
            self._settle(now_s)
        elif self.phase is Phase.SETTLED:
            self._jammed = False  # the move found somebody
        if self.phase is Phase.SETTLED:
            self._missing.discard(src)
        self._here[src] = now_s

    def heard_state(self, now_s: float, src: Hashable, state: ChannelState) -> None:
        """A `ChannelState` from `src`. It counts as hearing `src` only if it
        answers our own question, since any other may be a recording."""
        if not self.policy.announce:
            self.heard(now_s, src)
            return
        answered = (
            not state.probe
            and state.nonce != 0
            and state.nonce == self._question
            and now_s - self._question_s <= self.policy.answer_s
        )
        if (
            answered
            and state.searching
            and self.phase is Phase.SEARCHING
            and (self.epoch - self._base) % len(self.plan)
        ):
            return  # both would stop looking for the mesh
        if answered:
            self._found(now_s, src)
        current = self._target if self.phase is Phase.LEAVING else self.epoch
        same_channel = (state.epoch - self.epoch) % len(self.plan) == 0
        lost = not self._told
        self._told |= answered
        surer = state.sure and not self.sure
        if surer or (state.sure == self.sure and state.epoch > current):
            if (lost or not self.sure) and not answered:
                self._ask(now_s)  # it may be a recording
            elif surer and self.phase is Phase.SCOUTING:
                self._leave(now_s, state.epoch, sure=True)
            elif same_channel and (surer or lost):
                # The mesh is here. Only the count was wrong.
                self.epoch = self._target = state.epoch
                self.sure = self.sure or state.sure
            elif surer or lost or state.epoch - current <= self.policy.max_jump:
                self._leave(now_s, state.epoch, sure=state.sure)
        elif state.epoch < current or state.probe or self.sure > state.sure:
            nonce = state.nonce if state.probe else 0
            if (
                nonce not in self._askers
                and len(self._askers) < self.policy.max_answers
            ):
                self._askers.append(nonce)
            if self._reply_s is None:
                wait_s = self._rng.uniform(0.0, 0.1)
                self._reply_s = max(now_s + wait_s, self._replied_s + 0.5)
        elif state.nonce in self._askers:
            # Somebody has just said it for us.
            self._askers.remove(state.nonce)
            if not self._askers:
                self._reply_s = None

    def _ask(self, now_s: float) -> None:
        """Ask on this channel soon, unless it is about to already."""
        if self._ask_s is None:
            wait_s = self._rng.uniform(0.0, 0.1)
            self._ask_s = max(now_s + wait_s, self._asked_s + 1.0)

    # --- what it does -------------------------------------------------------

    def poll(self, now_s: float) -> list[Action]:
        """What to do now, in order. Call it often: nothing happens between
        calls, and every timer is only as fine as they are."""
        out: list[Action] = []
        if self.phase is Phase.SETTLED:
            self._poll_settled(now_s, out)
        if self.phase is Phase.LEAVING:
            self._poll_leaving(now_s, out)
        elif self.phase is Phase.SEARCHING:
            self._poll_searching(now_s, out)
        elif self.phase is Phase.SCOUTING:
            self._poll_scouting(now_s, out)
        if (
            self.phase is not Phase.SCOUTING
            and self._reply_s is not None
            and now_s >= self._reply_s
        ):
            to = self._target if self.phase is Phase.LEAVING else self.epoch
            searching = self.phase is Phase.SEARCHING
            answer = ChannelState(
                to, sure=self.sure and not searching, searching=searching
            )
            for nonce in self._askers:
                out.append(Send(dataclasses.replace(answer, nonce=nonce)))
            self._no_reply()
            self._replied_s = now_s
        self.sent += sum(isinstance(a, Send) for a in out)
        return out

    def _no_reply(self) -> None:
        self._reply_s = None
        self._askers = []

    def _new_question(self, now_s: float, *, sure: bool) -> ChannelState:
        self._question, self._question_s = self._rng.randrange(1, 1 << 64), now_s
        return ChannelState(self.epoch, probe=True, sure=sure, nonce=self._question)

    def _poll_settled(self, now_s: float, out: list[Action]) -> None:
        p = self.policy
        if self._ask_s is not None and now_s >= self._ask_s:
            self._ask_s, self._asked_s = None, now_s
            if p.announce:
                out.append(Send(self._new_question(now_s, sure=self.sure)))
        if not self._here:
            if now_s - self._arrived_s >= p.settle_s:
                self._lost(now_s)
            return
        latest_s = max(self._here.values())
        if now_s - latest_s >= p.silence_s:
            if len(self._here) >= p.min_neighbours:
                self._jammed = True
                self._base = self.epoch
                self._leave(now_s, self.epoch + 1)
            else:
                self._lost(now_s)
            return
        if not self._told and p.announce:
            # What it hears may be a recording. Somebody there would answer.
            if now_s - self._arrived_s >= p.settle_s:
                self._lost(now_s)
                return
            self._ask(now_s)
        # Someone is heard, so a neighbour long silent has gone: forget it, or
        # it would count toward `min_neighbours` for ever.
        for src in [s for s, t in self._here.items() if now_s - t > 4.0 * p.silence_s]:
            del self._here[src]
        gone = {s for s, t in self._here.items() if now_s - t >= p.silence_s}
        if (
            len(gone) >= p.min_neighbours
            and 2 * len(gone) >= len(self._here)
            and not gone <= self._missing
        ):
            self._missing |= gone
            self._moved_s = now_s  # it did not move, but the mesh may have
            self._plan_scout(now_s, first=True)
        if now_s >= self._scout_s:
            self._plan_scout(now_s)
            if self._missing or not self.sure:
                self._start_scouting(now_s, out)

    # Leaving

    def _leave(self, now_s: float, target: int, *, sure: bool | None = None) -> None:
        sure = self.sure if sure is None else sure
        if self.phase is Phase.SCOUTING:
            self._fetch = (target, sure)  # once it is home
            return
        self.sure = sure
        if self.phase is not Phase.LEAVING:
            self._left = self.policy.announce_count if self.policy.announce else 0
            self._next_s = now_s
        self.phase = Phase.LEAVING
        self._target = target

    def _poll_leaving(self, now_s: float, out: list[Action]) -> None:
        if now_s < self._next_s:
            return
        if self._left > 0:
            self._left -= 1
            self._next_s = now_s + self.policy.announce_every_s
            out.append(Send(ChannelState(self._target, sure=self.sure)))
            return
        self.phase = Phase.SETTLED
        if not self._jammed and self.sure:
            self._base = self.epoch
        self.epoch = self._target
        self.moves += 1
        self._miss_whoever_is_here()
        self._no_reply()
        self._arrived_s = self._moved_s = now_s
        self._plan_scout(now_s)
        out.append(Tune(self.epoch))
        if self.policy.announce:
            # So that whoever is already there hears it at once.
            out.append(Send(self._new_question(now_s, sure=self.sure)))

    # Searching

    def _lost(self, now_s: float) -> None:
        if not self.policy.search:
            return
        if not self._jammed and self.sure:
            self._base = self.epoch
        self.searches += 1
        self._miss_whoever_is_here()
        self.phase = Phase.SEARCHING
        self._told = False
        self._target = max(self._target, self.epoch)
        self._itinerary = []
        self._visit_end_s = now_s
        self._calls = []

    def _next_visit(self) -> int:
        if not self._itinerary:
            last = self._target + self.policy.look_ahead
            near = list(range(self._base + 1, last + 1))
            self._rng.shuffle(near)
            near.insert(0, self._base)
            rest = len(self.plan) - len(near)
            if rest > 0:
                near.append(last + 1 + self._far % rest)
                self._far += 1
            self._itinerary = near
        return self._itinerary.pop(0)

    def _poll_searching(self, now_s: float, out: list[Action]) -> None:
        if now_s >= self._visit_end_s:
            self.epoch = self._next_visit()
            at_base = self.epoch == self._base
            stay_s = self.policy.base_s if at_base else self.policy.visit_s
            stay_s *= self._rng.uniform(0.75, 1.25)
            self._visit_end_s = now_s + stay_s
            self._here.clear()
            self._no_reply()
            out.append(Tune(self.epoch))
            if self.policy.announce:
                ask = self._new_question(now_s, sure=False)
                self._calls = [(now_s, ask), (now_s + stay_s / 4.0, ask)]
                if self._jammed and at_base:
                    # Nobody answers. Perhaps they do, and it cannot hear.
                    call = ChannelState(self._target)
                    self._calls += [
                        (now_s + stay_s * f, call) for f in (0.6, 0.75, 0.9)
                    ]
        while self._calls and now_s >= self._calls[0][0]:
            call = self._calls.pop(0)[1]
            if call.probe:
                self._question_s = now_s
            out.append(Send(call))

    def _settle(self, now_s: float) -> None:
        self.phase = Phase.SETTLED
        self._jammed = False
        # Near the last channel that worked, the epoch is known by counting.
        near = self._base <= self.epoch <= self._target + self.policy.look_ahead
        if self.sure and not near:
            self.sure = False
        self._told = False
        self._ask(now_s)
        self._target = self.epoch
        self._calls = []
        self._arrived_s = self._moved_s = now_s
        # A search ends beside the first radio found, not the whole mesh.
        self._plan_scout(now_s, first=True)

    # Scouting

    def _plan_scout(self, now_s: float, *, first: bool = False) -> None:
        p = self.policy
        soon = first or not self.sure
        every_s = p.scout_every_s / 5.0 if soon else p.scout_every_s
        recent = now_s - self._moved_s < p.remember_s
        on = p.search and p.announce and (recent or not self.sure)
        self._scout_s = (
            now_s + every_s * self._rng.uniform(0.5, 1.5) if on else math.inf
        )

    def _miss_whoever_is_here(self) -> None:
        """Leaving this channel: remember who was being heard on it, up to
        the moment everyone went quiet, and start afresh. One heard only now
        and then is not worth a trip."""
        latest_s = max(self._here.values(), default=0.0)
        self._missing |= {
            s for s, t in self._here.items() if latest_s - t < self.policy.silence_s
        }
        self._here.clear()

    def _start_scouting(self, now_s: float, out: list[Action]) -> None:
        here, n = self.epoch, len(self.plan)
        trips = [here + 1, self._base, here - 1, here + 2, here - 2]
        if not self.sure:  # near here means nothing; near the start might
            trips = [self._base + i for i in range(4)]
        trips.append(here + self._far)
        trips = [e for e in trips if e >= 0 and (e - here) % n]
        there = trips[self._scout_turn % len(trips)]
        self._scout_turn += 1
        if there == trips[-1]:
            self._far += 1
        self.phase = Phase.SCOUTING
        self._fetch = None
        self._visit_end_s = now_s + self.policy.scout_s
        self._no_reply()
        ask = self._new_question(now_s, sure=self.sure)
        self._calls = [(now_s, ask), (now_s + self.policy.scout_s / 3.0, ask)]
        out.append(Tune(there))
        self._poll_scouting(now_s, out)

    def _poll_scouting(self, now_s: float, out: list[Action]) -> None:
        while self._calls and now_s >= self._calls[0][0]:
            call = self._calls.pop(0)[1]
            if call.probe:
                self._question_s = now_s
            out.append(Send(call))
        if now_s < self._visit_end_s:
            return
        # Time away is not silence.
        for src in self._here:
            self._here[src] += self.policy.scout_s
        self.phase = Phase.SETTLED
        out.append(Tune(self.epoch))
        if self._fetch is not None:
            # The mesh is there: fetch the rest of this channel.
            target, sure = self._fetch
            self._leave(now_s, target, sure=sure)
        elif not self.sure:
            self._ask(now_s)


def attach(
    sim: Simulation,
    link: str,
    plan: ChannelPlan,
    policy: Policy | None = None,
    *,
    retune_s: float = 0.005,
    poll_s: float = 0.05,
) -> dict[str, ChannelAgent]:
    """Run a `ChannelAgent` beside every member of `link`, starting on
    `plan`'s first channel, and return them by node name. Each polls every
    `poll_s`, and a radio takes `retune_s` to change channel. Call it before
    the run starts. A node that powers off is left where it was and is not
    polled until it is back."""
    policy = policy or Policy()
    (members,) = [each.endpoints for each in sim.links if each.name == link]
    agents: dict[str, ChannelAgent] = {}
    for name in members:
        agent = ChannelAgent(
            plan, policy, Random(f"{sim.seed}:agility:{name}"), now_s=0.0
        )
        agents[name] = agent
        sim.tune(name, link, plan.band(0))
        sim.on_frame(name, _listener(sim, link, agent))
        sim.every(poll_s, _poller(sim, link, name, agent, retune_s))
    return agents


def _listener(
    sim: Simulation, link: str, agent: ChannelAgent
) -> Callable[[str, bytes], bool]:
    def on_frame(on: str, frame: bytes) -> bool:
        if on != link:
            return False
        now_s, src = sim.env.now / 1000.0, bytes(frame[6:12])
        if int.from_bytes(frame[12:14], "big") != CHANNEL_STATE_PROTOCOL:
            agent.heard(now_s, src)
            return False
        state = ChannelState.decode(frame[LINK_HEADER_LEN:])
        if state is not None:
            agent.heard_state(now_s, src, state)
        return True

    return on_frame


def _poller(
    sim: Simulation, link: str, name: str, agent: ChannelAgent, retune_s: float
) -> Callable[[], None]:
    mac = sim.mac(name)

    def poll() -> None:
        if not sim.is_up(name):
            return
        for action in agent.poll(sim.env.now / 1000.0):
            if isinstance(action, Tune):
                sim.tune(name, link, agent.plan.band(action.epoch), settle_s=retune_s)
            else:
                frame = link_frame(
                    type(mac).BROADCAST,
                    mac,
                    action.state.encode(),
                    protocol=CHANNEL_STATE_PROTOCOL,
                )
                sim.inject(name, frame, link=link)

    return poll
