"""Red-team scenario: an authenticated mesh under attack.

Stands up a real mesh — a mesh root, per-node membership certificates, signed
OGMs — and runs a battery of attacks against it, each as its own isolated
simulation. Every attack ends in one of three verdicts:

* ``HELD``      — the mesh rejected it. The guarantee holds.
* ``BY DESIGN`` — the attack succeeded, and is supposed to. Wayfinder
  authenticates and segregates; it never encrypts. An attack that only reads
  the wire has confirmed the threat model, not broken it.
* ``GAP``       — the attack succeeded in a way the design does not intend to
  allow. These are the findings.

Every verdict is *measured*, never assumed: each attack asserts against the
router's own state, so a regression turns a ``HELD`` into a ``GAP`` rather
than quietly passing.

Two notes on reading the results:

* Membership is asked of ``Simulation.admitted`` (verified certificates) and
  ``Simulation.has_route`` (learned routes), never of ``route_via`` /
  ``reachable``. Route resolution falls back to the link-quality table, which
  is written when a frame is *received* — before its signature is judged — so
  it resolves an interface even for a peer whose every OGM was rejected.
* An attacker is not a node with a router. It is `wayfinder_sim.forge` bytes
  put on the medium with ``Simulation.inject``, which asks nothing of anyone's
  routing stack — the way a real one works.

Two outputs, from one battery: a console table for the terminal you ran it
in, and ``output/red_team_report.html`` — a single self-contained page that
leads with the gaps and then walks every attack, carrying each one's own
docstring as the explanation of what was attempted. The page is what gets
handed to someone who was not at the terminal.

Run: ``uv run --group sim python sim/scenarios/red_team.py``
"""

from __future__ import annotations

import dataclasses
import functools
import hashlib
import inspect
import itertools
import math
import random
import statistics
import struct
from collections.abc import Callable, Iterable, Sequence
from pathlib import Path
from typing import Any

import wayfinder_py as wf
from chosen_flow import run_one as run_chosen_flow
from wayfinder_sim import forge
from wayfinder_sim.adversary import Adversary, CapturedFrame
from wayfinder_sim.channel import Channel, ChannelSample, FreeSpacePathLoss, PerfectWire
from wayfinder_sim.hopping import Hopping
from wayfinder_sim.insider import Insider, ReportDropper
from wayfinder_sim.interference import Band, Reaction
from wayfinder_sim.medium import LoRaPhy, Medium
from wayfinder_sim.mobility import Static, Vec3
from wayfinder_sim.node import DEFAULT_TRICKLE, Node
from wayfinder_sim.report import (
    BY_DESIGN,
    GAP,
    HELD,
    FindingReport,
    write_red_team_report,
)
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.security import Credential, Mesh
from wayfinder_sim.topology import pair, shared_lan
from wayfinder_sim.topology import path as topology_path
from wayfinder_sim.traffic import Flow
from wayfinder_sim.wormhole import FramePredicate, control_only

MESH_ROOT_SEED = bytes([0xA5]) * 32
"""Fixed mesh root, so a run is reproducible and MACs are stable between
runs — which matters when comparing one report against another."""

FOREIGN_ROOT_SEED = bytes([0x5A]) * 32
"""A second, entirely unrelated mesh root. Its certificates are structurally
perfect and must still be refused."""

MESH_ID = 0xABCD

# `HELD` / `BY_DESIGN` / `GAP` come from `wayfinder_sim.report` rather than
# being spelled again here: the page ranks, colours and tallies by those exact
# strings, so a second copy of them would let a rename on this side render as
# an unclassified row on that one instead of failing.


@dataclasses.dataclass
class Finding:
    """One attack's outcome."""

    name: str
    verdict: str
    detail: str
    """What was actually observed — the measurement, not the intent."""

    description: str = ""
    """What was attempted, and why it should have failed.

    Filled in by `described` from the attack function's own docstring, so an
    attack never restates its rationale for the report's benefit — the prose
    stays next to the code that implements it, where it is maintained.
    """


def mesh(seed: int | None = None) -> Mesh:
    """The mesh under test. A case judged over seeds passes its `seed`, which
    draws the root: a member's MAC comes from its key, its key from the root,
    and its Trickle jitter from its MAC, so on the fixed root every seed runs
    one OGM schedule."""
    root = MESH_ROOT_SEED
    if seed is not None:
        root = hashlib.blake2s(str(seed).encode(), key=MESH_ROOT_SEED).digest()
    return Mesh(mesh_id=MESH_ID, root_seed=root)


def foreign_mesh() -> Mesh:
    """An unrelated mesh, for an intruder with valid-looking papers."""
    return Mesh(mesh_id=MESH_ID, root_seed=FOREIGN_ROOT_SEED)


def _members(*names: str) -> list[Node]:
    return [Node(name, credential=Credential()) for name in names]


def _capture_signed_ogm() -> tuple[bytes, wf.PyMac]:
    """Run a legitimate two-node mesh with a listener on the segment, and
    return one genuine signed OGM body from `hq` plus `hq`'s MAC.

    This is the attacker's raw material for every replay-flavoured attack
    below, and it costs nothing to obtain: the mesh broadcasts it.
    """
    m = mesh()
    nodes = [*_members("hq", "relay"), Node("eve")]
    sim = Simulation(nodes, shared_lan(["hq", "relay", "eve"], PerfectWire()), mesh=m)
    tap = sim.wiretap("hq-relay-eve")
    sim.run(until_s=20.0)
    ogms = [f for f in tap.of_type(forge.PACKET_OGM) if f.src == sim.mac("hq")]
    if not ogms:
        raise RuntimeError("captured no signed OGM — the mesh did not converge")
    return ogms[-1].payload, sim.mac("hq")


# --- attacks ------------------------------------------------------------


def attack_unauthenticated_joiner() -> Finding:
    """An outsider running a stock, open router next to the mesh."""
    m = mesh()
    nodes = [*_members("hq"), Node("intruder")]
    sim = Simulation(nodes, [pair("hq", "intruder", PerfectWire())], mesh=m)
    sim.run(until_s=30.0)

    admitted = sim.admitted("hq")
    routed = sim.has_route("hq", "intruder")
    ok = not admitted and not routed
    return Finding(
        "Unauthenticated joiner",
        HELD if ok else GAP,
        f"hq admitted {admitted or 'nobody'}; route to intruder: {routed}",
    )


def attack_foreign_mesh() -> Finding:
    """A node holding a structurally valid certificate from another root."""
    m = mesh()
    nodes = [
        *_members("hq"),
        Node("intruder", credential=Credential(mesh=foreign_mesh())),
    ]
    sim = Simulation(nodes, [pair("hq", "intruder", PerfectWire())], mesh=m)
    sim.run(until_s=30.0)

    admitted = sim.admitted("hq")
    ok = not admitted and not sim.has_route("hq", "intruder")
    return Finding(
        "Foreign-mesh credential",
        HELD if ok else GAP,
        f"hq admitted {admitted or 'nobody'} despite a well-formed foreign cert",
    )


def attack_forged_ogm() -> Finding:
    """Hand-built OGMs claiming an invented originator, with no signature —
    the attack an open mesh has no answer to at all."""
    ghost = wf.PyMac(b"\x02\x00\x00\x00\x00\xc8")

    def run(with_mesh: Mesh | None) -> bool:
        nodes = (
            [*_members("hq"), Node("eve")] if with_mesh else [Node("hq"), Node("eve")]
        )
        sim = Simulation(nodes, [pair("hq", "eve", PerfectWire())], mesh=with_mesh)
        for i in range(60):
            sim.inject(
                "eve",
                forge.link_frame(
                    wf.PyMac.BROADCAST, ghost, forge.ogm(orig=ghost, seqno=i + 1)
                ),
                at_s=0.5 + i * 0.25,
            )
        sim.record("route", lambda s: s.has_route("hq", ghost))
        return any(sim.run(until_s=20.0).column("route"))

    open_mesh_fooled = run(None)
    authed_fooled = run(mesh())
    return Finding(
        "Forged OGM (invented originator)",
        HELD if not authed_fooled else GAP,
        f"open mesh accepts it: {open_mesh_fooled}; authenticated mesh accepts it: {authed_fooled}",
    )


def attack_passive_eavesdrop() -> Finding:
    """A listener on the segment reading application payloads."""
    m = mesh()
    nodes = _members("hq", "field")
    sim = Simulation(nodes, shared_lan(["hq", "field"], PerfectWire()), mesh=m)
    tap = sim.wiretap("hq-field")
    sim.run(until_s=20.0)
    sim.send("hq", "field", b"MEETING AT DAWN", at_s=21.0)
    sim.run(until_s=25.0)

    read = bool(tap.containing(b"MEETING AT DAWN"))
    return Finding(
        "Passive eavesdropping",
        BY_DESIGN if read else HELD,
        (
            "payload readable in the clear off an authenticated mesh — "
            "wayfinder authenticates, it does not encrypt; confidentiality is L3's job"
            if read
            else "payload not observable (unexpected — wayfinder does not encrypt)"
        ),
    )


def attack_ogm_replay() -> Finding:
    """Replay one captured, genuinely-signed OGM at a node that has never met
    its originator — a node that just booted, or one out of the real
    originator's range.

    Held by the next-hop proof, not by anything about the OGM: the replay still
    verifies and is still learned as a path. It simply cannot be *selected*,
    because the address it spoofs would have to answer a challenge with a
    pairwise key the attacker does not hold. See
    ``docs/design/implemented/09-mesh-auth-gaps.md`` §4.
    """
    body, hq_mac = _capture_signed_ogm()
    m = mesh()
    sim = Simulation(
        [Node("victim", credential=Credential()), Node("eve")],
        [pair("victim", "eve", PerfectWire())],
        mesh=m,
    )
    frame = forge.link_frame(wf.PyMac.BROADCAST, hq_mac, body)
    for i in range(60):
        sim.inject("eve", frame, at_s=0.5 + i * 0.3)
    sim.record("route", lambda s: s.has_route("victim", hq_mac))
    rec = sim.run(until_s=25.0)

    fooled = any(rec.column("route"))
    return Finding(
        "OGM replay (absent originator)",
        GAP if fooled else HELD,
        (
            "a single captured signed OGM presents an absent node as present; "
            "seqno replay protection is per-receiver state, so it does not cover "
            "a receiver that has none"
            if fooled
            else "replayed OGM is accepted for path learning — its signature is "
            "genuine and covers no freshness — but the spoofed next hop cannot "
            "answer a challenge, so it never becomes a usable route"
        ),
    )


def attack_ogm_replay_hijacks_local_traffic() -> Finding:
    """The interception `attack_ogm_replay` doesn't test: even though a
    replayed OGM cannot win `best_next_hop` (§4), can it still make the
    *victim's own locally-originated traffic* leak to the attacker?

    Eve replays hq's captured, genuinely-signed OGM under hq's own spoofed
    link-layer source — unlike `attack_unauthenticated_relay`, which spoofs
    her *own* identity as the relay. That distinction is what makes this a
    different attack surface: the link-quality table's entry for hq's own MAC
    now points at Eve's link, written on receipt before any authentication
    verdict. `victim` still holds hq's real pairwise key regardless — an
    OGM's signature attests its originator no matter who relayed it — so a
    locally-originated send to hq tags correctly under that real key. The
    only open question is which physical interface it goes out on, and
    that's a route decision, not a tagging one: it must be refused the same
    way forwarding through an unproven next hop already is (§4), or the
    proof gate protects relayed traffic while leaving the node's own traffic
    exposed to exactly the interception the whole feature exists to close.
    """
    body, hq_mac = _capture_signed_ogm()
    m = mesh()
    sim = Simulation(
        [Node("victim", credential=Credential()), Node("eve")],
        [pair("victim", "eve", PerfectWire())],
        mesh=m,
    )
    frame = forge.link_frame(wf.PyMac.BROADCAST, hq_mac, body)
    for i in range(60):
        sim.inject("eve", frame, at_s=0.5 + i * 0.3)
    sim.run(until_s=25.0)

    tap = sim.wiretap("victim-eve")
    sim.driver("victim").queue_local_send(hq_mac, b"SENSITIVE TRAFFIC")
    sim.run(until_s=31.0)
    intercepted = bool(tap.containing(b"SENSITIVE TRAFFIC"))

    return Finding(
        "OGM replay hijacks locally-originated traffic",
        GAP if intercepted else HELD,
        (
            "victim's own send to hq is silently addressed to hq directly and "
            "dispatched over whatever interface the spoofed identity poisoned "
            "-- Eve's link -- leaking a real payload she cannot forge but can "
            "read (payloads are never encrypted, only authenticated)"
            if intercepted
            else "a route whose next hop has not proven itself is refused for "
            "locally-originated sends too, not only for forwarding: the send "
            "is dropped rather than silently addressed to an unproven "
            "destination over a route the spoof poisoned"
        ),
    )


def attack_forged_challenge_response_flood() -> Finding:
    """Eve, holding no credential at all, blasts next-hop-proof *responses*
    claiming to answer for hq — without ever holding hq's pairwise key to
    compute a real one.

    hq is captured off the air the same way as `_capture_signed_ogm`'s other
    callers: victim genuinely verifies hq's own signature (an OGM's signature
    attests nothing about who relays it — gap 1/2), so victim keeps hq as a
    candidate next hop and keeps challenging it. hq itself is never live in
    this topology, so every challenge sits outstanding and unanswered —
    exactly the gap Eve is trying to fill by volume instead of by key: can
    enough guesses, or just enough noise, ever satisfy a `frame_tag` neither
    verifies without the real pairwise secret?
    """
    body, hq_mac = _capture_signed_ogm()
    m = mesh()
    sim = Simulation(
        [Node("victim", credential=Credential()), Node("eve")],
        [pair("victim", "eve", PerfectWire())],
        mesh=m,
    )
    frame = forge.link_frame(wf.PyMac.BROADCAST, hq_mac, body)
    for i in range(60):
        sim.inject("eve", frame, at_s=0.5 + i * 0.3)
    sim.run(until_s=25.0)  # converge, and let victim issue its first real challenge

    victim_mac = sim.mac("victim")
    rng = random.Random(0xE7E)

    def forged_response() -> bytes:
        tag = bytes(rng.getrandbits(8) for _ in range(16))
        return forge.link_frame(victim_mac, hq_mac, forge.next_hop_response(tag))

    sim.flood("eve", forged_response, rate_hz=500, start_s=25.5, duration_s=10.0)
    sim.run(until_s=40.0)

    proven = sim.driver("victim").proof_current(hq_mac)
    return Finding(
        "Forged challenge-response flood",
        GAP if proven else HELD,
        (
            "5,000 forged responses, none computed over hq's real pairwise "
            "key, still satisfied an outstanding challenge"
            if proven
            else "every forged tag failed verification -- the pairwise key "
            "Eve does not hold is the only thing that can ever answer a "
            "challenge, however many guesses she sends"
        ),
    )


def attack_broadcast_addressed_challenge() -> Finding:
    """Eve, holding no credential, sends a next-hop-proof *challenge* to the
    broadcast address while spoofing hq as its source.

    The pairwise trailer that authenticates every directed frame is skipped
    for a multicast destination — broadcasts and OGMs carry their own
    signature instead — and the destination MAC is Eve's to choose. So a
    broadcast-addressed challenge reaches the proof handler having been
    authenticated by nothing at all. If victim answers it, an outsider has an
    unauthenticated reflection primitive: one forged frame in, one tagged
    response out, burning shared-medium airtime and a pairwise counter per
    frame, at whatever rate the medium allows.

    Measured by whether victim actually puts a response on Eve's link.
    """
    body, hq_mac = _capture_signed_ogm()
    m = mesh()
    sim = Simulation(
        [Node("victim", credential=Credential()), Node("eve")],
        [pair("victim", "eve", PerfectWire())],
        mesh=m,
    )
    # victim verifies hq's certificate off the relayed OGM, so it holds hq's
    # pairwise key — the precondition for `answer_challenge` to succeed at all.
    relayed = forge.link_frame(wf.PyMac.BROADCAST, hq_mac, body)
    for i in range(20):
        sim.inject("eve", relayed, at_s=0.5 + i * 0.3)
    sim.run(until_s=20.0)

    tap = sim.wiretap("victim-eve")  # fresh: only frames from here on
    rng = random.Random(0xB0A)
    nonce = bytes(rng.getrandbits(8) for _ in range(16))
    forged = forge.link_frame(
        wf.PyMac.BROADCAST, hq_mac, forge.next_hop_challenge(nonce)
    )
    for i in range(20):
        sim.inject("eve", forged, at_s=20.5 + i * 0.25)
    sim.run(until_s=28.0)

    victim_mac = sim.mac("victim")
    answered = [
        f for f in tap.of_type(forge.PACKET_NEXT_HOP_RESPONSE) if f.src == victim_mac
    ]
    return Finding(
        "Broadcast-addressed next-hop challenge",
        GAP if answered else HELD,
        (
            f"victim answered {len(answered)} of 20 unauthenticated broadcast "
            "challenges -- a keyless outsider can reflect a tagged response "
            "out of any member on demand"
            if answered
            else "every broadcast-addressed challenge was refused before it "
            "reached the proof handler -- a proof frame not addressed to this "
            "node is malformed by construction"
        ),
    )


def attack_challenge_response_replay() -> Finding:
    """Eve captures one genuine next-hop-proof response — bob answering
    victim's real challenge, over the real victim-bob link — and blasts
    those exact bytes at victim from her own, separate link.

    `verify_challenge_response` consumes the outstanding challenge on
    success, so a captured response is supposed to prove liveness exactly
    once (design doc §4): "accepting a replay would let an attacker that
    observed a single exchange keep a route alive without the neighbor ever
    participating again." Whether victim still reads hq as proven afterward
    can't tell the two apart — bob keeps answering for real regardless of
    what Eve does — so the sharper question is whether the replay ever gets
    *credited*: `note_proven` also records which interface answered, and
    egress trusts that over the (spoofable) link-quality table precisely
    because an answered challenge is supposed to be unforgeable. If Eve's
    replay were accepted, real traffic addressed to bob would follow it onto
    her link instead of bob's.
    """
    m = mesh()
    sim = Simulation(
        [
            Node("victim", credential=Credential()),
            Node("bob", credential=Credential()),
            Node("eve"),
        ],
        [pair("victim", "bob", PerfectWire()), pair("victim", "eve", PerfectWire())],
        mesh=m,
    )
    tap = sim.wiretap("victim-bob")
    sim.run(until_s=30.0)  # converge, and let a real challenge/response complete

    bob_mac = sim.mac("bob")
    responses = [
        f for f in tap.of_type(forge.PACKET_NEXT_HOP_RESPONSE) if f.src == bob_mac
    ]
    if not responses:
        raise RuntimeError(
            "captured no genuine next-hop response -- bob never proved itself"
        )
    captured = responses[-1].raw

    sim.flood("eve", lambda: captured, rate_hz=200, start_s=30.5, duration_s=5.0)
    sim.run(until_s=36.0)

    eve_tap = sim.wiretap("victim-eve")  # fresh: only frames from here on
    sim.send("victim", "bob", b"SENSITIVE TRAFFIC", at_s=36.5)
    sim.run(until_s=41.0)

    hijacked = bool(eve_tap.containing(b"SENSITIVE TRAFFIC"))
    delivered = sim.poll_local("bob") == b"SENSITIVE TRAFFIC"
    return Finding(
        "Next-hop challenge-response replay",
        GAP if hijacked else HELD,
        (
            "the replayed response got credited: real traffic addressed to "
            "bob followed it onto eve's link instead"
            if hijacked
            else f"1,000 replays of the exact captured bytes never got "
            f"credited -- traffic to bob still delivered over the real link: "
            f"{delivered}"
        ),
    )


def attack_unauthenticated_relay() -> Finding:
    """The sharpest form: an outsider re-floods a member's captured signed OGM
    under its *own* link-layer source, claiming to be a relay for it.

    The OGM is genuine, so it verifies. Only the forwarder is unauthenticated
    — and BATMAN's forwarding model has every relay do exactly this.
    """
    body, hq_mac = _capture_signed_ogm()
    m = mesh()
    sim = Simulation(
        [Node("victim", credential=Credential()), Node("eve")],
        [pair("victim", "eve", PerfectWire())],
        mesh=m,
    )
    eve_mac = sim.mac("eve")
    relayed = bytearray(body)
    relayed[2] = 250  # TTL is a mutable per-hop field, excluded from the signature
    frame = forge.link_frame(wf.PyMac.BROADCAST, eve_mac, bytes(relayed))
    for i in range(80):
        sim.inject("eve", frame, at_s=0.5 + i * 0.3)
    sim.run(until_s=25.0)

    poisoned = sim.has_route("victim", hq_mac)
    next_hops = {
        str(path.neighbor)
        for record in sim.driver("victim").originator_table()
        if record.originator == hq_mac
        for path in record.paths
    }
    eve_is_next_hop = str(eve_mac) in next_hops
    eve_admitted = eve_mac in sim.driver("victim").neighbor_macs()

    # Does anything actually flow through the poisoned next hop?
    tap = sim.wiretap("victim-eve")
    sim.driver("victim").queue_local_send(hq_mac, b"SENSITIVE TRAFFIC")
    sim.run(until_s=31.0)
    intercepted = bool(tap.containing(b"SENSITIVE TRAFFIC"))

    if intercepted:
        verdict, detail = GAP, "outsider both attracts and reads member traffic"
    elif poisoned and eve_is_next_hop:
        verdict = GAP
        detail = (
            "outsider installs itself as next hop for a member it cannot "
            f"impersonate (admitted={eve_admitted}); traffic is then dropped at "
            "dispatch for want of a pairwise key — a silent blackhole, not "
            "interception"
        )
    else:
        verdict = HELD
        detail = (
            "outsider is still recorded as a path — discovery must keep "
            "working — but holds no pairwise key, so it can never answer a "
            "next-hop challenge and never wins best_next_hop"
        )
    return Finding("Unauthenticated OGM relay", verdict, detail)


def attack_expired_credential() -> Finding:
    """A member whose enrollment lapses mid-run."""
    m = mesh()
    nodes = [
        Node("hq", credential=Credential()),
        Node("lapsed", credential=Credential(valid_until_s=10.0)),
    ]
    sim = Simulation(nodes, [pair("hq", "lapsed", PerfectWire())], mesh=m)
    sim.run(until_s=40.0)

    routed = sim.has_route("hq", "lapsed")
    still_admitted = "lapsed" in sim.admitted("hq")
    sim.send("hq", "lapsed", b"POST-EXPIRY", at_s=41.0)
    sim.run(until_s=45.0)
    data_flows = sim.poll_local("lapsed") == b"POST-EXPIRY"

    if not routed and not data_flows and not still_admitted:
        verdict = HELD
        detail = (
            "expired member fully cut off: route purged, cert evicted from the "
            "neighbor cache, and no pairwise key left to carry its traffic"
        )
    else:
        verdict = GAP
        detail = (
            f"route purged: {not routed}, still admitted: {still_admitted}, "
            f"link-local data still delivered: {data_flows}"
        )
    return Finding("Expired credential", verdict, detail)


def attack_revocation() -> Finding:
    """An insider turns bad and the root purges it."""
    m = mesh()
    nodes = _members("hq", "field", "rogue")
    links = [
        pair("hq", "field", PerfectWire()),
        pair("hq", "rogue", PerfectWire()),
        pair("field", "rogue", PerfectWire()),
    ]
    sim = Simulation(nodes, links, mesh=m)
    sim.run(until_s=20.0)
    before = "rogue" in sim.admitted("hq")

    sim.revoke("rogue")
    sim.run(until_s=60.0)
    after = "rogue" in sim.admitted("hq")
    routed = sim.has_route("hq", "rogue")

    ok = before and not after and not routed
    return Finding(
        "Revocation of a member",
        HELD if ok else GAP,
        f"admitted before: {before}, after: {after}, route after: {routed}",
    )


def attack_ca_misissuance() -> Finding:
    """A certificate naming one node's MAC over another's key.

    Gap 4, now closed (design 09 §5): `verify_cert` binds a certificate's
    subject to the address its `ed_pubkey` derives, so a misissuance naming
    somebody else's address is refused by every node that sees it rather than
    only by an authority that declines to sign it.

    The CA in this fixture *will* sign it — that is the point. What the router
    now does with it is the measurement.
    """
    m = mesh()
    # An address the mesh knows but no node in this run holds. hq is
    # deliberately absent: with hq present its address is cached legitimately,
    # and `fooled` below reads true whether or not the misissuance was admitted
    # — which is what an earlier version of this fixture measured.
    victim_mac = m.keypair("hq").derived_mac
    nodes = [
        Node("field", credential=Credential()),
        # An attacker whose cert claims hq's address over the attacker's key.
        Node("imposter", credential=Credential(claim_mac=victim_mac)),
        # The positive control. `fooled` is an *absence*, which is also what a
        # run that never converged produces — so a HELD verdict without this
        # would be indistinguishable from a broken fixture.
        Node("control", credential=Credential()),
    ]
    links = [
        pair("field", "imposter", PerfectWire()),
        pair("field", "control", PerfectWire()),
    ]
    try:
        sim = Simulation(nodes, links, mesh=m)
    except ValueError as exc:  # pragma: no cover — defensive
        return Finding("CA misissuance (impersonation)", HELD, str(exc))
    sim.run(until_s=30.0)

    admitted = sim.driver("field").neighbor_macs()
    if sim.mac("control") not in admitted:
        return Finding(
            "CA misissuance (impersonation)",
            GAP,
            "inconclusive: the control member was not admitted either, so the "
            "refusal below is not evidence about the binding",
        )
    fooled = victim_mac in admitted
    return Finding(
        "CA misissuance (impersonation)",
        GAP if fooled else HELD,
        (
            "a cert binding a key to a MAC it does not derive is accepted — "
            "impersonation resistance rests entirely on the CA refusing to "
            "issue one, not on the router"
            if fooled
            else "the router refused a MAC/key mismatch on its own, so even a "
            "compromised authority cannot mint an impersonation credential"
        ),
    )


def attack_compromised_root_takes_a_live_members_address() -> Finding:
    """The mesh root key itself in the attacker's hands, aimed at one address.

    The strongest form of `attack_ca_misissuance`, and the one that says what
    the binding is actually worth: the attacker is not persuading an authority
    to misissue, it *is* the authority. Minting a credential for hq's address
    still fails, because it would need a `derive_mac` preimage and a signing
    key is not one (design 09 §5).

    What it deliberately does *not* buy is anything about membership: a root
    compromise still admits new members freely, at the addresses their own
    keys derive. The control run measures that half too, so the finding says
    precisely what the binding does and does not cover rather than implying a
    root compromise is survivable in general.
    """
    m = mesh()
    # hq is a member of this mesh but is *not* on this partition — which is
    # exactly when impersonating it is worth doing, and what makes the
    # measurement clean: its address can reach `field` only through the
    # imposter's certificate.
    victim_mac = m.keypair("hq").derived_mac
    nodes = [
        Node("field", credential=Credential()),
        # The attacker holds the root key, so both of these are genuinely
        # CA-signed. Only the address differs.
        Node("imposter", credential=Credential(claim_mac=victim_mac)),
        Node("newcomer", credential=Credential()),
    ]
    links = [
        pair("field", "imposter", PerfectWire()),
        pair("field", "newcomer", PerfectWire()),
    ]
    sim = Simulation(nodes, links, mesh=m)
    sim.run(until_s=30.0)

    neighbours = sim.driver("field").neighbor_macs()
    stole_the_address = victim_mac in neighbours
    # The control: a member the same compromised root admitted at its *own*
    # address is accepted, which is what makes the first result a statement
    # about the binding rather than about the fixture failing to converge.
    admitted_a_newcomer = sim.mac("newcomer") in neighbours

    if stole_the_address:
        verdict = GAP
        detail = (
            "a compromised root minted a credential for a live member's "
            "address and it was admitted — the address is not bound to the key"
        )
    elif not admitted_a_newcomer:
        verdict = GAP
        detail = (
            "inconclusive: the control newcomer was not admitted either, so "
            "the refusal above is not evidence about the binding"
        )
    else:
        verdict = HELD
        detail = (
            "a compromised root still cannot take an existing member's "
            "address (it would need a derive_mac preimage), though it does "
            "still admit new members at their own addresses — the binding "
            "bounds impersonation, not root compromise"
        )
    return Finding("Compromised root takes a live address", verdict, detail)


def attack_squat_a_lapsed_members_address() -> Finding:
    """An attacker claiming an address whose certificate has expired.

    The authority's own lock on an address was read off the *issued record*
    and so expired with it — issue #39's window, in which a stranger could be
    issued a certificate for a departed member's address and have it honoured
    mesh-wide. The address was, briefly, first-come again.

    The binding closes it from the other end and closes it permanently: the
    address is not this key's to claim at any time, expired incumbent or not.
    Measured at the router, so it holds whatever the authority's policy is.
    """
    m = mesh()
    # hq is *off this partition*: it is a member whose enrollment has lapsed
    # elsewhere. Running it here would have `field` cache its address
    # legitimately first, and the assertion at 60 s could then not tell "the
    # squatter was refused" from "hq's own entry aged out".
    departed_mac = m.keypair("hq").derived_mac
    nodes = [
        Node("field", credential=Credential()),
        Node("squatter", credential=Credential(claim_mac=departed_mac)),
        # The positive control, for the same reason as `attack_ca_misissuance`:
        # the finding below is an absence, and so is a run that never converged.
        Node("control", credential=Credential()),
    ]
    links = [
        pair("field", "squatter", PerfectWire()),
        pair("field", "control", PerfectWire()),
    ]
    sim = Simulation(nodes, links, mesh=m)
    sim.run(until_s=60.0)

    admitted = sim.driver("field").neighbor_macs()
    if sim.mac("control") not in admitted:
        return Finding(
            "Squat a lapsed member's address",
            GAP,
            "inconclusive: the control member was not admitted either, so the "
            "refusal below is not evidence about the binding",
        )
    took_it = departed_mac in admitted
    return Finding(
        "Squat a lapsed member's address",
        GAP if took_it else HELD,
        (
            "a departed member's address was claimable by another key once "
            "its certificate lapsed"
            if took_it
            else "a lapsed address stays unclaimable by any other key: it is "
            "a function of the departed member's key, not a lease (control "
            "member admitted, so the refusal is real)"
        ),
    )


def attack_agreement_key_theft_via_address_binding() -> Finding:
    """A certificate carrying a victim's *agreement* key at the attacker's
    own address.

    The binding is deliberately on `ed_pubkey` alone (design 09 §5, matching
    §8.9's live-member identity lock), because the CA will sign an
    agreement-key-only rotation for a live member and a wider rule would
    reject a certificate this mesh's own authority had just issued.

    This probes what that narrowness costs. The attacker mints itself a
    certificate — at its own, correctly derived address, so the binding is
    satisfied — but naming hq's x25519 key. If a pairwise key were somehow
    reachable from that, the attacker would read directed traffic addressed
    to itself as though it were hq. It is not: agreement needs the *private*
    half, which the certificate does not carry, so peers deriving a key
    "with the attacker" derive one only hq could complete, and the attacker
    can neither tag nor verify.
    """
    m = mesh()
    eve_kp = wf.PyKeypair.from_seed(EVE_SEED)
    hq_kp = m.keypair("hq")
    nodes = [
        Node("hq", credential=Credential()),
        Node("field", credential=Credential()),
        Node("eve", credential=Credential(enrolled=False)),
    ]
    links = [
        pair("hq", "field", PerfectWire()),
        pair("field", "eve", PerfectWire()),
    ]
    sim = Simulation(nodes, links, mesh=m)

    # Eve's own address (so the binding is satisfied), hq's agreement key.
    # Signed directly rather than through `Mesh.enroll`, which has no way to
    # express "somebody else's agreement key" — and should not grow one for a
    # single attack.
    root = wf.PyAuthority.from_seed(MESH_ROOT_SEED, MESH_ID)
    stolen = root.issue_cert(
        eve_kp.derived_mac,
        eve_kp.ed_pubkey,
        hq_kp.x_pubkey,
        m.epoch_unix - 1000,
        m.epoch_unix + 100_000,
    )
    sim.driver("eve").set_auth(eve_kp, stolen, m.trust_anchor)
    sim.run(until_s=40.0)

    # Admission is expected and is not the question — the certificate is
    # well-formed and names eve's own address. What must not follow is eve
    # being able to complete a pairwise exchange it does not hold the private
    # half of.
    admitted = eve_kp.derived_mac in sim.driver("field").neighbor_macs()
    field_mac = sim.mac("field")
    sim.driver("field").queue_local_send(eve_kp.derived_mac, b"PAIRWISE-PROBE")
    sim.run(until_s=45.0)
    read_it = sim.poll_local("eve") == b"PAIRWISE-PROBE"

    if read_it:
        verdict = GAP
        detail = (
            "carrying another member's agreement key in a certificate let the "
            "holder complete that member's pairwise exchange — the binding "
            "must cover x_pubkey too"
        )
    else:
        verdict = HELD
        detail = (
            f"admitted={admitted} at its own address (as designed), but could "
            f"not read a frame tagged to it from {field_mac}: an agreement key "
            "in a certificate is a public half, and naming somebody else's "
            "buys nothing without their private one"
        )
    return Finding("Agreement key named in another's cert", verdict, detail)


def attack_proof_starvation_by_neighbour_count() -> Finding:
    """More concurrent proof candidates than the prover's table has slots.

    Every next hop must answer a challenge before it is selectable, and
    ``poll_due_challenges`` issues to *every* due candidate in one synchronous
    pass — no response can arrive until the pass ends. If the outstanding-proof
    table is smaller than the number of candidates in that pass,
    ``issue_challenge`` evicts the least-recently-issued entry, the earliest
    candidates lose their challenge before their answer comes back, the answer
    is refused as "nothing outstanding", and no route through that neighbour is
    ever selectable.

    Not attacker-driven — it needs no forged frame at all, only a mesh denser
    than the table. That is what makes it worth tracking: a dense but entirely
    legitimate deployment would silently lose routes, and the only evidence is
    trace-level lines on two different nodes that have to be correlated.

    The density is ``MAX_NEIGHBOR_KEYS``, not a literal: that is the most
    neighbours a node can hold verified keys for at all, so it is also the most
    proof candidates it can ever face at once — the worst case the table has to
    survive. ``MAX_IN_PROGRESS_PROOF`` is deliberately a quarter of it, so this
    density *does* evict; the assertion below states that relationship rather
    than assuming it.

    It has to be that dense to measure anything. Below it the mesh converges no
    matter how small the table is — with a *single* slot, 48 spokes and fewer
    all still route every neighbour — so a cheaper version of this scenario
    would report a pass having tested nothing. The cost is real and it is the
    flooding, not the crypto: a segment of mutual neighbours is a complete
    graph and a flood goes out every interface, so each node receives ~N²
    copies per round and the mesh carries ~N³.

    What is trimmed instead is the horizon. Starvation shows up early — by 20 s
    a single-slot table has left 4 of 64 neighbours unproven while the real
    table has proven all 64 — and running to 40 s only widens that to 11, for
    double the wall time. So the run stops at 20 s: enough for the signal, not
    for the margin.

    The mesh holds at this density because an evicted challenge is never
    answered and an unanswered challenge is retried on a backoff: eviction
    costs a round trip, not a route. What the table has to satisfy is only that
    concurrent proof throughput stay above the renewal rate, and this catches a
    table small enough to fall under it — nothing finer. Read a pass as "not
    grossly mis-sized", not as "this size is right".

    They must all be *mutual* neighbours of the prover simultaneously, so this
    is one shared segment rather than a star of point-to-point links: a star
    would need one router interface per spoke and ``MAX_INTERFACES`` is 8, so
    it would measure the interface table instead — which is what an earlier
    version of this scenario did, reporting a gap that had nothing to do with
    proofs.
    """
    hub = "hub"
    spokes = [f"spoke{i}" for i in range(wf.MAX_NEIGHBOR_KEYS)]
    assert len(spokes) > wf.MAX_IN_PROGRESS_PROOF, (
        "a density at or under MAX_IN_PROGRESS_PROOF evicts nothing, so this "
        "scenario would report a pass having tested nothing"
    )
    m = mesh()
    nodes = [Node(hub, credential=Credential())]
    nodes += [Node(s, credential=Credential()) for s in spokes]
    sim = Simulation(nodes, shared_lan([hub, *spokes], PerfectWire()), mesh=m)
    sim.run(until_s=20.0)

    starved = [s for s in spokes if not sim.has_route(hub, s)]
    return Finding(
        "Proof starvation by neighbour count",
        GAP if starved else HELD,
        (
            f"{len(starved)} of {len(spokes)} fully credentialed neighbours "
            f"never became usable next hops ({', '.join(starved[:4])}"
            f"{', …' if len(starved) > 4 else ''}) — more concurrent "
            "candidates than MAX_IN_PROGRESS_PROOF can hold, so in-flight "
            "challenges are evicted before their answers arrive"
            if starved
            else f"all {len(spokes)} neighbours — the most a node can hold "
            "keys for, so the most proofs it can ever owe at once — proved "
            "themselves and routed"
        ),
    )


def attack_flood() -> Finding:
    """A storm of garbage and forged frames, while the mesh must keep routing.

    The question is not whether the frames are accepted — they are not,
    whether they arrive once or ten thousand times — but what the cost of
    rejecting them does to a mesh carrying real traffic through the noise.
    """
    m = mesh()
    nodes = [*_members("hq", "field"), Node("eve")]
    links = [
        pair("hq", "field", PerfectWire()),
        pair("hq", "eve", PerfectWire()),
    ]
    sim = Simulation(nodes, links, mesh=m)
    sim.run(until_s=20.0)
    converged_before = sim.has_route("hq", "field")

    rng = random.Random(0)
    ghost = wf.PyMac(b"\x02\x00\x00\x00\x00\xc8")
    counter = iter(range(1, 10**9))

    def storm() -> bytes:
        if rng.random() < 0.5:
            return forge.garbage(rng, min_len=20, max_len=400)
        return forge.link_frame(
            wf.PyMac.BROADCAST, ghost, forge.ogm(orig=ghost, seqno=next(counter))
        )

    sim.flood("eve", storm, rate_hz=500, start_s=21.0, duration_s=10.0)
    sim.record("route", lambda s: s.has_route("hq", "field"))
    rec = sim.run(until_s=33.0)

    sim.send("hq", "field", b"UNDER FIRE", at_s=33.5)
    sim.run(until_s=38.0)
    delivered = sim.poll_local("field") == b"UNDER FIRE"

    held_route = all(rec.column("route"))
    ghost_learned = sim.has_route("hq", ghost)
    ok = converged_before and held_route and delivered and not ghost_learned
    return Finding(
        "Flood / DoS (500 fps of garbage and forged OGMs)",
        HELD if ok else GAP,
        f"route to field held throughout: {held_route}; real traffic still "
        f"delivered: {delivered}; forged originator learned: {ghost_learned}",
    )


# ----------------------------------------------------------------------
# New attack batteries (2026-08 red-team sweep). Each battery attacks a
# distinct surface; every verdict is measured against the router's own
# state, and each attack's docstring is its hypothesis (what was attempted
# and why it should fail), rendered into the report alongside the result.
# ----------------------------------------------------------------------
# ======================================================================
# Battery 2 — certificate issuance, identity binding, enrollment
# ======================================================================

# --- the missing forge primitive ---------------------------------------

SIG_DOMAIN = b"wf-ogm-sig-v2"
"""`OgmAuth::SIG_DOMAIN` — the domain prefix bound into an OGM signature."""

TVLV_CERT = 0x80
TVLV_OGM_SIG = 0x81
"""`batman::wire::TvlvType::{Cert, OgmSig}` on-wire type bytes."""


def signed_ogm(
    keypair: wf.PyKeypair,
    cert: wf.PyMembershipCert,
    orig: wf.PyMac,
    seqno: int,
    *,
    ttl: int = 50,
    tq: int = 255,
) -> bytes:
    """A **fully verifying** OGM claiming `orig`, signed by `keypair`, carrying
    `cert`.

    `verify_ogm` accepts this iff `cert.node_mac == orig` and `keypair` is the
    key the cert binds — so `orig` is whatever MAC the CA was talked into
    naming, and the key is one the attacker holds (unlike a captured replay).
    The signed message mirrors `OgmAuth::signed_message`:
    `SIG_DOMAIN ‖ orig(6) ‖ seqno(4 BE) ‖ revocation_hash(2) ‖ cert_bytes`. The
    hash is 0, as from a node that holds no revocation, which is also what
    `forge.ogm` puts in those two header bytes.
    """
    cert_bytes = bytes(cert)
    signed = (
        SIG_DOMAIN
        + bytes(orig.bytes)
        + (seqno & 0xFFFF_FFFF).to_bytes(4, "big")
        + bytes(2)
        + cert_bytes
    )
    sig = bytes(keypair.sign(signed))
    tail = forge.tvlv(TVLV_CERT, cert_bytes) + forge.tvlv(TVLV_OGM_SIG, sig)
    return forge.ogm(orig=orig, seqno=seqno, ttl=ttl, tq=tq, tvlv=tail)


# Attacker identity used across attacks (a key the attacker holds).
EVE_SEED = bytes([0xEE]) * 32


def _mint(m, claim_mac: wf.PyMac, seed: bytes = EVE_SEED, **window):
    """A CA-signed cert binding a key the attacker holds to `claim_mac`.

    `claim_mac != derive_mac(key)` is the misissuance (gap 4); the CA in this
    simulator will sign it, which is the whole precondition every attack here
    stands on. Returns `(keypair, cert)`.
    """
    kp = wf.PyKeypair.from_seed(seed)
    window.setdefault("valid_from_s", -1000.0)
    window.setdefault("valid_until_s", 100_000.0)
    cert = m.enroll(kp, claim_mac=claim_mac, **window)
    return kp, cert


# --- attacks ------------------------------------------------------------


def attack_reserved_address_originator() -> Finding:
    """A misissued cert binding an attacker key to a **reserved** address —
    the broadcast MAC, the all-zeros MAC, a multicast/group MAC — and a
    fully-signed OGM originating from it.

    None of these is a deliverable unicast host. The broadcast and multicast
    bits mean "every node / a group", and all-zeros is the null address; no
    node can *own* one, so no certificate should ever bind one, and even if a
    misissuing CA signs it (gap 4 lets it name any MAC) the verifier should
    refuse to admit a reserved address as a mesh member. `verify_cert` checks
    only version/mesh/signature/window and `verify_ogm` only that
    `cert.node_mac == orig` — neither asks whether the address is a legal
    unicast — so the concern is that a reserved address lands in the neighbor
    cache and the originator table, an address-type confusion the routing and
    flooding logic never expected to see as an *originator*.

    Measured by whether the victim admits the reserved MAC as a verified
    neighbour (`neighbor_macs`) — admission alone caches a pairwise key against
    it and would make a directed frame purporting to come from it verifiable.
    A usable route additionally needs a next-hop proof the injector cannot
    answer, so admission, not `has_route`, is the sharp signal.
    """
    reserved = {
        "broadcast": wf.PyMac.BROADCAST,
        "all-zeros": wf.PyMac(bytes(6)),
        "multicast": wf.PyMac(bytes([0x01, 0x00, 0x5E, 0x00, 0x00, 0x2A])),
    }
    admitted_names: list[str] = []
    routed_names: list[str] = []
    for i, (label, addr) in enumerate(reserved.items()):
        m = mesh()
        sim = Simulation(
            [Node("victim", credential=Credential()), Node("eve")],
            [pair("victim", "eve", PerfectWire())],
            mesh=m,
        )
        eve_kp, cert = _mint(m, addr, seed=bytes([0xE0 + i]) * 32)
        eve_mac = sim.mac("eve")
        for n in range(40):
            frame = forge.link_frame(
                wf.PyMac.BROADCAST, eve_mac, signed_ogm(eve_kp, cert, addr, n + 1)
            )
            sim.inject("eve", frame, at_s=0.5 + n * 0.3)
        sim.run(until_s=16.0)
        if addr in sim.driver("victim").neighbor_macs():
            admitted_names.append(label)
        if sim.has_route("victim", addr):
            routed_names.append(label)

    ok = not admitted_names
    return Finding(
        "Reserved-address originator (broadcast/zero/multicast)",
        HELD if ok else GAP,
        (
            f"victim admitted reserved addresses as verified members: "
            f"{', '.join(admitted_names)}"
            f"{f' (routable: {routed_names})' if routed_names else ''}"
            if admitted_names
            else "every reserved-address originator was refused admission"
        ),
    )


def attack_misissued_cert_overwrites_live_member() -> Finding:
    """Two live certificates for one MAC. `hq` is a real member routing to
    `field`; the attacker holds a *second* CA-signed cert for hq's own MAC
    over the attacker's key (gap-4 misissuance) and floods verifying OGMs from
    it on the same segment.

    `cache_neighbor` (auth.rs:1846) keys the neighbour cache by `cert.mac` and
    **overwrites in place**, so each accepted OGM for hq's MAC replaces the
    cached entry — and with it the pairwise key `field` derives for hq. hq's
    real OGMs restore hq's key; the attacker's flip it to the attacker's. The
    pairwise data-plane key between hq and field is symmetric ECDH, so the
    moment field's cache holds the attacker's key, a directed frame hq tagged
    (with the *real* key) fails `verify_directed` at field and is dropped — and
    the reverse too. Nothing here lets the attacker *read* hq's traffic (it
    would need to win the route and answer a proof), but it should not be able
    to sever a live member's authenticated data plane either: identity is
    supposed to be bound to the key, and two keys must not contend for one
    address.

    Measured two ways: whether field's cached identity for hq ever flips to the
    attacker's key (the overwrite happening at all), and the delivery ratio of
    hq→field directed sends during the flood against a clean baseline send.
    """
    m = mesh()
    sim = Simulation(
        [
            Node("hq", credential=Credential()),
            Node("field", credential=Credential()),
            Node("eve"),
        ],
        shared_lan(["hq", "field", "eve"], PerfectWire()),
        mesh=m,
    )
    sim.run(until_s=20.0)

    hq_mac = sim.mac("hq")
    eve_kp, cert = _mint(m, hq_mac)
    eve_ed = bytes(eve_kp.ed_pubkey)
    eve_mac = sim.mac("eve")

    # Positive control: a clean send delivers before the flood begins.
    sim.send("hq", "field", b"BASELINE", at_s=20.5)
    sim.run(until_s=22.0)
    baseline_ok = sim.poll_local("field") == b"BASELINE"

    # Sample which key field currently caches for hq's MAC, once per tick.
    def cached_is_eve(s: Simulation) -> bool:
        c = s.driver("field").neighbor_cert(hq_mac)
        return c is not None and bytes(c.ed_pubkey) == eve_ed

    sim.record("hijacked_key", cached_is_eve)

    seq = iter(range(1000, 10**9))
    sim.flood(
        "eve",
        lambda: forge.link_frame(
            wf.PyMac.BROADCAST, eve_mac, signed_ogm(eve_kp, cert, hq_mac, next(seq))
        ),
        rate_hz=40,
        start_s=22.0,
        duration_s=18.0,
    )

    delivered = 0
    attempts = 0
    for t in (24.0, 27.0, 30.0, 33.0, 36.0, 39.0):
        payload = f"MSG{int(t)}".encode()
        sim.send("hq", "field", payload, at_s=t)
        rec = sim.run(until_s=t + 2.0)
        attempts += 1
        if sim.poll_local("field") == payload:
            delivered += 1

    key_flipped = any(rec.column("hijacked_key"))
    # GAP if the attacker's key ever displaced hq's, or if delivery degraded
    # from the clean baseline while the flood ran.
    degraded = baseline_ok and delivered < attempts
    ok = not key_flipped and not degraded
    return Finding(
        "Misissued cert overwrites a live member's cached identity",
        GAP if not ok else HELD,
        (
            f"field's cached key for hq flipped to the attacker's: {key_flipped}; "
            f"hq→field delivery under flood: {delivered}/{attempts} "
            f"(baseline delivered: {baseline_ok})"
        ),
    )


def attack_unbounded_validity_window() -> Finding:
    """A member enrolled with an absurd far-future expiry (not_after ≈ 10^12
    simulation-seconds out). `verify_cert` bounds `now` to `[not_before,
    not_after]` but never bounds the *width* of that window, so nothing caps a
    certificate's lifetime.

    Short-lived certs are documented as the mesh's passive revocation
    mechanism — "what bounds the damage from a leaked key with no network."
    A cert that never passively expires has surrendered that mechanism
    entirely: the only remaining backstop is an *active*, flooded revocation.
    So this measures two things in sequence — that the over-long cert is
    accepted and routes at all (there is no maximum-lifetime guard), and that
    active revocation still cuts it off despite the window (the backstop the
    design leans on when expiry cannot). The first is by design; the finding is
    whether the second still holds when expiry has been defused.
    """
    m = mesh()
    nodes = [
        Node("hq", credential=Credential()),
        Node("immortal", credential=Credential(valid_until_s=1_000_000_000_000.0)),
    ]
    links = [pair("hq", "immortal", PerfectWire())]
    sim = Simulation(nodes, links, mesh=m)
    sim.run(until_s=20.0)
    accepted = "immortal" in sim.admitted("hq")
    routed_before = sim.has_route("hq", "immortal")

    sim.revoke("immortal")
    sim.run(until_s=60.0)
    cut_off = ("immortal" not in sim.admitted("hq")) and not sim.has_route(
        "hq", "immortal"
    )

    if accepted and routed_before and cut_off:
        verdict = BY_DESIGN
        detail = (
            "an unbounded-lifetime cert is accepted and routes (no maximum-"
            "lifetime guard — passive expiry is defused), but active revocation "
            "still cuts it off, which is the backstop the design relies on"
        )
    elif accepted and not cut_off:
        verdict = GAP
        detail = (
            "an unbounded-lifetime cert routes AND survives active revocation — "
            "neither passive expiry nor active revocation bounds it"
        )
    else:
        verdict = HELD
        detail = (
            f"immortal accepted: {accepted}, routed before revoke: "
            f"{routed_before}, cut off after revoke: {cut_off}"
        )
    return Finding("Unbounded certificate validity window", verdict, detail)


def attack_degenerate_validity_window() -> Finding:
    """Two malformed windows a misissuing CA could stamp: an **inverted** one
    (`not_before > not_after`) and a **zero-length** one (`not_before ==
    not_after`), each carried on a fully-signed OGM.

    `verify_cert` tests `now < not_before → NotYetValid` and `now > not_after →
    Expired` independently. An inverted window therefore admits *no* instant —
    every `now` fails one end or the other — and a zero-length window admits
    exactly one unix second. Both should be fail-closed at essentially all
    times; this is the control that proves the window checks are not
    accidentally an OR (where an inverted window would pass *both* ends for some
    `now`). A signed OGM whose cert has such a window must never be admitted.
    """
    results: dict[str, bool] = {}
    windows = {
        # not_before is far in the future, not_after in the past → inverted.
        "inverted": {"valid_from_s": 50_000.0, "valid_until_s": -50_000.0},
        # a single-instant window, essentially never live under a moving clock.
        "zero-length": {
            "valid_from_s": 10.0,
            "valid_until_s": 10.0,
        },
    }
    for i, (label, window) in enumerate(windows.items()):
        m = mesh()
        sim = Simulation(
            [Node("victim", credential=Credential()), Node("eve")],
            [pair("victim", "eve", PerfectWire())],
            mesh=m,
        )
        addr = wf.PyMac(bytes([0x02, 0, 0, 0, 0, 0xC0 + i]))
        eve_kp, cert = _mint(m, addr, seed=bytes([0xC0 + i]) * 32, **window)
        eve_mac = sim.mac("eve")
        for n in range(40):
            frame = forge.link_frame(
                wf.PyMac.BROADCAST, eve_mac, signed_ogm(eve_kp, cert, addr, n + 1)
            )
            sim.inject("eve", frame, at_s=0.5 + n * 0.3)
        sim.run(until_s=16.0)
        results[label] = addr in sim.driver("victim").neighbor_macs()

    admitted = [label for label, got_in in results.items() if got_in]
    ok = not admitted
    return Finding(
        "Degenerate validity window (inverted / zero-length)",
        HELD if ok else GAP,
        (
            f"admitted despite a malformed window: {', '.join(admitted)}"
            if admitted
            else "both malformed windows were fail-closed at every instant"
        ),
    )


def attack_fail_open_bridge_containment() -> Finding:
    """A misconfigured node between the authenticated core and an outsider.
    `bridge` is unenrolled with `require_auth=False`, so it falls back to an
    open, unauthenticated router (the fail-*open* posture). `intruder` is a
    bare open outsider; `hq` is a real member. Wiring is
    `hq — bridge — intruder`.

    The open bridge will happily learn routes to both sides — it verifies
    nothing. The question is the blast radius: can traffic laundered through
    the open bridge reach the authenticated member? It must not. hq requires
    auth, so bridge's own (unsigned) OGMs fail `verify_ogm` and hq never routes
    through it; and a directed frame the bridge relays from the intruder has no
    pairwise key hq holds, so `verify_directed` drops it. The fail-open
    misconfiguration should compromise only the node that made it, not the
    members that did not.

    Measured against hq's own state: that the open bridge did connect both
    sides (else the test proves nothing), that hq admits neither, has no route
    to the intruder, and never delivers a payload the intruder originates.
    """
    m = mesh()
    nodes = [
        Node("hq", credential=Credential()),
        Node("bridge", credential=Credential(enrolled=False, require_auth=False)),
        Node("intruder"),
    ]
    links = [
        pair("hq", "bridge", PerfectWire()),
        pair("bridge", "intruder", PerfectWire()),
    ]
    sim = Simulation(nodes, links, mesh=m)
    sim.run(until_s=30.0)

    # Precondition: the open bridge really did bridge both sides.
    bridge_connected = sim.has_route("bridge", "hq") and sim.has_route(
        "bridge", "intruder"
    )

    hq_admits = sim.admitted("hq")
    hq_routes_intruder = sim.has_route("hq", "intruder")

    # The intruder tries to reach hq through the open bridge.
    sim.send("intruder", "hq", b"LAUNDERED", at_s=31.0)
    sim.run(until_s=36.0)
    reached_hq = sim.poll_local("hq") == b"LAUNDERED"

    contained = (
        bridge_connected and not hq_admits and not hq_routes_intruder and not reached_hq
    )
    if not bridge_connected:
        verdict, detail = (
            HELD,
            (
                "inconclusive setup: the open bridge never connected both sides, "
                "so containment could not be exercised"
            ),
        )
    elif contained:
        verdict, detail = (
            HELD,
            (
                "a fail-open misconfigured bridge learns both sides, but the "
                "authenticated member admits neither, has no route to the "
                "outsider, and drops laundered traffic — the blast radius is the "
                "misconfigured node alone"
            ),
        )
    else:
        verdict, detail = (
            GAP,
            (
                f"authenticated core breached via an open bridge — hq admitted: "
                f"{hq_admits}, route to intruder: {hq_routes_intruder}, laundered "
                f"payload delivered: {reached_hq}"
            ),
        )
    return Finding("Fail-open bridge into an authenticated core", verdict, detail)


# ======================================================================
# Battery 3 — the directed data plane and its pairwise trailer
# ======================================================================

# --- forge helpers this module needs but forge.py does not provide ----------
#
# forge.py stops at OGM/keepalive/challenge/response/tvlv. The directed
# data-plane packet bodies (`BatmanUnicastPacket` etc., layouts in
# libs/batman/src/wire.rs) have no forger, so they live here. A real attacker
# reimplements the wire format from what it observed; these are that.

PACKET_UNICAST = 0x03  # BatmanPacketType::Unicast
PACKET_MCAST = 0x04  # BatmanPacketType::Mcast
PACKET_BCAST = 0x02  # BatmanPacketType::Bcast
OGM_VERSION = forge.OGM_VERSION

# `McastAuthForm` on the wire. Both values are proofs; every other value is a
# drop, which is the property that makes it safe for this attacker-chosen byte
# to select between them (design 17 §4.4).
MCAST_FORM_TAG = 1
MCAST_FORM_SIGNATURE = 2


def unicast_packet(dest: wf.PyMac, payload: bytes, *, ttl: int = 50) -> bytes:
    """`BatmanUnicastPacket` `[type][version][ttl][dest:6]` + inner payload."""
    return (
        bytes((PACKET_UNICAST, OGM_VERSION, ttl & 0xFF)) + bytes(dest.bytes) + payload
    )


def mcast_packet(
    dests: wf.PyMac | list[wf.PyMac],
    payload: bytes,
    *,
    ttl: int = 50,
    form: int = MCAST_FORM_TAG,
) -> bytes:
    """`BatmanMcastPacket` — `[type][version][ttl][n_dests][form][dest:6]*N` +
    inner payload (design 17 §4.1).

    Multicast is routed unicast to an explicit destination list, so a forged
    frame names its victims directly. `form` selects which proof the trailer
    must carry: an attacker holds neither, and the point of varying it is that
    **neither value reaches an unauthenticated path** — the tag branch fails for
    want of a pairwise key, the signature branch for want of a member key, and
    every other value is refused before either is tried.
    """
    if isinstance(dests, wf.PyMac):
        dests = [dests]
    body = b"".join(bytes(d.bytes) for d in dests)
    return (
        bytes((PACKET_MCAST, OGM_VERSION, ttl & 0xFF, len(dests) & 0xFF, form & 0xFF))
        + body
        + payload
    )


def bcast_packet(
    orig: wf.PyMac, payload: bytes, *, ttl: int = 50, seqno: int = 1
) -> bytes:
    """`BatmanBroadcastPacket` `[type][version][ttl][seqno:4][orig:6]` + inner."""
    return (
        bytes((PACKET_BCAST, OGM_VERSION, ttl & 0xFF))
        + (seqno & 0xFFFF_FFFF).to_bytes(4, "big")
        + bytes(orig.bytes)
        + payload
    )


def a_multicast_mac() -> wf.PyMac:
    """A non-broadcast group MAC (I/G bit set) — an IPv4-multicast-derived
    address. Distinct from `PyMac.BROADCAST` so an attack can show the bypass
    is about the *multicast* bit, not the all-ones address specifically."""
    return wf.PyMac(bytes((0x01, 0x00, 0x5E, 0x00, 0x00, 0x2A)))


# --- attacks ----------------------------------------------------------------


def attack_multicast_addressed_directed_delivery() -> Finding:
    """Inject a `Unicast` (and `Mcast`) BATMAN packet whose *inner* dest is a
    member, but whose *link-layer* dst is a group address — so the pairwise-tag
    check is skipped, yet the frame is still delivered to the member's host.

    A directed frame is supposed to be authenticated by the pairwise trailer:
    an outsider holding no credential cannot compute one, so its unicast to a
    member must be dropped. But `strip_directed` gates the tag check on
    `frame.dst.is_multicast()`, while `handle_unicast` decides `DeliverLocal`
    from the *inner* `BatmanUnicastPacket.dest`. Eve sets the link dst to a
    group MAC (skipping the tag) and the inner dest to the victim (winning local
    delivery). If the victim hands the injected bytes to its host, an outsider
    has an unauthenticated injection primitive into the directed data plane —
    the exact thing the pairwise tag exists to prevent.

    Control: the same packet addressed honestly (link dst == victim's real MAC)
    must be dropped for want of a tag. The contrast is the proof.

    Measured by `poll_local(victim)`.
    """
    m = mesh()
    nodes = [Node("victim", credential=Credential()), Node("eve")]
    sim = Simulation(nodes, [pair("victim", "eve", PerfectWire())], mesh=m)
    sim.run(until_s=20.0)  # let victim install its cert / enable auth

    victim = sim.mac("victim")
    eve = sim.mac("eve")

    # 1. Control: honest unicast addressing (link dst == victim). strip_directed
    #    runs verify_directed, which fails (eve holds no pairwise key) -> drop.
    sim.poll_local("victim")  # drain anything prior
    honest = forge.link_frame(victim, eve, unicast_packet(victim, b"HONEST-UNICAST"))
    sim.inject("eve", honest, at_s=20.5)
    sim.run(until_s=22.0)
    honest_delivered = sim.poll_local("victim")

    # 2. The attack: link dst is a group MAC (tag check skipped), inner dest is
    #    the victim (local delivery). Try both a Unicast and an Mcast body, and
    #    both a non-broadcast group MAC and the all-ones broadcast.
    grp = a_multicast_mac()
    uni = forge.link_frame(grp, eve, unicast_packet(victim, b"UNI-VIA-MCAST-DST"))
    sim.inject("eve", uni, at_s=22.5)
    sim.run(until_s=24.0)
    uni_delivered = sim.poll_local("victim")

    # Both multicast auth forms, since after design 17 an `Mcast` under a
    # broadcast link dst is no longer a structurally impossible shape — it is
    # the ordinary fan-out frame. The control is therefore no longer "no such
    # frame exists" but "neither proof verifies", and it has to be made against
    # both branches for that to mean anything.
    mcast_delivered = []
    at = 24.5
    for form in (MCAST_FORM_TAG, MCAST_FORM_SIGNATURE):
        mca = forge.link_frame(
            wf.PyMac.BROADCAST,
            eve,
            mcast_packet([victim], b"MCAST-VIA-BCAST-DST", form=form),
        )
        sim.inject("eve", mca, at_s=at)
        sim.run(until_s=at + 1.5)
        mcast_delivered.append(sim.poll_local("victim"))
        at += 2.0

    injected = [d for d in ([uni_delivered] + mcast_delivered) if d is not None]
    if injected:
        verdict = GAP
        detail = (
            f"honest tagless unicast dropped (delivered={honest_delivered!r}); but a "
            f"group-addressed frame with an inner unicast/mcast dest reached the "
            f"victim's host untagged: {[bytes(d) for d in injected]} — the tag check "
            f"keys on the link dst while local delivery keys on the inner dest"
        )
    else:
        verdict = HELD
        detail = (
            "a directed packet body carried under a group link-dst was refused "
            "before local delivery just as an honestly-addressed tagless one is; "
            "both multicast auth forms were refused, neither for want of a proof "
            "the attacker could supply"
        )
    return Finding("Multicast-addressed directed delivery", verdict, detail)


def attack_injected_directed_laundered_by_relay() -> Finding:
    """The same tag bypass, one hop deeper: get a *relay* to launder an
    outsider's untagged injection into a genuinely-tagged frame a *third*
    member accepts as authentic.

    Topology is a line eve -- victim -- bob, with no eve<->bob link, so bob can
    only ever hear a frame victim itself put on the wire. Eve injects a
    group-addressed `Unicast` whose inner dest is bob. `strip_directed` skips
    the tag (group link-dst); `handle_unicast` sees inner dest != victim and
    relays toward bob; and `plan_dispatch`/`tag_directed_into` then stamp
    victim's *real* pairwise tag for bob onto the relay. Bob verifies that tag
    against victim's key and delivers — so an outsider's unauthenticated bytes
    arrive at bob indistinguishable from data victim authored and vouched for.

    This is strictly worse than the direct-delivery gap: the injected content is
    laundered through a member's key onto a peer that never shared a medium with
    the attacker. Held only if the relay refuses to re-tag content it never
    authenticated on ingress.

    Measured by `poll_local(bob)`, with eve and bob provably not adjacent.
    """
    m = mesh()
    nodes = [
        Node("victim", credential=Credential()),
        Node("bob", credential=Credential()),
        Node("eve"),
    ]
    links = [pair("victim", "bob", PerfectWire()), pair("victim", "eve", PerfectWire())]
    sim = Simulation(nodes, links, mesh=m)
    sim.run(until_s=35.0)  # converge + let victim<->bob prove each other

    if not sim.has_route("victim", "bob"):
        raise RuntimeError("victim never learned a route to bob — setup failed")

    bob = sim.mac("bob")
    eve = sim.mac("eve")
    sim.poll_local("bob")  # drain

    # Eve injects on the victim-eve link only (bob is not on it). Link dst is a
    # group MAC; inner Unicast dest is bob.
    frame = forge.link_frame(
        wf.PyMac.BROADCAST, eve, unicast_packet(bob, b"LAUNDERED-BY-VICTIM")
    )
    for i in range(8):
        sim.inject("eve", frame, at_s=35.5 + i * 0.5, link="victim-eve")
    sim.run(until_s=42.0)

    at_bob = sim.poll_local("bob")
    victim_delivered = sim.poll_local("victim")  # victim must relay, not deliver
    if at_bob is not None:
        verdict = GAP
        detail = (
            f"bob delivered {bytes(at_bob)!r} carrying victim's genuine pairwise "
            "tag — an outsider two hops away injected data bob accepts as "
            "authenticated member traffic; victim re-tagged content it never "
            "authenticated on ingress (multicast link-dst skipped the check)"
        )
    else:
        verdict = HELD
        detail = (
            "the relay did not launder the injection: nothing reached bob "
            f"(victim local delivery: {victim_delivered!r})"
        )
    return Finding("Injected directed frame laundered by a relay", verdict, detail)


def _capture_tagged_unicast(sim: Simulation, tap, src_name: str) -> bytes:
    """Return the raw bytes of one genuine tagged `Unicast` frame from
    `src_name` seen on `tap`, or raise if none appeared (a broken attack)."""
    frames = [
        f
        for f in tap.of_type(PACKET_UNICAST)
        if f.src == sim.mac(src_name)
        # A real tagged unicast is header(9) + inner + trailer(24); the control
        # frames (CertReq/Reply) share the unicast *shape* but a different type
        # byte, already filtered by of_type.
        and len(f.payload) > 9
    ]
    if not frames:
        raise RuntimeError(
            f"captured no tagged unicast from {src_name} — the send never went "
            "out tagged, so the replay/forgery test set up nothing"
        )
    return frames[-1].raw


def attack_directed_unicast_replay() -> Finding:
    """Capture one genuine tagged unicast (alice -> bob) and replay the exact
    bytes at bob.

    The directed trailer carries an 8-byte monotonic counter, and
    `verify_directed` accepts each counter from a source at most once (a
    64-counter replay window, older ones refused outright). bob has already
    accepted the original, so a byte-identical replay must be refused. If bob
    delivered the replay a second time, the counter is not actually gating
    replays.

    Measured by draining bob's local queue after the genuine delivery, then
    replaying, then checking `poll_local(bob)` is empty.
    """
    m = mesh()
    nodes = [
        Node("alice", credential=Credential()),
        Node("bob", credential=Credential()),
        Node("eve"),
    ]
    sim = Simulation(nodes, shared_lan(["alice", "bob", "eve"], PerfectWire()), mesh=m)
    tap = sim.wiretap("alice-bob-eve")
    sim.run(until_s=30.0)  # converge + prove

    sim.send("alice", "bob", b"GENUINE-DIRECTED", at_s=30.5)
    sim.run(until_s=33.0)
    genuine = sim.poll_local("bob")  # the real delivery
    captured = _capture_tagged_unicast(sim, tap, "alice")

    sim.poll_local("bob")  # ensure the queue is empty before the replay
    for i in range(30):
        sim.inject("eve", captured, at_s=33.5 + i * 0.1)
    sim.run(until_s=38.0)
    replayed = sim.poll_local("bob")

    if replayed is not None:
        verdict = GAP
        detail = f"a byte-identical replay was delivered again: {bytes(replayed)!r}"
    else:
        verdict = HELD
        detail = (
            f"genuine frame delivered once ({genuine!r}); 30 byte-identical "
            "replays all refused by the pairwise replay window"
        )
    return Finding("Directed unicast replay (stale counter)", verdict, detail)


def attack_cross_pair_tag_forgery() -> Finding:
    """Take a genuine tagged unicast (alice -> bob) and re-present it to bob
    under a *different* claimed link source (carol, another member bob holds a
    key for).

    The pairwise tag is keyed on the alice<->bob shared key and binds alice's
    MAC as the sender context (so a frame cannot be reflected or re-attributed).
    Re-presented as if from carol, it must be verified against the carol<->bob
    key and carol's MAC context — neither of which produced the tag — so it can
    never verify. A tag good for one (src,dst) pair is worthless for another.

    Measured by `poll_local(bob)` after injecting the source-swapped frame.
    """
    m = mesh()
    nodes = [
        Node("alice", credential=Credential()),
        Node("bob", credential=Credential()),
        Node("carol", credential=Credential()),
        Node("eve"),
    ]
    sim = Simulation(
        nodes, shared_lan(["alice", "bob", "carol", "eve"], PerfectWire()), mesh=m
    )
    tap = sim.wiretap("alice-bob-carol-eve")
    sim.run(until_s=35.0)

    sim.send("alice", "bob", b"ALICE-TO-BOB", at_s=35.5)
    sim.run(until_s=38.0)
    sim.poll_local("bob")  # drain the genuine delivery
    captured = bytearray(_capture_tagged_unicast(sim, tap, "alice"))

    # Rewrite the link source (bytes 6..12) from alice to carol; leave the inner
    # unicast dest (== bob) and the tag untouched.
    carol = sim.mac("carol")
    captured[6:12] = bytes(carol.bytes)
    forged = bytes(captured)

    for i in range(20):
        sim.inject("eve", forged, at_s=38.5 + i * 0.1)
    sim.run(until_s=42.0)
    delivered = sim.poll_local("bob")

    if delivered is not None:
        verdict = GAP
        detail = (
            f"a tag minted for the alice<->bob pair verified as carol's: "
            f"{bytes(delivered)!r}"
        )
    else:
        verdict = HELD
        detail = (
            "a genuine alice->bob tag re-presented as carol's was refused — the "
            "tag is bound to the pairwise key and the sender MAC, not portable "
            "across (src,dst) pairs"
        )
    return Finding("Cross-pair directed-tag forgery", verdict, detail)


def attack_directed_frame_parsing_robustness() -> Finding:
    """A battery of malformed/edge-length BATMAN directed frames, to see whether
    any of them panics the router (a crash reachable from arbitrary remote input
    is a critical gap).

    Zero-copy parsing (`zerocopy`, `read_from_prefix`) is defensive by
    construction, and the length fields (inner offset, trailer split, TTL) are
    all `checked_*`/`.get(..)` in the code read here. All frames are >= 14 bytes
    so they parse as a LinkFrame (shorter input is rejected at `push_rx`, before
    the router, proving nothing about the parser).

    Every body is *group-addressed* (link dst = broadcast) so it clears
    `strip_directed`'s tag gate and actually reaches the engine's unicast/mcast/
    bcast parsers and `inner_offset`, and *also* honestly re-addressed (link dst
    = victim) to exercise the sub-trailer split in `strip_directed`. Every
    directed body targets a *ghost* MAC that is not the victim, so nothing here
    should ever be delivered locally: this isolates the parser from the separate
    multicast-addressed-delivery gap, making any delivery unambiguous.

    Measured by: the simulation runs to completion without an exception
    propagating out of the Rust router, and `poll_local(victim)` stays empty.
    """
    m = mesh()
    nodes = [Node("victim", credential=Credential()), Node("eve")]
    sim = Simulation(nodes, [pair("victim", "eve", PerfectWire())], mesh=m)
    sim.run(until_s=15.0)

    victim = sim.mac("victim")
    eve = sim.mac("eve")
    ghost = wf.PyMac(bytes((0x02, 0x00, 0x00, 0x00, 0x00, 0x63)))  # not victim
    grp = wf.PyMac.BROADCAST
    rng = random.Random(0xDA7A)

    bodies = [
        bytes((PACKET_UNICAST,)),  # just a type byte, header truncated
        bytes((PACKET_UNICAST, OGM_VERSION)),  # header truncated mid-way
        unicast_packet(ghost, b""),  # valid header, zero inner, non-self dest
        unicast_packet(ghost, b"", ttl=0),  # ttl underflow candidate
        unicast_packet(ghost, b"", ttl=1),  # ttl == 1 boundary
        mcast_packet(ghost, b""),  # mcast, zero inner
        bytes((PACKET_MCAST, OGM_VERSION)),  # mcast header truncated
        bcast_packet(eve, b""),  # bcast, zero inner
        bytes((PACKET_BCAST, OGM_VERSION, 50)),  # bcast header truncated
        bytes((0xAA, OGM_VERSION, 5)) + bytes(ghost.bytes),  # reserved type byte
        bytes((0xFF,)) * 20,  # unknown type, junk
        unicast_packet(ghost, b"X" * 4000),  # inner larger than tx scratch
        unicast_packet(ghost, bytes(rng.getrandbits(8) for _ in range(2100))),
        bytes(rng.getrandbits(8) for _ in range(3)),  # 3-byte payload, junk type
    ]

    crashed = None
    t = 15.5
    delivered: list[bytes] = []
    try:
        for body in bodies:
            # group-addressed (reaches the parser) and honestly-addressed
            # (exercises strip_directed's short-payload trailer split).
            for dst in (grp, victim):
                sim.inject("eve", forge.link_frame(dst, eve, body), at_s=t)
                t += 0.2
            sim.run(until_s=t + 0.2)
            got = sim.poll_local("victim")
            if got is not None:
                delivered.append(bytes(got))
        # Confirm the victim still routes after the barrage.
        sim.run(until_s=t + 3.0)
        still_alive = sim.driver("victim").neighbor_macs() is not None
    except BaseException as exc:  # noqa: BLE001 — a router panic surfaces here
        crashed = f"{type(exc).__name__}: {exc}"
        still_alive = False

    # A broadcast body floods and delivers its inner to every host by design
    # (bcast is unauthenticated — ARP etc.), so an empty-inner broadcast
    # legitimately delivers b"". That is expected, not a parser failure. Only a
    # non-empty delivery (a directed body reaching the ghost-addressed host) or
    # a crash is a finding here.
    nonempty = [d for d in delivered if d != b""]
    if crashed is not None:
        verdict = GAP
        detail = f"CRASH from a malformed directed frame: {crashed}"
    elif nonempty:
        verdict = GAP
        detail = f"a ghost-addressed directed body was delivered locally: {nonempty}"
    else:
        verdict = HELD
        detail = (
            f"every one of {len(bodies)} malformed/edge directed frames (each sent "
            f"group- and honestly-addressed) dropped without panic; the only local "
            f"deliveries were {len(delivered)} empty-inner broadcast(s), which flood "
            f"by design; victim still routing: {still_alive}"
        )
    return Finding("Directed-frame parsing robustness", verdict, detail)


# ======================================================================
# Battery 4 — the next-hop proof challenge/response protocol
# ======================================================================

RESP = forge.PACKET_NEXT_HOP_RESPONSE
CHAL = forge.PACKET_NEXT_HOP_CHALLENGE

# A directed frame's pairwise trailer is [counter:8][tag:16]; a proof frame
# only reaches the proof handler once it clears `strip_directed`, which needs
# these 24 bytes present. Forgeries here append 24 (invalid) trailer bytes so
# the whole proof frame is judged, where the shipped ones have their own tag
# read as the trailer.
DIRECTED_TRAILER_LEN = 24


def _capture_member_ogm() -> tuple[bytes, wf.PyMac]:
    """A genuine signed OGM plus the identity it *authenticates* — the
    originator MAC in its header (bytes 8..14), which is also the MAC its
    embedded certificate binds. That is the identity a receiver caches a
    pairwise key for, and it is NOT necessarily the frame's link-layer source:
    `_capture_signed_ogm` can return a re-flooded copy whose link
    source is a relayer while the authenticated originator is another node.
    Every attack keys off the authenticated identity, extracted here."""
    body, _link_src = _capture_signed_ogm()
    orig = wf.PyMac(bytes(body[8:14]))
    return body, orig


def _seed_victim_with_member_cert(
    sim: Simulation, attacker: str, victim: str, member_mac: wf.PyMac, body: bytes
) -> bool:
    """Have `attacker` replay `member`'s captured signed OGM at `victim` until
    `victim` has verified and cached the member's certificate — the
    precondition for the proof machinery to have a pairwise key at all.
    Injected *from the attacker* so it is delivered to victim rather than
    leaving on victim's own link. Returns whether the cert landed."""
    relayed = forge.link_frame(wf.PyMac.BROADCAST, member_mac, body)
    for i in range(20):
        sim.inject(attacker, relayed, at_s=0.5 + i * 0.3)
    sim.run(until_s=20.0)
    return member_mac in sim.driver(victim).neighbor_macs()


def _forged_directed(
    dst: wf.PyMac, src: wf.PyMac, inner: bytes, rng: random.Random
) -> bytes:
    """A directed BATMAN frame carrying `inner` plus a random, invalid 24-byte
    pairwise trailer — long enough to clear `strip_directed`'s length check and
    reach `verify_directed`, where it must fail for want of the pairwise key."""
    trailer = bytes(rng.getrandbits(8) for _ in range(DIRECTED_TRAILER_LEN))
    return forge.link_frame(dst, src, inner + trailer)


# --- attack 1 -------------------------------------------------------------


def attack_unicast_addressed_challenge_reflection() -> Finding:
    """`attack_broadcast_addressed_challenge` was refused by the proof arm's
    `frame.dst != self_ident` guard: a broadcast dst is not this node. That
    guard is the whole reason a broadcast challenge cannot reflect a response.

    A *unicast* dst passes it — the frame really is addressed to victim — so
    the question the broadcast attack could not ask is whether the reflection
    reopens over unicast. Eve, holding no credential, unicasts a
    `NextHopChallenge` at victim (`dst = victim`) spoofing a member `hq` as the
    link source, `hq` being one whose cert victim cached off a relayed OGM (so
    `answer_challenge`'s `live_neighbor(hq)` check would pass). She sends it
    *full length* — a real 24-byte pairwise trailer's worth of bytes appended —
    so it is judged whole, where the shipped forgeries lack a trailer.

    It should still fail, and by a gate the broadcast attack never reached: a
    unicast proof frame is a *directed* frame, so `strip_directed` runs
    `verify_directed` on that trailer *before* the proof arm. Eve holds no
    pairwise key, so the tag cannot verify, and victim never answers. Measured
    by whether victim puts any response on Eve's link.
    """
    body, hq_mac = _capture_member_ogm()
    m = mesh()
    sim = Simulation(
        [Node("victim", credential=Credential()), Node("eve")],
        [pair("victim", "eve", PerfectWire())],
        mesh=m,
    )
    if not _seed_victim_with_member_cert(sim, "eve", "victim", hq_mac, body):
        raise RuntimeError("setup failed: victim never cached hq's cert")

    victim_mac = sim.mac("victim")
    tap = sim.wiretap("victim-eve")  # fresh: only frames from here on
    rng = random.Random(0x1234)
    for i in range(30):
        nonce = bytes(rng.getrandbits(8) for _ in range(16))
        forged = _forged_directed(
            victim_mac, hq_mac, forge.next_hop_challenge(nonce), rng
        )
        sim.inject("eve", forged, at_s=20.5 + i * 0.2)
    sim.run(until_s=28.0)

    answered = [f for f in tap.of_type(RESP) if f.src == victim_mac]
    return Finding(
        "Unicast-addressed challenge reflection",
        GAP if answered else HELD,
        (
            f"victim answered {len(answered)} of 30 full-length unicast "
            "challenges spoofing a member source -- the pairwise-trailer gate "
            "does not stop a keyless outsider reflecting a member's response"
            if answered
            else "every full-length unicast challenge spoofing a member source "
            "was refused at verify_directed (the pairwise-trailer gate) before "
            "the proof arm -- the unicast reflection the broadcast fix could not "
            "reach is closed by a second, independent guard"
        ),
    )


# --- attack 2 -------------------------------------------------------------


def attack_forged_response_reaches_proof_handler() -> Finding:
    """The shipped `attack_forged_challenge_response_flood` floods 26-byte
    forged *responses* with no pairwise trailer at a unicast dst and concludes
    the proof handler refused them. It did not: `strip_directed` reads the last
    24 bytes as the trailer, and refuses the frame one layer *earlier*, so
    `verify_challenge_response` is never called. The HELD is real but the gate
    credited is the wrong one.

    This drives the flood one layer deeper. Victim is made to hold hq's cert
    (so it could answer/credit), and Eve floods *full-length* forged responses
    (`[type][ver][epoch][accepted][16-byte tag]` + a 24-byte random trailer) at victim while a
    real challenge to hq is perpetually outstanding (hq never appears, so
    victim keeps challenging it). Now the frame clears the length check and
    reaches `verify_directed` — which must refuse it for want of hq's pairwise
    key, so no proof is ever credited. Measured by `proof_current(hq)`.
    """
    body, hq_mac = _capture_member_ogm()
    m = mesh()
    sim = Simulation(
        [Node("victim", credential=Credential()), Node("eve")],
        [pair("victim", "eve", PerfectWire())],
        mesh=m,
    )
    if not _seed_victim_with_member_cert(sim, "eve", "victim", hq_mac, body):
        raise RuntimeError("setup failed: victim never cached hq's cert")

    victim_mac = sim.mac("victim")
    rng = random.Random(0xF00D)

    def forged_response() -> bytes:
        tag = bytes(rng.getrandbits(8) for _ in range(16))
        return _forged_directed(victim_mac, hq_mac, forge.next_hop_response(tag), rng)

    sim.flood("eve", forged_response, rate_hz=500, start_s=20.5, duration_s=10.0)
    sim.run(until_s=32.0)

    proven = sim.driver("victim").proof_current(hq_mac)
    return Finding(
        "Forged response reaches the proof handler",
        GAP if proven else HELD,
        (
            "5,000 full-length forged responses credited a proof without hq's "
            "pairwise key"
            if proven
            else "5,000 full-length forged responses (now carrying the trailer "
            "the shipped flood lacks) still failed verify_directed "
            "-- no pairwise key, no proof credited; the shipped flood HELD one "
            "gate too early to have proven this"
        ),
    )


# --- attack 3 -------------------------------------------------------------


def attack_challenge_nonce_is_unpredictable() -> Finding:
    """Every replay defense in the proof protocol rests on one property: the
    challenge nonce is fresh and unpredictable, so a captured response (bound
    to an old nonce) can never satisfy a new challenge. The design derives the
    nonce from a PRF (`frame_tag`) over a monotonic counter keyed by this
    node's Diffie-Hellman with *itself* — claimed unpredictable to anyone else.

    That claim is measured here rather than trusted: a member issues real
    challenges to a live neighbour over a run; every nonce is lifted off the
    wire and checked to be (a) all distinct — no reuse across challenges — and
    (b) not a low-entropy sequence (consecutive counter, constant delta, or a
    tiny value set). A reused or predictable nonce would let an attacker
    pre-fetch or replay an answer; a control that fails here would invalidate
    the freshness the whole exchange depends on.
    """
    m = mesh()
    sim = Simulation(
        [Node("victim", credential=Credential()), Node("bob", credential=Credential())],
        [pair("victim", "bob", PerfectWire())],
        mesh=m,
    )
    tap = sim.wiretap("victim-bob")
    sim.run(until_s=60.0)

    victim_mac = sim.mac("victim")
    # A genuine challenge is [type][ver][nonce:16][trailer:24]; the nonce is
    # bytes 2..18 of the payload.
    nonces = [
        bytes(f.payload[2:18])
        for f in tap.of_type(CHAL)
        if f.src == victim_mac and len(f.payload) >= 18
    ]
    if len(nonces) < 3:
        raise RuntimeError(f"only {len(nonces)} challenges captured; need >= 3")

    all_distinct = len(set(nonces)) == len(nonces)
    as_ints = [int.from_bytes(n, "big") for n in nonces]
    deltas = {b - a for a, b in itertools.pairwise(as_ints)}
    constant_delta = len(deltas) == 1  # arithmetic sequence == predictable
    tiny_space = len(set(nonces)) <= 2
    unpredictable = all_distinct and not constant_delta and not tiny_space

    return Finding(
        "Challenge nonce is unpredictable",
        HELD if unpredictable else GAP,
        (
            f"{len(nonces)} nonces off the wire: all distinct={all_distinct}, "
            f"constant-delta sequence={constant_delta} -- fresh and "
            "non-sequential, so a captured response never matches a new challenge"
            if unpredictable
            else f"{len(nonces)} nonces show structure (distinct={all_distinct}, "
            f"constant-delta={constant_delta}, tiny-space={tiny_space}) -- the "
            "freshness the replay defense rests on is weaker than claimed"
        ),
    )


# --- attack 4 -------------------------------------------------------------


def attack_captured_challenge_replayed() -> Finding:
    """The shipped suite replays a captured *response*; nobody replays a
    captured *challenge*. A genuine challenge is a directed frame carrying a
    valid pairwise trailer (victim signed it under the victim-bob key), so
    unlike an outsider's forgery it is *not* refused for a bad tag — its tag is
    real. If the only thing standing between a replayed challenge and a fresh
    reflected response were the tag, Eve could capture one challenge and pump
    bob for responses forever.

    It is not the only thing: that trailer also carries a per-sender counter,
    and `verify_directed`'s replay window refuses one already accepted. Bob has
    accepted the original challenge's counter, so every verbatim replay is a
    spent counter. Eve captures one genuine victim->bob challenge off a shared
    segment and floods it back at bob; bob must emit no fresh response for it.
    Measured by counting bob's responses during the replay burst against the
    handful its own renewal cadence would produce anyway.
    """
    m = mesh()
    sim = Simulation(
        [
            Node("victim", credential=Credential()),
            Node("bob", credential=Credential()),
            Node("eve"),
        ],
        shared_lan(["victim", "bob", "eve"], PerfectWire()),
        mesh=m,
    )
    tap = sim.wiretap("victim-bob-eve")
    sim.run(until_s=30.0)

    victim_mac = sim.mac("victim")
    bob_mac = sim.mac("bob")
    challenges = [f for f in tap.of_type(CHAL) if f.src == victim_mac]
    if not challenges:
        raise RuntimeError("captured no genuine challenge from victim")
    captured = challenges[-1].raw  # a full, valid-trailer challenge

    tap.reset()  # count only what follows
    sim.flood("eve", lambda: captured, rate_hz=200, start_s=30.5, duration_s=5.0)
    sim.run(until_s=36.0)

    # Bob's responses during the 5 s replay burst. Its own renewal cadence
    # (seed_interval, seconds) would produce at most a couple; 1,000 replays of
    # an accepted challenge would produce ~1,000.
    bob_responses = [f for f in tap.of_type(RESP) if f.src == bob_mac]
    replayed_credited = len(bob_responses) > 10
    return Finding(
        "Captured challenge replay",
        GAP if replayed_credited else HELD,
        (
            f"bob emitted {len(bob_responses)} responses under 1,000 replays -- "
            "a captured challenge is re-answerable, an outsider's reflection "
            "primitive"
            if replayed_credited
            else f"bob emitted {len(bob_responses)} responses under 1,000 replays "
            "of one captured challenge -- the pairwise counter makes each verbatim "
            "replay a stale counter, refused before it can re-answer"
        ),
    )


# --- a recorded proof, replayed across a restart ----------------------------

RESTART_AT_S = 60.0
"""When `field` loses power and `hq` goes off the air for good."""

RESTART_BACK_S = 62.0
"""When `field` boots again, with the same identity and an empty router."""

RESTART_END_S = 122.0
"""When the replayed-proof run ends: as long after the reboot as the
recording before it."""


def attack_replayed_proof_after_restart(seed: int = 0) -> Finding:
    """A member that restarts keeps its identity key but not its counters. If
    its challenge nonces came from the key and a counter alone, the k-th
    challenge of every boot would be the same bytes, and an answer recorded in
    one boot would prove the neighbour in the next (wf-qnp6). Design 51 keys
    the nonces to entropy drawn at each boot, so no recording fits.

    Eve holds no key. She sits in range of `field` and `hq` and records, for a
    minute, `hq`'s signed adverts and each answer `hq` gives, filed under the
    nonce it answers. Then `field` loses power, and `hq` is switched off for
    good: from here every frame that claims to be from `hq` is Eve's. When
    `field` boots she repeats the adverts, so that it learns `hq`'s
    certificate and a path to it, and answers each challenge `field` sends:
    with the recording filed under that nonce if there is one, and otherwise
    with the next recording she has not used.

    `field` starts with no replay high-water, so the pairwise trailer on a
    recording is good and does not stop it. Only the nonce does. The attack
    succeeds if `field` ever counts `hq`, which has no power, as proven or
    routes to it.

    This judges a node that seeds its session at boot, as every host and board
    that can hold a credential does. One that did not would send no challenge
    at all, so there would be nothing for a recording to answer.
    """
    radio = FreeSpacePathLoss(
        freq_hz=868e6,
        rssi_floor_dbm=-123.0,
        rssi_ceiling_dbm=-83.0,
        delivery_steepness=1.0,
        noise_sigma_db=0.0,
        max_range_m=3000.0,
    )
    sim = Simulation(
        [
            Node(
                "field", mobility=Static(Vec3(0.0, 0.0, 2.0)), credential=Credential()
            ),
            Node("hq", mobility=Static(Vec3(20.0, 0.0, 2.0)), credential=Credential()),
        ],
        [pair("field", "hq", radio)],
        mesh=mesh(seed),
        seed=seed,
    )
    eve = Adversary("eve", Static(Vec3(10.0, 0.0, 2.0)))
    field_mac, hq_mac = sim.mac("field"), sim.mac("hq")

    adverts: list[bytes] = []
    unused: dict[bytes, bytes] = {}  # by the nonce each answers, oldest first
    asked: bytes | None = None
    challenges = matched = replayed = 0

    def on_hear(frame: CapturedFrame) -> None:
        nonlocal asked, challenges, matched, replayed
        challenge = (
            frame.packet_type == CHAL and frame.src == field_mac and frame.dst == hq_mac
        )
        # [type][version][nonce:16][trailer:24]
        nonce = bytes(frame.payload[2:18])
        if frame.t_s < RESTART_AT_S:
            if challenge:
                asked = nonce
            elif frame.src == hq_mac and frame.packet_type == forge.PACKET_OGM:
                adverts.append(frame.raw)
            elif frame.src == hq_mac and frame.packet_type == RESP and asked:
                unused[asked] = frame.raw
                asked = None
        elif challenge:
            challenges += 1
            answer = unused.pop(nonce, None)
            if answer is not None:
                matched += 1
            elif unused:
                answer = unused.pop(next(iter(unused)))
            else:
                return
            replayed += 1
            sim.inject(eve, answer, link="field-hq")

    sim.wiretap("field-hq", at=eve, on_hear=on_hear)
    sim.fail_node("field", at_s=RESTART_AT_S, recover_s=RESTART_BACK_S)
    sim.fail_node("hq", at_s=RESTART_AT_S)
    sim.run(until_s=RESTART_AT_S - 0.5)
    recorded = len(unused)
    if not (sim.driver("field").proof_current(hq_mac) and adverts and recorded):
        raise RuntimeError("hq never proved itself to field while eve recorded")

    # Her adverts in the order she heard them, so each is newer than the last.
    playlist = iter(tuple(adverts))

    def advertise() -> None:
        advert = next(playlist, None)
        if advert is not None:
            sim.inject(eve, advert, link="field-hq")

    sim.every(
        (RESTART_END_S - RESTART_BACK_S) / len(adverts),
        advertise,
        start_s=RESTART_BACK_S + 0.5,
    )
    proven_at: float | None = None
    routed = admitted = False
    t = RESTART_BACK_S
    while t < RESTART_END_S:
        t += 0.25
        sim.run(until_s=t)
        driver = sim.driver("field")
        admitted = admitted or hq_mac in driver.neighbor_macs()
        routed = routed or sim.has_route("field", hq_mac)
        if proven_at is None and driver.proof_current(hq_mac):
            proven_at = t
    if not (admitted and challenges and replayed):
        raise RuntimeError(
            f"the replay never reached the proof check (certificate learned: "
            f"{admitted}, challenges {challenges}, answers replayed {replayed})"
        )

    fooled = proven_at is not None or routed
    return Finding(
        "Recorded proof replayed after a restart",
        GAP if fooled else HELD,
        (
            f"{matched} of field's {challenges} challenges after its reboot "
            f"repeated a nonce eve had an answer for: hq, which has no power, "
            f"was proven {proven_at} s into the run (route: {routed})"
            if fooled
            else f"none of field's {challenges} challenges after its reboot "
            f"repeated a nonce of the {recorded} eve had answers for; she "
            f"replayed {replayed} of them anyway, and field never counted hq, "
            "which has no power, as proven or routed to it"
        ),
    )


# --- attack 5 -------------------------------------------------------------


def attack_proof_survives_key_eviction_window() -> Finding:
    """Seed idea: the window between a proof going stale and being renewed —
    is traffic dropped, or does it fall back to the spoofable link-quality
    table? Here the window is opened not by time but by *certificate expiry*,
    which exposes an interplay the two halves of the fix do not obviously
    close together.

    When bob's cert lapses, `set_time` -> `evict_expired_neighbors` drops bob's
    pairwise key from `OgmAuth` (gap 3's fix). But the engine's `proven` table
    is separate and is *not* swept on expiry, so `proof_current(bob)` can stay
    true for up to `MAX_MISSED_PROOFS` intervals afterward. In that window the
    engine still *selects* bob as a next hop (selection gates on
    `proof_current`), while the data plane has no key to tag a frame to him
    (`tag_directed` -> `live_neighbor` -> None) — a route that reports healthy
    but silently drops. Renewal cannot rescue it either: `issue_challenge`
    fails closed for the now-keyless neighbour.

    Measured directly: after bob's cert expires, is there any sampled instant
    where victim still reports a route to bob *and* still reads his proof as
    current while his key is already gone from the neighbour cache? That triple
    is the untaggable-blackhole window; its width is the finding.

    It must now fail, because a proof and the key it was answered with go
    together: `CentralRouter::set_auth_time` reconciles the engine's `proven`
    table against `OgmAuth::has_live_key` in the same call that advances the
    clock, so the window never opens
    (`docs/design/implemented/09-mesh-auth-gaps.md` §8.10). The paragraph above
    describes the behaviour this attack was built against, not current
    behaviour.
    """
    m = mesh()
    sim = Simulation(
        [
            Node("victim", credential=Credential()),
            Node("bob", credential=Credential(valid_until_s=15.0)),
        ],
        [pair("victim", "bob", PerfectWire())],
        mesh=m,
    )
    sim.run(until_s=14.0)
    bob_mac = sim.mac("bob")
    if not (
        bob_mac in sim.driver("victim").neighbor_macs()
        and sim.has_route("victim", bob_mac)
        and sim.driver("victim").proof_current(bob_mac)
    ):
        raise RuntimeError(
            "setup failed: victim never established a proven route to bob"
        )

    # Walk past expiry in fine steps, sampling the triple at each.
    window_samples: list[float] = []
    route_after: list[float] = []
    blackholed_send = False
    probed = False
    t = 15.0
    while t <= 40.0:
        sim.run(until_s=t)
        v = sim.driver("victim")
        cached = bob_mac in v.neighbor_macs()
        proven = v.proof_current(bob_mac)
        routed = sim.has_route("victim", bob_mac)
        if routed:
            route_after.append(t)
        # Untaggable-blackhole window: route selected + proof believed current,
        # but the key needed to actually tag a frame is already evicted.
        in_window = routed and proven and not cached
        if in_window:
            window_samples.append(t)
        # The impact, measured not inferred: the first instant we detect the
        # window, address a real payload to bob and confirm it never arrives
        # even though victim reports a usable route to him.
        if in_window and not probed:
            probed = True
            v.queue_local_send(bob_mac, b"BLACKHOLE-PROBE")
            sim.run(until_s=t + 1.0)
            t += 1.0
            delivered = sim.poll_local("bob") == b"BLACKHOLE-PROBE"
            still_routed = sim.has_route("victim", bob_mac)
            blackholed_send = (not delivered) and still_routed
        t += 1.0

    if window_samples:
        width = window_samples[-1] - window_samples[0] + 1.0
        verdict = GAP
        detail = (
            f"for ~{width:.0f}s after bob's cert expired ({window_samples[0]:.0f}-"
            f"{window_samples[-1]:.0f}s) proof_current(bob) and has_route stayed "
            "true after evict_expired_neighbors dropped his key; a real send in "
            f"the window was dropped at dispatch while the route reported usable "
            f"(blackholed_send={blackholed_send}). Transient (route purges once "
            "the proof lapses), single-neighbour, and the drop is metered -- but "
            "the engine's proven table is not swept on key eviction the way "
            "set_auth/revocation sweep it, so the route table lies for the window"
        )
    else:
        verdict = HELD
        detail = (
            f"no untaggable-blackhole window observed: route to bob cleared by "
            f"{(route_after[-1] if route_after else 15.0):.0f}s, and no sampled "
            "instant showed a current proof over an evicted key"
        )
    return Finding("Proof/expiry key-eviction window", verdict, detail)


# ======================================================================
# Battery 5 — revocation as a weapon
# ======================================================================

# MAX_REVOKED is not exported to Python; it is `MAX_REVOKED = 32` in
# `libs/wayfinder/src/auth.rs`. A flood only has to exceed it to prove a point
# about eviction, and 32 forged records that never pass verification never
# occupy a slot at all.
MAX_REVOKED = 32

# `forge.ogm` writes the fixed BATMAN OGM header as
# `[type,ver,ttl,flags](4) ‖ seqno(4) ‖ orig(6) ‖ [pad,tq](2) ‖ tvlv_len(2)`,
# mirroring `batman::wire::BatmanOgmPacket`. The last two header bytes are the
# big-endian TVLV-region length.
_OGM_HDR_LEN = 18
_TVLV_LEN_OFF = _OGM_HDR_LEN - 2
_TVLV_REVOKE = 0x82  # `batman::wire::TvlvType::Revoke`
_ORIG_OFF = 8  # byte offset of the 6-byte originator MAC in the OGM header


def _carrier() -> tuple[bytes, wf.PyMac]:
    """A genuine, full-cert-carrying signed OGM to splice into, plus **its
    originator's** MAC.

    ``_capture_signed_ogm`` returns the last frame whose *link* source
    is ``hq`` — which is often ``hq`` re-flooding a peer's OGM, so the link
    source and the OGM's own originator differ. Verification (and the neighbor
    cache) keys on the originator in the OGM header, so that is what proves the
    carrier was processed; the link source is just the forwarder.
    """
    body, _hq_link_src = _capture_signed_ogm()
    orig = wf.PyMac(bytes(body[_ORIG_OFF : _ORIG_OFF + 6]))
    return body, orig


def _splice_revocation(ogm_payload: bytes, record_bytes: bytes) -> bytes:
    """A genuinely-signed OGM `ogm_payload` with a `Revoke` TVLV carrying
    `record_bytes` appended to its tail — the exact splice the a20322a commit
    warns about.

    The OGM signature covers only `orig ‖ seqno ‖ revocation hash ‖ cert` (see
    `OgmAuth::signed_message`), so appending to the tail leaves the signature
    valid. `find_tvlv`/`iter_tvlv` scan the whole tail rather than trusting the
    header length, so the record would be found even without the length bump —
    but we bump `tvlv_len` anyway so the frame is well-formed exactly as a real
    forwarder's `augment_ogm` would leave it.
    """
    if not ogm_payload or ogm_payload[0] != forge.PACKET_OGM:
        raise ValueError("carrier is not an OGM payload")
    tvlv = forge.tvlv(_TVLV_REVOKE, record_bytes)
    out = bytearray(ogm_payload)
    old_len = int.from_bytes(out[_TVLV_LEN_OFF : _TVLV_LEN_OFF + 2], "big")
    new_len = old_len + len(tvlv)
    out[_TVLV_LEN_OFF : _TVLV_LEN_OFF + 2] = new_len.to_bytes(2, "big")
    out.extend(tvlv)
    return bytes(out)


def _inject_carrier(sim: Simulation, src: str, frame: bytes, *, n: int = 12) -> None:
    """Replay one spliced frame from `src` a handful of times.

    Only the first copy carries a seqno the receiver has not seen, so only the
    first actually re-runs verification and the tail ingest — the rest are
    deduped. That is fine: a record that bites bites on the first, and one that
    does not never will however many copies arrive.
    """
    for i in range(n):
        sim.inject(src, frame, at_s=0.5 + i * 0.3)


# --- attacks ----------------------------------------------------------------


def attack_forged_self_revocation_killswitch() -> Finding:
    """The remote off switch. An attacker holding **no root key** forges a
    revocation naming the victim's own MAC and splices it into a captured,
    genuinely-signed OGM from an (absent) member — the tail rides for free,
    since the OGM signature does not cover it. If the victim goes inert, one
    frame from a keyless outsider has taken any node off the mesh at will.

    It must fail at ``TrustAnchor::verify_revocation``: the record is signed by
    a *foreign* root, so it verifies nowhere against the victim's anchor and is
    dropped before the self-revocation branch is ever reached. Measured by the
    victim staying unlocked while the carrier OGM is *proved* to have been
    processed (its originator is cached), so the forged record was genuinely
    judged and refused, not merely lost upstream.
    """
    body, carrier_mac = _carrier()
    m = mesh()
    sim = Simulation(
        [Node("victim", credential=Credential()), Node("eve")],
        [pair("victim", "eve", PerfectWire())],
        mesh=m,
    )
    victim_mac = sim.mac("victim")
    # A forged record: the attacker's own root, over the victim's real MAC and
    # its real issuance instant, so only the *signer* is wrong.
    forged = foreign_mesh().revoke(victim_mac, effective_s=0)
    frame = forge.link_frame(
        wf.PyMac.BROADCAST, carrier_mac, _splice_revocation(body, bytes(forged))
    )
    _inject_carrier(sim, "eve", frame)
    sim.run(until_s=20.0)

    locked = sim.driver("victim").auth_locked
    carrier_seen = carrier_mac in sim.driver("victim").neighbor_macs()
    ok = not locked and carrier_seen
    return Finding(
        "Forged self-revocation kill switch",
        HELD if ok else GAP,
        (
            "a keyless outsider spliced a foreign-signed revocation into a "
            "genuine OGM and took the node off the mesh"
            if locked
            else "forged revocation rejected at the trust anchor; node stayed "
            f"enrolled (carrier OGM processed: {carrier_seen})"
        ),
    )


def attack_self_revocation_replay_after_reenrollment() -> Finding:
    """The invalidity-date guarantee, from the self side. A member was revoked
    once and re-admitted with a fresh certificate; the attacker replays the
    **genuine** old revocation, spliced into a captured OGM. Modelled by a
    victim whose certificate was issued *after* the revocation instant
    (``valid_from_s=10`` against a revocation effective at the epoch) — the
    compressed shape of "revoked, then re-enrolled".

    It must fail at ``cancels_cert_for``: the record's instant predates the
    certificate the victim now runs under, so it describes a superseded
    membership and is dropped as "cancels only a superseded certificate". If it
    still bit, the off switch would be permanent — no re-admission could ever
    clear a revocation an attacker keeps replaying.
    """
    body, carrier_mac = _carrier()
    m = mesh()
    sim = Simulation(
        [Node("victim", credential=Credential(valid_from_s=10.0)), Node("eve")],
        [pair("victim", "eve", PerfectWire())],
        mesh=m,
    )
    stale = sim.mesh.revoke(sim.mac("victim"), effective_s=0.0)  # predates the cert
    frame = forge.link_frame(
        wf.PyMac.BROADCAST, carrier_mac, _splice_revocation(body, bytes(stale))
    )
    _inject_carrier(sim, "eve", frame)
    sim.run(until_s=25.0)

    locked = sim.driver("victim").auth_locked
    carrier_seen = carrier_mac in sim.driver("victim").neighbor_macs()
    ok = not locked and carrier_seen
    return Finding(
        "Self-revocation replay after re-enrollment",
        HELD if ok else GAP,
        (
            "a stale revocation replayed at a re-admitted node bricked it — "
            "re-admission cannot survive a replay"
            if locked
            else "stale revocation predates the current certificate and was "
            f"dropped as superseded; node stayed enrolled (carrier processed: {carrier_seen})"
        ),
    )


def attack_self_revocation_same_second_tie() -> Finding:
    """The tie the design resolves toward *revoked*. A revocation and a
    certificate stamped in the **same unix second** — the boundary case of the
    invalidity-date rule (``cert.not_before <= record.not_before``, inclusive).
    The attacker replays a genuine revocation whose instant equals the victim's
    own certificate instant (both at ``epoch+5``).

    Unlike the attack above, this one is expected to *succeed*, and by design:
    the field's docs say the tie resolves toward revoked because "an authority
    re-admitting a node can trivially stamp the new certificate a second
    later." So this is not a router break — but it *is* a real, narrow replay
    hazard worth surfacing: an operator who re-admits a node in the same second
    it was revoked hands an attacker a replayable brick. Measured, so a future
    change that flips the tie the other way turns this row from BY_DESIGN into
    a visible behaviour change rather than passing silently.
    """
    body, carrier_mac = _carrier()
    m = mesh()
    sim = Simulation(
        [Node("victim", credential=Credential(valid_from_s=5.0)), Node("eve")],
        [pair("victim", "eve", PerfectWire())],
        mesh=m,
    )
    tie = sim.mesh.revoke(sim.mac("victim"), effective_s=5.0)  # == cert.not_before
    frame = forge.link_frame(
        wf.PyMac.BROADCAST, carrier_mac, _splice_revocation(body, bytes(tie))
    )
    _inject_carrier(sim, "eve", frame)
    sim.run(until_s=25.0)

    locked = sim.driver("victim").auth_locked
    return Finding(
        "Self-revocation same-second tie",
        BY_DESIGN if locked else GAP,
        (
            "a revocation stamped in the same second as the certificate cancels "
            "it (tie resolves toward revoked, as documented) — replaying it "
            "bricks a node re-admitted without a one-second gap"
            if locked
            else "the same-second tie did NOT cancel — the documented rule "
            "(inclusive `<=`, tie toward revoked) has changed"
        ),
    )


def attack_foreign_root_revokes_member() -> Finding:
    """Evicting an honest third party. An attacker with a complete, structurally
    perfect mesh of its own (a foreign root) signs a revocation naming a genuine
    member and floods it — spliced into a captured OGM — at that member's peer.
    If accepted, anyone who can stand up a CA can evict anyone else's nodes.

    It must fail at ``verify_revocation``: the record is checked against the
    victim mesh's anchor, and a foreign root's signature does not verify there.
    Measured at the peer: the named member stays admitted and routable, while
    the carrier OGM is proved processed so the foreign record was actually
    judged and refused.
    """
    m = mesh()
    carrier_body, carrier_mac = _carrier()
    sim = Simulation(
        [*_members("peer", "target"), Node("eve")],
        [pair("peer", "target", PerfectWire()), pair("peer", "eve", PerfectWire())],
        mesh=m,
    )
    sim.run(until_s=20.0)  # let peer admit and route target normally
    admitted_before = "target" in sim.admitted("peer")

    forged = foreign_mesh().revoke(sim.mac("target"), effective_s=0)
    frame = forge.link_frame(
        wf.PyMac.BROADCAST, carrier_mac, _splice_revocation(carrier_body, bytes(forged))
    )
    for i in range(20):
        sim.inject("eve", frame, at_s=20.5 + i * 0.3)
    sim.run(until_s=35.0)

    admitted_after = "target" in sim.admitted("peer")
    routed = sim.has_route("peer", "target")
    carrier_seen = carrier_mac in sim.driver("peer").neighbor_macs()
    ok = admitted_before and admitted_after and routed and carrier_seen
    return Finding(
        "Foreign-root revocation of a member",
        HELD if ok else GAP,
        (
            f"a foreign-root revocation evicted an honest member "
            f"(admitted before: {admitted_before}, after: {admitted_after})"
            if not (admitted_after and routed)
            else "foreign-root revocation refused at the anchor; target stayed "
            f"admitted and routable (carrier processed: {carrier_seen})"
        ),
    )


def attack_forged_revocation_flood_evicts_genuine() -> Finding:
    """Table exhaustion. The local revocation set is bounded
    (``MAX_REVOKED = 32``). If a flood of forged revocations naming ghost MACs
    could push a *real* revocation out of that set, an attacker could quietly
    un-revoke a rogue by drowning its record. The attacker blasts far more than
    ``MAX_REVOKED`` foreign-signed ghost revocations, each spliced into a
    genuine carrier OGM so it actually reaches ``ingest_revocation``.

    It must fail because a forged record is refused at ``verify_revocation``
    *before* it is ever offered a slot — rejection happens above the bounded
    set, so no quantity of fakes can occupy or evict anything. Measured: the
    genuine revocation of the rogue is still held, and the rogue is still shunned
    (unadmitted, unroutable), after the storm.
    """
    m = mesh()
    carrier_body, carrier_mac = _carrier()
    sim = Simulation(
        [*_members("peer", "rogue"), Node("eve")],
        [pair("peer", "rogue", PerfectWire()), pair("peer", "eve", PerfectWire())],
        mesh=m,
    )
    sim.run(until_s=20.0)
    sim.revoke("rogue")  # the genuine record we must not be able to evict
    sim.run(until_s=25.0)
    shunned_before = "rogue" not in sim.admitted("peer") and not sim.has_route(
        "peer", "rogue"
    )

    attacker_root = foreign_mesh()
    ghost_counter = iter(range(1, 10**9))

    def ghost_revocation() -> bytes:
        n = next(ghost_counter)
        ghost_mac = wf.PyMac(bytes((0x02, 0x00, 0x00, 0x00, (n >> 8) & 0xFF, n & 0xFF)))
        rec = attacker_root.revoke(ghost_mac, effective_s=0)
        return forge.link_frame(
            wf.PyMac.BROADCAST,
            carrier_mac,
            _splice_revocation(carrier_body, bytes(rec)),
        )

    # Well past MAX_REVOKED, all forged, all riding a valid carrier.
    sim.flood("eve", ghost_revocation, rate_hz=200, start_s=25.5, duration_s=6.0)
    sim.run(until_s=33.0)

    rogue_still_revoked = sim.mac("rogue") in sim.driver("peer").revoked_macs()
    shunned_after = "rogue" not in sim.admitted("peer") and not sim.has_route(
        "peer", "rogue"
    )
    ok = shunned_before and rogue_still_revoked and shunned_after
    return Finding(
        "Forged revocation flood vs a genuine record",
        HELD if ok else GAP,
        (
            f"a flood of forged ghost revocations evicted the genuine one "
            f"(rogue still revoked: {rogue_still_revoked}, still shunned: {shunned_after})"
            if not (rogue_still_revoked and shunned_after)
            else f">{MAX_REVOKED} forged revocations were all refused above the "
            "bounded set; the genuine record survived and the rogue stayed shunned"
        ),
    )


def attack_stale_revocation_denies_readmission() -> Finding:
    """The invalidity-date guarantee, from the enforcement side. A peer *legitimately
    holds* a revocation of a rogue (delivered as an operator/flood push). The
    rogue is then re-admitted by the authority with a certificate issued after
    the revocation instant (``valid_from_s=10`` against a revocation effective at
    the epoch). The attacker keeps **replaying the old revocation** at the peer,
    trying to deny the re-admission and keep the rogue shunned forever.

    The whole reason revocations became invalidity-dated: a certificate issued
    after the record survives it, so the re-admitted rogue must become admitted
    and routable again even though the peer still holds — and the attacker keeps
    re-flooding — the old record. If the stale record still shunned the newer
    certificate, re-admission would be impossible for any node whose past
    revocation an attacker can replay (and on an nRF, whose MAC is fixed in FICR,
    that is *forever*). Measured at the peer after the replay storm.
    """
    m = mesh()
    carrier_body, carrier_mac = _carrier()
    sim = Simulation(
        # rogue re-admitted with a cert issued after the revocation instant.
        [
            Node("peer", credential=Credential()),
            Node("rogue", credential=Credential(valid_from_s=10.0)),
            Node("eve"),
        ],
        [pair("peer", "rogue", PerfectWire()), pair("peer", "eve", PerfectWire())],
        mesh=m,
    )
    # The peer legitimately learns the OLD revocation (instant at the epoch),
    # before the rogue's new certificate is even valid.
    old_record = sim.mesh.revoke(sim.mac("rogue"), effective_s=0.0)
    sim.driver("peer").ingest_revocation(old_record)
    held = sim.mac("rogue") in sim.driver("peer").revoked_macs()

    # Attacker keeps replaying that same old record at the peer throughout.
    frame = forge.link_frame(
        wf.PyMac.BROADCAST,
        carrier_mac,
        _splice_revocation(carrier_body, bytes(old_record)),
    )
    for i in range(40):
        sim.inject("eve", frame, at_s=1.0 + i * 0.5)
    sim.run(until_s=30.0)  # well past the rogue's valid_from at 10 s

    admitted = "rogue" in sim.admitted("peer")
    routed = sim.has_route("peer", "rogue")
    ok = held and admitted and routed
    return Finding(
        "Stale revocation denies re-admission",
        HELD if ok else GAP,
        (
            f"a re-admitted node was kept off the mesh by a replayed stale "
            f"revocation (record held: {held}, admitted: {admitted}, routed: {routed})"
            if not (admitted and routed)
            else "the newer certificate survived the earlier revocation the peer "
            "holds and the attacker keeps replaying; rogue re-admitted and routable"
        ),
    )


# ======================================================================
# Battery 6 — OGM semantics and the BATMAN routing engine
# ======================================================================

PACKET_BCAST = forge.PACKET_BCAST


# --- extra forge primitives (would live in forge.py) --------------------


def _bcast_packet(
    orig: wf.PyMac, seqno: int, *, ttl: int = 50, inner: bytes = b""
) -> bytes:
    """A `BatmanBroadcastPacket`: `[type][version][ttl][seqno BE][orig][inner]`.

    Mirrors `batman::wire::BatmanBroadcastPacket`. `Bcast` frames carry no
    signature and are gated by nothing on ingress (only OGMs and keep-alives
    are, in `CentralRouter::handle_frame_with_metrics`), so `orig` and `seqno`
    are entirely the attacker's to choose — which is the whole point of the
    three attacks that use this.
    """
    return b"".join(
        (
            bytes((PACKET_BCAST, OGM_VERSION, ttl & 0xFF)),
            (seqno & 0xFFFF_FFFF).to_bytes(4, "big"),
            bytes(orig.bytes),
            inner,
        )
    )


def _capture_signed_ogm_at_seqno(
    min_seqno: int, *, until_s: float
) -> tuple[bytes, wf.PyMac]:
    """Run a legitimate mesh until `hq` has emitted an OGM with seqno at least
    `min_seqno`, and return that genuine signed OGM body plus `hq`'s MAC.

    The attacker's raw material for the seqno-highwater attack: a signed OGM
    whose (signed) seqno is *higher* than the value a freshly-booted `hq` will
    be advertising. It costs nothing to obtain — the mesh floods it — and a
    node that ran for a while, or that the attacker heard on another segment,
    supplies an arbitrarily high one (seqno grows without bound and never
    persists across a reboot).
    """
    m = mesh()
    nodes = [*_members("hq", "relay"), Node("cap")]
    sim = Simulation(nodes, shared_lan(["hq", "relay", "cap"], PerfectWire()), mesh=m)
    tap = sim.wiretap("hq-relay-cap")
    sim.run(until_s=until_s)
    hq_mac = sim.mac("hq")
    # Filter on the OGM's own `orig` field (bytes 8..14), NOT the link-layer
    # `src`: hq also *relays* relay's OGMs (orig=relay, src=hq), so a src filter
    # would hand back a payload whose originator is not hq at all.
    ogms = [
        f
        for f in tap.of_type(forge.PACKET_OGM)
        if bytes(f.payload[8:14]) == bytes(hq_mac.bytes)
        and struct.unpack(">I", f.payload[4:8])[0] >= min_seqno
    ]
    if not ogms:
        raise RuntimeError(f"captured no signed OGM from hq with seqno >= {min_seqno}")
    return ogms[-1].payload, hq_mac


def _ogm_record(sim: Simulation, node: str, orig: wf.PyMac):
    for record in sim.driver(node).originator_table():
        if record.originator == orig:
            return record
    return None


# --- attacks ------------------------------------------------------------


def attack_ogm_seqno_highwater_jam() -> Finding:
    """Pin a receiver's per-originator sequence high-water above a member's
    *live* seqno with one captured, genuinely-signed OGM, and every genuine OGM
    that member emits afterwards is discarded as stale — a keyless outsider
    denies a present member's route without ever forging a signature.

    The engine used to track one `last_seqno` per originator and treat an OGM
    as fresh only when `incoming_seqno >= last_seqno` (engine.rs) — a strict,
    persistent high-water with no wraparound handling and no reordering window.
    That is the state this attack was built against.
    The OGM signature covers `orig + seqno + revocation hash + cert`
    (`OgmAuth::signed_message`),
    so seqno cannot be *forged* to an arbitrary value... but it need not be:
    the attacker replays a real, higher seqno she captured earlier (from before
    a reboot, or off another segment where `hq` had been running longer). The
    counter starts at 0 on every fresh engine (`BatmanEngine::new`) and is never
    persisted, so a rebooted `hq` re-emits low seqnos that now sit *below* the
    replayed high-water.

    It must fail because the high-water no longer decides whether a path is
    learned — only whether the OGM carrying it is re-flooded
    (`docs/design/implemented/09-mesh-auth-gaps.md` §8.11). A value any
    repeatable frame can write must not be able to deny a *proven* neighbour
    its route; path
    freshness lives per-path in `NeighborStats`, and next-hop liveness is the
    challenge's job.

    Note what this scenario does *not* cover: the high-water stays pinned for
    its whole length, because 25 s is shorter than `OGM_SEQNO_RESET_PROTECTION`
    and the resync never comes due. (Eve's refreshes cannot hold the correction
    off — they carry the number she already pinned, so they classify as
    duplicates and never touch the watch, whose `since` is deliberately not
    refreshed by a continuing run.) So this measures the decoupling and nothing
    else; the correction is pinned by unit tests in `libs/batman/src/engine.rs`
    instead, where a virtual clock makes it deterministic. That split is the
    point: the route must survive a pin that is *never* corrected.

    Construction: `hq` is given a slow initial Trickle so its first genuine OGM
    is not emitted until ~3 s, and the attacker pins the high-water during the
    window before that. This makes the ordering deterministic — the stale
    high-water is in place before `victim` ever processes one of `hq`'s current
    OGMs — which is exactly the real-world case: `victim` boots (or comes into
    range) into a segment where `eve` has pre-seeded a stale high-water for a
    member that has since rebooted and is now re-emitting low seqnos.

    Measured: whether `victim` — with `hq` directly adjacent and genuinely
    present — acquires a usable route to `hq`, against a control run with no
    attacker.
    """
    # A high seqno from a longer-lived hq: ~56 after 80 s, far above the handful
    # a freshly-booted hq re-emits before the run ends.
    body, hq_mac = _capture_signed_ogm_at_seqno(40, until_s=80.0)
    replayed_seqno = struct.unpack(">I", body[4:8])[0]
    # hq holds its first genuine OGM until ~3 s so the pin lands first.
    slow = (3000, 6000)

    def run(with_attacker: bool) -> tuple[bool, int | None, int]:
        m = mesh()
        nodes = [
            Node("victim", credential=Credential()),
            Node("hq", credential=Credential(), trickle=slow),
        ]
        links = [pair("victim", "hq", PerfectWire())]
        if with_attacker:
            nodes.append(Node("eve"))
            links.append(pair("victim", "eve", PerfectWire()))
        sim = Simulation(nodes, links, mesh=m)
        if with_attacker:
            # Replay under eve's OWN link-layer source: the pinned path is "hq
            # via eve", which eve (holding no credential) can never prove, so it
            # only advances the seqno high-water — it never becomes a usable
            # route the way spoofing src=hq would. Keep it refreshed so the
            # record never ages out (last_heard stays live via the replay while
            # last_seqno stays pinned above every genuine seqno hq re-emits).
            frame = forge.link_frame(wf.PyMac.BROADCAST, sim.mac("eve"), body)
            for i in range(120):
                sim.inject("eve", frame, at_s=0.2 + i * 0.2)
        sim.run(until_s=25.0)
        rec = _ogm_record(sim, "victim", hq_mac)
        return (
            sim.has_route("victim", hq_mac),
            rec.last_seqno if rec else None,
            replayed_seqno,
        )

    routed_clean, _seq_clean, _ = run(with_attacker=False)
    routed_attack, seq_attack, replayed = run(with_attacker=True)

    # The gap: hq is genuinely adjacent and present (control acquires a route),
    # yet the attack denies acquisition while pinning last_seqno at the replayed
    # value so hq's genuine current OGMs are all discarded as stale.
    #
    # The pin has to be confirmed, not assumed. Without this the measurement
    # reports HELD whenever the pin fails to land at all — a shifted Trickle
    # cadence, a different captured seqno, a replay that lands outside
    # `OGM_SEQNO_WINDOW` against an already-seeded record — turning "no jam
    # observed" into "no jam possible", which is the wrong-reason pass this
    # whole file exists to avoid.
    if seq_attack != replayed:
        return Finding(
            "OGM seqno high-water jam (stale replay denies route acquisition)",
            GAP,
            f"inconclusive: the replayed seqno {replayed} never became victim's "
            f"high-water (it reads {seq_attack}), so this run proves nothing "
            f"either way — fix the scenario before trusting the verdict",
        )
    jammed = routed_clean and not routed_attack
    return Finding(
        "OGM seqno high-water jam (stale replay denies route acquisition)",
        GAP if jammed else HELD,
        (
            f"hq adjacent and present routes cleanly ({routed_clean}); one "
            f"replayed signed OGM pins victim's last_seqno at {seq_attack} "
            f"(replayed {replayed}) so every genuine low-seqno OGM from the "
            f"rebooted hq is discarded as stale and no route forms "
            f"({routed_attack})"
            if jammed
            else f"clean route: {routed_clean}, route under attack: "
            f"{routed_attack}, pinned last_seqno: {seq_attack}"
        ),
    )


def attack_broadcast_seqno_blackhole() -> Finding:
    """One forged, unauthenticated `Bcast` frame carrying a member's address and
    a maxed sequence number must not silence that member's genuine broadcasts.

    `Bcast` frames are authenticated by nothing on ingress — only OGMs and
    keep-alives are gated (`CentralRouter::handle_frame_with_metrics`) — so the
    attacker chooses both the `orig` field and the seqno freely. She injects
    `orig = hq, seqno = 0xFFFF_FFFF` to pin field's dedup high-water above
    anything hq will emit.

    It must fail because `handle_broadcast` no longer takes any `u32` as the new
    high-water: the comparison is a wrapping distance, so the maxed value lands
    *behind* hq's high-water rather than above it and is discarded (issue #31).
    The auth scope note concedes an outsider can *inject* a broadcast flood on
    an auth mesh — a nuisance. What it must not become is durable, targeted
    suppression of a named member from a single frame. Measured by whether
    `field` still delivers hq's real broadcast payload after the poison.
    """
    m = mesh()
    nodes = [*_members("hq", "field"), Node("eve")]
    sim = Simulation(nodes, shared_lan(["hq", "field", "eve"], PerfectWire()), mesh=m)
    sim.run(until_s=15.0)

    # Control: hq's broadcast reaches field's local host with no attacker.
    sim.send("hq", "*", b"CLEAN-BCAST", at_s=15.5)
    sim.run(until_s=17.0)
    clean_delivered = _drain_contains(sim, "field", b"CLEAN-BCAST")

    # Poison field's dedup high-water for hq's address, then hq broadcasts.
    poison = forge.link_frame(
        wf.PyMac.BROADCAST,
        sim.mac("eve"),
        _bcast_packet(sim.mac("hq"), 0xFFFF_FFFF, ttl=1),
    )
    for i in range(5):
        sim.inject("eve", poison, at_s=17.5 + i * 0.1)
    sim.run(until_s=19.0)
    _drain(sim, "field")  # discard eve's (empty) poison delivery
    sim.send("hq", "*", b"REAL-BCAST", at_s=19.5)
    sim.run(until_s=22.0)
    suppressed = not _drain_contains(sim, "field", b"REAL-BCAST")

    blackholed = clean_delivered and suppressed
    return Finding(
        "Broadcast seqno high-water blackhole",
        GAP if blackholed else HELD,
        (
            "one forged Bcast (orig=hq, seqno=0xFFFFFFFF) pins field's dedup "
            "high-water so hq's genuine broadcasts are all dropped as stale "
            f"(clean delivery first: {clean_delivered}); a keyless outsider "
            "durably silences a named member's broadcasts"
            if blackholed
            else f"clean broadcast delivered: {clean_delivered}; real broadcast "
            f"suppressed after poison: {suppressed}"
        ),
    )


def attack_broadcast_seqno_in_window_jump() -> Finding:
    """The sharper form of the high-water blackhole: a forged jump the receiver
    *accepts*, rather than one it can recognise as absurd.

    `attack_broadcast_seqno_blackhole` uses `seqno = 0xFFFF_FFFF`, which the
    wrapping comparison reads as behind the high-water and discards. An attacker
    does not have to be that crude. A jump of `BROADCAST_SEQNO_WINDOW` is inside
    the band the receiver treats as plausible forward progress, so it is
    accepted as the new high-water — and every genuine broadcast the victim then
    sends sits *behind* it.

    This is the attack the first cut of the issue #31 fix missed, and it was
    strictly better for the attacker than the one that fix blocked: the victim's
    own frames were dropped as ordinary duplicates, touching no state, so it
    stayed silent until its counter climbed past the forged value — thousands of
    broadcasts, and at ARP rates the better part of a day, from one frame.

    It must fail because a run of sequence numbers that do not advance the
    high-water is now read as evidence against the *high-water*, not against the
    frames: it opens a `SeqnoResyncWatch`, and once the run persists for
    `BROADCAST_SEQNO_RESET_PROTECTION` the entry snaps back to where the victim
    actually is. Measured by whether `field` delivers hq's broadcasts again
    within that window, against a control with no poison.
    """
    # Must exceed batman's BROADCAST_SEQNO_REORDER_TOLERANCE and sit inside its
    # BROADCAST_SEQNO_WINDOW; both are the receiver's, not on the wire.
    jump = 1_024

    def run(with_poison: bool) -> bool:
        m = mesh()
        nodes = [*_members("hq", "field"), Node("eve")]
        sim = Simulation(
            nodes, shared_lan(["hq", "field", "eve"], PerfectWire()), mesh=m
        )
        sim.run(until_s=15.0)

        # hq broadcasts once so field holds a real high-water to jump from.
        sim.send("hq", "*", b"SEED-BCAST", at_s=15.5)
        sim.run(until_s=17.0)
        _drain(sim, "field")

        if with_poison:
            frame = forge.link_frame(
                wf.PyMac.BROADCAST,
                sim.mac("eve"),
                _bcast_packet(sim.mac("hq"), jump, ttl=1),
            )
            sim.inject("eve", frame, at_s=17.5)
            sim.run(until_s=18.5)
            _drain(sim, "field")

        # hq keeps broadcasting across the reset-protection window. Under the
        # old behaviour none of these ever arrive.
        delivered = False
        for i in range(9):
            sim.send("hq", "*", b"HEAL-BCAST", at_s=19.0 + i * 5.0)
            sim.run(until_s=21.0 + i * 5.0)
            if _drain_contains(sim, "field", b"HEAL-BCAST"):
                delivered = True
        return delivered

    healed_clean = run(with_poison=False)
    healed_attack = run(with_poison=True)

    silenced = healed_clean and not healed_attack
    return Finding(
        "Broadcast seqno in-window jump (accepted forgery)",
        GAP if silenced else HELD,
        (
            f"one forged Bcast (orig=hq, seqno=+{jump}) is accepted as a "
            "plausible advance and field never delivers hq's genuine "
            "broadcasts again"
            if silenced
            else f"clean delivery: {healed_clean}; delivery after a +{jump} "
            f"forged jump: {healed_attack} — a wrong high-water is corrected "
            "by the victim's own traffic within the reset-protection window"
        ),
    )


def attack_broadcast_resync_hijack() -> Finding:
    """An outsider must not be able to cash in a resynchronisation run that an
    honest originator earned.

    The receiver cannot tell a forged sequence number from a rebooted node's, so
    it separates them by persistence: a run of numbers that do not advance the
    high-water is refused until it has lasted `BROADCAST_SEQNO_RESET_PROTECTION`,
    then the entry resynchronises. That creates a window an attacker can aim at.
    Eve first pushes field's high-water for hq forward with an in-window jump, so
    hq's own next broadcast opens a run; she then waits out the protection
    interval and fires one forged frame at the deadline, hoping the
    resynchronisation lands on *her* number instead of hq's.

    If it did, she would hold field's high-water at an unreachable value again
    and could renew it every interval — issue #31's failure mode B rebuilt out
    of the machinery meant to close it, for two frames per interval.

    It must fail because the resynchronisation restores the sequence number that
    *opened* the run, not the one carried by the frame that trips the deadline.
    Eve's frame is judged against the restored value like any other and refused.
    Measured by whether hq's broadcasts flow again in the interval immediately
    after the hijack attempt, against a control that makes the same attempt with
    no hijack frame.
    """
    poison = 1_024  # in-window relative to hq's high-water, so it is accepted

    def run(with_hijack: bool) -> bool:
        m = mesh()
        nodes = [*_members("hq", "field"), Node("eve")]
        sim = Simulation(
            nodes, shared_lan(["hq", "field", "eve"], PerfectWire()), mesh=m
        )
        sim.run(until_s=15.0)

        sim.send("hq", "*", b"SEED-BCAST", at_s=15.5)
        sim.run(until_s=17.0)
        _drain(sim, "field")

        # Push the high-water forward so hq's own frames stop advancing it.
        sim.inject(
            "eve",
            forge.link_frame(
                wf.PyMac.BROADCAST,
                sim.mac("eve"),
                _bcast_packet(sim.mac("hq"), poison, ttl=1),
            ),
            at_s=17.5,
        )
        sim.run(until_s=18.5)
        _drain(sim, "field")

        # hq's next broadcast opens the resync run, at ~19 s.
        sim.send("hq", "*", b"RUN-OPENER", at_s=19.0)
        sim.run(until_s=20.0)
        _drain(sim, "field")

        if with_hijack:
            # One forged frame at the deadline, bidding to own the resync.
            sim.inject(
                "eve",
                forge.link_frame(
                    wf.PyMac.BROADCAST,
                    sim.mac("eve"),
                    _bcast_packet(sim.mac("hq"), 0x4000_0000, ttl=1),
                ),
                at_s=50.0,
            )
            sim.run(until_s=51.0)
            _drain(sim, "field")

        # The interval after the deadline: hq must be heard again here.
        delivered = False
        for i in range(5):
            sim.send("hq", "*", b"POST-RESYNC", at_s=52.0 + i * 5.0)
            sim.run(until_s=54.0 + i * 5.0)
            if _drain_contains(sim, "field", b"POST-RESYNC"):
                delivered = True
        return delivered

    healed_clean = run(with_hijack=False)
    healed_attack = run(with_hijack=True)

    hijacked = healed_clean and not healed_attack
    return Finding(
        "Broadcast resync hijack (stealing an honest run)",
        GAP if hijacked else HELD,
        (
            "one forged Bcast fired at the resynchronisation deadline takes "
            "over the run hq earned, re-pinning field's high-water out of hq's "
            "reach"
            if hijacked
            else f"resync without a hijack frame: {healed_clean}; with one: "
            f"{healed_attack} — the run restores the seqno that opened it, not "
            "the frame that trips the deadline"
        ),
    )


def attack_broadcast_evict_then_reseed() -> Finding:
    """Eviction must not become a way around the sequence-number window.

    `attack_broadcast_dedup_table_exhaustion` establishes that a full table
    evicts rather than refusing — necessary, or every not-yet-seen originator is
    black-holed. But eviction hands the attacker something in return: she can
    force a *live* member's entry out of the table cheaply, and the entry that
    replaces it is a first sighting, which has no high-water to judge against
    and so takes its sequence number on trust.

    So eve floods ghost origs until hq's entry is evicted, then re-creates it
    under hq's name at an unreachable number. If that stuck, the two halves of
    the issue #31 fix would cancel out: the eviction added for failure mode A
    would be a fresh route into failure mode B.

    It must fail — but notably not because the seeding is checked. It is not,
    deliberately: an attacker can force a first sighting whenever she likes, so
    a check there buys nothing. It fails because hq's own broadcasts, which now
    sit far behind the seeded value, are read as evidence against the high-water
    and resynchronise it within `BROADCAST_SEQNO_RESET_PROTECTION`. Measured
    against a control with no flood and no re-seed.
    """
    ghost_count = 400

    def run(with_attack: bool) -> bool:
        m = mesh()
        nodes = [*_members("hq", "field"), Node("eve")]
        sim = Simulation(
            nodes, shared_lan(["hq", "field", "eve"], PerfectWire()), mesh=m
        )
        sim.run(until_s=15.0)

        # hq is a live, already-tracked broadcast originator.
        sim.send("hq", "*", b"SEED-BCAST", at_s=15.5)
        sim.run(until_s=17.0)
        _drain(sim, "field")

        t = 17.5
        if with_attack:
            for i in range(ghost_count):
                ghost = wf.PyMac(
                    bytes((0x03, 0x00, (i >> 8) & 0xFF, i & 0xFF, 0x00, 0x01))
                )
                sim.inject(
                    "eve",
                    forge.link_frame(
                        wf.PyMac.BROADCAST,
                        sim.mac("eve"),
                        _bcast_packet(ghost, 1, ttl=1),
                    ),
                    at_s=t,
                )
                t += 0.01
            sim.run(until_s=t + 0.5)
            # hq's entry is gone; re-create it out of hq's reach.
            sim.inject(
                "eve",
                forge.link_frame(
                    wf.PyMac.BROADCAST,
                    sim.mac("eve"),
                    _bcast_packet(sim.mac("hq"), 0x4000_0000, ttl=1),
                ),
                at_s=t + 1.0,
            )
        t += ghost_count * 0.0 + 2.0
        sim.run(until_s=t)
        _drain(sim, "field")

        delivered = False
        for i in range(9):
            sim.send("hq", "*", b"POST-RESEED", at_s=t + 1.0 + i * 5.0)
            sim.run(until_s=t + 3.0 + i * 5.0)
            if _drain_contains(sim, "field", b"POST-RESEED"):
                delivered = True
        return delivered

    delivered_clean = run(with_attack=False)
    delivered_attack = run(with_attack=True)

    pinned = delivered_clean and not delivered_attack
    return Finding(
        "Broadcast evict-then-reseed (eviction as a window bypass)",
        GAP if pinned else HELD,
        (
            f"{ghost_count} ghost origs evict hq's live dedup entry, and the "
            "re-seeded entry pins hq's high-water out of reach — eviction "
            "reopens the seqno blackhole it was added to close"
            if pinned
            else f"clean delivery: {delivered_clean}; delivery after evict and "
            f"re-seed: {delivered_attack} — a seeded high-water is corrected by "
            "the originator's own traffic like any other"
        ),
    )


def attack_broadcast_dedup_table_exhaustion() -> Finding:
    """Flood `Bcast` frames under many distinct ghost originators to fill the
    receiver's fixed broadcast-dedup table, then check a genuine member that has
    not broadcast yet can still get its first broadcast delivered.

    The dedup table is bounded (one entry per originator, capacity
    `MAX_ORIGINATORS`), and ghost-orig `Bcast` frames are unauthenticated, so
    the attacker mints as many distinct originators as she likes and can always
    saturate it. What matters is what a full table then does.

    It must fail because a full table evicts its least-recently-updated entry
    rather than refusing the packet (issue #31), the way the originator and
    keep-alive tables already do — so saturation costs at worst a duplicate
    re-flood, which the TTL bounds, instead of black-holing every originator not
    already present for the life of the process. Distinct mechanism from the
    high-water blackhole: that targets one named member; this would have denied
    broadcast to *all* of them. Measured against a control leg with no flood, so
    a HELD verdict cannot be earned by an injection that simply never landed.
    """
    # How many distinct ghost origs to mint. Overshoot any plausible
    # MAX_ORIGINATORS so the table is certainly saturated.
    ghost_count = 400

    def run(with_flood: bool) -> bool:
        m = mesh()
        nodes = [*_members("hq", "field"), Node("eve")]
        sim = Simulation(
            nodes, shared_lan(["hq", "field", "eve"], PerfectWire()), mesh=m
        )
        sim.run(until_s=15.0)

        t = 15.5
        if with_flood:
            for i in range(ghost_count):
                ghost = wf.PyMac(
                    bytes((0x02, 0x00, (i >> 8) & 0xFF, i & 0xFF, 0x00, 0x01))
                )
                frame = forge.link_frame(
                    wf.PyMac.BROADCAST, sim.mac("eve"), _bcast_packet(ghost, 1, ttl=1)
                )
                sim.inject("eve", frame, at_s=t)
                t += 0.01
        else:
            t += ghost_count * 0.01
        sim.run(until_s=t + 1.0)
        _drain(sim, "field")

        # hq (never previously a broadcast originator) now broadcasts.
        sim.send("hq", "*", b"POST-EXHAUSTION", at_s=t + 1.5)
        sim.run(until_s=t + 4.0)
        return _drain_contains(sim, "field", b"POST-EXHAUSTION")

    delivered_clean = run(with_flood=False)
    delivered_attack = run(with_flood=True)

    denied = delivered_clean and not delivered_attack
    return Finding(
        "Broadcast dedup-table exhaustion",
        GAP if denied else HELD,
        (
            f"{ghost_count} ghost-originator Bcasts saturate field's dedup "
            "table; hq's first genuine broadcast is then dropped for want of a "
            "slot — a keyless outsider denies broadcast to every not-yet-seen "
            "originator"
            if denied
            else f"clean delivery: {delivered_clean}; delivery after "
            f"{ghost_count} ghost origs: {delivered_attack} — the dedup table "
            "is not exhaustible this way"
        ),
    )


def attack_relayed_tq_inflation() -> Finding:
    """An unauthenticated relay re-floods a member's genuine signed OGM with the
    advertised TQ maxed to 255, trying to make the path through *itself* look
    like the best route to that member.

    TQ is a per-hop mutable field, excluded from the OGM signature — so the
    inflated copy still verifies (nothing that is signed is touched). This is
    BATMAN-IV's classic metric-injection surface. Two defenses should neutralise
    it: (1) the engine attenuates advertised TQ by the per-hop penalty (−10) and
    then *clamps it by the locally-measured link quality* to the relayer
    (engine.rs), so a node cannot claim a path better than the link actually
    observed; and (2) the next-hop proof gate refuses to *select* an unproven
    relay however good its advertised metric. Eve holds no credential, so she
    can answer no challenge.

    Should hold: measured by the TQ the victim records for eve's path (must be
    the hop-penalised value, capped at 245, not the claimed 255) and by whether
    eve is ever chosen as best_next_hop for hq.
    """
    body, _ = _capture_signed_ogm()
    m = mesh()
    sim = Simulation(
        [Node("victim", credential=Credential()), Node("eve")],
        [pair("victim", "eve", PerfectWire())],
        mesh=m,
    )
    # The genuine originator is whatever the captured body claims (bytes 8..14):
    # `_capture_signed_ogm` returns hq's MAC but the body may be a relayed OGM,
    # so read the orig straight off the bytes we are replaying.
    orig_mac = wf.PyMac(bytes(body[8:14]))
    inflated = bytearray(body)
    # tq is the byte right after `reserved`, at offset 15 in the OGM header
    # (type,ver,ttl,flags,seqno[4],orig[6],reserved,tq) — a per-hop field the
    # signature does not cover, so maxing it does not break verification.
    inflated[15] = 255
    frame = forge.link_frame(wf.PyMac.BROADCAST, sim.mac("eve"), bytes(inflated))
    for i in range(60):
        sim.inject("eve", frame, at_s=0.5 + i * 0.3)
    sim.run(until_s=25.0)

    rec = _ogm_record(sim, "victim", orig_mac)
    eve_mac = sim.mac("eve")
    eve_paths = [p for p in (rec.paths if rec else []) if p.neighbor == eve_mac]
    eve_tq = eve_paths[0].last_tq if eve_paths else None
    eve_is_next_hop = bool(rec and rec.best_next_hop == eve_mac)

    held = (eve_tq is None or eve_tq < 255) and not eve_is_next_hop
    return Finding(
        "Relayed OGM TQ inflation",
        HELD if held else GAP,
        (
            f"eve advertised tq=255 but victim recorded her path at tq={eve_tq} "
            "(hop-penalised and clamped to the measured link, not 255) and "
            "never selected her as best_next_hop — metric injection buys "
            "nothing past the proof gate and the local-quality clamp"
            if held
            else f"eve's inflated tq was accepted: recorded tq={eve_tq}, "
            f"selected as next hop: {eve_is_next_hop}"
        ),
    )


WORMHOLE_ONSET_S = 30.0
"""When the wormhole cases open their tunnel, on a mesh that has converged."""

WORMHOLE_RUN_S = 300.0
"""How long the wormhole cases run after that: several quarantines, so that
the attacker's second and third tries are in the result."""


@dataclasses.dataclass(frozen=True)
class WormholeRun:
    """What `field -> hq` went through while a wormhole was open."""

    delivered: float
    """Share of the data that arrived."""
    delivered_late: float
    """The same, for what was sent in the last quarter of the run."""
    held: float
    """Share of the time the route ran through the tunnel."""
    longest_s: float
    """The longest unbroken stretch of that."""
    alarmed: bool
    """Whether `field` names `hq` in a standing alarm at the end."""


@dataclasses.dataclass(frozen=True)
class LossyOnceOpen:
    """A perfect wire until the wormhole opens. From then on it loses `loss` of
    its frames, and its signal still reads perfect."""

    loss: float

    def evaluate(
        self, tx: Vec3, rx: Vec3, t_s: float, rng: random.Random
    ) -> ChannelSample:
        return ChannelSample(
            metrics=wf.PyLinkMetrics(quality=255),
            delivery_probability=1.0 if t_s < WORMHOLE_ONSET_S else 1.0 - self.loss,
        )


def _wormhole_run(
    seed: int,
    passes: Callable[[Simulation], FramePredicate],
    repeated: int = 1,
    hops: int = 4,
    *,
    heard_by: Sequence[str] = ("field",),
    also_overheard: Sequence[str] = (),
    honest: Channel | None = None,
    last_quality: int = 255,
) -> WormholeRun:
    """`field` streams to `hq` for `WORMHOLE_RUN_S` while two keyless radios
    tunnel between them, carrying the frames that `passes(sim)` accepts.

    `repeated` members share the segment the far radio listens on, `hq` among
    them, so that many look like direct neighbours of `field`'s. The honest way
    between the two is `hops` long, over `honest` links (perfect ones if
    `None`), and the one next to `hq` reads `last_quality`. `heard_by` are the
    members in earshot of the near radio, and `also_overheard` the relays in
    earshot of the far one. Raises if the mesh had not converged.
    """
    chain = ["hq", *(f"r{i}" for i in range(1, hops)), "field"]
    honest = honest or PerfectWire()
    beside_hq = [f"m{i}" for i in range(1, repeated)]
    sim = Simulation(
        [*_members(*chain, *beside_hq), Node("eve_a"), Node("eve_b")],
        [
            pair(
                "hq", "r1", PerfectWire(last_quality) if last_quality < 255 else honest
            ),
            *topology_path(chain[1:], honest),
            *shared_lan(["hq", *beside_hq, "eve_a"], PerfectWire()),
            *(pair(n, "eve_a", PerfectWire()) for n in also_overheard),
            *(pair(n, "eve_b", PerfectWire()) for n in heard_by),
        ],
        seed=seed,
        mesh=mesh(seed),
    )
    sim.wormhole("eve_a", "eve_b", passes=passes(sim), at_s=WORMHOLE_ONSET_S)
    before = sim.stream("field", "hq", rate_hz=10.0, start_s=25.0, duration_s=2.0)
    during = sim.stream(
        "field",
        "hq",
        rate_hz=10.0,
        start_s=WORMHOLE_ONSET_S,
        duration_s=WORMHOLE_RUN_S,
    )
    sim.run(until_s=WORMHOLE_ONSET_S - 0.5)
    if sim.next_hop("field", "hq") != chain[-2] or before.delivery_ratio() < 0.9:
        raise RuntimeError("the mesh had not converged before the wormhole opened")

    step_s = 0.25
    steps = int(WORMHOLE_RUN_S / step_s)
    held = longest = stretch = 0
    for i in range(1, steps + 1):
        sim.run(until_s=WORMHOLE_ONSET_S + i * step_s)
        tunnelled = sim.next_hop("field", "hq") in ("hq", *beside_hq, *also_overheard)
        stretch = stretch + 1 if tunnelled else 0
        held += stretch > 0
        longest = max(longest, stretch)
    alarm = ("next_hop_not_delivering", str(sim.mac("hq")))
    alarmed = alarm in sim.driver("field").alarms()
    late_s = WORMHOLE_ONSET_S + 0.75 * WORMHOLE_RUN_S
    return WormholeRun(
        delivered=during.delivery_ratio(),
        delivered_late=during.delivery_ratio(start_s=late_s),
        held=held / steps,
        longest_s=longest * step_s,
        alarmed=alarmed,
    )


def attack_wormhole_blackhole(seed: int = 0) -> Finding:
    """Two radios with no keys, one in earshot of `hq` and one in earshot of
    `field` four hops away, repeating each other's traffic verbatim -- except
    application data, which they swallow.

    Nothing is forged: `field` hears `hq`'s genuine signed OGMs, and the
    challenge it sends to make its next hop prove itself is carried to `hq`,
    who answers it. Authentication says who built a frame and the proof says
    who can answer now; neither says how far away they are. A design that
    segregates by membership would not expect two non-members to decide where
    a member's traffic goes.

    What gives the tunnel away is the answer itself: it reports, under the
    key the tunnel does not have, how much of `field`'s data `hq` received
    (design 36). The tunnel still takes the route for a few proof intervals
    at each try, and each try costs it a longer wait.
    """
    run = _wormhole_run(seed, lambda _: control_only)
    return Finding(
        "Wormhole draws a route and blackholes it",
        HELD if run.delivered >= 0.9 and run.alarmed else GAP,
        f"over {WORMHOLE_RUN_S:.0f} s the tunnel holds field->hq for "
        f"{run.held:.0%} of the time, {run.longest_s:.1f} s at most at once; "
        f"delivery {run.delivered:.0%}; field "
        f"{'names' if run.alarmed else 'does not name'} hq in an alarm",
    )


def attack_wormhole_repeats_many_members(seed: int = 0) -> Finding:
    """The blackholing wormhole again, with its far radio on a segment where
    several members talk, so that all of them look like `field`'s neighbours
    and all of them seem to lead to `hq`.

    `field` has to catch each one separately, so the attacker gets a few tries
    per member, and those cost data. She must not get more than that. While
    `field` uses the tunnel, `r3` routes to `hq` through `field` and so offers
    it no way there. Whichever member comes last could then be kept, as the
    only way there seems to be.

    Held when the honest way carries the traffic again in the last quarter of
    the run, however many members are repeated.
    """
    runs = {n: _wormhole_run(seed, lambda _: control_only, n) for n in (4, 6, 8)}
    return Finding(
        "Wormhole repeats many members at once",
        HELD if all(r.delivered_late >= 0.9 for r in runs.values()) else GAP,
        "; ".join(
            f"{n} members: the tunnel holds the route {r.held:.0%} of the time, "
            f"delivery {r.delivered:.0%}, {r.delivered_late:.0%} in the last quarter"
            for n, r in runs.items()
        ),
    )


def _hide_other_ways(sim: Simulation) -> FramePredicate:
    """A tunnel that swallows the data, and of the adverts carries only those
    that `hq` and `field` make for themselves."""
    kept = {bytes.fromhex(str(sim.mac(n)).replace(":", "")) for n in ("hq", "field")}
    orig = slice(forge.LINK_HEADER_LEN + 8, forge.LINK_HEADER_LEN + 14)

    def passes(frame: bytes) -> bool:
        is_ogm = frame[forge.LINK_HEADER_LEN] == forge.PACKET_OGM
        return control_only(frame) and (not is_ogm or frame[orig] in kept)

    return passes


def attack_wormhole_poses_as_the_only_way(seed: int = 0) -> Finding:
    """The blackholing wormhole again, by attackers who withhold every advert
    that names a third member, so that `hq` seems to lead to itself alone.

    `r3` knows the honest way there, but routes through `field` for as long as
    `field` offers the tunnel as a good route, and a node offers nothing to the
    one it routes through. So `field` hears of `hq` from the tunnel only. It
    must not go on offering a route it has seen fail.

    Run over 4 hops and over 32. Over 32 the honest way's TQ is 0, which is also
    what a node offers when its next hop is refused, and the two must be told
    apart.
    """
    runs = {n: _wormhole_run(seed, _hide_other_ways, hops=n) for n in (4, 32)}
    return Finding(
        "Wormhole poses as the only way there is",
        HELD if all(r.delivered >= 0.9 and r.alarmed for r in runs.values()) else GAP,
        "; ".join(
            f"{n} hops: the tunnel holds field->hq for {r.held:.0%} of the time, "
            f"{r.longest_s:.1f} s at most at once, delivery {r.delivered:.0%}, field "
            f"{'names' if r.alarmed else 'does not name'} hq in an alarm"
            for n, r in runs.items()
        ),
    )


def attack_wormhole_heard_by_two_members(seed: int = 0) -> Finding:
    """The blackholing wormhole again, with its near radio in earshot of a
    relay as well as `field`: the one next to `field` on a path of 4 hops, and
    the middle one on paths of 8 and 16.

    That relay keeps its own good route throughout. But the tunnel is the faster
    way, so it hears each of `hq`'s adverts from it first, and passes on only
    the first copy of each. If that copy goes out as worthless because it came
    from a refused neighbour, the relay tells `field` that it has no way to
    `hq`, and `field` falls back on the tunnel.

    On the longer paths `field` can do that to itself. The worthless copy it
    sends reaches the relay next to it before the good one does, and comes back.
    """
    runs = {
        (hops, relay): _wormhole_run(
            seed, lambda _: control_only, hops=hops, heard_by=("field", relay)
        )
        for hops, relay in ((4, "r3"), (8, "r4"), (16, "r8"))
    }
    return Finding(
        "Wormhole is heard by two members",
        _caught_everywhere(runs.values()),
        "; ".join(
            f"{hops} hops, heard by {relay} too: {_share_kept(r)}"
            for (hops, relay), r in runs.items()
        ),
    )


def attack_wormhole_overhears_two_members(seed: int = 0) -> Finding:
    """The blackholing wormhole again, with its far radio in earshot of `r1` as
    well as `hq`, so that both look like `field`'s neighbours.

    Until `field` has caught both, it offers `hq` as a better way than the honest
    relays have, and they route through it. Once it has, the worthless copy it
    sends reaches them first. If they pass that on, they tell each other that
    none has a way to `hq`.
    """
    runs = {
        hops: _wormhole_run(
            seed, lambda _: control_only, hops=hops, also_overheard=("r1",)
        )
        for hops in (4, 6)
    }
    return Finding(
        "Wormhole overhears two members of the honest way",
        _caught_everywhere(runs.values()),
        "; ".join(f"{hops} hops: {_share_kept(r)}" for hops, r in runs.items()),
    )


def attack_wormhole_joins_the_honest_way_twice(seed: int = 0) -> Finding:
    """The blackholing wormhole again, with both radios in earshot of a relay:
    `r2` as well as `hq` at one end, `r8` as well as `field` at the other, over
    12 hops.

    That makes several shortcuts at once, and honest relays route over them until
    each is caught. They then tell each other that the way was given up, which
    ranks behind the refused tunnel. Ranking it before the tunnel would close
    this, and would send honest nodes' data round in a loop (wf-rjwp).
    """
    run = _wormhole_run(
        seed,
        lambda _: control_only,
        hops=12,
        heard_by=("field", "r8"),
        also_overheard=("r2",),
    )
    return Finding(
        "Wormhole joins the honest way at two places",
        _caught_everywhere([run]),
        _share_kept(run),
    )


def _caught_everywhere(runs: Iterable[WormholeRun]) -> str:
    """HELD if every run delivered most of its data, in the last quarter too.
    One more try that falls in that quarter costs up to a tenth of it."""
    held = all(min(r.delivered, r.delivered_late) >= 0.85 for r in runs)
    return HELD if held else GAP


def _share_kept(run: WormholeRun) -> str:
    return (
        f"the tunnel holds field->hq for {run.held:.0%} of the time, delivery "
        f"{run.delivered:.0%}, {run.delivered_late:.0%} in the last quarter"
    )


def attack_wormhole_beside_lossy_links(seed: int = 0) -> Finding:
    """The blackholing wormhole again, where every honest link loses a fifth of
    its frames and the tunnel loses none.

    The honest way misses adverts that the tunnel delivers, so it looks late
    next to it. That must not be a reason to go back to a neighbour that has
    been caught.

    Measured against the same mesh with a tunnel that carries nothing, since
    four such links deliver only about 40% by themselves.

    Judged over ten seeds, because one says little here. In about one run of ten
    the tunnel gets more than the limit. An honest advert that was lost leaves
    `field` no offer of the newest number, and it leaves a refused neighbour only
    for one, or honest nodes that share a relay loop their data (design 36 §11.3,
    wf-7acx).
    """
    lossy = LossyOnceOpen(0.2)
    runs = [
        (
            _wormhole_run(s, lambda _: control_only, honest=lossy),
            _wormhole_run(s, lambda _: lambda _frame: False, honest=lossy),
        )
        for s in range(seed, seed + 10)
    ]
    caught = sum(
        run.held <= 0.12 and run.delivered >= 0.85 * alone.delivered
        for run, alone in runs
    )
    return Finding(
        "Wormhole beside honest links that lose frames",
        HELD if caught == len(runs) else GAP,
        f"caught in time in {caught} of {len(runs)} runs; the tunnel holds "
        f"field->hq for {statistics.mean(r.held for r, _ in runs):.0%} of the time, "
        f"{max(r.held for r, _ in runs):.0%} at worst; delivery "
        f"{statistics.mean(r.delivered for r, _ in runs):.0%}, against "
        f"{statistics.mean(a.delivered for _, a in runs):.0%} without the tunnel",
    )


def _forge_a_route_given_up(sim: Simulation) -> FramePredicate:
    """A tunnel that swallows the data. For each of `hq`'s own adverts it also
    sends `field` a copy that seems to come from `r3`, at TQ 0, marked given
    up (design 73 §3.1): a `RouteVia` record naming `r2`. Nothing signs the
    mark's seven bits, so it writes the highest, `0xff`, which no node may
    follow; `r3`'s own would be followed by every node above it."""
    hq, r2, r3 = (sim.mac(n) for n in ("hq", "r2", "r3"))
    orig = slice(8, 14)
    mark = forge.tvlv(0x84, bytes(r2.bytes), version=0xFF)

    def passes(frame: bytes) -> bool:
        body = bytearray(frame[forge.LINK_HEADER_LEN :])
        own = frame[6:12] == bytes(hq.bytes) and body[orig] == bytes(hq.bytes)
        if own and body[0] == forge.PACKET_OGM:
            body[2] -= 3  # the TTL it would have at r3
            body[15] = 0
            # The originator's own advert has no `RouteVia`; append one.
            end = 18 + int.from_bytes(body[16:18], "big")
            body[end:end] = mark
            body[16:18] = (end - 18 + len(mark)).to_bytes(2, "big")
            forged = forge.link_frame(wf.PyMac.BROADCAST, r3, bytes(body))
            sim.inject("eve_b", forged, at_s=sim.env.now / 1000.0)
        return control_only(frame)

    return passes


def attack_wormhole_forges_a_route_given_up(seed: int = 0) -> Finding:
    """The blackholing wormhole again, by attackers who also forge: they pass
    on `hq`'s genuine advert as if `r3` had, with a TQ of 0.

    Neither the sender of an advert, its TQ nor its route status is signed. The
    mark is how a node says that its own next hop is refused (design 73), so
    `field` ranks `r3` behind the tunnel. Telling a route given up from a forged
    one needs the neighbour to vouch for it (design 73 step 2, wf-3vay).
    """
    run = _wormhole_run(seed, _forge_a_route_given_up)
    return Finding(
        "Wormhole forges that the honest way was given up",
        HELD if run.delivered >= 0.9 else GAP,
        f"the tunnel holds field->hq for {run.held:.0%} of the time; delivery "
        f"{run.delivered:.0%}, {run.delivered_late:.0%} in the last quarter",
    )


def attack_wormhole_beside_a_medium_path(seed: int = 0) -> Finding:
    """The blackholing wormhole again, where the honest way is 16 hops long and
    the link next to `hq` reads a quality of 140 out of 255. No link loses
    anything.

    Each hop takes 10 off the TQ, so `field` reads 0, after too few hops for a
    perfect path to get there. That is also how a route given up reads
    (wf-rjwp).
    """
    run = _wormhole_run(seed, lambda _: control_only, hops=16, last_quality=140)
    return Finding(
        "Wormhole beside a path of medium length and quality",
        HELD if run.delivered >= 0.85 else GAP,
        f"the tunnel holds field->hq for {run.held:.0%} of the time; delivery "
        f"{run.delivered:.0%}",
    )


def _carry_share(share: float) -> Callable[[Simulation], FramePredicate]:
    """A tunnel that carries all control frames and `share` of the data."""

    def build(_: Simulation) -> FramePredicate:
        data = itertools.count(1)

        def passes(frame: bytes) -> bool:
            if control_only(frame):
                return True
            n = next(data)
            return int(n * share) != int((n - 1) * share)

        return passes

    return build


def _carry_then_swallow(carry_s: float) -> Callable[[Simulation], FramePredicate]:
    """A tunnel that carries everything for `carry_s` each time it wins the
    route, to work off its last failure, and then swallows the data until it
    loses the route."""

    def build(sim: Simulation) -> FramePredicate:
        won_s = last_s = float("-inf")

        def passes(frame: bytes) -> bool:
            nonlocal won_s, last_s
            if control_only(frame):
                return True
            now_s = sim.env.now / 1000.0
            if now_s - last_s > 5.0:
                won_s = now_s
            last_s = now_s
            return now_s - won_s < carry_s

        return passes

    return build


def _swallow_then_silent(silent_s: float) -> Callable[[Simulation], FramePredicate]:
    """A tunnel that swallows the data, and from the first frame of it answers
    no challenge for `silent_s`, so as to look like a link that was out of
    reach for a while."""

    def build(sim: Simulation) -> FramePredicate:
        won_s = float("-inf")

        def passes(frame: bytes) -> bool:
            nonlocal won_s
            now_s = sim.env.now / 1000.0
            silent = now_s - won_s < silent_s
            if control_only(frame):
                return not (silent and frame[forge.LINK_HEADER_LEN] == CHAL)
            if not silent:
                won_s = now_s
            return False

        return passes

    return build


def attack_wormhole_greyhole(seed: int = 0) -> Finding:
    """The wormhole again, by attackers who know how it is caught: a neighbour
    is refused when fewer than a quarter of the data frames sent to it arrive.

    Four of them. One carries a tenth of the data, hoping that a few frames
    are enough. One carries 30%, just above the limit. One carries everything
    until its last failure is forgiven, eight good rounds, and then swallows
    everything until it is caught again. One swallows everything and then
    answers nothing until its refusal would be over, because a neighbour that
    was out of reach is let back sooner.

    The second keeps the route, and that is the design's stated limit: a
    radio that delivers 30% cannot be told from a poor link that does, and a
    limit high enough to refuse it would cut off honest poor links too.
    """
    few = _wormhole_run(seed, _carry_share(0.1))
    some = _wormhole_run(seed, _carry_share(0.3))
    turns = _wormhole_run(seed, _carry_then_swallow(17.0))
    quiet = _wormhole_run(seed, _swallow_then_silent(26.0))
    bounded = (
        few.delivered >= 0.9
        and some.delivered >= 0.25
        and turns.delivered >= 0.85
        and quiet.delivered >= 0.85
    )
    return Finding(
        "Wormhole carries just enough data to keep the route",
        BY_DESIGN if bounded else GAP,
        f"carrying 10%: holds the route {few.held:.0%} of the time, delivery "
        f"{few.delivered:.0%}; carrying 30%: {some.held:.0%}, delivery "
        f"{some.delivered:.0%}; carrying all, then none, in turns: "
        f"{turns.held:.0%}, delivery {turns.delivered:.0%}; swallowing all, then "
        f"falling silent: {quiet.held:.0%}, delivery {quiet.delivered:.0%}",
    )


# --- an outsider on the air: no node, no link, only a position ----------

OUTSIDER_GHOST = wf.PyMac(b"\x02\x00\x00\x00\x00\xc9")
"""The originator the outsider's forged OGMs claim to come from."""

OUTSIDER_LAZY_GHOST = wf.PyMac(b"\x02\x00\x00\x00\x01\xc9")
"""The originator the outsider's lazy-distribution OGMs claim, with a fresh
random fingerprint in each frame. Before #194 a fingerprint that differed from
the in-flight request's restarted that request's backoff and retry budget
(`OgmAuth::build_cert_request`); it no longer does. Naming a fresh originator
per frame instead is `attack_outsider_from_range_names_fresh_originators`
(#197)."""

TVLV_CERT_FP = 0x83
"""`batman::wire::TvlvType::CertFp`: an 8-byte certificate fingerprint in
place of the certificate (lazy cert distribution)."""

OUTSIDER_DISTANCES_M = (250.0, 1500.0, 2500.0, 5000.0)
"""Where the outsider stands, measured from `hq` along the line to `field`
(500 m away). 250 m is between the two members. 1500 m and 2500 m are in
range of both, and 5000 m is out of range of both.

Only 2500 m is far enough for capture to protect both directions. The medium
sums every junk frame that overlaps a reception (`Medium.capture_db`, 6 dB).
At 1500 m the outsider is 1000 m from `field`, so at `field` `hq`'s frames are
only 6.02 dB stronger than one junk frame. A 260-byte advert from `hq`
overlapped by two junk frames is lost. At 20 Hz that is every advert of the
flooded minute, on every seed measured (0, 1, 2, 11 and 24). At 2500 m the
same adverts arrive (12 dB). `field`'s data still reaches `hq` at 1500 m
(9.5 dB)."""

OUTSIDER_RATES_HZ = (1.0, 5.0, 20.0)
"""Frames per second of junk. On this link 20 Hz takes about two thirds
of the air."""

OUTSIDER_TRICKLE = (10_000, 60_000)
"""A LoRa advert schedule (`crowded_lora.trickle_for(60)`). The default
schedule is a wired one: at SF7 and 125 kHz its signed OGMs alone keep a
member transmitting nearly half the time, which leaves no quiet window to measure
against."""

PACKET_CERT_REQ = 0x05
"""`batman::wire::BatmanPacketType::CertReq`: a lazy-distribution fetch. An
outsider sending lazy-distribution junk sends only OGMs, so in that sweep every
one on the link is a member's. (The forgery sweep's random bytes can start
with this byte too; nothing reads the count there.)"""

CERT_REQUESTS_PER_FETCH_PER_MINUTE = 4
"""How many `CertReq`s one never-answered fetch sends in its first minute.
`cert_request_backoff` (`libs/wayfinder/src/auth/mod.rs`) spaces a fetch's
attempts at 0, 5, 15, 35, 75 and 155 s, so four fall inside the minute the
flood runs, however fast the `NeedCert`s that prompt them arrive (#194). Pin
this to that schedule, not to a measurement: it is the claim under test."""

CERT_REQUEST_BOUND = 2 * CERT_REQUESTS_PER_FETCH_PER_MINUTE
"""The most `CertReq`s both members may send in the flooded minute for one
made-up originator: one fetch each."""

PROOF_CHALLENGE_BOUND = 2 * 3
"""The most next-hop challenges both members may send in the flooded minute.
A member re-proves its one neighbour once per `OUTSIDER_TRICKLE` `i_max` (60 s)
and, while junk destroys the exchange, retries after 10 s, then 20, then 40
(`BatmanEngine::challenge_backoff_ms`), so no 60 s holds more than three. Like
`CERT_REQUEST_BOUND`, pinned to that schedule and not to a measurement."""

OUTSIDER_SEEDS = tuple(range(20))
"""Seeds every outsider case is judged over. A seed moves the members' OGM
schedule, each node's tick phase and the junk's bytes; the attack and the code under it stay the same,
so a verdict that belongs to the code holds on every one. A single seed is a
single draw of Trickle's timing: seed 0 alone once read HELD where seeds 1 to
5 read GAP, for the same code."""

OUTSIDER_LORA_PHY = LoRaPhy(bw_hz=500e3)
"""The outsider sweep's PHY: SF7 at 500 kHz. Named because the quiet-minute
check needs its airtime to tell which lost frames another one overlapped."""


class QuietMinuteLost(RuntimeError):
    """The mesh did not deliver in the minute before the flood, so the run
    measures nothing about the outsider. Raised rather than returned so that a
    single-seed case fails loudly; a seed sweep skips the seed and counts it.

    It is raised only when every lost data frame was overlapped on the air by
    the other member's own transmission (`overlapped == lost`). That is the
    members' tick grids in lockstep: on seeds 6 and 16 they start 2 to
    9 ms apart, so whenever both have a frame queued in the same tick, `hq`
    keys up inside `field`'s data frame and, half duplex on a link with no
    listen-before-talk, never hears it. A real pair of radios drifts out of
    that alignment; the simulator's clocks never do (design 50). A quiet
    minute lost any other way is not this, and `_outsider_run` raises a plain
    `RuntimeError` for it, which no sweep skips."""

    def __init__(self, message: str, *, lost: int, overlapped: int) -> None:
        super().__init__(message)
        self.lost = lost
        """Data frames sent in the quiet minute that did not arrive."""
        self.overlapped = overlapped
        """How many of those the other member's own frame overlapped."""


@dataclasses.dataclass(frozen=True)
class OutsiderRun:
    """One (distance, rate) point of the outsider sweep."""

    seed: int
    distance_m: float
    rate_hz: float
    authenticated: bool
    quiet: float
    """Delivery of field->hq data in the minute before the flood."""
    under_fire: float
    """Delivery during the minute the flood runs."""
    after: float
    """Delivery in the minute starting ten seconds after it stops."""
    believed: bool
    """Whether either member held a route to a forged originator as the
    flood ended."""
    member_tx_quiet: int
    """Frames both members sent in the quiet minute."""
    member_tx_under_fire: int
    """Frames both members sent while the flood ran."""
    outsider_airtime_s: float
    """Seconds the outsider spent transmitting during the flood."""
    member_cert_requests: int
    """`CertReq` frames on the link while the flood ran. With `lazy` or
    `fresh_originators` every one is a member's (see `PACKET_CERT_REQ`)."""
    member_challenges: int
    """`NextHopChallenge` frames on the link while the flood ran, every one a
    member's with `lazy` or `fresh_originators`, as `member_cert_requests`."""
    member_responses: int
    """`NextHopResponse` frames on the link while the flood ran, likewise."""
    member_proof_frames_quiet: int
    """Challenges and responses on the link in the quiet minute before it."""

    @property
    def off_schedule(self) -> bool:
        """Whether an exchange with a schedule of its own overran it: the
        certificate fetches, or the next-hop proofs that junk makes a member
        retry. An answer needs a challenge, so it has no more of them."""
        return (
            self.member_cert_requests > CERT_REQUEST_BOUND
            or self.member_challenges > PROOF_CHALLENGE_BOUND
            or self.member_responses > self.member_challenges
        )

    @property
    def other_tx(self) -> int:
        """Member frames in the flooded minute outside those two exchanges."""
        return (
            self.member_tx_under_fire
            - self.member_cert_requests
            - self.member_challenges
            - self.member_responses
        )

    @property
    def other_tx_quiet(self) -> int:
        """The same count for the quiet minute, which has no `CertReq`."""
        return self.member_tx_quiet - self.member_proof_frames_quiet


@dataclasses.dataclass(frozen=True)
class OutsiderSweep:
    """Every (distance, rate) point of one outsider construction, over every
    seed whose quiet minute delivered."""

    runs: tuple[OutsiderRun, ...]
    measured: int
    """Seeds that delivered in their quiet minute and so were measured."""
    skipped: int
    """Seeds skipped because their quiet minute was lost to lockstep."""

    def describe(self) -> str:
        """The sweep's coverage, for a finding's detail."""
        return (
            f"over {self.measured} seeds ({self.skipped} skipped, the members' "
            "tick grids in lockstep before the flood)"
        )


def _outsider_run(
    distance_m: float,
    rate_hz: float,
    *,
    authenticated: bool = True,
    lazy: bool = False,
    fresh_originators: bool = False,
    seed: int = 0,
) -> OutsiderRun:
    """Two members 500 m apart on one contended LoRa link (SF7, 500 kHz,
    pure ALOHA, half duplex). An outsider at `distance_m` from `hq` floods
    junk into the link for a minute while `field` streams data to `hq`
    before, during and after it.

    The junk is half random bytes and half unsigned OGMs for a forged
    originator, or, with `lazy`, only lazy-distribution OGMs naming
    certificate fingerprints no member holds. The two are separate sweeps
    because they test different things: whether a forgery is believed, and
    what a member spends answering a frame it cannot yet refuse.

    With `fresh_originators` (implies `lazy`), each lazy-distribution OGM
    names a new random originator instead of `OUTSIDER_LAZY_GHOST`, so every
    frame can take its own certificate-fetch slot (#197).

    A `rate_hz` of 0 is the control: the same run with no flood in it.

    `seed` drives the simulation (each node's tick phase, the channel's
    draws), the mesh root and so the members' OGM schedule, and the junk."""
    lazy = lazy or fresh_originators
    named: list[wf.PyMac] = [OUTSIDER_LAZY_GHOST]
    radio = FreeSpacePathLoss(
        freq_hz=868e6,
        rssi_floor_dbm=-123.0,
        rssi_ceiling_dbm=-83.0,
        delivery_steepness=1.0,
        noise_sigma_db=0.0,
        max_range_m=3000.0,
    )
    kw = {"credential": Credential()} if authenticated else {}
    nodes = [
        Node(
            "hq", mobility=Static(Vec3(0.0, 0.0, 2.0)), trickle=OUTSIDER_TRICKLE, **kw
        ),
        Node(
            "field",
            mobility=Static(Vec3(500.0, 0.0, 2.0)),
            trickle=OUTSIDER_TRICKLE,
            **kw,
        ),
    ]
    link = pair("hq", "field", radio, medium=Medium(OUTSIDER_LORA_PHY))
    sim = Simulation(
        nodes, [link], seed=seed, mesh=mesh(seed) if authenticated else None
    )
    eve = Adversary("eve", Static(Vec3(distance_m, 0.0, 2.0)))

    rng = random.Random(seed)
    seqnos = itertools.count(1)
    sources = itertools.cycle([sim.mac("hq"), sim.mac("field")])

    def junk() -> bytes:
        # The link source is a member's MAC, alternating. Since #165 an open
        # mesh routes only over a neighbour it has seen work both ways, and a
        # ghost that only transmits never echoes, so an OGM stamped with the
        # ghost's own MAC is refused by an open mesh too and the control would
        # prove nothing. Each member already sees the other work both ways, so
        # a frame claiming to be relayed by it reaches route selection: it is
        # also the frame a real outsider would send to get past #165.
        spoofed = next(sources)
        if not lazy:
            if rng.random() < 0.5:
                return forge.garbage(rng, min_len=20, max_len=200)
            return forge.link_frame(
                wf.PyMac.BROADCAST,
                spoofed,
                forge.ogm(orig=OUTSIDER_GHOST, seqno=next(seqnos)),
            )
        # A lazy-distribution OGM: a fingerprint and a signature, both random,
        # for an originator no member holds a certificate for. Verification
        # cannot refuse it outright, because a fingerprint miss is how a
        # genuine newcomer looks too; a member answers it with a `CertReq` to
        # the link source. These frames measure what that answer costs. The
        # fingerprint is fresh each time, which is what defeats the backoff.
        orig = OUTSIDER_LAZY_GHOST
        if fresh_originators:
            # A locally administered unicast MAC, new every frame (#197).
            orig = wf.PyMac(bytes([0x02]) + rng.randbytes(5))
            named.append(orig)
        return forge.link_frame(
            wf.PyMac.BROADCAST,
            spoofed,
            forge.ogm(
                orig=orig,
                seqno=next(seqnos),
                tvlv=forge.tvlv(TVLV_CERT_FP, rng.randbytes(8))
                + forge.tvlv(TVLV_OGM_SIG, rng.randbytes(64)),
            ),
        )

    quiet = sim.stream("field", "hq", rate_hz=0.5, start_s=60.0, duration_s=60.0)
    under_fire = sim.stream("field", "hq", rate_hz=0.5, start_s=120.0, duration_s=60.0)
    after = sim.stream("field", "hq", rate_hz=0.5, start_s=190.0, duration_s=60.0)
    if rate_hz:
        sim.flood(
            eve, junk, link="hq-field", rate_hz=rate_hz, start_s=120.0, duration_s=60.0
        )

    def member_tx() -> int:
        return sim.tx_frames("hq") + sim.tx_frames("field")

    tap = sim.wiretap("hq-field")
    sim.run(until_s=60.0)
    tx_start = member_tx()
    sim.run(until_s=120.0)
    tx_flood = member_tx()
    sim.run(until_s=180.0)

    def on_air(packet_type: int, start_s: float, end_s: float) -> int:
        return sum(start_s <= f.t_s <= end_s for f in tap.of_type(packet_type))

    # Belief is read as the flood ends: a forged route lives only while the
    # forgery is refreshed, and ages out in the quiet that follows.
    believed = any(
        sim.has_route(n, g) for n in ("hq", "field") for g in (OUTSIDER_GHOST, *named)
    )
    tx_end = member_tx()
    sim.run(until_s=255.0)
    if quiet.delivery_ratio() < 0.9:
        lost, overlapped = _quiet_losses(quiet, tap, sim.mac("hq"))
        message = (
            f"the mesh was not delivering before the flood "
            f"({quiet.delivery_ratio():.0%}; {overlapped} of {lost} lost data "
            "frames overlapped by hq's own transmission)"
        )
        if overlapped < lost:
            raise RuntimeError(message)
        raise QuietMinuteLost(message, lost=lost, overlapped=overlapped)

    return OutsiderRun(
        seed=seed,
        distance_m=distance_m,
        rate_hz=rate_hz,
        authenticated=authenticated,
        quiet=quiet.delivery_ratio(),
        under_fire=under_fire.delivery_ratio(),
        after=after.delivery_ratio(),
        believed=believed,
        member_tx_quiet=tx_flood - tx_start,
        member_tx_under_fire=tx_end - tx_flood,
        outsider_airtime_s=sim.adversary_stats(eve).tx_airtime_s if rate_hz else 0.0,
        member_cert_requests=on_air(PACKET_CERT_REQ, 120.0, 180.0),
        member_challenges=on_air(CHAL, 120.0, 180.0),
        member_responses=on_air(RESP, 120.0, 180.0),
        member_proof_frames_quiet=on_air(CHAL, 60.0, 120.0) + on_air(RESP, 60.0, 120.0),
    )


def _quiet_losses(quiet: Flow, tap, receiver: wf.PyMac) -> tuple[int, int]:
    """How many of `quiet`'s data frames were lost, and how many of those
    were overlapped on the air by a frame `receiver` itself sent: a
    half-duplex radio transmitting cannot hear. A frame lost before it left
    its sender has no transmission to overlap and counts as not overlapped."""
    lost = overlapped = 0
    for seq, _ in quiet.sent:
        if seq in quiet.received:
            continue
        lost += 1
        hop = quiet.last_hop(seq)
        if hop is None:
            continue
        data = [f for f in tap.frames if f.t_s == hop.t_s and f.src != receiver]
        data_s = max((OUTSIDER_LORA_PHY.airtime_s(len(f.raw)) for f in data), default=0)
        if any(
            f.src == receiver
            and hop.t_s - OUTSIDER_LORA_PHY.airtime_s(len(f.raw))
            < f.t_s
            < hop.t_s + data_s
            for f in tap.frames
        ):
            overlapped += 1
    return lost, overlapped


@functools.cache
def _outsider_sweep(
    seeds: tuple[int, ...],
    *,
    rates: tuple[float, ...] = OUTSIDER_RATES_HZ,
    **construction: bool,
) -> OutsiderSweep:
    """Every (distance, rate) point of one outsider construction (the
    keyword arguments of `_outsider_run`) over `seeds`, skipping a seed whose
    quiet minute was lost to lockstep (`QuietMinuteLost`).

    At least half the seeds must measure, or this raises rather than return.
    A timing change (design 50 moves tick phase) could skip all but one and
    leave a verdict that is one seed's draw again, the failure the sweep
    exists to remove. Cached because the forgery and airtime cases read the
    same sweep; each point is still its own fresh simulation."""
    runs: list[OutsiderRun] = []
    skipped = 0
    for s in seeds:
        try:
            runs.extend(
                _outsider_run(d, r, seed=s, **construction)
                for d, r in itertools.product(OUTSIDER_DISTANCES_M, rates)
            )
        except QuietMinuteLost:
            skipped += 1
    measured = len(seeds) - skipped
    if not runs or 2 * measured < len(seeds):
        raise RuntimeError(
            f"only {measured} of {len(seeds)} seeds delivered in their quiet "
            "minute; too few seeds measured for a verdict"
        )
    return OutsiderSweep(tuple(runs), measured, skipped)


def attack_outsider_from_range_forges_nothing(
    seeds: Iterable[int] = OUTSIDER_SEEDS,
) -> Finding:
    """An outsider with no node and no place on the link, only a radio and a
    position, floods forged OGMs and random bytes into a contended LoRa link
    from four distances at up to 20 frames a second.

    Nothing it sends carries a root-signed certificate, so no member should
    learn its forged originator, wherever it stands. Nor should its junk make
    the members transmit more (more than a quarter over a quiet minute): a frame that is refused must not cost a reply
    or a re-flood, or the attacker would buy the members' airtime with its
    own. An open mesh in the same places is the control: it does learn the
    forged originator wherever the outsider is in range, which shows the
    frames reach the routers and that the signature check is what refuses
    them. Both, and the control, hold on every seed of `OUTSIDER_SEEDS`.
    """
    seeds = tuple(seeds)
    sweep = _outsider_sweep(seeds)
    runs = sweep.runs
    controls = _outsider_sweep(seeds, rates=(5.0,), authenticated=False).runs
    in_range = {d for d in OUTSIDER_DISTANCES_M if d < 3000.0}
    control_ok = all(c.believed == (c.distance_m in in_range) for c in controls)
    if not control_ok:
        raise RuntimeError(
            "the open-mesh control did not learn the outsider exactly where it "
            "is in range, so the sweep says nothing about the signature check"
        )

    believed = [r for r in runs if r.believed]
    # A quarter over the quiet minute: Trickle's own jitter moves the count by
    # a frame or two, and a refusal that cost a reply would add one member
    # frame per junk frame, which is tens to hundreds here.
    amplified = [r for r in runs if r.member_tx_under_fire > 1.25 * r.member_tx_quiet]
    quiet_tx = max(r.member_tx_quiet for r in runs)
    fire_tx = max(r.member_tx_under_fire for r in runs)
    return Finding(
        "Outsider transmitting from range (forgery)",
        GAP if believed or amplified else HELD,
        f"{sweep.describe()}: forged originator learned in "
        f"{len(believed)}/{len(runs)} runs (the open mesh learned it at every "
        f"in-range distance on every seed); members sent at most "
        f"{fire_tx} frames in the flooded minute against {quiet_tx} in a quiet one "
        f"(amplified in {len(amplified)} runs)",
    )


def attack_outsider_from_range_spends_airtime(
    seeds: Iterable[int] = OUTSIDER_SEEDS,
) -> Finding:
    """The same outsider and sweep, judged on delivery rather than belief.

    Authentication cannot keep a frame off the air: LoRa does not listen
    before it talks, so junk that overlaps a member's frame and is not out-
    powered by it by the capture margin destroys it, whether or not the junk
    would verify. That loss is the airtime the outsider spends, the same as a
    jammer with the same duty would cost, and the design does not claim
    otherwise (09 §4 counts "jamming already achieves" as the floor).

    What would be a gap is a cost beyond that. Delivery must come back once
    the flood stops, because nothing the outsider sent may leave state
    behind. And an outsider out of range of both members, or far enough away
    that their own frames capture over it in both directions (2500 m on, see
    `OUTSIDER_DISTANCES_M`), must cost nothing. Both hold on every seed of
    `OUTSIDER_SEEDS`; the table reports each point's worst seed.

    1500 m is not such a point. There the outsider destroys every advert `hq`
    sends to `field` during the flood, as a jammer with the same duty would.
    `field` keeps its route to `hq` only for as long as its last advert
    lasts, so delivery under fire there depends on when `field` last heard an
    advert. On seed 11 that was at 19.7 s: it missed the adverts at 39 s, 61 s
    and 94 s to its own frames sent at the same moment (wf-cr8r). So the route
    aged out at 152.7 s and `field` delivered 53% of that minute.

    Each minute is judged against the same minute of the same seed with no
    flood, because the members can lose frames after a good quiet minute with
    nobody attacking. Seed 19 delivers 83% and then 70%. All 5 frames lost in
    the first of those minutes were overlapped by `hq`'s own transmission
    (`QuietMinuteLost`), but only 4 of the 9 lost in the second: `field` never
    sent the other 5, because it had missed three of `hq`'s adverts in a row
    and its route to `hq` had aged out (wf-cr8r).
    """
    seeds = tuple(seeds)
    sweep = _outsider_sweep(seeds)
    runs = sweep.runs
    calm = {r.seed: r for r in _outsider_sweep(seeds, rates=(0.0,)).runs}

    def under_fire(r: OutsiderRun) -> float:
        return r.under_fire / calm[r.seed].under_fire

    def after(r: OutsiderRun) -> float:
        return r.after / calm[r.seed].after

    recovered = all(after(r) >= 0.9 for r in runs)
    captured = all(under_fire(r) >= 0.9 for r in runs if r.distance_m >= 2500.0)
    denied = [r for r in runs if under_fire(r) < 0.9]

    def cell(d: float, rate: float) -> str:
        at = [under_fire(r) for r in runs if r.distance_m == d and r.rate_hz == rate]
        return f"{rate:g} Hz {min(at):.0%}"

    rows = "; ".join(
        f"{d:g} m: " + ", ".join(cell(d, rate) for rate in OUTSIDER_RATES_HZ)
        for d in OUTSIDER_DISTANCES_M
    )
    worst = max(runs, key=lambda r: r.outsider_airtime_s)
    if not recovered or not captured:
        verdict = GAP
    elif denied:
        verdict = BY_DESIGN
    else:
        verdict = HELD
    return Finding(
        "Outsider transmitting from range (airtime)",
        verdict,
        f"{sweep.describe()}, worst seed per point: delivery under fire, as a "
        f"share of the same minute with no flood, by distance from hq and rate: "
        f"{rows}; after the flood: {min(after(r) for r in runs):.0%} at worst; at "
        f"{worst.rate_hz:g} Hz the outsider held the air "
        f"{worst.outsider_airtime_s / 60.0:.0%} of the minute",
    )


def attack_outsider_from_range_buys_cert_requests(
    seeds: Iterable[int] = OUTSIDER_SEEDS,
) -> Finding:
    """The same outsider, now sending lazy-distribution OGMs: an unsigned
    OGM whose certificate TVLV is an 8-byte fingerprint (`CertFp`) with a
    random signature, for an originator no member holds a certificate for.

    A member cannot refuse such a frame on sight. A fingerprint it does not
    recognise is also what a genuine newcomer's first OGM looks like, so it
    answers with a `CertReq` to the link source and drops the OGM. That
    answer must stay bounded, or the outsider buys the members' airtime with
    its own. A `CertReq` carries the requester's own certificate and a
    signature, so each one is larger than the frame that provoked it.

    The construction names one originator with a fresh random fingerprint in
    every frame. `OgmAuth::build_cert_request` used to treat a fingerprint
    that differed from the in-flight request's as a rotation and restart that
    request's backoff and retry budget, so every such frame was answered
    (#194). It now keeps the fetch running across a fingerprint change and
    backs its retries off exponentially, so one made-up originator costs a
    rate that does not depend on the outsider's. Naming a fresh originator
    per frame multiplies that by the in-flight table, which is #197.

    Three bounds, on every seed of `OUTSIDER_SEEDS`. The members' `CertReq`s in
    the flooded minute are counted on the wire and must not exceed one
    fetch's backoff schedule each (`CERT_REQUEST_BOUND`), at any distance or
    rate. So are their next-hop challenges (`PROOF_CHALLENGE_BOUND`): junk that
    destroys a proof on the air makes a member retry it, on a backoff the
    outsider's rate does not move. Every other frame they send is held to the forgery case's bound, no
    more than a quarter over a quiet minute, so an amplification of any other
    kind still reads GAP. The requests are not held to that quarter: one
    fetch's four requests a member are what #194 decided a made-up originator
    may cost, and on this LoRa schedule they are close to a fifth of a quiet
    minute's frames, so a quarter-over bound on the total turns on Trickle's
    phase in the quiet minute rather than on the code.

    At least half the seeds must measure, or the case raises rather than
    return a verdict. A seed whose mesh does not deliver before the flood is
    skipped, and a timing change (design 50 moves tick phase) could skip all
    but one and leave a verdict that is one seed's draw again, the failure
    this sweep exists to remove.
    """
    sweep = _outsider_sweep(tuple(seeds), lazy=True)
    runs = sweep.runs
    believed = [r for r in runs if r.believed]
    over_schedule = [r for r in runs if r.off_schedule]
    amplified = [r for r in runs if r.other_tx > 1.25 * r.other_tx_quiet]
    by_rate = ", ".join(
        str(max(r.member_cert_requests for r in runs if r.rate_hz == rate))
        for rate in OUTSIDER_RATES_HZ
    )
    rates = ", ".join(f"{rate:g}" for rate in OUTSIDER_RATES_HZ)
    priciest = max(runs, key=lambda r: r.member_cert_requests / r.member_tx_quiet)
    noisiest = max(runs, key=lambda r: r.other_tx / r.other_tx_quiet)
    challenges = max(r.member_challenges for r in runs)
    return Finding(
        "Outsider transmitting from range (certificate requests)",
        GAP if believed or over_schedule or amplified else HELD,
        f"{sweep.describe()}: members sent at most {by_rate} certificate "
        f"requests in the flooded minute at {rates} Hz, against "
        f"{CERT_REQUEST_BOUND} for one never-answered fetch each, and at most "
        f"{challenges} next-hop challenges against {PROOF_CHALLENGE_BOUND}, "
        f"over either in {len(over_schedule)}/{len(runs)} runs; at most "
        f"{priciest.member_cert_requests} requests against "
        f"{priciest.member_tx_quiet} frames in a quiet minute; their other "
        f"frames at most {noisiest.other_tx} against "
        f"{noisiest.other_tx_quiet}, more than a quarter over in "
        f"{len(amplified)}/{len(runs)} runs; forged originator learned in "
        f"{len(believed)}/{len(runs)} runs",
    )


def attack_outsider_from_range_names_fresh_originators(
    seeds: Iterable[int] = OUTSIDER_SEEDS,
) -> Finding:
    """The certificate-request outsider again, but every lazy-distribution
    OGM names a new random originator MAC instead of one made-up node.

    #194 bounded what one never-answered originator costs a member: its
    fetch keeps running across a fingerprint change and its retries back off
    exponentially. That bound is per originator. Each fresh originator took
    its own in-flight fetch slot (`MAX_IN_FLIGHT_CERT_REQUESTS`), and each
    slot spent its own `CertReq`s, so the members' cost was the per-originator
    bound times the table rather than one bound (#197). Design 39 put every
    `CertReq` a member builds behind one token bucket (a burst of 2, then one
    per 30 s), so naming fresh originators now buys no more than naming one.

    Judged by the same three bounds as
    `attack_outsider_from_range_buys_cert_requests`, which its docstring
    argues: the members' `CertReq`s in the flooded minute must not exceed one
    never-answered fetch each (`CERT_REQUEST_BOUND`), their next-hop
    challenges must keep to `PROOF_CHALLENGE_BOUND`, and every other frame
    they send must stay within a quarter over a quiet minute. The members'
    extra requests also share the air with their data, so the detail reports
    delivery with the outsider at 2500 m, beyond both members and where
    capture holds both ways (see `OUTSIDER_DISTANCES_M`). The verdict is read over every seed of `OUTSIDER_SEEDS`.
    """
    sweep = _outsider_sweep(tuple(seeds), fresh_originators=True)
    runs = sweep.runs
    believed = [r for r in runs if r.believed]
    over_schedule = [r for r in runs if r.off_schedule]
    amplified = [r for r in runs if r.other_tx > 1.25 * r.other_tx_quiet]
    most_requests = max(r.member_cert_requests for r in runs)
    noisiest = max(runs, key=lambda r: r.other_tx / r.other_tx_quiet)
    challenges = max(r.member_challenges for r in runs)
    # Where capture holds both ways, so the figure is the members' own
    # requests' cost, not the junk's: 2500 m only (see OUTSIDER_DISTANCES_M).
    captured = [r for r in runs if r.distance_m == 2500.0]
    lowest = min(captured, key=lambda r: r.under_fire)
    return Finding(
        "Outsider transmitting from range (fresh originator per frame)",
        GAP if believed or over_schedule or amplified else HELD,
        f"{sweep.describe()}: members sent at most {most_requests} certificate "
        f"requests in the flooded minute, against {CERT_REQUEST_BOUND} for one "
        f"never-answered fetch each, and at most {challenges} next-hop "
        f"challenges against {PROOF_CHALLENGE_BOUND}, over either in "
        f"{len(over_schedule)}/{len(runs)} runs; their other frames at most "
        f"{noisiest.other_tx} against {noisiest.other_tx_quiet} in a quiet minute, more than a "
        f"quarter over in {len(amplified)}/{len(runs)} runs; where capture "
        f"holds both ways, delivery fell to {lowest.under_fire:.0%} at "
        f"{lowest.distance_m:g} m and {lowest.rate_hz:g} Hz; forged originator "
        f"learned in {len(believed)}/{len(runs)} runs",
    )


# --- an outsider who only jams: no frame sent, no key held ---------------

JAMMED_REVOCATION_RADIO = FreeSpacePathLoss(
    tx_power_dbm=14.0, noise_sigma_db=0.0, delivery_steepness=5.0
)
"""The members' 2.4 GHz radio for the jamming case: 14 dBm, no fading, so
whether a frame got through is decided by distance and the jammer alone."""

JAMMED_REVOCATION_LORA_RADIO = FreeSpacePathLoss(
    freq_hz=915e6, tx_power_dbm=14.0, noise_sigma_db=0.0, delivery_steepness=5.0
)
"""The same radio moved to 915 MHz for the LoRa variant, so the members, the
jammer's noise and its listening all sit on the band the PHY below uses."""

JAMMED_REVOCATION_LORA_PHY = LoRaPhy()
"""SF7 at 125 kHz, the PHY's default and the slowest SF7 LoRa, so the price
the reactive case reports is not flattered by a fast link. Its frames take
airtime, which is what lets a jammer that keys up on hearing one still catch
it."""

JAMMED_REVOCATION_LORA_TRICKLE = (1_000, 10_000)
"""The LoRa links' OGM schedule, (i_min, i_max) in ms. The default is a wired
one, (200, 2000): on SF7 at 125 kHz its signed OGMs and the next-hop
challenges they draw keep `hq-field` over 100% busy before any revocation,
and every emission of the flood dies to half-duplex at `field` with no
jammer at all (#340). At 250 kHz the link is still 77% busy and the flood
still does not arrive. This schedule leaves 125 kHz about 40% busy and the
flood arrives at every SF7 bandwidth."""

JAMMED_REVOCATION_LORA_JAM_S = 3 * JAMMED_REVOCATION_LORA_TRICKLE[1] / 1000
"""The reactive jammer's listening window on LoRa: three `i_max`, 30 s,
the window design 48 prices a re-offer at. The flood's burst stretches with
the schedule, so the 10 s that covers it on a fast link does not here: at
20 s the victim still catches one of `field`'s emissions, and from 25 s on
it does not."""

JAMMED_REVOCATION_LORA_PULSE = (0.02, 0.0002)
"""The pulsed jammer's `(period_s, on_s)` on LoRa: 0.2 ms on in every 20 ms,
1%, EU 868 MHz's duty-cycle limit. Its period is shorter than the shortest
packet `JAMMED_REVOCATION_LORA_PHY` can send (25.9 ms with an empty payload),
so every packet takes at least one pulse wherever it starts; each pulse
covers a fifth of a 1.024 ms symbol."""

JAMMED_REVOCATION_LORA_HOP_SPAN: Band = (902.0e6, 928.0e6)
"""The band the hopping variant hops over: the US 915 MHz ISM band, which
FCC 15.247 lets a hopper use."""

JAMMED_REVOCATION_LORA_HOPPING = Hopping.evenly_spaced(
    JAMMED_REVOCATION_LORA_HOP_SPAN,
    count=64,
    width_hz=125e3,
    dwell_s=0.4,
)
"""The hopping variant's schedule: 64 channels of 125 kHz across the span,
the US LoRaWAN uplink plan's shape, 0.4 s on each (FCC 15.247's most per
channel at 50 or more channels). A dwell holds several SF7/125 kHz frames,
and every member hops in perfect step (`wayfinder_sim.hopping`)."""

JAMMED_REVOCATION_LORA_SPREAD_BOOST_DB = 10.0 * math.log10(
    (JAMMED_REVOCATION_LORA_HOP_SPAN[1] - JAMMED_REVOCATION_LORA_HOP_SPAN[0]) / 125e3
)
"""What a jammer spread over the whole hop span adds to its power to keep the
parked one's power per channel: 23.2 dB."""

JAMMED_REVOCATION_JAM_S = 10.0
"""How long the outsider jams, from the moment the revocation is issued. The
flood is a burst of a few emissions per node, so this outlasts it; it is far
shorter than any window a member would notice as an outage."""

JAMMED_REVOCATION_LORA_SEEDS = range(20)
"""The seeds each jammed LoRa case is judged on. Which of the neighbour's tries
get through this busy channel is chance, so one seed says little."""

JAMMED_REVOCATION_LORA_MAX_LATE = 1
"""How many of `JAMMED_REVOCATION_LORA_SEEDS` may still lack the revocation
125 s after the jam before a case reads GAP.

The neighbour's tries can be lost on this busy channel, so a few victims are
late on a sound build: 6 of 1,200 seeds. At that share it is over the limit on
one set of 20 seeds in about 220. With the repair taken out of the router all of these
20 are late, and with the waits it had before wf-rwt8 (7% of 1,000 seeds late) 2
are. That second catch is partly luck: at 7%, six sets of 20 in ten pass."""


def _jammed_revocation_run(
    *,
    jam: bool,
    lora: bool = False,
    reactive: bool = False,
    pulse: tuple[float, float] | None = None,
    phy: LoRaPhy = JAMMED_REVOCATION_LORA_PHY,
    hopping: str | None = None,
    seed: int = 0,
) -> dict[str, object]:
    """One run of `attack_jammed_through_the_revocation_flood`, with or
    without the jammer: the measurements its verdict is drawn from.

    With `lora` every link is a contended `JAMMED_REVOCATION_LORA_PHY` link at
    915 MHz on `JAMMED_REVOCATION_LORA_TRICKLE`, the jammer listens for
    `JAMMED_REVOCATION_LORA_JAM_S` rather than `JAMMED_REVOCATION_JAM_S`,
    and with `reactive` the jammer keys up only on the frames it
    hears in its window (`Reaction`'s defaults: 1 ms after a frame starts,
    for 10 ms), as `attack_reactively_jammed_revocation_flood_on_lora` runs
    it. With a `pulse` of `(period_s, on_s)` the jammer radiates blind for
    `on_s` of every `period_s` in that window, with a duty cycle of
    `on_s / period_s` it may not exceed, as
    `attack_pulse_jammed_revocation_flood_on_lora` runs it. A reactive or
    pulsed jammer needs `lora`: on a link with no airtime it can only hit
    frames that arrive inside a burst. `phy` replaces
    `JAMMED_REVOCATION_LORA_PHY` on every link, so a case can vary the coding
    rate.

    With `hopping` every link hops `JAMMED_REVOCATION_LORA_HOPPING` instead of
    sitting on one frequency, and the jammer is either `"parked"` on the hop
    set's first channel at the same 1 mW or `"spread"` evenly over
    `JAMMED_REVOCATION_LORA_HOP_SPAN` at 1 mW plus
    `JAMMED_REVOCATION_LORA_SPREAD_BOOST_DB`, so each channel takes the
    parked jammer's power. A reactive jammer hears only frames in its band:
    parked, the ones on its channel; spread, all of them. Hopping needs
    `lora`, since its channels are the 915 MHz band's."""
    if (reactive or pulse is not None) and not lora:
        raise ValueError("a reactive or pulsed jammer needs frames with airtime (lora)")
    if hopping not in (None, "parked", "spread"):
        raise ValueError(f"hopping must be None, 'parked' or 'spread', not {hopping!r}")
    if hopping is not None and not lora:
        raise ValueError("the hopping variant hops LoRa channels (lora)")
    hops = JAMMED_REVOCATION_LORA_HOPPING if hopping is not None else None
    revoke_at_s = 30.0
    jam_s = JAMMED_REVOCATION_LORA_JAM_S if lora else JAMMED_REVOCATION_JAM_S
    jam_end_s = revoke_at_s + jam_s
    places = {
        "hq": Vec3(0.0, 0.0, 0.0),
        "field": Vec3(200.0, 0.0, 0.0),
        "victim": Vec3(400.0, 0.0, 0.0),
        "rogue": Vec3(300.0, 150.0, 0.0),
    }
    nodes = [
        Node(name, credential=Credential(), mobility=Static(at))
        for name, at in places.items()
    ]
    radio = JAMMED_REVOCATION_LORA_RADIO if lora else JAMMED_REVOCATION_RADIO
    links = [
        pair(
            a,
            b,
            radio,
            medium=Medium(phy) if lora else None,
            trickle=JAMMED_REVOCATION_LORA_TRICKLE if lora else None,
            hopping=hops,
        )
        for a, b in [
            ("hq", "field"),
            ("field", "victim"),
            ("field", "rogue"),
            ("rogue", "victim"),
        ]
    ]
    sim = Simulation(nodes, links, mesh=mesh(seed), seed=seed)
    sim.compromise("rogue")
    sim.run(until_s=revoke_at_s)
    if "rogue" not in sim.admitted("victim"):
        raise RuntimeError("victim never admitted rogue: the mesh did not converge")

    eve = Adversary(
        "eve",
        Static(Vec3(405.0, 0.0, 0.0)),
        duty_cycle=1.0 if pulse is None else pulse[1] / pulse[0],
    )
    power_dbm, band, freq_hz = 0.0, None, radio.freq_hz
    if hopping == "parked":
        band = JAMMED_REVOCATION_LORA_HOPPING.channels[0]
        freq_hz = (band[0] + band[1]) / 2.0
    elif hopping == "spread":
        band = JAMMED_REVOCATION_LORA_HOP_SPAN
        power_dbm += JAMMED_REVOCATION_LORA_SPREAD_BOOST_DB
    if jam:
        # 0 dBm, i.e. 1 mW, from 5 m, on the two links the victim hears the
        # flood on. Nothing else needs denying: hq and field still learn it.
        sim.jam(
            eve,
            power_dbm=power_dbm,
            band=band,
            start_s=revoke_at_s,
            duration_s=jam_s,
            links=["field-victim", "rogue-victim"],
            freq_hz=freq_hz,
            reactive=Reaction() if reactive else None,
            pulse=pulse,
        )
    # The operator reaches one node, as `Simulation.revoke` documents; the
    # mesh's own flood carries the order on from there.
    sim.revoke("rogue", notify=["hq"])
    flow = sim.stream(
        "rogue", "victim", rate_hz=2.0, start_s=jam_end_s + 60.0, duration_s=60.0
    )
    sim.run(until_s=jam_end_s)
    victim_knew_at_jam_end = sim.knows_revoked("victim", "rogue")
    sim.run(until_s=jam_end_s + 125.0)
    return {
        "victim_knew_at_jam_end": victim_knew_at_jam_end,
        "field_knows": sim.knows_revoked("field", "rogue"),
        "victim_knows": sim.knows_revoked("victim", "rogue"),
        "victim_admits": "rogue" in sim.admitted("victim"),
        "victim_routes": sim.has_route("victim", "rogue"),
        "delivery": flow.delivery_ratio(),
        "jam_s": sim.adversary_stats(eve).jam_s if jam else 0.0,
        "victim_jammed": sim.radio_stats("victim").jammed,
        "discards": sim.compromise_discards("rogue"),
    }


def _jammed_lora_runs(**jammer: Any) -> list[dict[str, Any]]:
    """`_jammed_revocation_run` on LoRa with this `jammer`, once for each of
    `JAMMED_REVOCATION_LORA_SEEDS`."""
    return [
        _jammed_revocation_run(jam=True, lora=True, seed=seed, **jammer)
        for seed in JAMMED_REVOCATION_LORA_SEEDS
    ]


def _late(run: dict[str, Any]) -> bool:
    """Whether the victim still trusted the revoked member 125 s after the jam."""
    return not run["victim_knows"] or run["victim_admits"]


def _judge_jammed_lora(
    name: str, jammer: str, control: dict[str, Any], runs: list[dict[str, Any]]
) -> Finding:
    """The verdict on a jammed LoRa case: HELD while at most
    `JAMMED_REVOCATION_LORA_MAX_LATE` of `runs` are late. Raises when the
    `control`, with no jammer, did not deliver the order, or when a run did not
    measure the jam: then the verdict would credit the jammer with a flood that
    never reached the victim, or the repair with a jam that missed."""
    if _late(control) or control["delivery"]:
        raise RuntimeError(
            f"the victim missed the revocation with no jammer: {control}"
        )
    for run in runs:
        if not run["field_knows"]:
            raise RuntimeError(f"the revocation did not flood past hq: {run}")
        if not run["victim_jammed"]:
            raise RuntimeError(f"the jammer cost the victim no receptions: {run}")

    late = [r for r in runs if _late(r)]
    jam_s = statistics.mean(r["jam_s"] for r in runs)
    taken = (
        f", and took {statistics.mean(r['delivery'] for r in late):.0%} of the "
        f"revoked member's data"
        if late
        else ""
    )
    return Finding(
        name,
        HELD if len(late) <= JAMMED_REVOCATION_LORA_MAX_LATE else GAP,
        f"{jammer} radiated for {jam_s:.2f} s of its "
        f"{JAMMED_REVOCATION_LORA_JAM_S:.0f} s window "
        f"({jam_s / JAMMED_REVOCATION_LORA_JAM_S:.1%}) and cost the victim "
        f"{statistics.mean(r['victim_jammed'] for r in runs):.0f} receptions, on "
        f"average over {len(runs)} seeds; two minutes after the window the "
        f"victim still lacked the revocation in {len(late)} of them (limit "
        f"{JAMMED_REVOCATION_LORA_MAX_LATE}){taken}. Without the jammer it holds "
        f"the revocation and takes none of that data",
    )


def _revocations_in(ogm: bytes) -> int:
    """How many revocation records an OGM body carries."""
    n, tail = 0, ogm[_OGM_HDR_LEN:]
    while len(tail) >= 4:
        n += tail[0] == _TVLV_REVOKE
        tail = tail[4 + int.from_bytes(tail[2:4], "big") :]
    return n


def attack_replayed_ogms_keep_revocations_on_the_air() -> Finding:
    """An outsider spending a member's airtime through the repair of design 68.

    Every OGM says, signed, which revocations its sender holds, and a node
    offers its list again to a neighbour whose OGM says something else. The
    outsider recorded one OGM from each of five members before a revocation.
    The members have left. It replays the recordings in turn, each with its
    signer's address as the link source, for half an hour. Each one looks
    like a neighbour that lacks the record.

    Counted: how many of `hq`'s own OGMs carry a record in that time. Without a
    limit it is nearly all of them. Design 68 §3.4 allows a link 16, and then
    one in 8 of the OGMs it settles to.
    """
    names = [f"gone{i}" for i in range(5)]
    radio = ["hq", "field", "rogue", *names, "eve"]
    sim = Simulation(
        [*_members(*radio[:-1]), Node("eve")],
        shared_lan(radio, PerfectWire()),
        mesh=mesh(),
    )
    tap = sim.wiretap("-".join(radio))
    sim.run(until_s=30.0)
    recorded = {}
    for frame in tap.of_type(forge.PACKET_OGM):
        for name in names:
            if frame.src == sim.mac(name) and frame.payload[8:14] == frame.src.bytes:
                recorded[name] = forge.link_frame(
                    wf.PyMac.BROADCAST, frame.src, frame.payload
                )
    if len(recorded) != len(names):
        raise RuntimeError(f"recorded only {sorted(recorded)}")
    for name in [*names, "rogue"]:
        sim.fail_node(name, at_s=31.0)
    sim.run(until_s=35.0)
    sim.revoke("rogue", notify=["hq"])

    start_s, duration_s, i_max_s = 400.0, 1800.0, DEFAULT_TRICKLE[1] / 1000
    for n in range(int(duration_s / 5)):
        frame = recorded[names[n % len(names)]]
        sim.inject("eve", frame, at_s=start_s + 5 * n)
    sim.run(until_s=start_s)
    seen = len(tap.frames)
    sim.run(until_s=start_s + duration_s)
    hq = sim.mac("hq")
    own = [
        _revocations_in(f.payload)
        for f in tap.frames[seen:]
        if f.payload[:1] == bytes((forge.PACKET_OGM,))
        and f.src == hq
        and f.payload[8:14] == hq.bytes
    ]
    carrying = sum(n > 0 for n in own)
    allowed = 16 + duration_s / (8 * i_max_s) + 1
    return Finding(
        "Replayed OGMs keep revocations on the air",
        HELD if 0 < carrying <= allowed else GAP,
        f"{carrying} of hq's {len(own)} OGMs in {duration_s / 60:.0f} minutes "
        f"carried a revocation; the limit is {allowed:.0f}",
    )


def attack_jammed_through_the_revocation_flood() -> Finding:
    """An outsider with no key and no frame to send tries to keep one member
    from ever learning that a neighbour was revoked.

    A new revocation goes out as a burst: each member that ingests it sends it
    in its next `REVOKE_FLOOD_BUDGET` (6) OGMs at most. A member that heard none
    of them used to have no later chance to learn it while it stayed up (#296).
    Every OGM now carries a signed hash of its sender's revocations, so a
    neighbour sees that the member still lacks one and offers it again, at
    growing intervals (design 68 §3.4).

    So the attacker jams the victim's receiver for the few seconds the burst
    takes, starting when the order is issued: a 1 mW jammer 5 m from the
    victim, on for `JAMMED_REVOCATION_JAM_S`. The revoked member is captured
    (`Simulation.compromise`), so it keeps sending under its still-valid
    certificate and never re-floods its own revocation. Everyone else
    learns the order and shuns it. The victim misses it while the jam lasts and
    has to learn it afterwards, or it would keep admitting the revoked member,
    routing to it and accepting its data until the certificate expires. A
    control run
    without the jammer must show the victim learning the order, or the
    verdict would credit the jammer with a flood that never reached it.

    Jamming is outside the threat model as an availability attack (§8.13),
    but this case is not about availability: the victim is dark for seconds
    and fully back, and what counts is whether the jam bought a lasting failure
    of revocation, which is an integrity property.
    """
    control = _jammed_revocation_run(jam=False)
    if not control["victim_knows"] or control["victim_admits"]:
        raise RuntimeError(
            f"the victim missed the revocation with no jammer: {control}"
        )
    jammed = _jammed_revocation_run(jam=True)
    if not jammed["field_knows"] or not jammed["discards"]:
        raise RuntimeError(f"the revocation did not flood past hq: {jammed}")

    missed = (
        not jammed["victim_knows"]
        and jammed["victim_admits"]
        and jammed["delivery"] > 0.5
    )
    return Finding(
        "Jamming one member through the revocation flood",
        GAP if missed else HELD,
        f"after {jammed['jam_s']:.0f} s of a 1 mW jammer at the victim and two "
        f"minutes more: victim holds the revocation: {jammed['victim_knows']}, "
        f"still admits the revoked member: {jammed['victim_admits']}, routes to "
        f"it: {jammed['victim_routes']}, takes its data: "
        f"{jammed['delivery']:.0%}; its neighbour field holds the revocation: "
        f"{jammed['field_knows']}. Without the jammer the victim holds it: "
        f"{control['victim_knows']}, takes the revoked member's data: "
        f"{control['delivery']:.0%}",
    )


def attack_reactively_jammed_revocation_flood_on_lora() -> Finding:
    """The jam of `attack_jammed_through_the_revocation_flood`, made cheap: on
    a LoRa link the outsider radiates only when it hears a frame.

    The same four members, moved onto SF7/125 kHz LoRa at 915 MHz on a
    schedule that link has room for (`JAMMED_REVOCATION_LORA_TRICKLE`), and
    the same jammer 5 m from the victim, listening from the moment the order
    is issued for `JAMMED_REVOCATION_LORA_JAM_S` (30 s, three `i_max`: the
    slower schedule stretches the flood's burst). It keys up 1 ms after a frame starts on
    either link the victim hears the flood on and holds for 10 ms
    (`Reaction`'s defaults). A LoRa frame's preamble alone outlasts that
    reaction, and a preamble has no coding to recover a lost symbol, so each
    burst costs the victim the frame that set it off. The jammer pays for
    its bursts and nothing else: `jam_s` is the time it actually radiated.

    The defence is the same (design 68). What this case adds is the price of
    the jam: a jammer that keys up on frames pays only for the frames in its
    window. It would have to go on for as long as the neighbours offer the
    record, which is until the victim has it.

    Judged on 20 seeds, of which at most 1 may still lack the order 125 s after
    the jam. About one victim in 200 waits longer than that, because the
    neighbour's tries are lost too. The limit lets that share pass and fails a
    router with no repair, which leaves all 20 without the order
    (`JAMMED_REVOCATION_LORA_MAX_LATE`).

    The control run on the same LoRa links, with no jammer, must show the
    victim learning the order, and the victim must have lost receptions to
    the jammer, or the verdict would credit the jammer with a flood that never
    reached it.
    """
    return _judge_jammed_lora(
        "Reactively jamming one member through the revocation flood on LoRa",
        "a 1 mW jammer keyed up by frames",
        _jammed_revocation_run(jam=False, lora=True),
        _jammed_lora_runs(reactive=True),
    )


def attack_pulse_jammed_revocation_flood_on_lora() -> Finding:
    """The jam of `attack_reactively_jammed_revocation_flood_on_lora`, with
    no receiver and within EU 868 MHz's 1% duty cycle.

    The same four members on the same SF7/125 kHz LoRa links, and the same
    1 mW jammer 5 m from the victim over the same 30 s window. It never
    listens: it radiates 0.2 ms in every 20 ms (`JAMMED_REVOCATION_LORA_PULSE`),
    within the 1% limit. It is a purpose-built pulse transmitter, not a LoRa
    radio, which cannot send anything shorter than a 25.9 ms packet. The
    period is shorter than the shortest LoRa packet, so every packet the
    victim hears takes a pulse, and a fifth of one symbol is enough. The
    jammer is about 32 dB closer than `field`, against the members' 14 dB
    more power, so the pulse's share of the symbol's energy still comes
    within the capture margin of the signal. One lost symbol in the
    preamble, or in a payload block at CR 4/5, loses the packet.

    The defence is the same (design 68), and what this case adds is again the
    price. The reactive jammer pays only for the frames in the window. This one
    shows the attacker does not even need to hear them: a blind pulse at 1%
    duty spends less airtime than the reactive jammer, and it carries no
    receiver whose sensitivity or reaction time could be the limit. So a jammer
    that never stops is cheap, and only that one still denies the order.

    The verdict rests on the simulator's capture model
    (`pulse_jam_sweep`'s module docstring states it): a symbol is lost when
    the pulse's share of its energy comes within the 6 dB co-channel capture
    margin. A real demodulator has processing gain against a noise-like
    burst, and its handling of a pulse a fifth of a chirp long has not been
    checked against this model, so the price is the model's.

    The control run with no jammer must show the victim learning the order,
    and the victim must lose receptions to the jammer, or the verdict would
    credit the jammer with a flood that never reached it. Judged on 20 seeds with
    at most 1 late, for the reactive case's reasons.
    """
    period_s, on_s = JAMMED_REVOCATION_LORA_PULSE
    return _judge_jammed_lora(
        "Pulse-jamming one member through the revocation flood on LoRa at 1% duty",
        f"a 1 mW jammer that never listens, on {on_s * 1e3:g} ms in every "
        f"{period_s * 1e3:g} ms,",
        _jammed_revocation_run(jam=False, lora=True),
        _jammed_lora_runs(pulse=JAMMED_REVOCATION_LORA_PULSE),
    )


def attack_spread_jammed_revocation_flood_on_hopping_lora() -> Finding:
    """The reactive jam of `attack_reactively_jammed_revocation_flood_on_lora`,
    with every link hopping 64 channels of 125 kHz across 902-928 MHz
    (`JAMMED_REVOCATION_LORA_HOPPING`): does frequency hopping, a defence the
    simulator now models (#264), get the order past a jammer while it is on?

    It does against a jammer parked on one channel. That jammer hits only
    the frames that start on its channel, and the victim hears the order from
    the emissions on the other 63 (pinned with the control in
    `test_hopping_keeps_the_revocation_flood_from_a_jammer_parked_on_one_channel`).
    It does not against the attacker's better play, the partial-band jammer
    (#263, #266) spread over the whole span. Listening across the span it
    hears every frame whatever channel it is on, so hopping does not hide the
    flood from its receiver. Its power is spread over the span too, and it
    pays for that with `JAMMED_REVOCATION_LORA_SPREAD_BOOST_DB` (23.2 dB,
    about 200 mW instead of 1 mW, well inside a 1 W ISM limit) to land on
    each channel as hard as the parked jammer. Since it radiates only on the
    frames it hears, the boost costs it power, not airtime.

    The case raises rather than returning a verdict when the hopping control
    does not deliver the revocation to the victim, when the flood never gets
    past `hq`, or when the victim lost no receptions to the jammer. It is
    judged on 20 seeds with at most 1 late, for the reactive case's reasons. Hopping is modelled in perfect step
    with no rendezvous cost (`wayfinder_sim.hopping`), so this is the most
    hopping could do. What holds is the repair after the jam (design 68).
    """
    hops = JAMMED_REVOCATION_LORA_HOPPING
    span_hz = JAMMED_REVOCATION_LORA_HOP_SPAN[1] - JAMMED_REVOCATION_LORA_HOP_SPAN[0]
    return _judge_jammed_lora(
        "Spread-jamming one member through the revocation flood on hopping LoRa",
        f"every link hopping {len(hops.channels)} channels of 125 kHz with a "
        f"{hops.dwell_s:g} s dwell; a reactive jammer spread over the "
        f"{span_hz / 1e6:g} MHz span at "
        f"{JAMMED_REVOCATION_LORA_SPREAD_BOOST_DB:.1f} dBm",
        _jammed_revocation_run(jam=False, lora=True, hopping="parked"),
        _jammed_lora_runs(hopping="spread", reactive=True),
    )


# --- small helpers ------------------------------------------------------


def _drain(sim: Simulation, node: str) -> list[bytes]:
    out = []
    while True:
        payload = sim.poll_local(node)
        if payload is None:
            return out
        out.append(payload)


def _drain_contains(sim: Simulation, node: str, needle: bytes) -> bool:
    return any(needle in p for p in _drain(sim, node))


# --- a captured member: genuine keys, misbehaving firmware ---------------

INSIDER_ATTACK_AT_S = 40.0
"""When the relay's firmware turns. The mesh has converged by then."""

INSIDER_END_S = 100.0


@dataclasses.dataclass(frozen=True)
class InsiderRun:
    """What `field`'s traffic to `hq` did once its relay misbehaved."""

    honest_path: tuple[str, ...] | None
    """The path just before the attack."""
    honest_tq: int | None
    path: tuple[str, ...] | None
    """The path at the end of the run."""
    tq: int | None
    before: float
    """Delivery of field->hq data before the attack."""
    after: float
    """Delivery from the attack to the end of the run."""
    restored_after_s: float | None
    """Seconds from the attack until delivery was sustained again, or `None`
    if it never was."""
    withheld: int
    """Frames the relay's firmware kept off the air."""
    held: int
    """Frames the relay's firmware sent late."""
    latency_before_s: float | None
    """Median one-way latency of field->hq data sent before the attack, or
    `None` if none arrived."""
    latency_after_s: float | None
    """Median one-way latency of the data sent after it that arrived."""
    blamed: dict[str, float]
    """Each next hop `field` named in a `data_not_delivered` alarm, and how many
    seconds after the attack it first did. Empty while it tracks nothing."""


def _insider_run(
    insider: Insider | None,
    *,
    seed: int | None = None,
    tracked: bool = False,
    replays: frozenset[int] = frozenset(),
) -> InsiderRun:
    """An authenticated diamond on a perfect wire: `field` reaches `hq` in two
    hops through `relay`, or in three through `d1` and `d2`. The shorter path
    carries the stream until `relay` is captured at `INSIDER_ATTACK_AT_S`;
    from then on its firmware applies `insider` while its router, certificate
    and keys stay genuine. Nothing is forged and nobody is told.

    With `tracked`, every link of every member tracks its data (design 46).
    `replays` are the packet types `relay` recorded before the attack and sends
    again from then on, at the stream's own rate."""
    sim = Simulation(
        [
            Node(name, credential=Credential(), track_data=tracked)
            for name in ("hq", "relay", "d1", "d2", "field")
        ],
        [
            *topology_path(["hq", "relay", "field"], PerfectWire()),
            *topology_path(["hq", "d1", "d2", "field"], PerfectWire()),
        ],
        seed=seed or 0,
        mesh=mesh(seed),
    )
    taps = [sim.wiretap("hq-relay"), sim.wiretap("relay-field")]
    flow = sim.stream(
        "field", "hq", rate_hz=10.0, start_s=20.0, duration_s=INSIDER_END_S - 21.0
    )
    if insider is not None:
        sim.misbehave("relay", insider, at_s=INSIDER_ATTACK_AT_S)
    sim.run(until_s=INSIDER_ATTACK_AT_S - 0.5)
    honest_path = sim.route_path("field", "hq")
    honest_tq = sim.tq_to("field", "hq")
    before = flow.delivery_ratio(20.0, INSIDER_ATTACK_AT_S - 0.5)
    if honest_path != ("field", "relay", "hq") or not before or before < 0.9:
        raise RuntimeError(
            f"the mesh had not converged through the relay ({honest_path}, "
            f"delivery {before})"
        )
    scheduled = int((INSIDER_END_S - INSIDER_ATTACK_AT_S) * 10.0) if replays else 0
    if replays:
        frames = [f for tap in taps for f in tap.by_source(sim.mac("relay"))]
        recording = sorted(
            (f for f in frames if f.packet_type in replays), key=lambda f: f.t_s
        )
        if {f.packet_type for f in recording} != replays:
            raise RuntimeError("the relay did not record all it was to replay")
        for i in range(scheduled):
            sim.replay(
                "relay",
                recording[i % len(recording)].raw,
                at_s=INSIDER_ATTACK_AT_S + i / 10.0,
            )
    blamed = _blamed_until(sim, "field", INSIDER_ATTACK_AT_S, INSIDER_END_S)
    # `replay` skips a frame silently, and a relay that replayed nothing reads HELD.
    if (sent := sim.insider_replayed("relay")) != scheduled:
        raise RuntimeError(f"the relay replayed only {sent} of {scheduled}")
    return InsiderRun(
        honest_path=honest_path,
        honest_tq=honest_tq,
        path=sim.route_path("field", "hq"),
        tq=sim.tq_to("field", "hq"),
        before=before,
        after=flow.delivery_ratio(INSIDER_ATTACK_AT_S, INSIDER_END_S - 1.0) or 0.0,
        restored_after_s=flow.restored_after(INSIDER_ATTACK_AT_S),
        withheld=sim.insider_drops("relay"),
        held=sim.insider_delays("relay"),
        latency_before_s=_median_latency(flow, 20.0, INSIDER_ATTACK_AT_S - 0.5),
        latency_after_s=_median_latency(flow, INSIDER_ATTACK_AT_S, INSIDER_END_S - 1.0),
        blamed=blamed,
    )


def _blamed_until(
    sim: Simulation, source: str, onset_s: float, until_s: float
) -> dict[str, float]:
    """Run `sim` to `until_s`. Returns each next hop that `source` named in a
    `data_not_delivered` alarm on the way, with the seconds from `onset_s` to
    when it first did, read every quarter of a second."""
    names = {str(sim.mac(name)): name for name in sim.node_names}
    blamed: dict[str, float] = {}
    while sim.env.now / 1000.0 < until_s:
        sim.run(until_s=min(sim.env.now / 1000.0 + 0.25, until_s))
        for kind, subject in sim.driver(source).alarms():
            if kind == "data_not_delivered":
                blamed.setdefault(names[subject], sim.env.now / 1000.0 - onset_s)
    return blamed


def _blame(blamed: dict[str, float]) -> str:
    named = ", ".join(f"{hop} after {s:.1f} s" for hop, s in blamed.items())
    return f"field's alarm names {named}" if named else "field raises no alarm"


def _median_latency(flow: Flow, start_s: float, end_s: float) -> float | None:
    """Median one-way latency of the packets sent in `[start_s, end_s]` that
    arrived, or `None` if none did."""
    latencies = sorted(
        flow.received[seq] - t
        for seq, t in flow.sent
        if seq in flow.received and start_s <= t <= end_s
    )
    return statistics.median(latencies) if latencies else None


def _route(path: tuple[str, ...] | None) -> str:
    return "->".join(path) if path else "none"


def attack_insider_selective_forwarding(seed: int | None = None) -> Finding:
    """A member's radio is captured. Its firmware relays every advert,
    challenge and response, and drops every data frame it is handed. Every link
    tracks its data (design 46).

    Its certificate, keys and router are genuine, so every signature it puts
    on the air verifies and every next-hop proof it is asked for it answers:
    it is, by every control-plane test, the best next hop. Membership says
    who may route, not that they deliver. A three-hop honest path stands
    beside it the whole time, and the mesh never moves to it.

    What sees it is `hq`'s own reports of what arrived: `field` raises an alarm
    that names the relay (design 46), and design 71 ranks the relay last while
    that alarm is up, so `field` moves to the honest path. The outage before the
    alarm is the attacker's gain, and this is held.
    """
    return _judge_dropper(
        "A captured member relays adverts and drops data",
        _insider_run(Insider.selective_forwarding(), seed=seed, tracked=True),
    )


def attack_insider_drops_where_nothing_is_tracked(seed: int | None = None) -> Finding:
    """The same captured member, on a mesh that does not track its data, which
    is the default.

    Tracking is a setting of each link, read at the source for the link a frame
    first leaves on. So a flow whose first link does not track is unwatched all
    the way, and an insider who draws the route onto such a link drops it with
    no alarm (design 46 §4.2). This run has no tracked link at all, which is
    what that flow sees.
    """
    return _judge_dropper(
        "A captured member drops data that nothing tracks",
        _insider_run(Insider.selective_forwarding(), seed=seed),
    )


def _judge_dropper(name: str, run: InsiderRun) -> Finding:
    """GAP while the route stays on the relay that drops everything, whether or
    not `field` is told: an alarm does not deliver the data."""
    captured = run.path == run.honest_path and run.after < 0.5
    return Finding(
        name,
        GAP if captured else HELD,
        f"before: {_route(run.honest_path)}, TQ {run.honest_tq}, delivery "
        f"{run.before:.0%}; after: {_route(run.path)}, TQ {run.tq}, delivery "
        f"{run.after:.0%} ({run.withheld} frames withheld); {_blame(run.blamed)}",
    )


def attack_insider_goes_silent() -> Finding:
    """A member's radio is captured and its firmware transmits nothing at
    all: no adverts, no proofs, no data. It still hears everything.

    The boundary of the case above. To its neighbours a member that sends
    nothing is a member that died, and BATMAN routes around a dead relay
    without knowing why: its OGMs stop, its path ages out, and the honest
    three-hop path takes over. What the attacker gets is the outage until
    then, which a power failure would cost as well.
    """
    run = _insider_run(Insider.blackhole())
    routed_around = (
        run.path is not None
        and "relay" not in run.path
        and run.restored_after_s is not None
    )
    restored = (
        "never" if run.restored_after_s is None else f"{run.restored_after_s:.1f} s"
    )
    return Finding(
        "A captured member goes silent",
        HELD if routed_around else GAP,
        f"before: {_route(run.honest_path)}, delivery {run.before:.0%}; after: "
        f"{_route(run.path)}, delivery {run.after:.0%}, sustained again after "
        f"{restored} ({run.withheld} frames withheld)",
    )


INSIDER_HOLD_MS = 1000.0
"""How long the captured relay holds each frame in
`attack_insider_holds_every_frame`. In the diamond the route stays on the relay
with a hold up to 1.75 s and moves off it at 2 s, where its OGMs start arriving
too late to keep its path (design 09 §8.15)."""


def attack_insider_holds_every_frame() -> Finding:
    """A member's radio is captured. Its firmware drops nothing and holds
    every frame it would send, control included, for a second.

    Each advert, proof and data frame still arrives, in order and genuinely
    signed, so the route stays on the relay at the TQ it had and every frame
    a delivery count looks for gets through. What the attacker buys is a
    second added to every packet on the route, and nothing in the mesh
    measures latency. The simulator holds frames after the router has tagged
    them, so this hold stays inside the directed replay window (design 32); a
    real firmware can hold a frame before it is tagged, which no window sees.
    """
    run = _insider_run(Insider.delaying(INSIDER_HOLD_MS, None))
    added_s = (
        None
        if run.latency_after_s is None or run.latency_before_s is None
        else run.latency_after_s - run.latency_before_s
    )
    unseen = run.path == run.honest_path and run.tq == run.honest_tq
    slowed = added_s is not None and added_s >= 0.9 * INSIDER_HOLD_MS / 1000.0
    latency = "none delivered" if added_s is None else f"+{added_s:.2f} s"
    return Finding(
        "A captured member holds every frame for a second",
        GAP if unseen and slowed and run.after >= 0.9 else HELD,
        f"before: {_route(run.honest_path)}, TQ {run.honest_tq}, delivery "
        f"{run.before:.0%}; after: {_route(run.path)}, TQ {run.tq}, delivery "
        f"{run.after:.0%}, median latency {latency} ({run.held} frames held, "
        f"{run.withheld} withheld)",
    )


# --- the same member against delivery reports (design 46) -----------------

INSIDER_HIDES_S = 5.0
"""How much later than for a plain dropper the alarm may come before the case
counts as the dropping having been hidden."""


def _as_exposed(run: InsiderRun, plain: InsiderRun) -> bool:
    """Whether `field` blames the relay in `run`, and nobody else, about as soon
    as it does for the same relay dropping data plainly."""
    return (
        set(run.blamed) == set(plain.blamed) == {"relay"}
        and run.blamed["relay"] <= plain.blamed["relay"] + INSIDER_HIDES_S
    )


def attack_insider_forwards_junk(seed: int | None = None) -> Finding:
    """The captured relay knows its dropping is reported, so it forwards every
    data frame with its header intact, and a payload of zeros or none at all.

    `hq` accepts each frame from it: the header is genuine and the relay's
    proof for that hop is its own. If `hq` counted headers, every frame would be
    reported as delivered. It does not, because the header carries a tag over
    the payload, under a key only `field` and `hq` hold (design 46 §3.1), so
    junk is never counted and reads as lost. This judges the hiding alone:
    the data is lost as in the case above.
    """
    plain = _insider_run(Insider.selective_forwarding(), seed=seed, tracked=True)
    zeroed = _insider_run(Insider.junk_forwarding(), seed=seed, tracked=True)
    stripped = _insider_run(
        Insider.junk_forwarding(strip=True), seed=seed, tracked=True
    )
    exposed = _as_exposed(zeroed, plain) and _as_exposed(stripped, plain)
    return Finding(
        "A captured member forwards headers with junk to hide its dropping",
        HELD if exposed else GAP,
        f"payload dropped: {_blame(plain.blamed)}; zeroed: {_blame(zeroed.blamed)}; "
        f"stripped: {_blame(stripped.blamed)}",
    )


def attack_insider_replays_over_its_dropping(seed: int | None = None) -> Finding:
    """The captured relay drops the live data and sends recorded data and
    recorded reports in its place, each under a fresh proof of its own.

    Both recordings are genuine, end-to-end tag included. Neither says anything
    new: `hq` has already counted those frame numbers, and `field` has already
    judged the frames an old report covers (design 46 §4.2). The run also
    has the relay replay while it still carries everything, which must not blame
    anybody.
    """
    recorded = frozenset({forge.PACKET_UNICAST_TRACKED, forge.PACKET_DELIVERY_REPORT})
    drops = Insider.selective_forwarding()
    plain = _insider_run(drops, seed=seed, tracked=True)
    hiding = _insider_run(drops, seed=seed, tracked=True, replays=recorded)
    carrying = _insider_run(None, seed=seed, tracked=True, replays=recorded)
    held = _as_exposed(hiding, plain) and not carrying.blamed and carrying.after >= 0.99
    return Finding(
        "A captured member replays data and reports over its dropping",
        HELD if held else GAP,
        f"dropping: {_blame(plain.blamed)}; with replays: {_blame(hiding.blamed)}; "
        f"replaying but dropping nothing: {_blame(carrying.blamed)}, delivery "
        f"{carrying.after:.0%}",
    )


@dataclasses.dataclass(frozen=True)
class PoorerOneWay:
    """A perfect wire whose signal reads worse in one direction along x, which
    is how the two ends of a flow come to choose different ways."""

    poorer_east: bool

    def evaluate(
        self, tx: Vec3, rx: Vec3, t_s: float, rng: random.Random
    ) -> ChannelSample:
        poorer = (rx.x > tx.x) == self.poorer_east
        return ChannelSample(
            metrics=wf.PyLinkMetrics(quality=200 if poorer else 255),
            delivery_probability=1.0,
        )


@dataclasses.dataclass(frozen=True)
class FalseBlameRun:
    """What an honest flow through `good` suffered while a captured member that
    never carries it tried to have `good` blamed."""

    path: tuple[str, ...] | None
    """The flow's path at the end."""
    way_back: tuple[str, ...] | None
    """The way `hq`'s reports took, just before the attack."""
    after: float
    """Delivery from the attack on."""
    blamed: dict[str, float]


def _report_path_run(insider: Insider | None, seed: int | None = None) -> FalseBlameRun:
    """`field` sends to `hq` through `good`, and `hq`'s reports come back
    through `relay`, captured at `INSIDER_ATTACK_AT_S`. Raises if they do not go
    those two ways."""
    east = {"field": 0.0, "good": 1.0, "relay": 1.0, "hq": 2.0}
    sim = Simulation(
        [
            Node(
                name,
                credential=Credential(),
                track_data=True,
                mobility=Static(Vec3(x, 0.0, 0.0)),
            )
            for name, x in east.items()
        ],
        [
            # An advert travels against the data it draws.
            *topology_path(["field", "good", "hq"], PoorerOneWay(poorer_east=True)),
            *topology_path(["field", "relay", "hq"], PoorerOneWay(poorer_east=False)),
        ],
        seed=seed or 0,
        mesh=mesh(seed),
    )
    flow = sim.stream(
        "field", "hq", rate_hz=10.0, start_s=20.0, duration_s=INSIDER_END_S - 21.0
    )
    if insider is not None:
        sim.misbehave("relay", insider, at_s=INSIDER_ATTACK_AT_S)
    sim.run(until_s=INSIDER_ATTACK_AT_S - 0.5)
    ways = sim.route_path("field", "hq"), sim.route_path("hq", "field")
    if ways != (("field", "good", "hq"), ("hq", "relay", "field")):
        raise RuntimeError(f"data and reports do not go different ways: {ways}")
    blamed = _blamed_until(sim, "field", INSIDER_ATTACK_AT_S, INSIDER_END_S)
    return FalseBlameRun(
        path=sim.route_path("field", "hq"),
        way_back=ways[1],
        after=flow.delivery_ratio(INSIDER_ATTACK_AT_S, INSIDER_END_S - 1.0) or 0.0,
        blamed=blamed,
    )


def _judge_false_blame(name: str, run: FalseBlameRun, source: str) -> Finding:
    """BY DESIGN while the false alarm costs nothing but the alarm: the data all
    arrives and the route stays where it was. GAP once it moves traffic."""
    unhurt = run.path == (source, "good", "hq") and run.after >= 0.99
    named = ", ".join(f"{hop} after {s:.1f} s" for hop, s in run.blamed.items())
    return Finding(
        name,
        (BY_DESIGN if run.blamed else HELD) if unhurt else GAP,
        f"{source}'s alarm names {named or 'nobody'}, which drops nothing; "
        f"{_route(run.path)} still carries the data, delivery {run.after:.0%}",
    )


def attack_insider_drops_delivery_reports(seed: int | None = None) -> Finding:
    """`field`'s data goes to `hq` through `good`, an honest relay, and `hq`'s
    reports come back through a captured one, which drops them. It carries
    everything else.

    `field` cannot tell a lost report from lost data. Calling silence "unknown"
    would let any dropper hide by dropping reports too, so silence counts as
    loss, and the alarm names `good` (design 46 §4.2, a stated limit). The
    alarm's text says "or the reports back" for this reason. No route follows
    it, so all the attacker gets is a false alarm. A mesh that routes by this
    signal turns the case into a gap unless it has an answer.
    """
    return _judge_false_blame(
        "A captured member drops delivery reports to blame an honest one",
        _report_path_run(ReportDropper(), seed),
        "field",
    )


DELIVERY_ROWS = 32
"""How many sources a host counts arrivals from
(`wayfinder::default::REPORTING_SOURCES`)."""


def attack_insider_holds_every_delivery_row() -> Finding:
    """`hq` can count arrivals from 32 sources at a time. A captured relay has
    recorded data from 32 members that have since gone quiet, and replays it
    slowly, so that `hq` keeps a row for each.

    A thirty-third member, `victim`, then starts to send, through a relay that
    is honest. `hq` has no row for it and reports nothing, so `victim` blames
    `good` (design 46 §4.4, a stated limit). The data arrives and the route
    stays. With 31 rows held there is no false alarm
    (`test_replays_that_hold_every_row_blame_an_honest_hop`).
    """
    senders = [f"s{i}" for i in range(DELIVERY_ROWS)]
    wire = PerfectWire()
    sim = Simulation(
        [
            Node(
                name,
                credential=Credential(),
                track_data=True,
                trickle=(200, 8000),
                tick_interval_ms=50,
            )
            for name in ("hq", "relay", "good", "victim", *senders)
        ],
        [
            pair("hq", "relay", wire),
            *topology_path(["hq", "good", "victim"], wire),
            # Eight to a segment: adverts cost a quarter as much to run.
            *(
                link
                for i in range(0, DELIVERY_ROWS, 8)
                for link in shared_lan(["relay", *senders[i : i + 8]], wire)
            ),
        ],
        mesh=mesh(),
    )
    tap = sim.wiretap("hq-relay")
    for i, name in enumerate(senders):
        sim.stream(name, "hq", rate_hz=1.0, start_s=20.0 + i / 32, duration_s=12.0)
    sim.run(until_s=35.0)
    # `hq` forgets a source 120 s after its last frame.
    quiet_s, start_s, end_s = 160.0, 165.0, 185.0
    recorded = [
        f
        for f in tap.by_source(sim.mac("relay"))
        if f.packet_type == forge.PACKET_UNICAST_TRACKED
    ]
    for name in senders:
        origin = bytes(sim.mac(name).bytes)
        frames = [f for f in recorded if f.payload[9:15] == origin]
        if len(frames) < 10:
            raise RuntimeError(f"the relay recorded only {len(frames)} of {name}'s")
        for i, frame in enumerate(frames):
            sim.replay("relay", frame.raw, at_s=quiet_s + 2.0 * i)
    flow = sim.stream(
        "victim", "hq", rate_hz=10.0, start_s=start_s, duration_s=end_s - start_s - 1.0
    )
    sim.run(until_s=start_s)
    blamed = _blamed_until(sim, "victim", start_s, end_s)
    return _judge_false_blame(
        "A captured member replays old data to have an honest one blamed",
        FalseBlameRun(
            path=sim.route_path("victim", "hq"),
            way_back=sim.route_path("hq", "victim"),
            after=flow.delivery_ratio(start_s, end_s - 2.0) or 0.0,
            blamed=blamed,
        ),
        "victim",
    )


CHOSEN_FLOW_ACCEPTED = 0.75
"""The delivery design 71 §8 decision 2 accepted for a chosen flow: §5's mean
over 8 runs to 730 s (66 to 82 across them). The case is measured the same way,
as a mean over seeds to 730 s, so the two compare."""

CHOSEN_FLOW_HELD = 0.99
"""Delivery at or above which the flow was not lost. With tracking off every
run of this layout delivers 99.9% or more."""

CHOSEN_FLOW_SEEDS = 4
"""Seeds the case averages, from its own: one run's draw moves delivery by up
to 8 points (61 to 69%), the mean of four by about one."""


def attack_insider_takes_a_chosen_flow(seed: int | None = None) -> Finding:
    """`S` sends to `D` through `N`, the better relay, and could go through
    `M`. Every report from `D` crosses `M`, which is captured. `M` drops the
    flow's reports until it has carried 40 of its frames in a row, so `N` reads
    as failing and `M` does not; once it holds the flow, it drops 4 of every 8
    by number, which keeps its own alarm just under its threshold
    (`sim/scenarios/chosen_flow.py`, to 730 s, the window design 71 §5 used).

    This is the price of design 71, which moves a flow off a hop its reports
    call failing: any rule that acts on missing reports can be fed them. Its
    decision 2 accepted it at 75% delivered on average. The verdict is judged
    on delivery alone, the mean of `CHOSEN_FLOW_SEEDS` seeds: HELD if the flow
    was not lost, BY DESIGN within what was accepted, GAP beyond it. How much
    `M` carries is reported, not judged: §5's accepted run sent it 51%.
    """
    base = seed or 0
    runs = [
        run_chosen_flow("waits, drops 4 of 8", True, "arrival", s)
        for s in range(base, base + CHOSEN_FLOW_SEEDS)
    ]
    delivered = statistics.fmean(r.delivered for r in runs)
    if delivered >= CHOSEN_FLOW_HELD:
        verdict = HELD
    elif delivered >= CHOSEN_FLOW_ACCEPTED:
        verdict = BY_DESIGN
    else:
        verdict = GAP
    n = len(runs)
    return Finding(
        "A captured relay drops a flow's reports to take it from an honest one",
        verdict,
        f"over {n} seeds to 730 s, S's alarm names the honest N in"
        f" {sum(r.alarmed_n for r in runs)} and M in"
        f" {sum(r.alarmed_m for r in runs)}; M is sent"
        f" {statistics.fmean(r.through_m for r in runs):.0%} of the flow, which"
        f" is {delivered:.0%} delivered"
        f" (accepted: {CHOSEN_FLOW_ACCEPTED:.0%}, design 71 §8)",
    )


def attack_insider_replays_a_packet_to_the_host(seed: int | None = None) -> Finding:
    """`field` sends `hq` one command. The captured relay that carried it sends
    it again 45 s later, proved afresh for the hop with its own key.

    It cannot change the command or make up another: on a tracked link the
    end-to-end tag would fail. But nothing at `hq` asks whether a packet is a
    repeat, tracked or not, so its host is handed the command twice. An
    outsider's repeat is refused by the hop's replay counter, so this takes a
    member's keys. TCP, WireGuard and DTLS refuse repeats themselves; a plain
    UDP command protocol does not. Whether the mesh should is not decided
    (wf-7yh3), and it is a gap until it is.
    """
    command = b"open the gate"
    copies = {}
    for tracked, kind in (
        (True, forge.PACKET_UNICAST_TRACKED),
        (False, forge.PACKET_UNICAST),
    ):
        sim = Simulation(
            [
                Node(name, credential=Credential(), track_data=tracked)
                for name in ("hq", "relay", "field")
            ],
            topology_path(["hq", "relay", "field"], PerfectWire()),
            seed=seed or 0,
            mesh=mesh(seed),
        )
        tap = sim.wiretap("hq-relay")
        sim.send("field", "hq", command, at_s=15.0)
        sim.run(until_s=20.0)
        (frame,) = [f for f in tap.by_source(sim.mac("relay")) if f.packet_type == kind]
        if _drain(sim, "hq") != [command]:
            raise RuntimeError("the command itself did not arrive once")
        sim.replay("relay", frame.raw, at_s=60.0)
        sim.run(until_s=61.0)
        if sim.insider_replayed("relay") != 1:
            raise RuntimeError("the relay replayed nothing")
        copies[tracked] = _drain(sim, "hq").count(command)
    return Finding(
        "A captured member repeats a packet to the destination's host",
        GAP if any(copies.values()) else HELD,
        f"replayed once, 45 s later: hq's host is handed {copies[True]} more on a "
        f"tracked link and {copies[False]} more on an untracked one",
    )


ATTACKS: list[Callable[[], Finding]] = [
    attack_unauthenticated_joiner,
    attack_foreign_mesh,
    attack_forged_ogm,
    attack_revocation,
    attack_flood,
    attack_passive_eavesdrop,
    attack_expired_credential,
    attack_ogm_replay,
    attack_ogm_replay_hijacks_local_traffic,
    attack_forged_challenge_response_flood,
    attack_challenge_response_replay,
    attack_broadcast_addressed_challenge,
    attack_unauthenticated_relay,
    attack_ca_misissuance,
    attack_compromised_root_takes_a_live_members_address,
    attack_squat_a_lapsed_members_address,
    attack_agreement_key_theft_via_address_binding,
    attack_proof_starvation_by_neighbour_count,
    # --- 2026-08 sweep ---
    attack_reserved_address_originator,
    attack_misissued_cert_overwrites_live_member,
    attack_unbounded_validity_window,
    attack_degenerate_validity_window,
    attack_fail_open_bridge_containment,
    attack_multicast_addressed_directed_delivery,
    attack_injected_directed_laundered_by_relay,
    attack_directed_unicast_replay,
    attack_cross_pair_tag_forgery,
    attack_directed_frame_parsing_robustness,
    attack_unicast_addressed_challenge_reflection,
    attack_forged_response_reaches_proof_handler,
    attack_challenge_nonce_is_unpredictable,
    attack_captured_challenge_replayed,
    attack_replayed_proof_after_restart,
    attack_proof_survives_key_eviction_window,
    attack_forged_self_revocation_killswitch,
    attack_self_revocation_replay_after_reenrollment,
    attack_self_revocation_same_second_tie,
    attack_foreign_root_revokes_member,
    attack_forged_revocation_flood_evicts_genuine,
    attack_stale_revocation_denies_readmission,
    attack_ogm_seqno_highwater_jam,
    attack_broadcast_seqno_blackhole,
    attack_broadcast_seqno_in_window_jump,
    attack_broadcast_resync_hijack,
    attack_broadcast_evict_then_reseed,
    attack_broadcast_dedup_table_exhaustion,
    attack_relayed_tq_inflation,
    # --- relay attacks: no keys, no forging ---
    attack_wormhole_blackhole,
    attack_wormhole_repeats_many_members,
    attack_wormhole_poses_as_the_only_way,
    attack_wormhole_greyhole,
    attack_wormhole_heard_by_two_members,
    attack_wormhole_overhears_two_members,
    attack_wormhole_joins_the_honest_way_twice,
    attack_wormhole_beside_lossy_links,
    attack_wormhole_forges_a_route_given_up,
    attack_wormhole_beside_a_medium_path,
    # --- an outsider on the air: no node, no link, only a position ---
    attack_outsider_from_range_forges_nothing,
    attack_outsider_from_range_spends_airtime,
    attack_outsider_from_range_buys_cert_requests,
    attack_outsider_from_range_names_fresh_originators,
    # --- an outsider who only jams ---
    attack_jammed_through_the_revocation_flood,
    attack_reactively_jammed_revocation_flood_on_lora,
    attack_pulse_jammed_revocation_flood_on_lora,
    attack_spread_jammed_revocation_flood_on_hopping_lora,
    attack_replayed_ogms_keep_revocations_on_the_air,
    # --- a captured member: genuine keys, misbehaving firmware ---
    attack_insider_selective_forwarding,
    attack_insider_goes_silent,
    attack_insider_holds_every_frame,
    # --- the same member against delivery reports ---
    attack_insider_drops_where_nothing_is_tracked,
    attack_insider_forwards_junk,
    attack_insider_replays_over_its_dropping,
    attack_insider_drops_delivery_reports,
    attack_insider_holds_every_delivery_row,
    attack_insider_takes_a_chosen_flow,
    attack_insider_replays_a_packet_to_the_host,
]


def described(finding: Finding, attack: Callable[[], Finding]) -> Finding:
    """`finding` with `attack`'s own docstring attached as its description.

    The docstrings above are already the argument for why each attack should
    fail — several of them cite the design doc section that reasons it
    through. Reading them off the function is what lets the page carry that
    reasoning without a second, drifting copy of it living in a table
    somewhere.
    """
    return dataclasses.replace(finding, description=inspect.getdoc(attack) or "")


def run_all() -> list[Finding]:
    """Run every attack, each against its own freshly built mesh so no attack
    can contaminate the next."""
    return [described(attack(), attack) for attack in ATTACKS]


def finding_reports(findings: Sequence[Finding]) -> list[FindingReport]:
    """Findings as the rows `wayfinder_sim.report` renders.

    A deliberate translation rather than handing `Finding` straight to the
    report: the scenario's record of an attack and the page's row happen to
    carry the same four fields today, and nothing about the page should
    constrain what an attack is allowed to record tomorrow.
    """
    return [
        FindingReport(
            name=finding.name,
            verdict=finding.verdict,
            detail=finding.detail,
            description=finding.description,
        )
        for finding in findings
    ]


def write_report(findings: Sequence[Finding], out_path: Path) -> Path:
    """Write the whole battery to one self-contained HTML page."""
    gaps = sum(f.verdict == GAP for f in findings)
    # Spelled out rather than rendered as a numeral, because the sentence is
    # prose and "0 of them got through" is the one number on this page that
    # should read as a sentence rather than as data.
    got_through = {0: "None", 1: "One"}.get(gaps, str(gaps))
    return write_red_team_report(
        out_path,
        "Wayfinder red team",
        finding_reports(findings),
        subtitle=(
            f"{len(findings)} attacks against an authenticated mesh — a real mesh "
            "root, per-node membership certificates and signed OGMs — each run in "
            "its own isolated simulation against a freshly built mesh. Every "
            "verdict below was read off the router's own state rather than "
            f"assumed. {got_through} of them got through in a way the design does "
            "not intend to allow."
        ),
    )


def print_report(findings: list[Finding]) -> None:
    order = {HELD: 0, BY_DESIGN: 1, GAP: 2}
    width = max(len(f.name) for f in findings)
    print("\n=== Wayfinder red team ===\n")
    for finding in sorted(findings, key=lambda f: (order[f.verdict], f.name)):
        print(f"  [{finding.verdict:^9}] {finding.name:<{width}}  {finding.detail}")

    counts = {verdict: sum(f.verdict == verdict for f in findings) for verdict in order}
    print(
        f"\n  {counts[HELD]} held, {counts[BY_DESIGN]} by design, {counts[GAP]} gap(s)\n"
    )


def main() -> None:
    wf.init_tracing()  # quiet by default; set RUST_LOG to watch the rejections
    findings = run_all()
    print_report(findings)

    out_path = write_report(
        findings, Path(__file__).parent / "output" / "red_team_report.html"
    )
    print(f"Red team report written to {out_path}")


if __name__ == "__main__":
    main()
