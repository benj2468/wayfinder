"""Measure the marks for a route given up (wf-rjwp) against the router without one.

    uv run python wf-rjwp/run.py CASE[,CASE] VARIANT[,VARIANT] SEEDS [WORKERS]

A variant is the sum of the trial's switches (`VARIANT` in `batman/src/engine.rs`).
"""

import concurrent.futures as cf
import multiprocessing as mp
import os
import statistics as st
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "sim/scenarios"), str(ROOT / "sim/tests")]


def worm(seed, build=None, **kw):
    import red_team as rt

    r = rt._wormhole_run(seed, build or (lambda _: rt.control_only), **kw)
    return {"delivered": r.delivered, "late": r.delivered_late, "held": r.held}


def forge(seed):
    import red_team as rt

    return worm(seed, rt._forge_a_route_given_up)


def forged_mark(seed, by=0xFF, answer_s=None):
    """The forger writes the mark too, as if node `by` had given the route up."""
    import red_team as rt
    import wayfinder_py as wf
    from wayfinder_sim import forge as fg

    def build(sim):
        hq, r3, r2 = (sim.mac(n) for n in ("hq", "r3", "r2"))

        def passes(frame):
            body = bytearray(frame[fg.LINK_HEADER_LEN :])
            if (
                frame[6:12] == bytes(hq.bytes)
                and body[8:14] == bytes(hq.bytes)
                and body[0] == fg.PACKET_OGM
            ):
                body[2] -= 3
                body[15] = 0
                body[16:18] = (int.from_bytes(body[16:18], "big") + 10).to_bytes(
                    2, "big"
                )
                body += bytes([0x84, by, 0, 6]) + bytes(r2.bytes)
                sim.inject(
                    "eve_b",
                    fg.link_frame(wf.PyMac.BROADCAST, r3, bytes(body)),
                    at_s=sim.env.now / 1000.0,
                )
                if answer_s is not None:
                    # Stands in for r3's authenticated answer that it has not
                    # given the route up: all it does is clear the mark.
                    body[-9] = 2
                    sim.inject(
                        "eve_b",
                        fg.link_frame(wf.PyMac.BROADCAST, r3, bytes(body)),
                        at_s=sim.env.now / 1000.0 + answer_s,
                    )
            return rt.control_only(frame)

        return passes

    return worm(seed, build)


def shape(seed):
    """A tunnel of a random shape: 3 to 16 hops, up to three relays heard at each end."""
    import random

    rng = random.Random(f"shape-{seed}")
    hops = rng.randint(3, 16)
    relays = [f"r{i}" for i in range(1, hops)]
    near = rng.sample(relays, min(len(relays), rng.randint(0, 3)))
    far = rng.sample(relays, min(len(relays), rng.randint(0, 3)))
    return worm(seed, hops=hops, heard_by=("field", *near), also_overheard=tuple(far))


def shared(seed, n, trickle=None, cut=None, eve=None):
    """`n` nodes that share one relay with 5 s outages (design 36 §11.3)."""
    import test_next_hop_delivery as t
    from wayfinder_sim.channel import PerfectWire

    nodes = [f"n{i}" for i in range(n)]
    up = cut or t.FIVE_S_OUTAGES
    links = [
        *t._segment(nodes),
        *(t.pair(x, "b", up) for x in nodes),
        t.pair("b", "g", PerfectWire()),
    ]
    if eve:
        links += [t.pair("eve", x, PerfectWire()) for x in [*nodes, "b"]]
    sim = (
        t._sim(
            [*nodes, "b", "g"], links, seed, **({"trickle": trickle} if trickle else {})
        )
        if not eve
        else outsider(t, nodes, links, seed, eve)
    )
    dur = 1280.0 if trickle else 300.0
    flows = [
        sim.stream(x, "g", rate_hz=5.0, start_s=20.0, duration_s=dur) for x in nodes
    ]
    sim.run(until_s=dur + 21)
    if eve and not sim.counts[0]:
        raise RuntimeError("eve forged nothing")
    return honest(flows)


def outsider(t, nodes, links, seed, how):
    """`eve` holds no key. `ahead`: as soon as `b` sends an advert of `g`'s, she
    sends it as if each node had, at TQ 200. `strip`: she repeats each given-up
    advert of `g`'s at TQ 200 without the mark.
    `lowmark`: like `ahead`, but marked, by a node lower than all."""
    import wayfinder_py as wf
    from wayfinder_sim import forge as fg
    from wayfinder_sim.node import Node
    from wayfinder_sim.scenario import Simulation
    from wayfinder_sim.security import Credential, Mesh

    names = [*nodes, "b", "g"]
    sim = Simulation(
        [*(Node(n, credential=Credential()) for n in names), Node("eve"), Node("eve2")],
        links,
        seed=seed,
        mesh=Mesh(mesh_id=1, root_seed=bytes([7]) * 32),
    )
    g, b = sim.mac("g"), sim.mac("b")
    counts = sim.counts = [0]

    def passes(frame):
        body = bytearray(frame[fg.LINK_HEADER_LEN :])
        if body[0] != fg.PACKET_OGM or body[8:14] != bytes(g.bytes):
            return False
        src, now = frame[6:12], sim.env.now / 1000.0
        if how in ("ahead", "lowmark") and src == bytes(b.bytes):
            who = [sim.mac(n) for n in nodes]
            body[2] -= 1
        elif how == "strip" and src != bytes(b.bytes) and body[15] == 0:
            who = [sim.mac(n) for n in nodes if bytes(sim.mac(n).bytes) == src]
        else:
            return False
        body[15] = 200
        if body[-10] == 0x84:
            body[-9] = 2
            if how == "ahead":
                body[-6:] = bytes(sim.mac("eve").bytes)
        if how == "lowmark":
            # As if the lowest node there can be had given the route up.
            body[15] = 0
            body[-9] = 0x80
            body[-6:] = bytes(sim.mac("eve").bytes)
        for m in who:
            counts[0] += 1
            sim.inject(
                "eve", fg.link_frame(wf.PyMac.BROADCAST, m, bytes(body)), at_s=now
            )
        return False

    sim.wormhole("eve", "eve2", passes=passes, at_s=30.0)
    return sim


def honest(flows):
    sent = sum(len(f.sent) for f in flows)
    looped = {int(s) for f in flows for q, s in f.sent if len(f.hops(q)) > 10}
    run = best = 0
    for s in range(1400):
        run = run + 1 if s in looped else 0
        best = max(best, run)
    return {
        "delivered": sum(len(f.received) for f in flows) / sent,
        "sent": sum(len(f.hops(q)) for f in flows for q, _ in f.sent) / sent,
        "loop_s": best,
    }


def only(seed, loss=None):
    """`w`, `x`, `a` hear each other and `a` has the only way on."""
    import test_next_hop_delivery as t
    from wayfinder_sim.channel import PerfectWire

    ch = t.Lossy(loss) if loss else t.FIVE_S_OUTAGES
    links = [
        *t._segment(["w", "x", "a"]),
        t.pair("a", "b", ch),
        t.pair("b", "d", PerfectWire()),
    ]
    sim = t._sim(["a", "b", "d", "w", "x"], links, seed)
    flows = [
        sim.stream(x, "d", rate_hz=5.0, start_s=20.0, duration_s=300.0) for x in "wxa"
    ]
    sim.run(until_s=321.0)
    return honest(flows)


def long_outage(seed):
    import test_next_hop_delivery as t

    return shared(
        seed, 3, (200, 32_000), t.UpWhile(lambda s: s < 315 or (s - 315) % 900 >= 30)
    )


def lossy(seed, **kw):
    import red_team as rt

    return worm(seed, honest=rt.LossyOnceOpen(0.2), **kw)


def at_32s(seed, answer_s):
    """`mark` with adverts up to 32 s apart, the default, for half an hour."""
    import functools

    import red_team as rt

    rt.Node = functools.partial(rt.Node, trickle=(200, 32_000))
    rt.WORMHOLE_ONSET_S, rt.WORMHOLE_RUN_S = 130.0, 1800.0
    return forged_mark(seed, answer_s=answer_s)


CASES = {
    "plain": worm,
    "medium": lambda s: worm(s, hops=16, last_quality=140),
    "medium10": lambda s: worm(s, hops=10, last_quality=80),
    "medium22": lambda s: worm(s, hops=22, last_quality=200),
    "forged": forge,
    "mark": forged_mark,
    "marklow": lambda s: forged_mark(s, 0x80),
    "answer50ms": lambda s: forged_mark(s, answer_s=0.05),
    "answer500ms": lambda s: forged_mark(s, answer_s=0.5),
    "answer290ms": lambda s: forged_mark(s, answer_s=0.29),
    "never@32": lambda s: at_32s(s, None),
    "290ms@32": lambda s: at_32s(s, 0.29),
    "950ms@32": lambda s: at_32s(s, 0.95),
    "6600ms@32": lambda s: at_32s(s, 6.6),
    "ahead": lambda s: shared(s, 3, eve="ahead"),
    "strip": lambda s: shared(s, 3, eve="strip"),
    "lowmark": lambda s: shared(s, 3, eve="lowmark"),
    "twice": lambda s: worm(
        s, hops=12, heard_by=("field", "r8"), also_overheard=("r2",)
    ),
    "twice8": lambda s: worm(
        s, hops=8, heard_by=("field", "r4"), also_overheard=("r1",)
    ),
    "near2": lambda s: worm(s, hops=8, heard_by=("field", "r4")),
    "shapes": shape,
    "lossy": lossy,
    "lossy2": lambda s: lossy(s, heard_by=("field", "r3")),
    "share3": lambda s: shared(s, 3),
    "share5": lambda s: shared(s, 5),
    "share3long": long_outage,
    "only": only,
    "only70": lambda s: only(s, 0.7),
}


def job(a):
    case, variant, seed = a
    os.environ["WF_TRIAL"] = str(variant)  # read when wayfinder_py is imported
    return case, variant, seed, CASES[case](seed)


if __name__ == "__main__":
    cases, variants = sys.argv[1].split(","), [int(x) for x in sys.argv[2].split(",")]
    lo, _, hi = sys.argv[3].rpartition("-")
    seeds = range(int(lo or 0), int(hi) + (1 if lo else 0))
    todo = [(c, v, s) for s in seeds for c in cases for v in variants]
    t0, out = time.time(), {}
    # One process per job: the variant is fixed at import.
    with cf.ProcessPoolExecutor(
        int(sys.argv[4]) if len(sys.argv) > 4 else 3,
        mp_context=mp.get_context("spawn"),
        max_tasks_per_child=1,
    ) as ex:
        for c, v, s, r in ex.map(job, todo):
            out.setdefault((c, v), []).append(r)
    for c in cases:
        for v in variants:
            rs = out[c, v]
            line = "  ".join(
                f"{k} {st.mean(x := [r[k] for r in rs]):.3f} [{min(x):.3f},{max(x):.3f}]"
                for k in rs[0]
            )
            low = sum(r["late"] < 0.8 for r in rs) if "late" in rs[0] else ""
            print(
                f"{c:11} v{v:<3} n={len(rs)}  {line}  {'late<.8: ' + str(low) if low != '' else ''}"
            )
    print(f"{time.time() - t0:.0f} s")
