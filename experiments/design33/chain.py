"""Design 29 §6 'losing an upstream' meshes. argv: repo"""

import statistics

from wayfinder_sim.channel import PerfectWire
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.security import Credential, Mesh
from wayfinder_sim.topology import pair, path


def build(kind, seed):
    if kind == "redundant":
        links = [
            *path(["hq", "a", "y", "r", "field"], PerfectWire()),
            *path(["hq", "b1", "b2", "x", "r"], PerfectWire()),
        ]
        cut = ("a", "y")
    else:
        links = path(["hq", "r1", "r2", "r3", "field"], PerfectWire())
        cut = ("r1", "r2")
    names = []
    for l in links:
        for n in l.name.replace("<->", "-").split("-"):
            pass
    names = (
        ["hq", "a", "y", "r", "field", "b1", "b2", "x"]
        if kind == "redundant"
        else ["hq", "r1", "r2", "r3", "field"]
    )
    sim = Simulation(
        [Node(n, credential=Credential()) for n in names],
        links,
        seed=seed,
        mesh=Mesh(mesh_id=1, root_seed=bytes([7]) * 32),
    )
    cl = pair(*cut, PerfectWire()).name
    return sim, names, cl


for kind in ("redundant", "chain"):
    restored, ratio, loop = [], [], []
    for seed in range(20):
        sim, names, cl = build(kind, seed)
        flow = sim.stream("field", "hq", rate_hz=10.0, start_s=40.0, duration_s=58.0)
        sim.fail_link(cl, at_s=60.0)
        relay, p = ("r", "y") if kind == "redundant" else ("field", "r3")
        lost_s = None
        if kind == "chain":
            sim.record("gone", lambda s: not s.has_route("field", "hq"))
        sim.record(
            "loop",
            lambda s, relay=relay, p=p: (
                s.next_hop(relay, "hq") == p and s.next_hop(p, "hq") == relay
            ),
        )
        sim.run(until_s=60.0)
        rec = sim.run(until_s=100.0)
        loop.append(
            sum(0.05 for t, v in zip(rec.times_s, rec.column("loop")) if t >= 60 and v)
        )
        if kind == "redundant":
            restored.append(flow.restored_after(60.0))
            ratio.append(flow.delivery_ratio(60.0, 98.0))
        else:
            g = [t for t, v in zip(rec.times_s, rec.column("gone")) if t >= 60 and v]
            restored.append(g[0] - 60 if g else None)
    ok = [x for x in restored if x is not None]
    what = "delivery restored" if kind == "redundant" else "field drops route"
    print(
        f"{kind}: {what} median {statistics.median(ok):.2f} max {max(ok):.2f} never {20 - len(ok)}; "
        + (
            f"delivery median {statistics.median(ratio):.3f} mean {statistics.mean(ratio):.3f}; "
            if ratio
            else ""
        )
        + f"loop_s median {statistics.median(loop):.2f} max {max(loop):.2f}",
        flush=True,
    )
