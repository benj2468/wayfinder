"""Throwaway measurements for #145 (design 33). argv: repo air|fail [seeds] [keepalives]

`seeds` (fail only) is the number of failover seeds, `keepalives` a comma list
of keep-alive intervals in ms, with `none` for off.
"""

import os
import statistics
import sys
import tempfile

repo, what = sys.argv[1], sys.argv[2]
SEEDS = int(sys.argv[3]) if len(sys.argv) > 3 else 30
KEEPALIVES = [
    None if k == "none" else int(k)
    for k in (sys.argv[4] if len(sys.argv) > 4 else "none,250,5000").split(",")
]
sys.path.insert(0, repo + "/sim/scenarios")
import failover as F
import scale as S


class Count:
    """Capture the prototype's stderr lines."""

    def __enter__(s):
        s.f = tempfile.TemporaryFile("w+")
        s.old = os.dup(2)
        os.dup2(s.f.fileno(), 2)
        return s

    def __exit__(s, *a):
        os.dup2(s.old, 2)
        s.f.seek(0)
        l = [x for x in s.f.read().splitlines() if x.startswith("WFPRUNE")]
        s.prunes = len(l)
        s.resets = sum("reset=1" in x for x in l)


def airtime(label, sim, names, a, b):
    sim.run(until_s=a)
    f0 = sum(map(sim.tx_frames, names))
    b0 = sum(map(sim.tx_bytes, names))
    with Count() as c:
        sim.run(until_s=b, sample_interval_ms=1000)
    d = len(names) * (b - a)
    return (
        (sum(map(sim.tx_frames, names)) - f0) / d,
        (sum(map(sim.tx_bytes, names)) - b0) / d,
        c.prunes,
        c.resets,
    )


if what == "air":
    for auth in (False, True):
        for kind, seeds, end in (("3x4", range(10), 600), ("7x7", range(3), 300)):
            rows = []
            for seed in seeds:
                if kind == "3x4":
                    sim = F.build_simulation(seed)
                    names = sim.node_names
                else:
                    sim, names = S.build_simulation(49, seed)
                if auth:
                    # rebuild with credentials
                    from wayfinder_sim.channel import FreeSpacePathLoss
                    from wayfinder_sim.mobility import Static, Vec3
                    from wayfinder_sim.node import Node
                    from wayfinder_sim.scenario import Simulation
                    from wayfinder_sim.security import Credential, Mesh
                    from wayfinder_sim.topology import shared_lan

                    if kind == "3x4":
                        pos = {
                            F.node_name(r, c): (c * F.SPACING_M, r * F.SPACING_M)
                            for r in range(3)
                            for c in range(4)
                        }
                        tr = F.DEFAULT_TRICKLE
                    else:
                        pos = {
                            n: ((i % 7) * 450.0, (i // 7) * 450.0)
                            for i, n in enumerate(names)
                        }
                        tr = S.TRICKLE
                    nodes = [
                        Node(
                            n,
                            mobility=Static(Vec3(x, y, 2.0)),
                            trickle=tr,
                            credential=Credential(),
                        )
                        for n, (x, y) in pos.items()
                    ]
                    radio = FreeSpacePathLoss(
                        tx_power_dbm=24.0, max_range_m=700.0, delivery_steepness=1.0
                    )
                    sim = Simulation(
                        nodes,
                        shared_lan(list(pos), radio),
                        seed=seed,
                        mesh=Mesh(mesh_id=1, root_seed=bytes([7]) * 32),
                    )
                    names = list(pos)
                rows.append(airtime(kind, sim, names, 60.0, float(end)))
            m = [statistics.mean(r[i] for r in rows) for i in range(4)]
            print(
                f"{kind} {'auth' if auth else 'open'}: {m[0]:.2f} fr/s {m[1]:.0f} B/s per node; prune events {m[2]:.0f} resets {m[3]:.0f}",
                flush=True,
            )

if what == "fail":
    from wayfinder_sim.node import Node
    from wayfinder_sim.scenario import Simulation
    from wayfinder_sim.security import Credential, Mesh

    orig_build = F.build_simulation

    def auth_build(seed=0, trickle=F.DEFAULT_TRICKLE, keepalive_ms=None):
        # same grid, every node enrolled
        F.Node = lambda *a, **k: Node(*a, credential=Credential(), **k)
        F.Simulation = lambda n, l, seed: Simulation(
            n, l, seed=seed, mesh=Mesh(mesh_id=1, root_seed=bytes([7]) * 32)
        )
        return orig_build(seed, trickle, keepalive_ms)

    for auth in (False, True):
        if auth:
            F.build_simulation = auth_build
        for ka in KEEPALIVES:
            rec, rej, lost = [], [], []
            for seed in range(SEEDS):
                with Count():
                    try:
                        r = F.run_failover(seed, keepalive_ms=ka)
                    except RuntimeError:
                        rec.append(None)
                        rej.append(None)
                        lost.append(None)
                        continue
                rec.append(r.recovered_s)
                rej.append(r.rejoin_s)
                lost.append(r.lost)
            ok = [x for x in rec if x is not None]
            rj = [x for x in rej if x is not None]
            print(
                f"{'auth' if auth else 'open'} ka={ka}: n={len(ok)} recovered mean {statistics.mean(ok):.2f} median {statistics.median(ok):.2f} p90 {sorted(ok)[int(0.9 * len(ok))]:.2f} max {max(ok):.2f}; rejoin mean {statistics.mean(rj):.2f} median {statistics.median(rj):.2f} max {max(rj):.2f}",
                flush=True,
            )
