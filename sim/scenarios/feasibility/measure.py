# ruff: noqa
# Throwaway measurement script for design 47, not part of the sim.
import itertools
import json
import sys
from collections import Counter

sys.path.insert(0, "sim/scenarios")
import mobility_sweep as ms
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.topology import shared_lan


def cycle(nh, src, dst):
    here, path = src, [src]
    while True:
        hop = nh.get(here, {}).get(dst)
        if hop is None or hop == dst:
            return None
        if hop in path:
            return tuple(path[path.index(hop) :])
        path.append(hop)
        here = hop


field, seed, speed = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
draw = ms.draw_at_speed(seed, speed, field=field)
names = list(draw.names)
nodes = [
    Node(n, mobility=m, trickle=(200, 2000)) for n, m in zip(names, draw.mobilities)
]
sim = Simulation(nodes, shared_lan(names, draw.radio), seed=draw.seed)
open_, eps = {}, []
totals = Counter()
prev = {}
changes = 0


def judge(s):
    global changes
    t = s.env.now / 1000.0
    if t < 20:
        return 0
    nh = ms._next_hops(s, names)
    for a in names:
        for d in names:
            if a == d:
                continue
            h = nh.get(a, {}).get(d)
            if (a, d) in prev and prev[(a, d)] != h:
                changes += 1
            prev[(a, d)] = h
    totals.update(ms.tally(names, nh, ms._deliveries(draw, t)))
    now = {
        (b, frozenset(c))
        for a, b in itertools.permutations(names, 2)
        if (c := cycle(nh, a, b))
    }
    for k in now:
        open_.setdefault(k, t)
    for k in list(open_):
        if k not in now:
            eps.append((k, open_.pop(k), t))
    return 0


sim.record("j", judge)
sim.run(until_s=120, sample_interval_ms=100)
for k, t0 in open_.items():
    eps.append((k, t0, 120.0))
sizes = Counter(len(c) for (d, c), a, b in eps)
print(
    json.dumps(
        dict(
            field=field,
            seed=seed,
            speed=speed,
            states=dict(totals),
            changes=changes,
            episodes=len(eps),
            loop_s=round(sum(b - a for _, a, b in eps), 1),
            longest=round(max([b - a for _, a, b in eps], default=0), 1),
            sizes={str(k): v for k, v in sizes.items()},
        )
    )
)
