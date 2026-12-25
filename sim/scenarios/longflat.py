# ruff: noqa
"""Why a long flat mesh loses far packets: route quality and packet fates by distance.

  WF_CAP=512 [WF_HOP=<quality lost per hop>] python longflat.py SEED [TX_DBM] [SPACING_M] [RANGE_M]

A 24x5 grid. "Hops" is the grid distance. Quality is over pairs that hold a route;
pairs without one are counted apart."""

import os
import random
import statistics as st
import sys
from collections import Counter, defaultdict

from wayfinder_sim.channel import FreeSpacePathLoss
from wayfinder_sim.link import Link
from wayfinder_sim.medium import WIFI_6M, FixedRate, Medium
from wayfinder_sim.mobility import Static, Vec3
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation

seed = int(sys.argv[1])
TX, SP, RG = (
    float(a) for a in (sys.argv[2:] + ["24", "450", "700"][len(sys.argv) - 2 :])
)
W = 24
n = [(x, y) for x in range(W) for y in range(5)]
nm = [f"n{i}" for i in range(len(n))]
R = FreeSpacePathLoss(tx_power_dbm=TX, max_range_m=RG, delivery_steepness=1.0)
# WF_ONEWAY=P: a share P of neighbour pairs work in one direction only.
# WF_LOUD=N: N radios are heard 2250 m away, and hear nothing back from there.
oneway, loud = float(os.environ.get("WF_ONEWAY", 0)), int(os.environ.get("WF_LOUD", 0))


class Uneven:
    def __init__(self, base):
        self.base = base
        self.max_range_m = 2250.0 if loud else RG  # what the simulator pre-filters by
        r = random.Random(1000 + seed)
        at = [(x * SP, y * SP) for x, y in n]
        self.deaf = set()
        for i, a in enumerate(at):
            for b in at[i + 1 :]:
                if ((a[0] - b[0]) ** 2 + (a[1] - b[1]) ** 2) ** 0.5 <= RG:
                    if r.random() < oneway:
                        self.deaf.add(r.choice([(a, b), (b, a)]))
        self.loud = set(r.sample(at, loud))

    def at(self, tx, rx):
        a, b = (tx.x, tx.y), (rx.x, rx.y)
        if (a, b) in self.deaf:
            return Vec3(0, 0, 0), Vec3(1e6, 0, 0)
        if a in self.loud and RG < tx.distance_to(rx) <= 2250:
            return Vec3(0, 0, 0), Vec3(SP, 0, 0)
        return tx, rx

    def average_delivery(self, tx, rx, change_db=0.0):
        return self.base.average_delivery(*self.at(tx, rx), change_db)

    def evaluate(self, tx, rx, t_s, rng):
        return self.base.evaluate(*self.at(tx, rx), t_s, rng)


if oneway or loud:
    R = Uneven(R)
s = Simulation(
    [
        Node(a, mobility=Static(Vec3(x * SP, y * SP, 2.0)), trickle=(1000, 10000))
        for a, (x, y) in zip(nm, n)
    ],
    [
        Link(
            tuple(nm),
            R,
            name="c",
            medium=Medium(FixedRate(6e6, overhead_bytes=30), csma=WIFI_6M),
            tx_delay_s=0.0,
        )
    ],
    seed=seed,
    timing="arrival",
)
KILL = "WF_KILL" in os.environ
if KILL:
    for y in range(4):
        s.fail_node(nm[12 * 5 + y] if n[1][0] == 0 else nm[12 + y * W], at_s=62)
rng = random.Random(seed)
fl = []
for _ in range(150):
    i, j = rng.sample([k for k in range(len(n)) if not (KILL and n[k][0] == 12)], 2)
    fl.append(
        (
            max(abs(n[i][0] - n[j][0]), abs(n[i][1] - n[j][1])),
            i,
            j,
            s.stream(
                nm[i], nm[j], rate_hz=0.5, start_s=60 + rng.random(), duration_s=20
            ),
        )
    )
s.run(until_s=82, sample_interval_ms=5000)
g = defaultdict(Counter)
tq = defaultdict(list)
for d, i, j, f in fl:
    b = min(d // 4, 5)
    g[b].update(f.fate(q) for q, _ in f.sent)
    tq[b].append(s.tq_to(nm[i], nm[j]))
lq = [s.link_quality(nm[i], nm[i + 5]) for i in range(0, len(n) - 5, 3)]
dq = [s.link_quality(nm[i], nm[i + 6]) for i in range(0, len(n) - 6, 5)]
print(
    f"seed {seed} tx {TX:g} dBm, {SP:g} m apart, penalty {os.environ.get('WF_HOP', '10')}: straight link {st.median(x for x in lq if x is not None):.0f}, diagonal {st.median([x for x in dq if x is not None] or [-1]):.0f}"
)
for b in sorted(g):
    t = sum(g[b].values())
    q = [x for x in tq[b] if x is not None]
    print(
        f"  hops {b * 4}-{b * 4 + 3}: quality {st.median(q) if q else None}, at 0: {sum(x == 0 for x in q)}/{len(q)}, no route {len(tq[b]) - len(q)};",
        {k: f"{100 * v / t:.0f}%" for k, v in g[b].items()},
    )
