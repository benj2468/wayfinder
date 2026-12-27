"""PROTOTYPE for wf-dt0k, not for merging. Run from the repository root, with\n`WF_HOLD` naming the rule (see `variant` in `libs/batman/src/engine.rs`)."""

# ruff: noqa
import sys

sys.path.insert(0, "sim/scenarios")
from concurrent.futures import ProcessPoolExecutor

from captured_device import *


def one(a):
    seed, off = a
    sim = build_simulation(seed, joiners=False, mac_seed=seed + off)
    c = dict(n=0, all=0)
    last = {}
    names = sim.node_names
    f = sim.stream(TEAM, HQ, rate_hz=10, start_s=20, duration_s=80)

    def snap(s):
        if s.env.now < 40000:
            return 0
        for a in names:
            for r in s.driver(a).originator_table():
                k = (a, str(r.originator))
                h = str(r.best_next_hop)
                if k in last and last[k] != h:
                    c["all"] += 1
                    if a == TEAM and r.originator == s.mac(HQ):
                        c["n"] += 1
                last[k] = h
        return 0

    sim.record("x", snap)
    sim.run(until_s=100, sample_interval_ms=100)
    return (
        seed,
        off,
        c["n"],
        round(c["all"] / 132, 1),
        round(f.delivery_ratio(40, 99), 3),
    )


if __name__ == "__main__":
    import statistics as st

    with ProcessPoolExecutor(3) as ex:
        R = list(
            ex.map(one, [(s, o) for o in (0, 1000, 5000, 9000) for s in range(10)])
        )
    print("team-hq", sorted(r[2] for r in R), st.median(r[2] for r in R))
    print("all pairs mean", st.mean(r[3] for r in R), "deliv", st.mean(r[4] for r in R))
