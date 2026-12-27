"""PROTOTYPE for wf-dt0k, not for merging. Run from the repository root, with\n`WF_HOLD` naming the rule (see `variant` in `libs/batman/src/engine.rs`)."""

# ruff: noqa
import sys

sys.path.insert(0, "sim/scenarios")
from concurrent.futures import ProcessPoolExecutor

import captured_device as cd
from wayfinder_sim.medium import WIFI_6M, FixedRate, Medium

o = cd.shared_lan
cd.shared_lan = lambda n, r: o(
    n, r, medium=Medium(phy=FixedRate(6e6, 20), csma=WIFI_6M), tx_delay_s=0
)


def one(a):
    seed, rate = a
    sim = cd.build_simulation(seed, joiners=False, mac_seed=seed + 1000)
    f = sim.stream(cd.TEAM, cd.HQ, rate_hz=rate, start_s=15, duration_s=40)
    sim.run(until_s=56, sample_interval_ms=1000)
    top = -1
    late = 0
    for s, _ in sorted(f.received.items(), key=lambda x: x[1]):
        if s < top:
            late += 1
        top = max(top, s)
    H = {q: f.hops(q)[0].to for q in range(len(f.sent)) if f.hops(q)}
    sw = 0
    top = -1
    for q, _ in sorted(f.received.items(), key=lambda x: x[1]):
        if q < top and H.get(q) != H.get(top):
            sw += 1
        top = max(top, q)
    hop = [f.hops(s)[0].to for s in range(len(f.sent)) if f.hops(s)]
    return (
        rate,
        sum(a != b for a, b in zip(hop, hop[1:])),
        late,
        len(f.received),
        len(f.sent),
        sw,
    )


if __name__ == "__main__":
    with ProcessPoolExecutor(3) as ex:
        R = list(ex.map(one, [(s, r) for r in (10, 40) for s in range(20)]))
    for r in (10, 40):
        q = [x for x in R if x[0] == r]
        print(
            r,
            "first-hop changes",
            sum(x[1] for x in q),
            "out of order",
            sum(x[2] for x in q),
            "delivered",
            sum(x[3] for x in q),
            "sent",
            sum(x[4] for x in q),
            "late behind one sent by the other relay",
            sum(x[5] for x in q),
        )
