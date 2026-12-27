"""PROTOTYPE for wf-dt0k, not for merging. Run from the repository root, with\n`WF_HOLD` naming the rule (see `variant` in `libs/batman/src/engine.rs`)."""

# ruff: noqa
import sys

sys.path.insert(0, "sim/scenarios")
import time

from captured_device import *

seed = int(sys.argv[1])
v = len(sys.argv) > 2
t0 = time.time()
sim = build_simulation(seed, joiners=False)
last = None
ch = 0
prev = None
hq = sim.mac(HQ)


def snap(s):
    global last, ch, prev
    t = s.env.now / 1000
    if t < 40:
        return 0
    r = [r for r in s.driver(TEAM).originator_table() if r.originator == hq][0]
    nm = lambda m: s.node_for_mac(m)
    st = (
        nm(r.best_next_hop),
        r.last_seqno,
        tuple(sorted((nm(p.neighbor), p.last_seqno, p.last_tq) for p in r.paths)),
    )
    if v and st != prev and t < 60:
        print(f"{t:.2f}", *st)
    prev = st
    if last and st[0] != last:
        ch += 1
    last = st[0]
    return 0


sim.record("x", snap)
sim.run(until_s=100, sample_interval_ms=50)
print(seed, "changes", ch, "wall", round(time.time() - t0, 1))
