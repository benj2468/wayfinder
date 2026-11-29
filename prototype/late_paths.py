# ruff: noqa
# PROTOTYPE for design 34 (#166). Not for merge.
# Build: uv sync --group sim --reinstall-package wayfinder-py
# Run from the repo root: PROTO166=<mode> .venv/bin/python prototype/late_paths.py <seeds> <delivery_steepness> <i_min_ms> <i_max_ms> <procs>
# Modes: 0 = main; 100+L seqno lag; 200+K silence behind the freshest path, K half-intervals;
#        300+K own silence, K half-intervals; 400+Q own silence (Q quarter-intervals) and behind the last-heard path;
#        500+Q own silence (Q quarter-intervals) and behind any eligible path;
#        600+Q own silence (Q quarter-intervals) and two or more behind some eligible path.
#        700+Q own silence (Q quarter-intervals) and a newer number heard more than one own interval after;
#        800+Q the same at more than 1.5 own intervals; 900+Q at more than 2;
#        1000+Q the 800+Q test and the newer number at least two ahead.
# TWO_IF=1 runs a two-interface variant of the grid (see build_two_if).
# trips = next-hop changes in 30-60 s that return to the hop just left within ROUND_TRIP_S (counted once per pair).
import os
import statistics
import sys

sys.path.insert(0, os.path.join(os.getcwd(), "sim/scenarios"))
from multiprocessing import Pool

import failover as f
from wayfinder_sim.link import Link

f.Link = Link

ROUND_TRIP_S = 4.0  # two steady-state intervals at i_max 2 s

# TWO_IF=1: every node gets a second interface on a second, shorter-range
# channel (500 m: the grid's orthogonal neighbours, not its 636 m diagonals),
# so a diagonal neighbour is heard on one of its two interfaces only and its
# direct path sees every other number. Each interface runs its own Trickle phase.
TWO_IF = os.environ.get("TWO_IF") == "1"
SECOND_RANGE_M = 500.0


def build_two_if(seed, trickle):
    nodes = [
        f.Node(
            f.node_name(r, c),
            mobility=f.Static(f.Vec3(c * f.SPACING_M, r * f.SPACING_M, 2.0)),
            trickle=trickle,
        )
        for r in range(f.ROWS)
        for c in range(f.COLS)
    ]
    names = [n.name for n in nodes]

    def radio(max_range_m):
        return f.FreeSpacePathLoss(
            tx_power_dbm=f.TX_POWER_DBM,
            max_range_m=max_range_m,
            delivery_steepness=f.DELIVERY_STEEPNESS,
        )

    links = [
        f.Link(tuple(names), radio(f.MAX_RANGE_M), name="long"),
        f.Link(tuple(names), radio(SECOND_RANGE_M), name="short"),
    ]
    return f.Simulation(nodes, links, seed=seed)


def one(args):
    seed, steep, ivs = args
    f.DELIVERY_STEEPNESS = steep
    sim = build_two_if(seed, ivs) if TWO_IF else f.build_simulation(seed, ivs)
    flow = sim.stream(f.TEAM, f.HQ, rate_hz=10.0, start_s=20.0, duration_s=90.0)
    names = [n for n in sim.node_names if n != f.HQ]

    def hops(s):
        out = {}
        for n in names:
            p = s.route_path(n, f.HQ)
            out[n] = p[1] if p and len(p) > 1 else None
        return out

    sim.record("hops", hops)
    rec0 = sim.run(until_s=60.0)
    path = sim.route_path(f.TEAM, f.HQ)
    if path is None or len(path) < 3:
        return None
    victim = path[1]
    sim.fail_node(victim, at_s=60.0, recover_s=None)
    rec = sim.run(until_s=90.0)
    ts, col = (
        list(rec0.times_s) + list(rec.times_s),
        list(rec0.column("hops")) + list(rec.column("hops")),
    )
    churn = 0
    trips = 0
    last_change = {}
    prev = None
    back = 0
    left = set()
    onv = set()
    for t, h in zip(ts, col):
        if h is None:
            continue
        if prev is not None and 30 <= t < 60:
            for n in names:
                if h[n] and prev[n] and h[n] != prev[n]:
                    churn += 1
                    lc = last_change.get(n)
                    # a round trip: back to the hop it left, within ROUND_TRIP_S
                    if lc and lc[1] == h[n] and t - lc[0] <= ROUND_TRIP_S:
                        trips += 1
                        last_change.pop(n)
                    else:
                        last_change[n] = (t, prev[n])
        if t > 60:
            for n in names:
                if n == victim:
                    continue
                if h[n] == victim:
                    if n in left:
                        back += 1
                        left.discard(n)
                    onv.add(n)
                elif n in onv and h[n] is not None:
                    left.add(n)
                    onv.discard(n)
        prev = h
    # cost to the flow before the failure: packets overtaken by a later one,
    # and latency, over packets sent in 30-60 s
    win = [(q, t) for q, t in flow.sent if 30 <= t < 60 and q in flow.received]
    reord = 0
    hi = -1.0
    for q, _ in win:
        a = flow.received[q]
        if a < hi:
            reord += 1
        hi = max(hi, a)
    lat = sorted(flow.received[q] - t for q, t in win)
    r = flow.restored_after(60.0)
    after = (
        flow.delivery_ratio(60 + r, 70 + r - 1e-9) if r is not None and r < 20 else None
    )
    return dict(
        churn=churn,
        trips=trips,
        reord=reord,
        lat_mean=statistics.mean(lat) if lat else 0.0,
        lat_p99=lat[len(lat) * 99 // 100] if lat else 0.0,
        before=flow.delivery_ratio(30, 60 - 1e-9),
        first10=flow.delivery_ratio(60, 70 - 1e-9),
        restored=r,
        after=after,
        post=flow.delivery_ratio(60, 90 - 1e-9),
        back=back,
    )


if __name__ == "__main__":
    n, steep = int(sys.argv[1]), float(sys.argv[2])
    ivs = (int(sys.argv[3]), int(sys.argv[4]))
    with Pool(int(sys.argv[5])) as p:
        res = p.map(one, [(s, steep, ivs) for s in range(n)], chunksize=2)
    ok = [r for r in res if r]
    rs = sorted(r["restored"] if r["restored"] is not None else 1e9 for r in ok)
    aft = [r["after"] for r in ok if r["after"] is not None]
    print(
        "n=%d before=%.4f churn=%.2f trips=%.2f reord=%.2f lat=%.1fms p99=%.1fms first10=%.4f restored_med=%.2f p90=%.2f never=%d seeds_flapback=%d flapbacks=%d after<0.9=%d/%d post30=%.4f"
        % (
            len(ok),
            statistics.mean(r["before"] for r in ok),
            statistics.mean(r["churn"] for r in ok),
            statistics.mean(r["trips"] for r in ok),
            statistics.mean(r["reord"] for r in ok),
            1e3 * statistics.mean(r["lat_mean"] for r in ok),
            1e3 * statistics.mean(r["lat_p99"] for r in ok),
            statistics.mean(r["first10"] for r in ok),
            rs[len(rs) // 2],
            rs[len(rs) * 9 // 10],
            sum(x >= 1e9 for x in rs),
            sum(r["back"] > 0 for r in ok),
            sum(r["back"] for r in ok),
            sum(a < 0.9 for a in aft),
            len(aft),
            statistics.mean(r["post"] for r in ok),
        )
    )
