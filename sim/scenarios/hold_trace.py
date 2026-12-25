"""PROTOTYPE, not for merging: which link of each routing loop breaks the
feasibility order (newer number, or same number and offered more than
advertised), on still deep fields. Args: FIRST LAST OFFSET."""

# ruff: noqa
import sys
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import mobility_sweep as m


def trace(seed):
    try:
        draw = m.draw_at_speed(seed, 0.0, field="deep")
    except ValueError:
        return Counter(), []
    sim = draw.build_simulation(trickle_ms=(200, 2000), mac_seed=seed)
    names = list(draw.names)
    kinds, eps, live = Counter(), [], {}
    was = {}
    closes = {}

    def judge(s):
        t = s.env.now / 1000
        if t < 20:
            return 0
        rec = {}
        for n in names:
            for r in s.driver(n).originator_table():
                rec[n, s.node_for_mac(r.originator)] = r
        now = set()
        for d in names:
            hop = {
                n: s.node_for_mac(rec[n, d].best_next_hop)
                for n in names
                if (n, d) in rec and rec[n, d].best_next_hop is not None
            }
            for n in names:
                seq, x = [], n
                while x in hop and x != d and x not in seq:
                    seq.append(x)
                    x = hop[x]
                if x != n or len(seq) < 2 or n != min(seq):
                    continue
                key = (d, tuple(seq))
                now.add(key)
                why = []
                for a in seq:
                    r = rec[a, d]
                    p = next(p for p in r.paths if s.node_for_mac(p.neighbor) == hop[a])
                    if r.advertised is None:
                        w = "no promise"
                    elif p.last_seqno == r.advertised[0]:
                        up = p.last_tq + 10 > r.advertised[1] and p.last_tq > 0
                        w = (
                            "same, ok"
                            if up
                            else "SAME, AT ZERO"
                            if p.last_tq == 0
                            else "SAME, NOT ABOVE"
                        )
                    elif (p.last_seqno - r.advertised[0]) % 2**32 < 2**31:
                        w = "newer, ok"
                    else:
                        w = "OLDER than promised"
                    if r.advertised and r.advertised[0] != r.last_seqno:
                        w += " (unflooded)"
                    why.append(w)
                kinds[
                    len(seq),
                    tuple(
                        sorted(set(w for w in why if w[0] in "SOn" and "ok" not in w))
                    ),
                ] += 1
                if key not in live:
                    # The radio whose move closed it: its hop is new since the
                    # last sample.
                    how = []
                    for a in seq:
                        old = was.get((a, d))
                        if old is None or old[0] == hop[a]:
                            continue
                        r = rec[a, d]
                        if old[0] is None or old[0] not in {
                            s.node_for_mac(p.neighbor) for p in r.paths
                        }:
                            how.append("old hop's path gone")
                        elif r.advertised is None or r.advertised[0] != r.last_seqno:
                            how.append("before its re-flood")
                        elif old[1] != r.advertised:
                            how.append("around its re-flood")
                        else:
                            how.append("after its re-flood")
                    closes[key] = "+".join(sorted(set(how))) or "?"
                    live[key] = (t, why)
        for key in [k for k in live if k not in now]:
            t0, why = live.pop(key)
            eps.append((seed, round(t0, 1), t - t0, key, why, closes.pop(key)))
        was.clear()
        for (n, d), r in rec.items():
            h = r.best_next_hop
            was[n, d] = (h and s.node_for_mac(h), r.advertised)
        return 0

    sim.record("j", judge)
    sim.run(until_s=120, sample_interval_ms=20)
    return kinds, eps


if __name__ == "__main__":
    a, b = int(sys.argv[1]), int(sys.argv[2])
    tot, eps = Counter(), []
    with ProcessPoolExecutor(2) as pool:
        for k, e in pool.map(trace, range(a, b)):
            tot += k
            eps += e
    n = sum(tot.values())
    print("loop-samples (20 ms)", n, "episodes", len(eps))
    for k, c in tot.most_common(12):
        print(f"{100 * c / n:5.1f}%", k)
    how, dur = Counter(), Counter()
    for e in eps:
        how[len(e[3][1]) == 2, e[5]] += 1
        dur[len(e[3][1]) == 2, e[5]] += e[2]
    for k, c in dur.most_common(12):
        print(f"two radios={k[0]} closed {k[1]}: {how[k]} loops, {c:.1f} s")
    for e in sorted(eps, key=lambda e: -e[2])[:8]:
        print(e)
