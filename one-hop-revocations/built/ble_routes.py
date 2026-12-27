"""Does the BLE hop lose routes while a revocation is owed (design 68 step 4)?
Usage: ble_routes.py <seeds> [reboot|steady] [rows.json]   (wheel as for the `ble` set)
Prints per loss and number revoked: share of (pair, 0.5 s sample) with no route
across the capped hop, and the longest a pair went without. Pairs settle first.
`reboot`: the node at the hop's far end restarts with an empty key cache just
after the revocation; prints when it had routes to the four nodes across."""
import json, sys, multiprocessing as mp
from itertools import product
import oh

def one(a):
    loss, nrev, seed, reboot = a
    c = dict(v="real", topo="line8", split=4, loss=loss, lazy=0, radio="fast", nrev=nrev, seed=seed, set="ble")
    good = [f"n{i}" for i in range(9)]
    pairs = [(a, b) for a in good[:5] for b in good[5:]] ; pairs += [(b, a) for a, b in pairs]
    gone = {}; worst = [0.0]; tally = [0, 0]; back = [None]
    Sim = oh.Simulation
    class S(Sim):
        def revoke(self, *x, **k):
            if not hasattr(self, "t0"):
                self.t0 = self.env.now / 1000
                if reboot: self.reboot_hook(self.t0)
                self.every(0.5, self.look)
            return super().revoke(*x, **k)
        def reboot_hook(self, t):
            self.fail_node("n5", at_s=t + 0.5, recover_s=t + 1.5)
        def look(self):
            t = self.env.now / 1000 - self.t0
            if reboot:
                if back[0] is None and t > 2 and all(self.has_route("n5", f"n{i}") for i in range(5)): back[0] = t
                return
            for p in pairs:
                tally[1] += 1
                if self.has_route(*p): gone.pop(p, None)
                else:
                    tally[0] += 1; s = gone.setdefault(p, t); worst[0] = max(worst[0], t - s + 0.5)
    oh.Simulation = S
    try: r = oh.run(c)
    finally: oh.Simulation = Sim
    return loss, nrev, seed, tally[0] / max(tally[1], 1), worst[0], back[0], r["learnt"]

if __name__ == "__main__":
    n = int(sys.argv[1]); reboot = len(sys.argv) > 2 and sys.argv[2] == 'reboot'
    jobs = list(product([0, .2, .4], [1, 4], range(n), [reboot]))
    with mp.Pool(4) as p: rows = p.map(one, jobs)
    if len(sys.argv) > 3: json.dump(rows, open(sys.argv[3], 'w'))
    for l, k in product([0, .2, .4], [1, 4]):
        q = [r for r in rows if r[:2] == (l, k)]
        if reboot: print(l, k, "back after s:", sorted(r[5] if r[5] is not None else 9999 for r in q))
        else: print(l, k, f"no route {100 * sum(r[3] for r in q) / len(q):.3f}%", "runs with any", sum(r[3] > 0 for r in q), "longest s", max(r[4] for r in q), "learnt", round(sum(r[6] for r in q) / len(q), 2))
