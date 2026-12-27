"""Adverts that are too long for a BLE link: airtime and routes.
Usage: fit.py <seeds> <topo> <groups,...> <lazy,...> [loss,...]   (wheel from bsim_patch.py)
topo `line`: 9 nodes in a row, the middle hop is BLE only. `dual`: the same row on a
radio, with BLE beside the middle hop as a second way across. `field`: two groups of 12
in range of each other, joined by one BLE hop. `fieldd`: that hop is also a radio hop.
Prints per case: routes across the BLE hop (share of pairs and samples), when all were
first there, OGM airtime per node on the radio and on BLE, frames BLE refused."""
import json, os, sys, multiprocessing as mp
from itertools import product
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../one-hop-revocations"))
import oh
from oh import AIR, Disc, ogm, wf
from wayfinder_sim import *
from wayfinder_sim.link import Link
from wayfinder_sim.mobility import Static
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.security import Mesh, Credential

def run(a):
    topo, groups, lazy, loss, seed = a
    os.environ.update(GROUPS=str(groups), LAZYC=str(lazy))
    side = 12 if topo.startswith("field") else 5
    pos = {f"n{i}": ((i % 6) * .1 + (i // side) * 1.0, (i % side // 6) * .1) if topo.startswith("field") else (i, 0) for i in range(side * 2)}
    L, R = [f"n{i}" for i in range(side)], [f"n{i}" for i in range(side, side * 2)]
    ble = (L[-1], R[0])
    nodes = [Node(n, mobility=Static(Vec3(float(x), float(y), 0.0)), trickle=(1000, 20000), credential=Credential()) for n, (x, y) in pos.items()]
    ch = Disc(loss)
    links = [Link(tuple(L), ch, name="air"), Link(tuple(R), ch, name="air2"), Link(ble, Disc(loss), name="ble")]
    if topo in ("dual", "fieldd"): links.append(Link(ble, ch, name="air3"))
    sim = Simulation(nodes, links, seed=seed, mesh=Mesh(root_seed=seed.to_bytes(8, "big") * 4), timing="arrival")
    T0, T1 = 100, 300
    log = {"radio": [], "ble": []}; kinds = {}
    send = sim._send_on
    def tap(link, name, iface, frame):
        t = sim.env.now / 1000
        k = "ble" if link.name == "ble" else "radio"
        if t >= T0:
            log[k].append(len(frame)); b = bytes(frame)
            if b[12:14] == b"\x43\x05": kinds[k, b[14]] = kinds.get((k, b[14]), 0) + 1
        send(link, name, iface, frame)
    sim._send_on = tap
    pairs = [(a, b) for a in L for b in R] + [(b, a) for a in L for b in R]
    tally = [0, 0]; first = [None]
    def look():
        ok = sum(sim.has_route(*p) for p in pairs); t = sim.env.now / 1000
        if ok == len(pairs) and first[0] is None: first[0] = t
        if t >= T0: tally[0] += ok; tally[1] += len(pairs)
    sim.every(1.0, look)
    wf.PyDriver.over_cap()
    sim.run(until_s=T1)
    d = T1 - T0; n = len(pos)
    air = lambda k, f, m: 100 * sum(map(AIR[f], log[k])) / d / m
    return dict(topo=topo, groups=groups, lazy=lazy, loss=loss, seed=seed, routes=100 * tally[0] / tally[1], first=first[0],
        r154=air("radio", "802.15.4", n), ext=air("ble", "ble_ext", 2), leg=air("ble", "ble_leg", 2), ble_B=sum(log["ble"]) / d / 2,
        over=wf.PyDriver.over_cap(), kinds={f"{k[0]}:{k[1]}": v for k, v in kinds.items()})

if __name__ == "__main__":
    n, topo = int(sys.argv[1]), sys.argv[2]
    G, Z = ([int(x) for x in v.split(",")] for v in sys.argv[3:5]); Q = [float(x) for x in sys.argv[5].split(",")] if len(sys.argv) > 5 else [0.1]
    with mp.Pool(4) as p: rows = p.map(run, list(product([topo], G, Z, Q, range(n))), chunksize=1)
    out = os.environ.get("OUT")
    if out: open(out, "a").writelines(json.dumps(r) + "\n" for r in rows)
    for g, z, q in product(G, Z, Q):
        r = [x for x in rows if (x["groups"], x["lazy"], x["loss"]) == (g, z, q)]; m = lambda k: sum(x[k] for x in r) / len(r)
        print(f"{topo} groups={g:2} lazy={z} loss={q}: routes {m('routes'):6.2f}% min {min(x['routes'] for x in r):5.1f}  all at {sorted((x['first'] or 999) for x in r)[len(r)//2]:5.0f} s | radio {m('r154'):.3f}% ble_ext {m('ext'):.3f}% ble_leg {m('leg'):.2f}% {m('ble_B'):.0f} B/s refused {m('over'):.0f}", r[0]["kinds"] if os.environ.get("K") else "")
