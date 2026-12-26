"""One revocation-spread run. Usage: oh.py '<json cfg>' ; prints one json row.
Run with env ONEHOP / LAZYC / SMALL / BUDGET set by the caller (read at build)."""
import dataclasses, json, math, os, sys
from random import Random
import wayfinder_py as wf
from wayfinder_sim import *
from wayfinder_sim.channel import ChannelSample
from wayfinder_sim.link import Link
from wayfinder_sim.medium import Medium, LoRaPhy
from wayfinder_sim.mobility import Static
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.security import Mesh, Credential

@dataclasses.dataclass(frozen=True)
class Disc:
    """In range within 1.2 units, each frame lost with probability `loss`."""
    loss: float
    def evaluate(self, tx, rx, t_s, rng):
        d = math.dist((tx.x, tx.y, tx.z), (rx.x, rx.y, rx.z))
        p = 1 - self.loss if d <= 1.2 else 0.0
        return ChannelSample(metrics=wf.PyLinkMetrics(quality=int(255 * p)), delivery_probability=p, latency_ms=1.0)

def ogm(frame):
    """(is it an OGM, is it the sender's own, how many revocation records)."""
    b = bytes(frame)
    if b[12:14] != b"\x43\x05" or b[14] != 1: return False, False, 0
    n, tail = 0, b[32:32 + int.from_bytes(b[30:32], "big")]
    while len(tail) >= 4:
        n += tail[0] == 0x82
        tail = tail[4 + int.from_bytes(tail[2:4], "big"):]
    return True, b[22:28] == b[6:12], n

TR = {"fast": (1000, 20000), "lora": (5000, 128000)}

LORA = LoRaPhy(sf=7, bw_hz=125e3, cr=1)
def frags(n, size): return [size] * (n // size) + ([n % size] if n % size else [])
AIR = {
  "802.15.4": lambda n: sum((f + 13 + 6) * 32e-6 for f in frags(n, 114)),
  "ble_ext": lambda n: sum(3 * 170e-6 + (f + 30) * 8e-6 for f in frags(n, 231)),
  "ble_leg": lambda n: len(frags(n, 18)) * 3 * 376e-6,
  "wifi1M": lambda n: 192e-6 + (n + 43) * 8e-6,
  "lora_sf7": lambda n: sum(LORA.airtime_s(f + 5) for f in frags(n, 250)),
}
VAR = {"585": (0, 0), "strip6": (1, 0), "hash": (1, 2), "hash_ka": (1, 3), "none": (0, 0)}

def phases(log, im, hor, n):
    """Airtime per node, as a share of time, in each phase and on each radio."""
    out = {}
    for ph, lo, hi in (("quiet", -2 * im, 0), ("flood", 0, 3 * im), ("after", 3 * im, hor)):
        sel = [r for r in log if lo <= r[0] < hi]; fr = [r[1] for r in sel]
        out[ph] = {"frames": len(fr) / n / (hi - lo), "B": sum(fr) / n / (hi - lo), **{k: sum(map(f, fr)) / n / (hi - lo) for k, f in AIR.items()}}
        # per node: own OGMs, records in them, relayed OGMs, records in those, other frames, their bytes
        out[ph]["n"] = [sum(1 for r in sel if r[3]) / n, sum(r[4] for r in sel if r[3]) / n, sum(1 for r in sel if r[2] and not r[3]) / n, sum(r[4] for r in sel if r[2] and not r[3]) / n, sum(1 for r in sel if not r[2]) / n, sum(r[1] for r in sel if not r[2]) / n]
    return out

def run(c):
    c = dict(c); c["onehop"], c["mode"] = VAR[c["v"]]
    for k, v in dict(ONEHOP=c["onehop"], LAZYC=c["lazy"], SMALL=c.get("small", ""), BUDGET=c.get("budget", 6), PEERS=c.get("peers", 64), REARM=c.get("rearm", 60), MODE=c.get("mode", 0), PEERTTL=5 * TR[c["radio"]][1] // 1000).items():
        os.environ[k] = str(v)
    s = c["seed"]; tr = TR[c["radio"]]
    if c["topo"].startswith("line"):
        pos = [(i, 0) for i in range(int(c["topo"][4:]) + 1)]
    else:
        n = int(c["topo"][4:]) if c["topo"][0] == "g" else int(c["topo"][5:]); d = 1 if c["topo"][0] == "g" else 0.2; pos = [(x * d, y * d) for y in range(n) for x in range(n)]
    good = [f"n{i}" for i in range(len(pos))]
    k = c["nrev"]
    bad = [f"b{i}" for i in range(k)]
    # the revoked radios all sit beside the first node, away from the others
    where = dict(zip(good, pos)) | {b: (-0.8, 0.0 - 0.1 * i) for i, b in enumerate(bad)}
    nodes = [Node(n, mobility=Static(Vec3(float(x), float(y), 0.0)), trickle=tr, credential=Credential(), tx_keepalive_interval_ms=(c.get("ka", 5000) if c["v"] == "hash_ka" or c.get("ka_on") else None)) for n, (x, y) in where.items()]
    ch = Disc(c["loss"])
    med = Medium(LoRaPhy(sf=7, bw_hz=c.get("bw", 125e3), cr=1)) if c.get("air") else None
    split = c.get("split")  # nodes from this index on are joined by a 270-byte link
    if split is None:
        links = [Link(tuple(where), ch, name=c.get("name", "air"), medium=med)]
    else:
        links = [Link(tuple([b for b in bad] + good[:split + 1]), ch, name="air"), Link(tuple(good[split:split + 2]), ch, name="ble"), Link(tuple(good[split + 1:]), ch, name="air2")]
    if c.get("small") == "mid":
        probe = Simulation(nodes, links, seed=s, mesh=Mesh(root_seed=s.to_bytes(8, "big") * 4), timing="arrival")
        os.environ["SMALL"] = "".join(f"{b:02x}" for b in probe.mac(good[len(good) // 2]).bytes)
    sim = Simulation(nodes, links, seed=s, mesh=Mesh(root_seed=s.to_bytes(8, "big") * 4), timing="arrival")
    settle = 3 * tr[1] / 1000 + Random(s * 7 + 1).uniform(0, tr[1] / 1000)
    hor = c.get("hor", 8 * tr[1] / 1000)
    first = {}; log = []; send = sim._send_on; gs = set(good)
    def tap(link, name, iface, frame):
        is_ogm, own, recs = ogm(frame)
        assert not (c["onehop"] and recs and not own), "a relayed OGM carries a revocation"
        if name in gs: log.append((sim.env.now / 1000 - settle, len(frame), is_ogm, own, recs))
        send(link, name, iface, frame)
    sim._send_on = tap
    if c.get("deaf"):
        sim.on_frame(good[-1], lambda l, f: 0 <= sim.env.now / 1000 - settle < c["deaf"])
    def look():
        t = sim.env.now / 1000
        if t < settle or len(first) == len(good) * k: return
        for n in good:
            for b in bad:
                if (n, b) not in first and sim.knows_revoked(n, b):
                    first[n, b] = t - settle
    sim.every(0.1, look)
    sim.run(until_s=settle)
    wf.PyDriver.over_cap()
    if c["v"] == "none":
        for b in bad: sim.fail_node(b, at_s=settle + 0.01)
    else:
        gap = c.get("gap", 0.0)
        for i, b in enumerate(bad):
            if gap and i: sim.run(until_s=settle + i * gap)
            sim.revoke(b, notify=["n0"])
    sim.run(until_s=settle + hor)
    ts = sorted(first.values()); want = len(good) * k
    holds = sum(sim.knows_revoked(n, b) for n in good for b in bad)
    return {**c, "all_t": ts[-1] if len(ts) == want else None, "med_t": ts[len(ts) // 2] if ts else None,
            "learnt": len(first) / want, "holds": holds / want,
            **phases(log, tr[1] / 1000, hor, len(good)),
            "over": wf.PyDriver.over_cap(), "evict": sum(sim.driver(n).revoked_evictions() for n in good)}

def safe(c):
    try: return run(c)
    except BaseException as e: return {"err": repr(e), **c}

if __name__ == "__main__":
    import multiprocessing as mp
    cfgs = [json.loads(l) for l in sys.stdin if l.strip()]
    with mp.Pool(4) as p:
        for r in p.imap_unordered(safe, cfgs):
            print(json.dumps(r), flush=True)
