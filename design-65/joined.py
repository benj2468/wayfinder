"""One flat mesh against the same radios as small meshes joined by IP routers.

  WF_CAP=<slots> python joined.py ARM QX QY SEED PHY [kill]   -> one JSON line

ARM flat   one mesh, one channel
    split  one mesh per 6x5 block, a channel each, two routers per border
    same   as split, but every mesh on one channel. Frames from another mesh are
           dropped on arrival, as an authenticated router does with its adverts
           (their airtime is still spent)
PHY wifi | espnow | free (no airtime)
kill: at the middle of the window the first router of the busiest border loses
power (in `flat`, the same radio does).

A router is two simulated nodes 1 m apart, one per mesh, joined here in Python by
a next-hop rule. The other router takes over FAILOVER_S after a death (VRRP's
default detection), which is an assumption, not a measurement.
"""
import json, os, random, statistics, struct, sys, time
from collections import deque
from wayfinder_sim.channel import FreeSpacePathLoss
from wayfinder_sim.link import Link
from wayfinder_sim.medium import ESP_NOW, WIFI_6M, FixedRate, Medium
from wayfinder_sim.mobility import Static, Vec3
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation

arm, QX, QY, seed, phy = sys.argv[1], *map(int, sys.argv[2:5]), sys.argv[5]
kill = "kill" in sys.argv
cap = int(os.environ.get("WF_CAP", "512"))
BX, BY, D, FAILOVER_S = 6, 5, 450.0, 3.6
WARM, MEAS = 60.0, 40.0
t0 = time.time()
HDR = struct.Struct(">4sHIHB")
SIZE = int(os.environ.get("SIZE", "200")); FAR = float(os.environ.get("FAR", "0.5")); SMALL = int(os.environ.get("SMALL", "0"))
W, H = QX * BX, QY * BY
hosts = [(x, y) for y in range(H) for x in range(W)]
hid = {c: i for i, c in enumerate(hosts)}
name = lambda i: f"n{i}"
block = lambda c: (c[1] // BY) * QX + c[0] // BX
meshes = range(QX * QY)
flat = arm == "flat"
home = {name(i): 0 if flat else block(c) for i, c in enumerate(hosts)}
pos = {name(i): Vec3(c[0] * D, c[1] * D, 2.0) for i, c in enumerate(hosts)}
iface = {i: {home[name(i)]: name(i)} for i in range(len(hosts))}  # host -> mesh -> radio

# Two routers per border, one lent by each side, spread along the border.
border, first = {}, None
def add_border(a, b, ca, cb):
    for c, other in ((ca, b), (cb, a)):
        i = hid[c]
        border.setdefault(frozenset((a, b)), []).append(i)
        if not flat:
            r = f"{name(i)}@{other}"
            iface[i][other] = r; home[r] = other
            pos[r] = Vec3(c[0] * D + 1, c[1] * D + 1, 2.0)
for y in range(QY):
    for x in range(QX):
        a = y * QX + x
        if x + 1 < QX: add_border(a, a + 1, (x*BX+BX-1, y*BY+1), (x*BX+BX, y*BY+3))
        if y + 1 < QY: add_border(a, a + QX, (x*BX+1, y*BY+BY-1), (x*BX+4, y*BY+BY))
adj = {m: [next(iter(b - {m})) for b in border if m in b] for m in meshes}
def next_mesh(a, b):
    prev = {b: None}; q = deque([b])
    while q:
        m = q.popleft()
        for n in sorted(adj[m]):
            if n not in prev: prev[n] = m; q.append(n)
    return prev[a]
NEXT = {(a, b): next_mesh(a, b) for a in meshes for b in meshes if a != b}

med = {"wifi": Medium(FixedRate(6e6, overhead_bytes=30), csma=WIFI_6M),
       "espnow": Medium(FixedRate(1e6, overhead_bytes=40), csma=ESP_NOW), "free": None}[phy]
radio = FreeSpacePathLoss(tx_power_dbm=24.0, max_range_m=700.0, delivery_steepness=1.0)
def L(names, n): return Link(tuple(names), radio, name=n, medium=med, tx_delay_s=0.0)
names = list(pos)
links = [L(names, "c0")] if arm in ("flat", "same") else [L([n for n in names if home[n] == m], f"c{m}") for m in meshes]

class S(Simulation):
    def _push_rx(self, dst, *a, **k):
        return super()._push_rx(dst, *a, **k)
    def _drain_local(self, state, nm):
        super()._drain_local(state, nm)
        while state.inbox: arrive(nm, state.inbox.popleft())
import wayfinder_py as wf
# SMALL=k: every k-th radio that is neither HQ nor a router is a 16-route board
# with no host behind it: it relays, and sends and receives nothing.
routers = {i for v in border.values() for i in v}
small = {i for i in range(1, len(hosts)) if SMALL and i % SMALL == 0 and i not in routers}
def mk(n):
    i = int(n[1:].split("@")[0])
    return wf.PyMac(bytes((2, 0x16 if os.environ.get("SC", "16") == "16" else 0x17, 0, seed, 0, i))) if i in small else wf.PyMac(bytes((2, 0, 1 + ("@" in n), seed, i >> 8, i & 255))) if len(names) > 255 else None
from wayfinder_sim.security import Credential, Mesh
AUTH, BOOT = os.environ.get("AUTH"), float(os.environ.get("BOOT", "0"))
roots = {m: Mesh(mesh_id=m + 1, root_seed=bytes([seed + 1]) * 32) for m in set(home.values())}
def cred(n): return Credential(mesh=roots[home[n]]) if AUTH else None
s = S([Node(n, credential=cred(n), mac=None if AUTH else mk(n), mobility=Static(pos[n]), trickle=(1000, 10000)) for n in names], links, seed=seed, timing="arrival", mesh=roots[0] if AUTH else None)
if BOOT:
    br = random.Random(seed + 99)
    for n in names: s.fail_node(n, at_s=0.0, recover_s=0.1 + br.random() * BOOT)
if arm == "same" and not AUTH:   # membership: a router never sees another mesh's frames
    mac = {bytes(s.mac(n).bytes): home[n] for n in names}
    for n in names:
        d, h = s.driver(n), home[n]
        class P:
            def __init__(p, d, h): p.d, p.h = d, h
            def push_rx(p, i, f, *a, **k):
                if mac[bytes(f[6:12])] == p.h: return p.d.push_rx(i, f, *a, **k)
            def __getattr__(p, k): return getattr(p.d, k)
        s._states[n].driver = P(d, h)

dead_at = {}
def pick(m, n):
    for i in border[frozenset((m, n))]:
        if s.env.now / 1000 < dead_at.get(i, 1e9) + FAILOVER_S: return i
def out(i, m, dst, data):
    r = iface[i][m]; st = s._states[r]
    if st.up:
        st.driver.queue_local_send(s.mac(iface[dst][m]), data); s._tick_node(r)
def route(i, data):
    _, f, q, d, ttl = HDR.unpack_from(data)
    if ttl == 0: return
    data = HDR.pack(b"IPv4", f, q, d, ttl - 1) + data[HDR.size:]
    dm = home[name(d)]
    if dm in iface[i]: return out(i, dm, d, data)
    here = home[name(i)]
    # from the interface nearest the destination's mesh
    m = min(iface[i], key=lambda m: (hops(m, dm), m != here))
    g = pick(m, NEXT[m, dm])
    if g is not None and g != i: out(i, m, g, data)
def hops(a, b):
    n = 0
    while a != b: a = NEXT[a, b]; n += 1
    return n
got, sent = {}, []
def arrive(r, data):
    if data[:4] != b"IPv4": return
    i = int(r[1:].split("@")[0]); _, f, q, d, ttl = HDR.unpack_from(data)
    if d == i: got.setdefault((f, q), s.env.now / 1000)
    else: route(i, data)
flows = []
def flow(kind, a, b, hz, rng):
    f = len(flows); flows.append((kind, a, b))
    def p():
        yield s.env.timeout((WARM + rng.random() / hz) * 1000)
        for q in range(int(MEAS * hz)):
            sent.append((f, q, s.env.now / 1000)); route(a, HDR.pack(b"IPv4", f, q, b, 8) + b"x" * (SIZE - HDR.size))
            yield s.env.timeout(1000 / hz)
    s.env.process(p())
rng = random.Random(seed * 7919 + 1)
N = len(hosts)
for i in range(N):
    if i in small: continue
    near = [j for j in range(N) if j != i and j not in small and block(hosts[j]) == block(hosts[i])]
    far = [j for j in range(N) if j not in small and block(hosts[j]) != block(hosts[i])]
    flow("local", i, rng.choice(near), 1.0, rng)
    if far: flow("far", i, rng.choice(far), FAR, rng)
    if i: flow("to_hq", i, 0, 0.2, rng); flow("from_hq", 0, i, 0.2, rng)
dead = None
if kill:
    dead = border[frozenset((0, 1))][0]; at = WARM + 10
    dead_at[dead] = at
    for r in iface[dead].values(): s.fail_node(r, at_s=at)
def snap(): return {(n, l.name): s.radio_stats(n, link=l.name) for l in links for n in l.endpoints} if med else {}
s.run(until_s=30, sample_interval_ms=5000); a, fa = snap(), {n: (s.tx_frames(n), s.tx_bytes(n)) for n in names}
s.run(until_s=WARM, sample_interval_ms=5000); b, fb = snap(), {n: (s.tx_frames(n), s.tx_bytes(n)) for n in names}
busy = [(b[k].tx_airtime_s + b[k].rx_airtime_s - a[k].tx_airtime_s - a[k].rx_airtime_s) / (WARM - 30) for k in b]
s.run(until_s=WARM + MEAS + 2, sample_interval_ms=5000); c = snap()
busy2 = [(c[k].tx_airtime_s + c[k].rx_airtime_s - b[k].tx_airtime_s - b[k].rx_airtime_s) / (MEAS + 2) for k in c]
res = {}
for k in ("local", "far", "to_hq", "from_hq"):
    P = [(f, q, t) for f, q, t in sent if flows[f][0] == k and dead not in flows[f][1:]]
    if P:
        lat = sorted(got[f, q] - t for f, q, t in P if (f, q) in got)
        res[k] = round(100 * len(lat) / len(P), 1)
        res[k + "_ms"] = round(1000 * lat[len(lat) // 2], 1) if lat else None
if kill:
    X = [(f, q, t) for f, q, t in sent if dead not in flows[f][1:] and {block(hosts[flows[f][1]]), block(hosts[flows[f][2]])} == {0, 1}]
    res["across"] = [round(100 * statistics.mean((f, q) in got for f, q, t in X if WARM + w <= t < WARM + w + 5)) for w in range(0, 40, 5)]
nn = len(names)
if os.environ.get("BYDIST"):
    dd = {}
    for f, q, t in sent:
        a_, b_ = hosts[flows[f][1]], hosts[flows[f][2]]
        dd.setdefault(max(abs(a_[0]-b_[0]), abs(a_[1]-b_[1])), []).append((f, q) in got)
    res["bydist"] = {k: round(100 * sum(v) / len(v)) for k, v in sorted(dd.items())}
    pairs = [(a_, b_) for a_ in range(0, N, 7) for b_ in range(0, N, 5) if a_ != b_]
    res["no_route"] = {}
    for a_, b_ in pairs if flat else []:
        k = max(abs(hosts[a_][0]-hosts[b_][0]), abs(hosts[a_][1]-hosts[b_][1]))
        res["no_route"].setdefault(k, []).append(not s.has_route(name(a_), name(b_)))
    res["no_route"] = {k: round(100 * sum(v) / len(v)) for k, v in sorted(res["no_route"].items())}
print(json.dumps(dict(arm=arm, blocks=f"{QX}x{QY}", hosts=N, radios=nn, cap=cap, seed=seed, phy=phy, far_hz=FAR, size=SIZE, small=len(small), keys=os.environ.get("WF_KEYS"), auth=bool(AUTH), boot=BOOT, sc=os.environ.get("SC", "16"), kill=kill, **res,
  adv_fps=round(sum(fb[n][0] - fa[n][0] for n in names) / nn / 30, 2), adv_Bps=round(sum(fb[n][1] - fa[n][1] for n in names) / nn / 30),
  busy_adv=round(100 * statistics.median(busy), 2) if busy else None, busy_all=round(100 * statistics.median(busy2), 1) if busy2 else None,
  table=round(statistics.median(s.driver(n).originator_occupancy()[0] for n in names)), wall=round(time.time() - t0))))
