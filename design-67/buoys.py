"""Twenty buoys between a Wi-Fi-like mesh and an acoustic one: who bridges?

  python buoys.py ARM EVENT SEED [key=value ...]     -> one JSON line

ARM   vrrp       one elected master (RFC 5798 timers over the air mesh, the most
                 central buoy preferred). Hosts send to whoever last announced
                 itself (a gratuitous ARP, repeated after 5 s, then every 60 s).
      active     every buoy is live. Each says in its adverts whether it reaches
                 the base, and each sub sends to the best one it hears.
      active+h   and a buoy that cannot deliver hands the packet to another
                 buoy under water.
      active+hn  and buoys tell the subs at once: about their own lost radio, and
                 about a buoy that has gone quiet on the air (see `notices`).
      active+d   hands over as active+h, and only a dead buoy is announced, not when
                 three or more go quiet together, which looks like a split
EVENT none | dies (whole box) | radio (its air side only) | split (no radio
      between x < 7.5 km and x > 7.5 km). It lasts from EVENT_S to the end, and
      hits the buoy that matters most: the master, or the one most subs use.
Options: ret=advert|learned|nearest|relay (how the air side picks a buoy for a sub; relay:
      the sender uses the nearest buoy, which passes it over the air to the best one),
      slow=N (buoys' sea adverts N times rarer), norelay=1 (buoys do not
      re-flood one another's sea adverts), ka=S (sea keep-alives, seconds),
      bytes=1 (adverts really carry the extra bytes), hint=1 (a buoy announced dead
      is used last instead of not at all). EVENT forge: a sub keeps announcing
      every buoy dead; forge1: only the busiest one, once a minute; noise: as many
      messages as forge that nobody acts on. refute=1: a buoy that hears it is dead,
      and is not, says so, at most once a minute. guard=1: a listener ignores the notices while three or
      more buoys are named. cap=1: and only one notice in force per speaker. spec=1: all
      of design 67 as written: bytes, hint, guard, cap, ret=relay, full record sizes, the
      speaker chosen by a wait, notices of an advert's size. EVENT mute: the busiest buoy
      dies while a liar names three live ones every minute. spec=2: spec=1, but a notice is
      cancelled by any advert that arrives after it, whatever number it named, and the
      speakers' waits are spread wider.

What a buoy says in an advert is kept in a table by (buoy, sequence number) and
read by whoever holds that number, so it travels and is lost exactly as the real
advert is. Its extra bytes are counted only with bytes=1.
"""
import json, struct, sys, time, dataclasses
from collections import Counter, defaultdict
from random import Random
from statistics import fmean, median
import wayfinder_py as wf
from wayfinder_sim.acoustic import AcousticChannel
from wayfinder_sim.channel import FreeSpacePathLoss
from wayfinder_sim.gateway import Gateway, JoinedMeshes, _TTL_AT, _IP_AT
from wayfinder_sim.link import Link
from wayfinder_sim.medium import ESP_NOW, FixedRate, Medium
from wayfinder_sim.mobility import Orbit, Static, Vec3, Waypoints
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation

arm, event, seed = sys.argv[1], sys.argv[2], int(sys.argv[3])
opt = dict(a.split("=") for a in sys.argv[4:])
RET, SLOW, NORELAY, KA = opt.get("ret", "advert"), int(opt.get("slow", 1)), int(opt.get("norelay", 0)), int(opt.get("ka", 0))
SPEC = int(opt.get("spec", 0))   # design 67 as written after its first review
BYTES, HINT, REFUTE, GUARD, CAP = (int(opt.get(k, bool(SPEC) and k != "refute")) for k in ("bytes", "hint", "refute", "guard", "cap"))
if SPEC: RET = opt.get("ret", "relay")
NB, NS = int(opt.get("buoys", 20)), 12
TRAFFIC_S, EVENT_S, END_S = 1500.0, 3000.0, 4500.0
SEA_TR = (30_000, 300_000)
wall = time.time(); rng = Random(f"{seed}:buoys")
B = [f"b{i}" for i in range(NB)]; SUBS = [f"s{i}" for i in range(NS)]; DR = [f"d{i}" for i in range(6)]
air = {b: b + ".air" for b in B}; sea = {b: b + ".sea" for b in B}
box = {n: b for b in B for n in (air[b], sea[b])}
at = {}
cells = [(x * 3000.0, y * 3000.0) for y in range(4) for x in range(5)]
if NB < 20: cells = [(6000.0, 4500.0)][:NB]
for b, (x, y) in zip(B, cells):
    at[air[b]] = at[sea[b]] = Static(Vec3(x + rng.uniform(-300, 300), y + rng.uniform(-300, 300), 1.0))
at["base"] = Static(Vec3(-2000.0, 4500.0, 10.0))
for d in DR: at[d] = Orbit(Vec3(rng.uniform(0, 12000), rng.uniform(0, 9000), 0), radius_m=300, altitude_m=80, period_s=120, phase_s=rng.uniform(0, 120))
for s in SUBS:
    x, y = rng.uniform(-1000, 13000), rng.uniform(-1000, 10000)
    at[s] = Waypoints((Vec3(x, y, -60), Vec3(x + 500, y + 500, -60)), speed_m_s=0.5)

@dataclasses.dataclass(frozen=True)
class Air:
    base: FreeSpacePathLoss
    split_s: float
    def evaluate(self, tx, rx, t, r):
        s = self.base.evaluate(tx, rx, t, r)
        if t >= self.split_s and (tx.x < 7500) != (rx.x < 7500):
            return dataclasses.replace(s, metrics=wf.PyLinkMetrics(quality=0), delivery_probability=0.0)
        return s
radio = Air(FreeSpacePathLoss(freq_hz=915e6, tx_power_dbm=30.0, max_range_m=4200.0, delivery_steepness=1.0),
            EVENT_S if event == "split" else 1e12)
OGM = b"\x43\x05\x01"
class Sim(Simulation):
    said = {}                       # (node, seqno) -> what its advert says
    def _send_on(self, link, name, iface, frame):
        if frame[12:15] == OGM and frame[22:28] == bytes(self.mac(name).bytes) and name in box:
            say = net.says(name); self.said.setdefault((name, int.from_bytes(frame[18:22], "big")), say)
            if BYTES:   # a real record no router knows, which relays carry on: 2 bytes at sea, 5 a sub on the air
                n = (11 if SPEC else 2) if name.endswith(".sea") else (11 if SPEC else 0) + 5 * len(say); at_ = 14 + 16
                assert int.from_bytes(frame[at_:at_ + 2], "big") == len(frame) - at_ - 2 
                frame = frame[:at_] + (len(frame) - at_ - 2 + 4 + n).to_bytes(2, "big") + frame[at_ + 2:] + b"\x7f\x01" + n.to_bytes(2, "big") + bytes(n)
        elif SPEC and frame[12:15] == OGM and frame[22:28] == bytes(self.mac(name).bytes) and name in SUBS:
            at_ = 30; l = len(frame) - at_ - 2 + 8   # a host's own IPv4 address
            frame = frame[:at_] + l.to_bytes(2, "big") + frame[at_ + 2:] + b"\x7e\x01\x00\x04" + bytes(4)
        super()._send_on(link, name, iface, frame)
airn, sean = ["base", *DR, *air.values()], [*SUBS, *sea.values()]
def tr(n):
    if n in airn: return (1000, 10_000)
    return tuple(t * SLOW for t in SEA_TR) if n in box else SEA_TR
sim = Sim([Node(n, mobility=m, trickle=tr(n), tx_keepalive_interval_ms=KA * 1000 if KA and n in sean else None) for n, m in at.items()],
    [Link(tuple(airn), radio, name="air", medium=Medium(FixedRate(1e6, overhead_bytes=40), csma=ESP_NOW), tx_delay_s=0.0),
     Link(tuple(sean), AcousticChannel(), name="sea", medium=Medium(FixedRate(10_000.0, overhead_bytes=60)), tx_delay_s=0.0)],
    seed=seed, timing="arrival")
macs = {bytes(sim.mac(n).bytes): n for n in at}
now = lambda: sim.env.now / 1000.0
def table(n):
    """{destination: (tq, seqno, fresh)} as node n's router holds it."""
    out = {}
    imax = tr(n)[1]
    for r in sim.driver(n).originator_table():
        d = macs[bytes(r.originator.bytes)]
        iv = max([p.interval_estimate_ms for p in r.paths] or [0]) or imax
        out[d] = (sim.tq_to(n, d) or 0, r.last_seqno, sim.env.now - r.last_heard_ms <= 3 * iv)
    return out

HYST = 20
class Net(JoinedMeshes):
    def __init__(s, *a, **k):
        super().__init__(*a, **k)
        s.by = {}; s.pick, s.vip, s.gone, s.cleared, s.refuted, s.refutes = {}, {}, defaultdict(dict), {}, {}, 0
        s.last_via, s.vias, s.changes, s.used = {}, defaultdict(list), Counter(), {}
        s.handed = 0; s.nogw = Counter()
        for n in at: sim._local_hooks[n].insert(0, s.control(n))
    def _watch(s): pass
    def air_ok(s, b): return sim.is_up(air[b])
    # --- adverts
    def says(s, node):
        b = box[node]
        if node == sea[b]:
            if not sim.is_up(air[b]): return False
            t = table(air[b]).get("base"); return bool(t and t[2] and t[0] > 0)
        if not sim.is_up(sea[b]): return {}
        t = table(sea[b]); return {x: t[x][0] for x in SUBS if x in t and t[x][2]}
    def best(s, node, key, score):
        """The best-scoring buoy node, kept unless another is clearly better."""
        t = table(node); c = {}
        for d, (tq, seq, fresh) in t.items():
            if d not in box or box[d] == box.get(node) or not fresh or tq == 0: continue
            v = score(d, tq, sim.said.get((d, seq)))
            if v is not None: c[d] = v
        g = {d: v for d, v in s.gone[node].items() if d in t and t[d][2] and t[d][1] <= v}
        if GUARD and len(g) >= 3: g = {}   # that many at once is a split, or a lie
        for d in list(c):
            if d in g and t[d][1] <= g[d]:
                if HINT: c[d] -= 1000   # last resort, not struck off
                else: del c[d]
        if not c: return None
        top, cur = max(c, key=lambda d: (c[d], d)), s.pick.get((node, key))
        if cur in c and c[cur] + HYST >= c[top]: top = cur
        if cur != top: s.changes[now() >= EVENT_S] += cur is not None
        s.pick[node, key] = top; return top
    def to_air(s, node):            # a sub, or a buoy handing over
        if arm == "vrrp": return s.vip.get(node)
        return s.best(node, "up", lambda d, tq, say: tq if say else None)
    def to_sea(s, node, sub):
        if arm == "vrrp": return s.vip.get(node)
        if RET == "learned" and (g := s.last_via.get(sub)) is not None: return air[g]
        if RET == "relay" and node in box:  # a buoy knows every buoy's list, its own included
            own = (says := s.says(node)).get(sub, 0); t = s.best(node, sub, lambda d, tq, say: say[sub] if say and say.get(sub) else None)
            if t is None: return node if own else None
            d = sim.said.get((t, table(node)[t][1]), {}).get(sub, 0)
            return node if own + HYST >= d else t
        if RET != "advert": return s.best(node, "near", lambda d, tq, say: tq)
        return s.best(node, sub, lambda d, tq, say: say[sub] + tq / 10 if say and say.get(sub) else None)
    # --- forwarding
    def _route(s, node, packet, handing=False):
        dest = s._node_at[packet[16:20]]
        hop = dest
        if s._mesh_of[dest] != s._mesh_of[node]:
            hop = s.to_air(node) if s._mesh_of[node] == "sea" else s.to_sea(node, dest)
            if hop is None: s.nogw[now() >= EVENT_S] += 1; return
        sim.host_send(node, bytes(sim.mac(hop).bytes) + bytes(sim.mac(node).bytes) + b"\x08\x00" + packet)
    def _forward(s, gw, dest, frame):
        b = gw.name
        if arm in ("active+h", "active+hn", "active+d") and s._mesh_of[dest] == "air":
            t = table(air[b]).get(dest) if sim.is_up(air[b]) else None
            if not (t and t[2]):    # cannot deliver: another buoy might
                ttl = frame[_TTL_AT] - 1
                if ttl <= 56: return
                p = bytearray(frame[_IP_AT:]); p[8] = ttl; s.handed += 1
                return s._route(sea[b], bytes(p))
        if RET == "relay" and s._mesh_of[dest] == "sea" and macs.get(frame[6:12]) not in box:
            t = s.to_sea(air[b], dest)
            if t is not None and t != air[b]:   # over the air to the buoy nearest the sub, once
                p = bytearray(frame[_IP_AT:]); p[8] -= 1; s.relayed += 1
                return sim.host_send(air[b], bytes(sim.mac(t).bytes) + bytes(sim.mac(air[b]).bytes) + b"\x08\x00" + bytes(p))
        f = s.flow_of(frame)
        if f: s.vias[f].append(b); s.used[f[0]] = b
        if f and s._mesh_of[dest] == "air": s.last_via[sim._flows[f[0]].src] = b
        super()._forward(gw, dest, frame)
    def flow_of(s, frame):
        from wayfinder_sim.traffic import find_payload
        return find_payload(frame)
    # --- control messages: VRRP adverts, gratuitous ARPs, "that buoy is gone"
    def say(s, node, kind, *v, size=28):
        if sim.is_up(node):
            sim.host_send(node, b"\xff" * 6 + bytes(sim.mac(node).bytes) + b"\x08\x06" + (kind + struct.pack(">HI", *v)).ljust(size, b"\0"))
    def control(s, n):
        def hook(f):
            if f[12:14] != b"\x08\x06": return False
            k, (i, v) = f[14:18], struct.unpack(">HI", f[18:24])
            if k == b"GARP": s.vip[n] = (air if n in airn else sea)[B[i]]
            if k == b"HERE": s.gone[n].pop(sea[B[i]], None); s.cleared[n, i] = v
            if k == b"GONE" and REFUTE and n == sea[B[i]] and s.says(n) and now() - s.refuted.get(n, -1e9) >= 60:
                s.refuted[n] = now(); s.refutes += 1; s.say(n, b"HERE", i, v)
            sp = macs.get(f[6:12])
            if k == b"GONE" and CAP and s.capped(n, sp, sea[B[i]]): return True
            if k == b"GONE" and SPEC == 2:   # cancelled by any advert after this moment, whatever number was named
                t = table(n).get(sea[B[i]])
                if not t: return True
                v = s.gone[n][sea[B[i]]] = t[1]
            if k == b"GONE": s.by[n, sp] = sea[B[i]]
            if k == b"GONE" and v > s.cleared.get((n, i), -1) and v >= s.gone[n].get(sea[B[i]], 0): s.gone[n][sea[B[i]]] = v
            if k == b"VRRP" and n in box: V.heard(box[n], B[i], v)
            return True
        return hook
    notices = relayed = 0
    def in_force(s, n, d):
        """Whether n holds a notice about buoy node d that no newer advert has cancelled."""
        t = table(n).get(d); return bool(d in s.gone[n] and t and t[2] and t[1] <= s.gone[n][d])
    def capped(s, n, speaker, d):
        """One speaker has one notice in force at a time: a second name is ignored."""
        old = s.by.get((n, speaker)); return old not in (None, d) and s.in_force(n, old)

class Vrrp:
    """RFC 5798, one group for both sides (a box with a dead radio is in FAULT)."""
    def __init__(s):
        mid = Vec3(6000, 4500, 0); order = sorted(B, key=lambda b: at[air[b]].at.distance_to(mid))
        s.prio = {b: 250 - 10 * i for i, b in enumerate(order)}
        s.master = dict.fromkeys(B, False); s.due = {b: s.down(b) for b in B}; s.count = []
        for b in B: sim.env.process(s.run(b))
    def down(s, b): return now() + 3 + (256 - s.prio[b]) / 256
    def ok(s, b): return sim.is_up(air[b]) and sim.is_up(sea[b])
    def heard(s, b, frm, prio):
        if s.master[b] and prio < s.prio[b]: return
        s.master[b] = False; s.due[b] = s.down(b)
    def run(s, b):
        r = Random(f"{seed}{b}"); yield sim.env.timeout(r.random() * 1000)
        i = B.index(b); garp = 0
        while True:
            if not s.ok(b): s.master[b] = False; s.due[b] = s.down(b)
            elif not s.master[b] and now() >= s.due[b]:
                s.master[b] = True; garp = now(); n = 0
            if s.master[b]:
                net.say(air[b], b"VRRP", i, s.prio[b], size=28)
                if now() >= garp:
                    net.say(air[b], b"GARP", i, 0); net.say(sea[b], b"GARP", i, 0); net.vip[air[b]], net.vip[sea[b]] = air[b], sea[b]
                    n += 1; garp = now() + (5 if n == 1 else 60)
            yield sim.env.timeout(1000 if s.master[b] else 100)

def notices():
    """A buoy that has lost the base for 10 s says so under water, twice. One
    whose air adverts have stopped (three intervals, about 30 s) is announced
    under water, twice, by the nearest live buoy that still reaches the base.
    At most one announcement of a buoy every five minutes from each speaker."""
    told, since = {}, {}
    def once(b, o, bad):
        if not bad: since.pop((b, o), None); return False
        since.setdefault((b, o), now())
        if now() - since[b, o] < 10 or now() - told.get((b, o), -1e9) < 300: return False
        told[b, o] = now(); return True
    def look():
        for i, b in enumerate(B):
            if not sim.is_up(sea[b]): continue
            ok = net.says(sea[b])
            if arm == "active+hn" and once(b, b, not ok): later(sea[b], i, max([q for (n, q) in sim.said if n == sea[b]] or [0]))
            if not ok: continue
            t = table(air[b]); live = [x for x in B if x == b or (air[x] in t and t[air[x]][2])]
            quiet = sum(air[o] in t and o not in live for o in B)
            if arm == "active+d" and quiet >= 3: continue
            if SPEC:
                for j, o in enumerate(B):
                    if o != b and once(b, o, air[o] in t and o not in live): sim.env.process(speak(b, j, o))
                continue
            for j, o in enumerate(B):
                if o != b and once(b, o, air[o] in t and o not in live) and min(live, key=lambda x: at[sea[x]].at.distance_to(at[sea[o]].at)) == b:
                    rec = table(sea[b]).get(sea[o]); later(sea[b], j, rec[1] if rec else 0)
    def heard(b):
        t = table(air[b]); return t, [x for x in B if x == b or (air[x] in t and t[air[x]][2])]
    def speak(b, j, o):
        """Wait 0 to 20 s by the quality of the route to the dead one, plus up to 5 s."""
        rec = table(sea[b]).get(sea[o])
        if not rec: return
        yield sim.env.timeout(1000 * ((20, 40)[SPEC == 2] * (1 - rec[0] / 255) + (5, 20)[SPEC == 2] * rngn.random()))
        for again in (0, 1):
            t, live = heard(b); quiet = sum(air[x] in t and x not in live for x in B)
            rec = table(sea[b]).get(sea[o])
            if not rec or o in live or quiet >= 3 or not net.says(sea[b]): return
            if not again and (net.in_force(sea[b], sea[o]) or net.capped(sea[b], sea[b], sea[o])): return
            net.notices += 1; net.gone[sea[b]][sea[o]] = rec[1]; net.by[sea[b], sea[b]] = sea[o]
            net.say(sea[b], b"GONE", j, rec[1], size=47)   # an advert with a gateway and a gone record
            yield sim.env.timeout(20_000)
    rngn = Random(f"{seed}:notices")
    def later(node, i, seq):
        def p():
            for w in (1, 20):
                yield sim.env.timeout(w * 1000); net.notices += 1
                net.say(node, b"GONE", i, seq); net.gone[node][sea[B[i]]] = seq
        sim.env.process(p())
    sim.every(5.0, look, start_s=300.0)

sim._local_hooks = defaultdict(list)
net = Net(sim, {"air": airn, "sea": sean}, [Gateway(b, {"air": air[b], "sea": sea[b]}) for b in B])
if arm == "vrrp": V = Vrrp()
if arm in ("active+hn", "active+d"): notices()
if NORELAY:
    # A buoy ignores another buoy's advert unless it came straight from it, and
    # its router forgets nothing else: approximated by not sending the re-flood.
    old = Sim._send_on
    def quiet(self, link, name, iface, frame):
        o = macs.get(bytes(frame[22:28])) if frame[12:15] == OGM else None
        if link.name == "sea" and name in box and o in box and o != name: return
        old(self, link, name, iface, frame)
    Sim._send_on = quiet

up, down = [], []
for k, s in enumerate(SUBS):
    up.append(net.stream(s, "base", rate_hz=1 / 60, start_s=TRAFFIC_S + rng.random() * 60, duration_s=END_S - TRAFFIC_S))
    down.append(net.stream("base" if k % 2 else rng.choice(DR), s, rate_hz=1 / 290, start_s=TRAFFIC_S + rng.random() * 290, duration_s=END_S - TRAFFIC_S))
def seaair(): return {n: (st.tx_airtime_s, st.tx_airtime_s + st.rx_airtime_s) for n in sean for st in [sim.radio_stats(n, link="sea")]}
def share(a, b, t): return round(100 * sum(b[n][0] - a[n][0] for n in sean) / t, 1), round(100 * median(b[n][1] - a[n][1] for n in sean) / t, 1)
q = dict(sample_interval_ms=60_000)
sim.run(until_s=750, **q); a0 = seaair()
sim.run(until_s=TRAFFIC_S, **q); a1 = seaair()
sim.run(until_s=EVENT_S, **q); a2 = seaair()
if arm == "vrrp": masters0 = sum(V.master.values())
used0 = dict(net.used)
uses = Counter(net.used[f.flow_id] for f in up if f.flow_id in net.used)
victim = uses.most_common(1)[0][0]
hit = {f.flow_id for f in up if net.used.get(f.flow_id) == victim}
if event in ("dies", "mute"): net.fail_gateway(victim, at_s=EVENT_S)
if event in ("forge", "forge1", "noise", "mute"):    # one node announces every buoy dead, each minute, one a second
    lies = [b for b in B if b != victim][:3]
    def forge():
        for i, b in enumerate(B):
            if event in ("forge", "noise") or (event == "forge1" and b == victim) or (event == "mute" and b in lies): sim.env.process(one(i, b))
    def one(i, b):
        yield sim.env.timeout(i * 1000 + 1)
        seq = max([q for (n, q) in sim.said if n == sea[b]] or [0]); net.say(SUBS[0], b"NOOP" if event == "noise" else b"GONE", i, seq)
    sim.every(60.0, forge, start_s=EVENT_S)
if event == "radio": sim.fail_node(air[victim], at_s=EVENT_S)
sim.run(until_s=END_S + 60, **q)
W = 300
def ratio(fl, a, b):
    r = [x for f in fl if (x := f.delivery_ratio(a, b)) is not None]; return round(100 * fmean(r), 1) if r else None
def hops(fl, a, b):
    h = [sum(x.sender in sean for x in f.hops(s)) for f in fl for s, t in f.sent if a <= t < b and s in f.received]
    return round(fmean(h), 2) if h else None
def side(p):  # which side of the split a sub is on
    return at[p].position(EVENT_S).x < 7500
out = dict(arm=arm, event=event, seed=seed, **opt, idle_sea_tx=share(a0, a1, 750)[0], idle_sea_busy=share(a0, a1, 750)[1], sea_busy=share(a1, a2, 1500)[1],
    up=ratio(up, 0, EVENT_S - 1), down=ratio(down, 0, EVENT_S - 1), up_hops=hops(up, 0, EVENT_S), down_hops=hops(down, 0, EVENT_S),
    lat=round(median([l for f in up for l in f.latencies_s()] or [0]), 1), gateways=len(uses), top_share=uses.most_common(1)[0][1],
    changes=dict(net.changes), nogw=dict(net.nogw), handed=net.handed, notices=net.notices, refutes=net.refutes, relayed=net.relayed,
    after=[ratio(up, EVENT_S + w, EVENT_S + w + W - .01) for w in range(0, 1500, W)], after_down=ratio(down, EVENT_S, END_S),
    hit=len(hit), hit_after=[ratio([f for f in up if f.flow_id in hit], EVENT_S + w, EVENT_S + w + W - .01) for w in range(0, 1500, W)],
    asym=round(100 * fmean(used0[u.flow_id] != used0[d.flow_id] for u, d in zip(up, down) if u.flow_id in used0 and d.flow_id in used0), 0), wall=round(time.time() - wall))
if arm == "vrrp": out.update(masters_before=masters0, masters_end=sum(V.master.values()))
if event == "split": out.update(near=ratio([f for f in up if side(f.src)], EVENT_S, END_S), far=ratio([f for f in up if not side(f.src)], EVENT_S, END_S))
print(json.dumps(out))
