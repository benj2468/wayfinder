# Two authenticated meshes on one channel: what crosses, and how big an advert is.
import dataclasses
from wayfinder_sim.channel import PerfectWire
from wayfinder_sim.medium import LoRaPhy, FixedRate
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.topology import shared_lan, path
from wayfinder_sim.security import Mesh, Credential
from collections import Counter
A,B=Mesh(mesh_id=1,root_seed=b"\1"*32),Mesh(mesh_id=2,root_seed=b"\1"*32)
n=[Node(x,credential=Credential(mesh=m)) for x,m in (("a1",A),("b1",B),("a2",A),("b2",B))]
s=Simulation(n,path(["a1","b1","b2"],PerfectWire())+path(["a1","a2"],PerfectWire()),mesh=A,seed=0)
s.send("a1","*",b"arp",20)
sizes=Counter(); s.on_frame("a2",lambda l,f:(sizes.update([(f[14],len(f))]),False)[1])
s.run(until_s=30)
print({(x,y):s.has_route(x,y) for x,y in (("a1","a2"),("b1","b2"),("a1","b1"),("b1","a1"))})
for x in ("a2","b1","b2"):
    while (p:=s.poll_local(x)) is not None: print(x,"got",p)
print("frames (type,len):",sizes.most_common(8))
for ln in (42,sizes.most_common(1)[0][0][1]):
    print(ln,"bytes; SF7 125k",round(LoRaPhy().airtime_s(ln)*1e3),"ms", "250k 15.4",round(FixedRate(250e3,6).airtime_s(ln)*1e3,1))
