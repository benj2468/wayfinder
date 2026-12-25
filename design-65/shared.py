# Two meshes of 4 radios sharing one provider (root key). Do they stay apart, and what joins them?
#   apart: same mesh id, no radio in range of both
#   roam:  same mesh id, one extra radio "r" in range of a4 and b1
#   roam2: as roam, but B has its own mesh id
from wayfinder_sim.channel import PerfectWire
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.topology import path
from wayfinder_sim.security import Mesh, Credential
A,B2=Mesh(mesh_id=1,root_seed=b"\1"*32),Mesh(mesh_id=2,root_seed=b"\1"*32)
a=[f"a{i}" for i in range(1,5)]; b=[f"b{i}" for i in range(1,5)]
def run(case,seed):
    mb=B2 if case=="roam2" else A
    roam=["r"] if case!="apart" else []
    nodes=[Node(x,credential=Credential(mesh=A)) for x in a+roam]+[Node(x,credential=Credential(mesh=mb)) for x in b]
    links=path(a,PerfectWire())+path(b,PerfectWire())
    if roam: links+=path(["a4","r","b1"],PerfectWire())
    s=Simulation(nodes,links,mesh=A,seed=seed)
    s.run(until_s=60)
    inside=sum(s.has_route(x,y) for g in (a,b) for x in g for y in g if x!=y)
    cross=sum(s.has_route(x,y) for p,q in ((a,b),(b,a)) for x in p for y in q)
    s.send("a1","b4",b"uni",20); s.send("a1","*",b"arp",20)
    s.run(until_s=65)
    got={}
    for x in a+b:
        while (p:=s.poll_local(x)) is not None: got.setdefault(x,[]).append(p)
    uni=any("uni" in str(p) for p in got.get("b4",[])); bc=sum(any("arp" in str(p) for p in got.get(x,[])) for x in b)
    s.revoke("a3",notify=["a1"]) if False else s.revoke("a2",notify=["a4"])
    s.run(until_s=125)
    kn=lambda g:sum(s.knows_revoked(x,"a2") for x in g if x!="a2")
    print(case,seed,f"routes inside {inside}/24, across {cross}/32; unicast a1>b4 {uni}; broadcast heard in B {bc}/4; revocation of a2 known in A {kn(['a3','a4'])}/2, in B {kn(b)}/4",flush=True)
for c in ("apart","roam","roam2"):
    for sd in range(3): run(c,sd)
