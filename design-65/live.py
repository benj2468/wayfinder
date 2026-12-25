"""Two simulated meshes joined by two ordinary Linux routers, with real ping."""
import contextlib, os, re, subprocess, sys, tempfile, time
from wayfinder_sim.channel import FreeSpacePathLoss
from wayfinder_sim.link import Link
from wayfinder_sim.live import LiveRun, TapPort
from wayfinder_sim.medium import WIFI_6M, FixedRate, Medium
from wayfinder_sim.mobility import Static, Vec3
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation
seed=int(sys.argv[1]); P=f"j{seed}"; CUT=20; DUR=45; TW=20
# host a -(relay)- routers x,y -(relay)- host b ; 450 m hops
where={"a":(0,0),"ar":(450,0),"xa":(900,-100),"ya":(900,100),"xb":(901,-100),"yb":(901,100),"br":(1350,0),"b":(1800,0)}
net={"A":["a","ar","xa","ya"],"B":["xb","yb","br","b"]}
nodes=[Node(n,mobility=Static(Vec3(*p,2.))) for n,p in where.items()]
R=FreeSpacePathLoss(tx_power_dbm=24.,max_range_m=700.,delivery_steepness=1.)
links=[Link(tuple(v),R,name=k,medium=Medium(FixedRate(6e6,overhead_bytes=30),csma=WIFI_6M),tx_delay_s=0.) for k,v in net.items()]
s=Simulation(nodes,links,seed=seed,timing="arrival")
for n in("xa","xb"): s.fail_node(n,at_s=TW+CUT)
s.run(until_s=TW)
sh=lambda c: subprocess.run(c,shell=True,check=True,capture_output=True,text=True).stdout
ip4={"a":"10.1.0.1","xa":"10.1.0.2","ya":"10.1.0.3","xb":"10.2.0.2","yb":"10.2.0.3","b":"10.2.0.1"}
tmp=tempfile.mkdtemp(); procs=[]
with contextlib.ExitStack() as st:
    ports={n:st.enter_context(TapPort(f"{P}{n}",s.mac(n),a+"/24")) for n,a in ip4.items()}
    ns=lambda n:f"ip netns exec {P}{n} "
    for r in"xy":  # one box, two mesh interfaces
        sh(f"ip -n {P}{r}b link set mesh0 down; ip -n {P}{r}b link set mesh0 name mesh1; ip -n {P}{r}b link set mesh1 netns {P}{r}a")
        sh(f"ip -n {P}{r}a addr add {ip4[r+'b']}/24 dev mesh1; ip -n {P}{r}a link set mesh1 up; {ns(r+'a')} sysctl -qw net.ipv4.ip_forward=1")
        o="y" if r=="x" else "x"; pr=150 if r=="x" else 100
        cfg="global_defs { vrrp_garp_master_refresh 10\n }\nvrrp_sync_group G { group { A\nB\n } }\n"
        for i,(g,sfx) in enumerate((("A","a"),("B","b"))):
            cfg+=f"vrrp_instance {g} {{ state BACKUP\n interface mesh{i}\n virtual_router_id {i+1}\n priority {pr}\n advert_int 1\n unicast_src_ip {ip4[r+sfx]}\n unicast_peer {{ {ip4[o+sfx]}\n }}\n virtual_ipaddress {{ 10.{i+1}.0.254/24\n }}\n }}\n"
        open(f"{tmp}/{r}.conf","w").write(cfg)
        procs.append(subprocess.Popen(f"exec {ns(r+'a')} keepalived -n -l -D -f {tmp}/{r}.conf -p {tmp}/{r}.pid -r {tmp}/{r}v.pid",shell=True,stdout=open(f"{tmp}/{r}.log","w"),stderr=subprocess.STDOUT))
    sh(f"ip -n {P}a route add default via 10.1.0.254; ip -n {P}b route add default via 10.2.0.254")
    ping=subprocess.Popen(f"exec {ns('a')} ping -D -i 0.1 -c {(DUR-10)*10} -W 1 10.2.0.1" if 0 else f"sleep 7; exec {ns('a')} ping -D -O -i 0.1 -w {DUR-9} 10.2.0.1",shell=True,stdout=subprocess.PIPE,text=True)
    w0=time.time(); rep=LiveRun(s,ports).run(DUR); 
    for p in procs: p.terminate()
    out=ping.communicate()[0]
    tr=[(float(m[1])-w0,int(m[2]),float(m[3])) for m in re.finditer(r"\[([\d.]+)\] \d+ bytes.*icmp_seq=(\d+) ttl=\d+ time=([\d.]+)",out)]
    ttl=re.search(r"ttl=(\d+)",out)
    seqs={q for _,q,_ in tr}
    gaps=[(b[0]-a[0],a[0]) for a,b in zip(tr,tr[1:])]
    print(f"seed {seed}: replies {len(tr)}, ttl {ttl and ttl[1]}, median rtt {sorted(t[2] for t in tr)[len(tr)//2] if tr else None} ms, longest gap {max(gaps) if gaps else None} (router cut at {CUT}), kept_up {rep.kept_up}")
    if not tr: print(open(f"{tmp}/x.log").read()[-1500:], out[-500:])
for p in procs: p.wait()
