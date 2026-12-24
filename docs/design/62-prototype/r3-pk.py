import sys,pickle,random
v,field,speed,a,b,slow=sys.argv[1],sys.argv[2],float(sys.argv[3]),int(sys.argv[4]),int(sys.argv[5]),int(sys.argv[6])
ka=int(sys.argv[7]) if len(sys.argv)>7 else None
sys.path.insert(0,"/tmp/site/"+v); sys.path[1:1]=["/home/user/wayfinder/sim/src","/home/user/wayfinder/sim/scenarios"]
import mobility_sweep as M
out=[]
for s in range(a,b):
    d=M.draw_at_speed(s,speed,field=field); n=list(d.names); tr=(1000,32000) if slow else (200,2000)
    end,warm=(420,120) if slow else (120,20)
    sim=M.Simulation([M.Node(x,mobility=m,trickle=tr,tx_keepalive_interval_ms=ka) for x,m in zip(n,d.mobilities)],M.shared_lan(n,d.radio),seed=s,timing="arrival")
    r=random.Random(s); pairs=r.sample([(x,y) for x in n for y in n if x!=y],min(8,len(n)*(len(n)-1)))
    fl=[sim.stream(x,y,rate_hz=2,start_s=warm,duration_s=end-warm-1) for x,y in pairs]
    ch=[0]; last={}
    def probe(q):
        for x,y in pairs:
            h=q.next_hop(x,y)
            if last.get((x,y),h)!=h: ch[0]+=1
            last[(x,y)]=h
        return 0
    sim.record("c",probe); sim.run(until_s=end,sample_interval_ms=250)
    f={}
    for x in fl:
        for k,c in x.fates().items(): f[k]=f.get(k,0)+c
    out.append((s,f,ch[0]))
pickle.dump(out,open("/tmp/exp/pk_"+"_".join(sys.argv[1:])+".pkl","wb"))
