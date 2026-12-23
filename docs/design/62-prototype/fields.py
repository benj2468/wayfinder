import sys,pickle
sys.path.insert(0,"/tmp/site/"+sys.argv[1]); sys.path[1:1]=["/home/user/wayfinder/sim/src","/home/user/wayfinder/sim/scenarios"]
import functools, mobility_sweep as M
field,speed,a,b,ka=sys.argv[2],float(sys.argv[3]),int(sys.argv[4]),int(sys.argv[5]),int(sys.argv[6])
if ka: M.Node=functools.partial(M.Node,tx_keepalive_interval_ms=ka)
out=[]
for s in range(a,b):
    m=M.run_field(M.draw_at_speed(s,speed,field=field),(200,2000),speed_m_s=speed,field=field)
    out.append((s,dict(m.states),m.frames_per_radio_s))
pickle.dump(out,open("mob_"+"_".join(sys.argv[1:])+".pkl","wb"))
