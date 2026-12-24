import sys
from e import *
from multiprocessing import Pool
def one(a):
    lb,lc,seed=a
    s=sim_("abcd",[(("a","b"),1-lb,250),(("b","d"),1-lb,250),(("a","c"),1-lc,180),(("c","d"),1-lc,180)],seed,None)
    f=s.stream("a","d",rate_hz=5,start_s=8,duration_s=290); s.run(until_s=300)
    return 100*f.delivery_ratio(8,60),100*f.delivery_ratio(60,297)
if __name__=="__main__":
    import pickle
    with Pool(1) as p:
        for c in((.05,.3),(.1,.4)):
            pickle.dump(p.map(one,[(*c,s) for s in range(300)]),open(f"st_{sys.argv[1]}_{c[0]}.pkl","wb"))
