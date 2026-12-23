import sys,pickle
from scenes import *
# usage: f.py variant n case
if __name__=="__main__":
    n=int(sys.argv[2]); c=eval(sys.argv[3])
    pickle.dump([go((c[0],(*c[1:],s))) for s in range(n)],open(f"{sys.argv[1]}_{sys.argv[4]}.pkl","wb"))
