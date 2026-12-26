import json, sys
from itertools import product
which, lo, hi = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
V = sys.argv[4].split(",") if len(sys.argv) > 4 else ["585", "strip6", "hash", "hash_ka"]
def out(**c):
    for s in range(lo, hi): print(json.dumps({**c, "set": which, "seed": s}))
if which == "main":
    for t, l, z, k, v in product(["line8", "grid5", "dense4"], [0, .2, .4], [0, 1], [1, 4], V):
        out(v=v, topo=t, loss=l, lazy=z, nrev=k, radio="fast")
    for t, l, z, k in product(["line8", "grid5", "dense4"], [0, .2, .4], [0, 1], [1, 4]):
        out(v="none", topo=t, loss=l, lazy=z, nrev=k, radio="fast")
if which == "small":
    for t, k, v, g in product(["line8", "grid5"], [4, 8], V[:3], [0, 40]):
        out(v=v, topo=t, loss=.2, lazy=1, radio="fast", nrev=k, small="all", gap=g, hor=600)
if which == "ble":
    for l, k, z, v in product([0, .2, .4], [1, 4], [0, 1], sys.argv[4].split(",") if len(sys.argv) > 4 else V[:3]):
        out(v=v, topo="line8", split=4, loss=l, lazy=z, radio="fast", nrev=k)
if which == "lora":
    for t, l, z, k, v in product(["line5", "grid3"], [0, .2], [0, 1], [1, 4], V):
        out(v=v, topo=t, loss=l, lazy=z, radio="lora", nrev=k, air=1, ka=30000)
    for t, l, z, k in product(["line5", "grid3"], [0, .2], [0, 1], [1, 4]):
        out(v="none", topo=t, loss=l, lazy=z, radio="lora", nrev=k, air=1)
if which == "deaf":
    for t, d, v in product(["line8", "grid5"], [10, 60, 150], V):
        out(v=v, topo=t, loss=.2, lazy=1, radio="fast", nrev=1, deaf=d, hor=600)
if which == "miss":
    for t, l, v in product(["line8", "grid5"], [.4, .6], V[:3]):
        out(v=v, topo=t, loss=l, lazy=1, radio="fast", nrev=1)
if which == "mid":
    for l, k, v, g in product([0, .2, .4], [4, 8], V[:3], [0, 40]):
        out(v=v, topo="line8", loss=l, lazy=1, radio="fast", nrev=k, small="mid", gap=g, hor=600)
