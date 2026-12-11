# ruff: noqa
# Throwaway measurement script for design 47, not part of the sim.
import json
import statistics as st


def load(l):
    return {
        (r["field"], r["speed"], r["seed"]): r
        for r in map(json.loads, open(f"/tmp/feas/{l}.jsonl"))
    }


b, o = load("base"), load("offd")


def w(r):
    s = r["states"]
    reach = sum(v for k, v in s.items() if k != "unreachable")
    return s["working"] / reach


for f in ("default", "deep"):
    for sp in (0.0, 5.0):
        d = [w(o[(f, sp, s)]) - w(b[(f, sp, s)]) for s in range(30)]
        print(
            f,
            sp,
            f"mean {st.mean(d):+.4f} sd {st.stdev(d):.4f} se {st.stdev(d) / 30**0.5:.4f} worse_in {sum(x < 0 for x in d)}/30",
        )
