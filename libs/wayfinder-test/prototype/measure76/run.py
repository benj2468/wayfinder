"""Design 76 prototype measurement: failing_fields' honest fields, signed mesh,
tracking off, one arm of PROTO231 per invocation. Prints one JSON line per seed."""

import json
import os
import sys
import time

sys.path.insert(0, "sim/scenarios")
import functools

import delivery_rank_shadow
from failing_fields import run_one

if os.environ.get("OPEN") == "1":
    # The open-mesh control: the same fields with authentication off.
    delivery_rank_shadow.mesh = lambda *_: None
from wayfinder_sim.sweep import run_over


def cell(key, to_s):
    seed, timing = key
    t = time.time()
    r = run_one(1, "honest", False, timing, seed, to_s=to_s)
    return [
        {
            "seed": seed,
            "timing": timing,
            "early": r.delivered_early,
            "late": r.delivered_late,
            "sends": r.sends_per_packet,
            "looped": r.looped,
            "secs": time.time() - t,
        }
    ]


if __name__ == "__main__":
    seeds, to_s, jobs = int(sys.argv[1]), float(sys.argv[2]), int(sys.argv[3])
    timings = sys.argv[4].split(",")
    keys = [(s, t) for t in timings for s in range(seeds)]
    runs, _ = run_over(functools.partial(cell, to_s=to_s), keys, jobs=jobs)
    for r in runs:
        print(json.dumps(dict(r, arm=os.environ.get("PROTO231", "0"))))
