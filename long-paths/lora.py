# ruff: noqa
import json
import sys

sys.path.insert(0, "sim/scenarios")
import crowded_lora as c

for i in (60, 300):
    for n in (4, 8, 14):
        for s in range(30):
            r = c.run_point(n, i, seed=s)
            print(
                json.dumps(dict(field=f"{n}@{i}", seed=s, offset=0, d=r.delivery)),
                flush=True,
            )
