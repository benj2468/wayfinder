"""PROTOTYPE for wf-dt0k, not for merging. Run from the repository root, with\n`WF_HOLD` naming the rule (see `variant` in `libs/batman/src/engine.rs`)."""

# ruff: noqa
import sys

sys.path.insert(0, "sim/scenarios")
import statistics as st
from concurrent.futures import ProcessPoolExecutor

from selective_forwarding import run_attack


def one(a):
    try:
        r = run_attack("selective forwarding", a[0], mac_seed=a[0] + a[1])
        return r.delivery_after, r.carried_share
    except RuntimeError as e:
        return str(e)


if __name__ == "__main__":
    with ProcessPoolExecutor(3) as ex:
        R = list(
            ex.map(one, [(s, o) for o in (0, 1000, 5000, 9000) for s in range(10)])
        )
    bad = [r for r in R if isinstance(r, str)]
    R = [r for r in R if not isinstance(r, str)]
    print(
        len(R),
        "delivered median",
        round(st.median(r[0] for r in R), 3),
        "carried median",
        round(st.median(r[1] for r in R), 3),
        bad[:2],
    )
