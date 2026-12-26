# wf-22cc: the review's questions on #594, measured a second time

Simulation only. Not for merging. The scripts are kept as `.txt` so the formatter leaves them alone, since `hub.py` and the patches match exact text. Copy them to `target/` without that suffix and run them from the repository root.

- `patch.py KEYS`: instruments the tree and sets the key slots; `patch2.py`: the same with a cap per node (`SMALLCAP` for n0, `RESTCAP` for the rest). Then `maturin build` in `libs/wayfinder-py`, installed to `target/pKEYS` or `target/ph`.
- `WF_RULES`: `1` full while the cache is full, `2` full after a request, `f` full certificates always. `WF_TRACE=1` prints refusals, displacements and requests. `DRAW` re-rolls the channel only.
- `run.sh KEYS RULES LAYOUT SEED` runs `kcb.py`; `runh.sh h RULES room SEED` runs `hub.py`, with traffic both ways.
- `hub.jsonl`: `SMALLCAP=8 RESTCAP=64`. `sdense`, `s8`, `s64`: 16, 8 and 64 slots. `s64b`: 40 fresh seeds, and 8 draws of seed 59. `s32draws`: 8 draws of dense seed 32. `fates` says how packets were lost.
