# wf-22cc: lazy certificates with few key slots

Simulation only, against `main` at `d24e56ee`. Not for merging.

- `buildm.sh KEYS NAME`: build `wayfinder-py` with that many key slots; `LAZY=1` turns lazy certificates on. Paths are this container's.
- `kcb.py LAYOUT SEED` with `W=NAME`: one 60 s run of 30 radios (security's `key-cache/run.py`, plus kilobytes sent).
- `kct3.py`, `hook3.py`: list what overlapped each of n0's adverts.
- `owe-full-cert.patch`: the prototype. An accepted certificate request makes the originator send its full certificate on its next adverts. As saved it is variant `c`.
- `results.jsonl`: every run. `z` is unmodified, `f` full certificates, `a`, `b` and `c` the prototype with 1, 3 and 8 full adverts per request. The number is the key slots.
