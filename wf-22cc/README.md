# wf-22cc: lazy certificates with few key slots

Simulation only, against `main` at `d24e56ee`. Not for merging.

- `buildm.sh KEYS NAME`: build `wayfinder-py` with that many key slots; `LAZY=1` turns lazy certificates on. Paths are this container's.
- `kcb.py LAYOUT SEED` with `W=NAME`: one 60 s run of 30 radios (security's `key-cache/run.py`, plus kilobytes sent).
- `kct3.py`, `hook3.py`: list what overlapped each of n0's adverts.
- `owe-full-cert.patch`: full certificates after a request, no other rule. `neighbours-first.patch`: displace distant certificates first.
- `results.jsonl`: every run. `z` unmodified, `f` full certificates; `a`, `b`, `c` 1, 3 and 8 full adverts per request; `d` neighbours first, `e` that plus `a`; `g` full while the cache is full; `r` is `g` plus `c`, the fix. The number is the key slots. Ignore `hz16`, `hg16`, `hc16` here: the large node was not the common one.
- `mixed.jsonl`: `kcbh.py`, where the common radio has 64 slots (`hz` unmodified, `hg` as `g`, `hc` as `r`).
