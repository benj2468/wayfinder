# Design 62's measurements, round 3

Scratch code, removed in the next commit. Not for merge. Build as in
`0273d3f2`'s README; drop the `r3-` prefix before running (the scripts import
each other).

- `a-sink-3-no-send-back.patch`: Part A as recommended, against `166b7d30`.
  For §6.5's sweep, change the `saturating_mul(3)` in `path_late` and, for the
  drop floor, `MAX_MISSED_OGMS` in `path_stale`.
- `f.py <variant> <runs> <case> <label>`: §6.1 and §6.2. `sw.py` and `kl.py`
  tabulate the sweep and the keep-alive loops.
- `steady.py <variant>`: §6.5's healthy relay.
- `pk.py <variant> deep <m/s> <first> <last> <slow> [keepalive_ms]`: §6.4's
  real packets, tabulated by `pks.py`.
- `bk.py`: §3.1's backoff table, on arrival times alone. `mix.py`: §7's
  neighbours on a different schedule.
