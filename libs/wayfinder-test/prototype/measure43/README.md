# Design 46 §4 (first drafted as 43): how the tables were made (not for merge)

One build, this branch: `main` (`663cdbab`) plus the path-slot prototype in
`libs/batman/src/engine.rs`, selected at run time by `PROTO43`:

| `PROTO43` | rule on a full four-path table |
|---|---|
| 0 (unset) | `main`: drop the newcomer |
| 1 | take a stale slot only |
| 2 | take a stale slot, else displace the weakest unselected path if the newcomer's TQ is strictly higher |
| 3 | as 2, but the newcomer must lead by more than 16 |
| 4 | design 46 §3 as first proposed: eligibility before TQ, least-recently-heard ties, the cached `best_next_hop` protected |
| 5 | 4, plus §3 step 0 (only a current copy displaces) and the path `select_path` returns now protected |

The prototype counts (`wayfinder_py.proto43_counts`): full-table sightings,
displacements made, and displacements made on a copy whose contents are not
current (behind the high-water). In mode 4 the last is what §3 step 0 removes.
From the repository root:

```sh
uv sync --reinstall-package wayfinder-py   # the sim's extension does not rebuild on its own
P=libs/wayfinder-test/prototype/measure43; mkdir -p $P/out
for s in "0 67" "67 134" "134 200"; do set -- $s; uv run python $P/picks.py $P/out/picks-$1.json $1 $2 & done; wait
# merge the three into $P/out/picks.json ({"picks": {...}}), then:
for m in 0 1 2 3 4 5; do PROTO43=$m uv run python $P/run.py $P/out/m$m.json $P/out/picks.json & done; wait
uv run python $P/paired.py
```

Picks come from mode 0, so every mode streams the same pair on the same field.
The `34+41` columns are the same prototype on
`agent/routing/path-slot-measure-3441` (design 34 and 41's prototypes), run
with `PROTO166=1006`.
