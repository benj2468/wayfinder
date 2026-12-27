# One-hop revocations (design 68)

`build.patch` applies to #585 at `d9ace322`. It adds switches to a simulator
wheel and is not for merging. `oh.py` runs one JSON config per input line;
`cfg.py <set> <first seed> <last seed> [variants]` writes them (add `"rearm": 20`,
or 128 on LoRa, for the design's repair wait); `sum.py <files> <group keys>
[radios]` prints the tables. The `peers` set is 16 nodes in range of each other
with a table of 8 or 64 neighbours.

Variants: `585`, `strip6` (strip, 6 blind repeats), `hash` (strip, hash in
adverts), `hash_ka` (strip, hash in keep-alives), `none` (nothing revoked: the
nodes just switch off, so use only its first phase).

The results are the `*.jsonl.gz` files; unpack them first. `wait60_*` are the
`hash` runs with a first repair wait of 60 s instead of one `i_max`. `hash_ka` runs all
use 60 s.

Every stripping run asserts that no relayed OGM carries a revocation. The
results at `8f2149af` lacked that check and are wrong: a relayed OGM of at most 288 B waits in
the re-flood queue and left by a path the first prototype did not strip.
In rows from the corrected build, `n` holds, per node and phase: own OGMs, records in them,
relayed OGMs, records in those, other frames, and their bytes.

Airtime is worked out from frame lengths (`AIR` in `oh.py`). The prototype does
not sign the hash.

## The code as built (design 68 §4.1)

`built/` compares `main` at `bc12be15` (`main.jsonl.gz`) with steps 1 to 3 (`built.jsonl.gz`),
using `cfg.py main 0 10` and `cfg.py lora 0 10`. `jammed150.jsonl.gz` is one node jammed for 150 s,
100 seeds. `main.jsonl.gz` also has some `deaf` runs; its run was stopped before the rest. Both wheels had one extra line that turns on fingerprint certificates from the
environment (`LAZYC`). `lora_seeds.py <seeds>` runs the red team's busy LoRa scene with the jammer off.

`ble_before.jsonl.gz` and `ble_after.jsonl.gz` are step 4: `cfg.py ble 0 8 real`, full certificates only, on wheels
that cap links named `ble` at 270 B (the change to `libs/wayfinder-py/src/driver.rs` in `build.patch`). Rows with
`"hor": 1800` run the lossy four-revocation cases for 30 minutes.

`built/ble_routes.py` asks whether the capped hop loses routes meanwhile: 60 seeds, 160 s, `before` is `fa636861` and
`after` is `d625306b`. `steady`: share of samples without a route across the hop. `reboot`: the node at its far end restarts
with an empty key cache right after the revocation; the seconds until it has routes to all five nodes on the near side.
