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
