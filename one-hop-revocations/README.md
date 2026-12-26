# One-hop revocations (design 68)

`build.patch` applies to #585 at `d9ace322`. It adds switches to a simulator
wheel and is not for merging. `oh.py` runs one JSON config per input line;
`cfg.py <set> <first seed> <last seed> [variants]` writes them; `sum.py <files>
<group keys> [radios]` prints the tables.

Variants: `585`, `strip6` (strip, 6 blind repeats), `hash` (strip, hash in
adverts), `hash_ka` (strip, hash in keep-alives), `none` (nothing revoked: the
nodes just switch off, so use only its first phase).

The results are the `f_*.jsonl.gz` files; unpack them first.

Airtime is worked out from frame lengths (`AIR` in `oh.py`). The prototype does
not sign the hash.
