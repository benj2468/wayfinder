# Design 65's measurements. Not for merging

This branch is `main` with PRs 564 and 568, plus three switches read from the
environment: `WF_CAP` (routes a node holds), `WF_KEYS` (neighbour keys it holds)
and `WF_LRU=1` (evict the least recently used key, not the first). A radio whose
second MAC byte is `0x16` holds 16 routes.

    uv sync --group sim
    WF_CAP=32 .venv/bin/python design-65/joined.py split 2 2 0 wifi [kill]

`jobs1` to `jobs5` list every run made and `*.jsonl` hold the results: `out.jsonl`
is jobs1 and 2, `out3.jsonl` jobs3, `keys_*.jsonl` jobs4 and 5. `sum.py` and `ks.py`
print the tables. `live.py SEED` (as root, with keepalived) pings through two real
Linux routers, `longflat.py SEED` shows route quality by distance, and `leak2.py`
puts two authenticated meshes on one channel. Two 240-radio joined runs in `jobs1`
failed for a harness limit (over 255 radios) and were rerun in `jobs3`.

`WF_HOP` sets the quality lost per hop (10 in the product). `longflat.txt` holds
`longflat.py` on two link strengths and with 10 and 3, seeds 0 and 1. `hop3.jsonl` is
the flat 240-radio mesh with 3 (`WF_HOP=3 BYDIST=1`, `WF_CAP=512` and `64`).

`shared.py` runs two meshes that share one provider, apart and with one radio in
range of both, with the same and with different mesh ids. `shared.txt` is its output.
