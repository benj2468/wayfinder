# wf-k3y5's measurements. Not for merging

This branch is an earlier fix for PR 574 (`63cd831d`) plus switches read from the
environment, for comparing rules in one build (`rule()` and `skip_keyless()` in
`libs/wayfinder/src/auth/mod.rs`).

The cache size is compiled in: `MAX_NEIGHBOR_KEYS` in `libs/wayfinder/src/auth/mod.rs`
and `neighbor_keys` of `default` in `libs/wayfinder/src/lib.rs`. This commit has 8;
set both to 16 for `keys16.jsonl`.

    uv sync --group sim --reinstall-package wayfinder-py
    WF_SKIP=1 WF_RULE=challenge .venv/bin/python key-cache/run.py dense 0
    python3 key-cache/summary.py key-cache/*.jsonl

`keys8-thread.jsonl` (`4f5515a4`) and `keys8-combo.jsonl` (that plus the
`poll_challenge` change, what PR 574 ends with) were built from those commits with
both constants set to 8, not from this branch. `WF_RULE` is only a label there,
and the two drop counts read 0 because those builds have no counters.
