# wf-k3y5's measurements. Not for merging

This branch is PR 574 at `63cd831d` plus switches read from the environment, for
comparing rules in one build. `WF_RULE=challenge WF_SKIP=1` is the rule PR 574
ends with; `WF_RULE=data` is the one its first version had, `main` the old one.

The cache size is compiled in: `MAX_NEIGHBOR_KEYS` in `libs/wayfinder/src/auth/mod.rs`
and `neighbor_keys` of `default` in `libs/wayfinder/src/lib.rs`. This commit has 8;
set both to 16 for `keys16.jsonl`.

    uv sync --group sim --reinstall-package wayfinder-py
    WF_SKIP=1 WF_RULE=challenge .venv/bin/python key-cache/run.py dense 0
    python3 key-cache/summary.py key-cache/*.jsonl
