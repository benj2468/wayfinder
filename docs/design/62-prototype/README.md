# Design 62's measurements

Scratch code, removed in the next commit. Not for merge.

1. For each patch, apply it to `166b7d30` in its own worktree, build
   `libs/wayfinder-py` with `maturin build --release`, and install the wheel
   with `pip install --no-deps --target /tmp/site/<name>`. Unpatched is `main`.
2. `run.py <name> <seeds> <case> <label>` writes `<name>_<label>.pkl`. A case is
   `("join", loss, keepalive_ms)` or `("relay", kill_s, loss, keepalive_ms)`:
   §6.1 uses 400 seeds, §6.2 600. `summary.py` tabulates them; edit its lists.
3. `fields.py <name> <default|deep> <m/s> <first> <last> <keepalive_ms>` is §6.4,
   tabulated by `fields_summary.py`.
4. `trace_loop.py <name>` prints the tables behind §6.3's longest loop.

Paths assume the repository at `/home/user/wayfinder` and output in `/tmp/exp`.
