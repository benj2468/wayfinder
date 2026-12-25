Measurement scripts for wf-k3y5 (PR 574). Not for merging. Paths assume a
worktree at `/tmp/k/src`; edit `build.sh` and `sys.path` to match yours.

- `build.sh KEYS NAME`: a `wayfinder_py` wheel with the key cache capped at KEYS, in `/tmp/k/p_NAME`.
- `run.py WHEEL SEED N`: N radios on a jittered grid, `SP` metres apart (400; 100 puts all in range), on over 30 s.
- `late.py WHEEL SEED N`: one more radio joins a settled room (`SP=100`).
- `sybil.py WHEEL SEED N`: 20 identities in one spot join a working mesh; `sybil_late.py` measures 30 s later.
