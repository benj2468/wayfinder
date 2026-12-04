# Design 41 §4: how the tables were made (not for merge)

Four builds, each a commit on `agent/routing/design41-measure` or
`agent/routing/design41-measure-34`. All carry the sim changes of #226
(`agent/ml/trace-flow-loss` at `c8c9df97`, sim code only), which give
`Failure.lost_before` its per-packet causes.

| column | build |
|---|---|
| main | `main` (`4d2cc2f`) + #226's sim + this directory |
| 41 | the above + the reception-ratio prototype (`b5bae156`) |
| 34 | `main` column + design 34's prototype selection, mode 1006 |
| 34+41 | `41` column + design 34's prototype selection, mode 1006 |

Design 34's selection is the `select` change of
`agent/routing/frozen-tq-prototype` at `bb2f8ee3`, read from `PROTO166`;
run the 34 and 34+41 builds with `PROTO166=1006`. It is 0 (main's ranking)
when unset.

From the repository root, after checking a build out:

```sh
uv sync --reinstall-package wayfinder-py      # the sim's extension does not rebuild on its own
P=libs/wayfinder-test/prototype/measure41
uv run python $P/ab.py /tmp/r41-main.json --seeds 200                                   # main: picks each seed's flow
uv run python $P/ab.py /tmp/r41-proto.json --seeds 200 --picks /tmp/r41-main.json       # 41
PROTO166=1006 uv run python $P/ab.py /tmp/r41-d34.json --seeds 200 --picks /tmp/r41-main.json   # 34
PROTO166=1006 uv run python $P/ab.py /tmp/r41-both.json --seeds 200 --picks /tmp/r41-main.json  # 34+41

uv run python $P/paired.py /tmp/r41-{main,proto,d34,both}.json
uv run python $P/trace_seed.py /tmp/r41-main.json 103 10 45      # on the 41 build
```

`ab.py` here is a copy of `b5bae156`'s `prototype/ab.py`, so every build
runs the same harness.
