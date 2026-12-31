# Design 76 measurement (prototype, not for merge)

`PROTO231` picks the arm at process start (`libs/batman/src/engine.rs`, `proto231`):
0 is `main`, 1 sends and counts `OgmEcho` on an authenticated mesh, 2 is 1 with
every node whose last MAC byte is odd sending none (an old build).

```bash
uv sync --group sim --reinstall-package wayfinder-py
mkdir -p out
for a in 0 1 2; do
  PROTO231=$a uv run --group sim python libs/wayfinder-test/prototype/measure76/run.py 24 240 1 arrival > out/a$a.jsonl
done
D=$PWD/out/ python3 libs/wayfinder-test/prototype/measure76/paired.py 1 2
```

Use `tick` in place of `arrival` for the other timing.

The open-mesh control (design 76 §3): `OPEN=1` runs the same fields with
authentication off, and arm 3 keeps echoes sent and counted but never lets
them scale the rank (the term off). Compare arm 3 against arm 0:

```bash
for a in 0 3; do
  OPEN=1 PROTO231=$a uv run --group sim python libs/wayfinder-test/prototype/measure76/run.py 24 240 1 arrival > out/a$a.jsonl
done
D=$PWD/out/ python3 libs/wayfinder-test/prototype/measure76/paired.py 3
```
