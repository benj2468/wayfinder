# Design 66's measurements. Not for merging

`main` at 62fcfb67 with switches read from the environment:

- `WF_TTL=2`: the design's rule. (`WF_TTL=1` also rewrites the TTL of a re-flood
  to the chosen path's, which hides echoes; not proposed.)
- `WF_HOP=N`: TQ lost per hop, 10 in the product.
- `WF_MIX=1`: radios with an odd last MAC byte keep the old rule.
- `WF_KILL=1` (`longflat.py` only): 4 of the 5 radios in column 12 die at 62 s.

Build with `uv sync --group sim --reinstall-package wayfinder-py`. Then:

- `sim/scenarios/longflat.py SEED [TX_DBM]`: `lf*`, `s*` (24 dBm), `near*` (40 dBm),
  `mix*`, `k*` (killed). In `lfS-HOP-T` the last number is `WF_TTL`, 0 for off.
- `sim/scenarios/long_paths.py loops|flows|reroute OUT FIRST LAST OFFSET JOBS`, as in
  `run.sh`. Loops: seeds 0-39 at offset 0, 40-79 at 5000. Flows: 0-59 at 0. Reroute:
  0-39 at 0, 1000, 5000 and 9000, on the flows in `picks.jsonl`.
- `sim/scenarios/long_paths_sum.py long-paths base ttl h3 h3ttl`: the paired tables.
- `lora.py`: `crowded_lora.py`'s points, seeds 0-29.

Round 1's follow-up, all with `oneway.sh OUTDIR < jobs` (its header has the format):

- `WF_TTL=3`: the design's rule as amended: `WF_TTL=2`, and a re-flood at TQ 0 never
  carries a TTL above the chosen path's, less one. `cap/` and `lora-cap.jsonl` are
  the ordinary fields with it, to pair with `base/` and `lora-base.jsonl`.
- `WF_LOUD=12` (`longflat.py` only): 12 radios are heard 2,250 m away and hear
  nothing back from there. `WF_ONEWAY=0.3`: that share of neighbour pairs works in
  one direction only.
- `uneven/NAME-SEED.txt`: `loud-*`, `ow-*` (one-way), `still-*`, `strong-*` (40 dBm),
  `mix-*`, `loudmix-*`, `kill-*`; `off` is today, `ttl` is `WF_TTL=2`, `cap` is `WF_TTL=3`.
- `oneway_sum.py long-paths/uneven/loud-cap ...`: delivered/looped % by distance.
