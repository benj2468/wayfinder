#!/usr/bin/env bash
# shellcheck disable=SC2086
# $1 = label
out=/tmp/feas/$1.jsonl; : > $out
for f in default deep; do for sp in 0 5; do for s in $(seq 0 29); do
  uv run -q --group sim python sim/scenarios/feasibility/measure.py $f $s $sp >> $out
done; done; done
