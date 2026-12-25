#!/usr/bin/env bash
# shellcheck disable=SC2016  # the inner shell expands them
# oneway.sh OUTDIR < jobs: one `NAME SEED TX_DBM ENV=...` per line, three at a time.
# Each writes OUTDIR/NAME-SEED.txt.
export OUT="$1" WF_CAP=512
mkdir -p "$OUT"
xargs -P 3 -L 1 bash -c 'n=$0 s=$1 tx=$2; shift 2; env "$@" .venv/bin/python sim/scenarios/longflat.py "$s" "$tx" > "$OUT/$n-$s.txt"'
