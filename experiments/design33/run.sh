#!/usr/bin/env bash
# Reproduces design 33 section 4 for whatever engine is checked out.
# usage: experiments/design33/run.sh <failover-seeds>   (60 on main, 30 on #154)
set -euo pipefail
cd "$(dirname "$0")/../.."
uv sync --reinstall-package wayfinder-py
py=.venv/bin/python
for rule in any route adj hop never; do
  export WF_PRUNE_RULE=$rule
  echo "== $rule air"
  $py experiments/design33/measure.py "$PWD" air 2>/dev/null
  echo "== $rule chain"
  $py experiments/design33/chain.py 2>/dev/null
  echo "== $rule fail"
  $py experiments/design33/measure.py "$PWD" fail "$1" 2>/dev/null
done
