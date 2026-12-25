#!/usr/bin/env bash
# run.sh NAME WF_HOP WF_TTL(empty for off) loops|flows|reroute FIRST LAST OFFSET
export WF_HOP="$2"
if [ -n "$3" ]; then export WF_TTL="$3"; else unset WF_TTL; fi
mkdir -p "long-paths/$1"
cp long-paths/picks.jsonl "long-paths/$1/"
.venv/bin/python sim/scenarios/long_paths.py "$4" "long-paths/$1/$4.jsonl" "$5" "$6" "$7" 1
