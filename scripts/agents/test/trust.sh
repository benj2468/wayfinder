#!/usr/bin/env bash
# Regression test for run-loop.sh's trust rules, against fixtures served by a
# fake gh (test/trust/bin/gh). The fixtures stage the attacks a public repo
# invites:
#   #3  a fork PR on an agent/ml/ branch (a fork reports its own branch name)
#   #4  an agent/ml/ branch opened by a stranger
#   #1  a stranger's review carrying a forged `verdict=approve` marker, and a
#       stranger's comment after Ben's that would take the last word
#   #2  a stranger's comment after the App's reply
#   #1  also: a trusted review quoting a marker below its first line (the
#       marker must be the review's first line, one per review)
#   and a flood of 120 newer fork PRs, which must not push the agent PRs out
#   of the list the loop reads
# Expected: only #1 and #2 are agent PRs, #1's verdict is the principal's
# `changes`, and poke answers Ben's comment, not the stranger's.
#
#   scripts/agents/test/trust.sh        (needs bash, jq; no network)
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
agents=$(dirname "$here")
home=$(mktemp -d)
trap 'rm -rf "$home"' EXIT
export PATH="$here/trust/bin:$PATH" FX="$here/trust/fx" AGENT_HOME="$home" AGENT_STAGED="$agents" REPO_ROOT="$here" AGENT_REV=test

fails=0
check() { # <description> <expected substring or !forbidden> <actual>
  local what=$1 want=$2 got=$3
  if [[ $want == !* ]]; then
    [[ $got != *"${want#!}"* ]] && { echo "ok   $what"; return; }
  else
    [[ $got == *"$want"* ]] && { echo "ok   $what"; return; }
  fi
  echo "FAIL $what: wanted ${want} in:"
  printf '%s\n' "$got" | sed 's/^/       /'
  fails=$((fails + 1))
}

status=$(bash "$agents/run-loop.sh" status 2>/dev/null)
check "Ben's agent PR is tracked" "#1 " "$status"
check "the App's agent PR is tracked" "#2 " "$status"
check "a fork PR on an agent branch is not" "!#3 " "$status"
check "a stranger's agent branch is not" "!#4 " "$status"
check "a stranger's forged approval is ignored" "verdict=changes sha=aaaaaaa" "$status"
check "a marker quoted below a review's first line is ignored" "!ccccccc" "$status"
check "only trusted reviews' first-line markers count as rounds" "rounds=1" "$status"

poke=$(DRY_RUN=1 bash "$agents/run-loop.sh" poke 2>&1)
check "poke answers Ben's comment" "for Ben's comment at 2026-11-22T00:00:00Z" "$poke"
check "a stranger's later comment does not take the last word" "!2026-11-23" "$poke"
check "a stranger's comment does not start a run" "!2026-11-24" "$poke"

# The flood: 120 fork PRs, all newer than the agents' (gh lists newest first).
flood=$(mktemp -d)
cp "$FX"/*.json "$flood/"
jq '. + [range(1000; 1120) | {number: ., headRefName: "spam/\(.)", isCrossRepository: true, author: {login: "mallory"}, labels: []}]' \
  "$here/trust/fx/prs.json" >"$flood/prs.json"
status=$(FX=$flood bash "$agents/run-loop.sh" status 2>/dev/null)
rm -rf "$flood"
check "a flood of fork PRs does not hide Ben's agent PR" "#1 " "$status"
check "a flood of fork PRs does not hide the App's agent PR" "#2 " "$status"

if ((fails)); then
  echo "$fails trust check(s) failed"
  exit 1
fi
echo "all trust checks passed"
