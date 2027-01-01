#!/usr/bin/env bash
# Run one CI step unless a run with exactly the same inputs already passed.
#
#   ci-cached.sh <step> [--keep <path>]... <ci-input-hash.py args...> -- <command...>
#
# CI's skip-if-unchanged gate (see `.github/workflows/ci.yml`), for a job
# that does several independent things, like one build per board: each step
# gets its own input hash, so touching one board rebuilds that board alone.
#
# A pass marker is written under $CI_PASS_DIR only after <command> succeeds,
# and a failing command's exit status is passed through, so a failure is never
# cached. CI points $CI_PASS_DIR at a directory `actions/cache` restores and
# saves around the job; the default suits a runner with a persistent volume.
#
# `--keep <path>` names an output the step produces that later steps read
# whether or not this one ran: `build-stack-budget`'s footprint measurement,
# which the job's report needs from every board. It is saved beside the marker
# after a pass and restored on a skip; the inputs that produced it are the
# ones the hash covers, so it is the output a re-run would produce. A marker
# with no saved copy (written before the step kept anything) is a miss, not a
# skip, so the output is never silently absent.
#
# `CI_CACHED_ALWAYS=true` runs the command even over a marker, and still marks
# a pass: `test-rust` on `main` makes its coverage report every run, and that
# pass is what lets a PR with the same inputs skip.
set -euo pipefail

step="$1"
shift
keep=()
while [[ $# -gt 0 && "$1" == "--keep" ]]; do
  keep+=("$2")
  shift 2
done
hash_args=()
while [[ $# -gt 0 && "$1" != "--" ]]; do
  hash_args+=("$1")
  shift
done
[[ $# -gt 0 ]] || {
  echo "ci-cached.sh: missing -- before the command" >&2
  exit 2
}
shift

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
hash="$(python3 "$here/ci-input-hash.py" "${hash_args[@]}")"
mark="${CI_PASS_DIR:-/sccache/ci-passed}/${CI_JOB_NAME//:/_}/$step/$hash"

saved="$mark.keep"
kept_all() {
  local path
  for path in "${keep[@]}"; do
    [[ -e "$saved/$path" ]] || return 1
  done
}

if [[ "${CI_CACHED_ALWAYS:-}" != true && -e "$mark" ]] && kept_all; then
  for path in "${keep[@]}"; do
    mkdir -p "$(dirname "$path")"
    cp "$saved/$path" "$path"
  done
  echo "[$step] inputs unchanged since a passing run; skipping"
  exit 0
fi

echo "[$step] running"
"$@"
for path in "${keep[@]}"; do
  mkdir -p "$(dirname "$saved/$path")"
  cp "$path" "$saved/$path"
done
mkdir -p "$(dirname "$mark")"
touch "$mark"
