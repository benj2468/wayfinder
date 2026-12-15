#!/usr/bin/env bash
#
# Run the HIL tests on the rig (design 43 §4.7). Packaged as `nix run .#hil`.
#
#   nix run .#hil -- [--flake <ref>] [--filter <nextest expr>] [--out <dir>]
#
# 1. Builds `wayfinder-hil-archive` for the rig's aarch64-linux: here when this
#    machine is one, otherwise on HIL_BUILDER through its store.
# 2. Copies it to the rig's store, as root (an operator key).
# 3. Starts it as `hil-run`, whose forced command runs it as a sandboxed,
#    one-at-a-time systemd job (`nix/machines/hil-rig/hil-run.nix`), and
#    streams the job's output.
# 4. Fetches the job's JUnit and summary into <out>/<job id>.
#
# Exits with the job's status: 0 clean, 1 failed, vacuous or recovered (`hil-report run`),
# 2 rig unhealthy (`hil-report health`), 75 the rig is busy with another job.
#
#   --flake    What to build (default `.`, this checkout). Any flake reference,
#              e.g. `github:benj2468/wayfinder/<sha>` for a commit.
#   --filter   A nextest filter expression for the run step. The default, on
#              the rig, leaves out only the host build-identity test until
#              hosts are deployed (design 43 §4.6); boards are flashed with the
#              archive's own firmware before every run.
#   --out      Where results go (default ./hil-results).
#
# Environment:
#   HIL_HOST     The rig (default wayfinder-hil)
#   HIL_BUILDER  An aarch64-linux builder to build on (default gantz)
set -euo pipefail

host=${HIL_HOST:-wayfinder-hil}
builder=${HIL_BUILDER:-gantz}
flake=.
filter=
out=./hil-results

while (($#)); do
    case "$1" in
    --flake)
        flake=${2:?--flake needs a flake reference}
        shift 2
        ;;
    --filter)
        filter=${2:?--filter needs an expression}
        shift 2
        ;;
    --out)
        out=${2:?--out needs a directory}
        shift 2
        ;;
    -h | --help)
        sed -n '/^# Run the HIL tests/,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//'
        exit 0
        ;;
    *)
        echo "hil: unknown argument: $1" >&2
        exit 64
        ;;
    esac
done

installable="$flake#packages.aarch64-linux.wayfinder-hil-archive"
echo "==> building $installable" >&2
if [[ "$(uname -s)-$(uname -m)" == Linux-aarch64 ]]; then
    archive=$(nix build --no-link --print-out-paths "$installable")
    from=()
else
    # Evaluated here, built and kept in the builder's store.
    archive=$(nix build --no-link --print-out-paths \
        --eval-store auto --store "ssh-ng://$builder" "$installable")
    from=(--from "ssh-ng://$builder")
fi
echo "==> $archive" >&2

echo "==> copying it to $host" >&2
nix copy --no-check-sigs "${from[@]}" --to "ssh-ng://root@$host" "$archive"

echo "==> running it on $host" >&2
stderr=$(mktemp)
trap 'rm -f "$stderr"' EXIT
status=0
# shellcheck disable=SC2029 # the command line is meant for the rig's gate
ssh -o BatchMode=yes "hil-run@$host" run "$archive" "$filter" 2> >(tee "$stderr" >&2) ||
    status=$?

id=$(sed -n 's/^hil-job: //p' "$stderr" | head -n1)
if [[ -n "$id" ]]; then
    mkdir -p "$out/$id"
    # shellcheck disable=SC2029
    ssh -o BatchMode=yes "hil-run@$host" results "$id" | tar -x -C "$out/$id"
    echo "==> results in $out/$id" >&2
fi
exit "$status"
