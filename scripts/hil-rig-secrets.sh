#!/usr/bin/env bash
#
# Provision the HIL rig's secrets (nix/machines/hil-rig, design 43 §4.3) from
# your terminal straight onto the Pi, over SSH.
#
# Each secret is read with echo off and streamed into `install` on the rig
# through SSH's stdin. It never lands on this machine's disk, in an argv (so
# not in `ps`), or in shell history — and it never has to be handed to anyone
# else to type in for you.
#
#   ./scripts/hil-rig-secrets.sh [--inventory <hil.toml>]
#
# Prompts for, each skippable with an empty answer (the rig's copy is kept):
#
#   github-runner.token  A fine-grained PAT on this repository with
#                        "Administration: read and write". Checked against the
#                        GitHub API before it is written.
#   r2-read.env          A read-only R2 API token's access key id and secret.
#                        Checked by having the rig's Nix open the cache with it.
#
# Also, without prompting:
#
#   nix-cache.conf       From the NIX_CACHE_URL / NIX_CACHE_PUBLIC_KEY repository
#                        variables, when `gh` can read them.
#   hil.toml             The file given to --inventory, if any.
#
# Then restarts nix-daemon and the runner, and reports whether the runner came
# up and registered.
#
# Environment:
#   HIL_RIG_HOST   SSH destination of the rig (default root@wayfinder-hil)
set -euo pipefail

HOST="${HIL_RIG_HOST:-root@wayfinder-hil}"
REPO="benj2468/wayfinder"
STATE_DIR="/var/lib/hil-rig"

info() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33mwarn:\033[0m %s\n' "$*" >&2; }
die() {
    printf '\033[1;31merror:\033[0m %s\n' "$*" >&2
    exit 1
}

inventory=""
while (($#)); do
    case "$1" in
    --inventory)
        inventory="${2:?--inventory needs a file}"
        shift 2
        ;;
    -h | --help)
        sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//'
        exit 0
        ;;
    *) die "unknown argument: $1" ;;
    esac
done
[[ -z "$inventory" || -f "$inventory" ]] || die "no such file: $inventory"

# Read one value with echo off. Stripped of whitespace: a pasted token often
# carries a trailing newline or space, which would otherwise travel into an
# Authorization header and fail as a bare 401.
secret() {
    local prompt="$1" value
    read -rsp "$prompt: " value </dev/tty
    printf '\n' >&2
    printf '%s' "$value" | tr -d '[:space:]'
}

# Write stdin to $STATE_DIR/<name> on the rig with the given mode, root-owned.
put() {
    local name="$1" mode="$2"
    ssh -o BatchMode=yes "$HOST" \
        "install -m $mode -o root -g root /dev/stdin $STATE_DIR/$name"
}

info "checking SSH to $HOST"
ssh -o BatchMode=yes -o ConnectTimeout=10 "$HOST" "test -d $STATE_DIR" ||
    die "cannot reach $HOST, or $STATE_DIR is missing — is it running the hil-rig configuration?"

# --- GitHub runner PAT --------------------------------------------------------

echo
echo "GitHub runner token — a fine-grained PAT, repository $REPO only,"
echo "permission \"Administration: read and write\". Empty to skip."
pat="$(secret "PAT")"
if [[ -n "$pat" ]]; then
    # Listing the repository's runners needs exactly the permission registering
    # one does, so a 200 here is the check that matters. The header goes in on
    # stdin (`-H @-`) to keep the token out of curl's argv.
    status="$(printf 'Authorization: Bearer %s\n' "$pat" |
        curl -sS -o /dev/null -w '%{http_code}' -H @- \
            -H 'Accept: application/vnd.github+json' \
            "https://api.github.com/repos/$REPO/actions/runners")"
    case "$status" in
    200) info "PAT can administer $REPO's runners" ;;
    401) die "GitHub rejected the PAT (401) — mistyped, or expired" ;;
    403 | 404) die "the PAT cannot see $REPO's runners ($status) — it needs \"Administration: read and write\" on this repository" ;;
    *) die "unexpected answer from GitHub checking the PAT: HTTP $status" ;;
    esac
    printf '%s\n' "$pat" | put github-runner.token 0400
    unset pat
    info "wrote github-runner.token"
fi

# --- R2 read token ------------------------------------------------------------

echo
echo "R2 read-only API token for the Nix cache bucket. Empty to skip."
key_id="$(secret "Access key ID")"
if [[ -n "$key_id" ]]; then
    key_secret="$(secret "Secret access key")"
    [[ -n "$key_secret" ]] || die "an access key ID without its secret is not usable"
    printf 'AWS_ACCESS_KEY_ID=%s\nAWS_SECRET_ACCESS_KEY=%s\n' "$key_id" "$key_secret" |
        put r2-read.env 0400
    unset key_id key_secret
    info "wrote r2-read.env"
fi

# --- Non-secret files ---------------------------------------------------------

if command -v gh >/dev/null && url="$(gh variable get NIX_CACHE_URL -R "$REPO" 2>/dev/null)" &&
    key="$(gh variable get NIX_CACHE_PUBLIC_KEY -R "$REPO" 2>/dev/null)"; then
    printf 'extra-substituters = %s\nextra-trusted-public-keys = %s\n' "$url" "$key" |
        put nix-cache.conf 0644
    info "wrote nix-cache.conf from the repository variables"
else
    warn "could not read NIX_CACHE_URL/NIX_CACHE_PUBLIC_KEY with gh; left nix-cache.conf as it is"
fi

if [[ -n "$inventory" ]]; then
    put hil.toml 0644 <"$inventory"
    info "wrote hil.toml from $inventory"
fi

# --- Restart and verify -------------------------------------------------------

echo
info "restarting nix-daemon and the runner"
ssh -o BatchMode=yes "$HOST" 'systemctl restart nix-daemon github-runner-hil' ||
    warn "the runner did not start cleanly — see: ssh $HOST journalctl -u github-runner-hil -n 50"

# Open the cache the way the daemon will: with the provisioned credentials, at
# the provisioned URL. A wrong key fails here rather than as a confusing
# substitution miss on the first nightly run.
info "checking the rig can read the R2 cache"
ssh -o BatchMode=yes "$HOST" bash -s -- "$STATE_DIR" <<'EOF' ||
set -eu
dir="$1"
[ -f "$dir/r2-read.env" ] && [ -f "$dir/nix-cache.conf" ] || { echo "r2-read.env or nix-cache.conf missing"; exit 1; }
set -a; . "$dir/r2-read.env"; set +a
url=$(sed -n 's/^extra-substituters *= *//p' "$dir/nix-cache.conf")
nix store info --store "$url" >/dev/null
EOF
    warn "the rig cannot open the R2 cache — check r2-read.env and nix-cache.conf"

if ssh -o BatchMode=yes "$HOST" 'systemctl is-active --quiet github-runner-hil'; then
    info "runner service is active"
else
    warn "runner service is not active — see: ssh $HOST journalctl -u github-runner-hil -n 50"
fi

if command -v gh >/dev/null; then
    gh api "repos/$REPO/actions/runners" --jq '.runners[] | "\(.name)\t\(.status)\t\([.labels[].name] | join(","))"' 2>/dev/null |
        sed 's/^/    /' || true
fi
