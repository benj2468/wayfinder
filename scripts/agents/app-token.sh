#!/usr/bin/env bash
# Print a GitHub App installation token for $REPO, the identity the agents act
# as when AGENT_APP_DIR is set (see run-loop.sh). The token is scoped to that
# one repository, cached in $AGENT_HOME/app-token-<app id>-<repo> (mode 0600), and minted anew
# once fewer than 10 of its 60 minutes are left, so a 90-minute session never
# holds an expired one.
#
# AGENT_APP_DIR holds what `crew app create` saved: app.json (the App's id)
# and key.pem. The key never leaves this script; only the token is printed.
#
#   AGENT_APP_DIR=… AGENT_HOME=… REPO=owner/name app-token.sh
set -euo pipefail
dir=${AGENT_APP_DIR:?} home=${AGENT_HOME:?} repo=${REPO:?}
id=$(jq -er .id "$dir/app.json")
# Keyed by App and repo: pointing AGENT_APP_DIR or REPO elsewhere must not serve the old token.
cache=$home/app-token-$id-${repo//\//_}

# Bounded: every gh and git call in every session waits on this lock, so a
# stuck holder must not hang them all.
exec 8>"$cache.lock"
flock -w 60 8 || { echo "app-token: timed out waiting for $cache.lock" >&2; exit 1; }

now=$(date +%s)
if [[ -s $cache ]]; then
  read -r exp tok <"$cache"
  if ((exp - now > 600)); then
    printf '%s\n' "$tok"
    exit 0
  fi
fi

b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
header=$(printf '{"alg":"RS256","typ":"JWT"}' | b64url)
# iat is backdated a minute for clock skew; GitHub caps a JWT at 10 minutes.
claims=$(printf '{"iat":%d,"exp":%d,"iss":"%s"}' $((now - 60)) $((now + 540)) "$id" | b64url)
sig=$(printf '%s.%s' "$header" "$claims" | openssl dgst -sha256 -sign "$dir/key.pem" -binary | b64url)
jwt=$header.$claims.$sig

# The JWT goes to curl through a file descriptor, not argv: any local user can
# read another process's command line from /proc, and the JWT mints tokens.
api() {
  curl -fsS --max-time 30 -H @<(printf 'Authorization: Bearer %s\n' "$jwt") \
    -H "Accept: application/vnd.github+json" "$@"
}
inst=$(api "https://api.github.com/repos/$repo/installation" | jq -er .id) ||
  { echo "app-token: the App is not installed on $repo" >&2; exit 1; }
resp=$(api -X POST -d "{\"repositories\":[\"${repo#*/}\"]}" "https://api.github.com/app/installations/$inst/access_tokens")
tok=$(jq -er .token <<<"$resp")
exp=$(date -d "$(jq -er .expires_at <<<"$resp")" +%s)

umask 077
printf '%s %s\n' "$exp" "$tok" >"$cache.tmp"
mv "$cache.tmp" "$cache"
printf '%s\n' "$tok"
