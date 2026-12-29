#!/usr/bin/env bash
# Sign the store paths this job built and upload them to the binary cache.
#
# Run by `.github/actions/nix-cache-push`, which sets $CACHE_URL, $SIGNING_KEY
# and the bucket's credentials. $RUNNER_TEMP/nix-built-paths is the list that
# `.github/actions/nix`'s post-build hook wrote. A failed push is reported and
# never fails the job. Tested by the flake's `nix-cache-push` check.
set -euo pipefail

built="$RUNNER_TEMP/nix-built-paths"
if [ ! -s "$built" ]; then
  echo "nothing was built locally; nothing to push"
  exit 0
fi

key="$RUNNER_TEMP/nix-signing-key"
trap 'rm -f "$key"' EXIT
(umask 077 && printf '%s' "$SIGNING_KEY" >"$key")

# Built paths can have been garbage-collected or be a failed build's partial
# output list; keep only the ones that are really there.
mapfile -t paths < <(tr ' ' '\n' <"$built" | sort -u | while read -r p; do if [ -e "$p" ]; then echo "$p"; fi; done)

{
  nix store sign --key-file "$key" "${paths[@]}" &&
    nix copy --to "$CACHE_URL" "${paths[@]}" &&
    # `nix copy` skips a path the cache already has, so one that got there
    # unsigned would stay so, and every job would rebuild it. This adds our
    # signature, and only where the cached content is what we built;
    # `nix store sign --store` would sign whatever is there.
    nix store copy-sigs --store "$CACHE_URL" --substituter auto "${paths[@]}"
} || echo "cache push failed; not failing the job for it"
