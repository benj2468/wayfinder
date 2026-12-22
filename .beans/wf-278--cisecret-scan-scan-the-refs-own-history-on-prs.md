---
# wf-278
title: 'ci(secret-scan): scan the ref''s own history on PRs, and every branch on a schedule'
status: completed
type: task
priority: low
tags:
    - 'area::infra'
    - 'effort::S'
    - 'type::test-ci'
created_at: 2026-12-10T15:21:44Z
updated_at: 2026-12-22T01:55:00Z
---

`secret-scan` (`.github/workflows/ci.yml`) says it scans "every commit reachable from this ref", but it checks out with `fetch-depth: 0` (all branches) and runs `gitleaks git .`, whose default log options are `--all`. So a PR's scan covers **every branch on the remote**. One match on any branch fails every open PR. That happened with `b168db9` on `agent/hil/host-inventory`, where an RFC 8032 test-vector public key failed #273–#276, a docs-only PR among them.

Scanning every branch does catch something real: in a public repo, a secret pushed to *any* branch is already published. So the fix splits the job's two purposes rather than dropping one:

- **On PRs:** scan only the PR's history (`--log-opts=HEAD`, or `origin/main..HEAD` for speed), so a PR fails only for what it brings.
- **On a schedule** (and on push to `main`): scan every branch, as today. A hit there is someone else's branch to fix, not a red X on an unrelated PR.

Update the job's comment to say which is which.

---

_Migrated from GitHub issue #278 (deleted after the move to beans, 2026-12-15), opened by benj2468._

## Summary of Changes

A PR's `secret-scan` covers `HEAD^1..HEAD`, the commits it brings. Pushes to `main`, tags and dispatches still scan every branch, and `.github/workflows/secret-scan.yml` does the same daily.
