---
# wf-fe99
title: 'fix(ci): an older run''s deploy can cancel a newer one, so nightly images miss main''s newest commit'
status: completed
type: bug
priority: high
tags:
    - area::infra
created_at: 2026-12-23T21:10:17Z
updated_at: 2026-12-24T03:23:26Z
---

Found by the 2026-12-23 repo audit, and **observed** on `main` with `gh run view`.

**Where.** `.github/workflows/ci.yml:978`, the `deploy` job's concurrency group `deploy-${{ github.ref }}`.

A deploy joins the group when its run's tests finish, not in merge order, and GitHub keeps one pending job per group.

**Seen on 2026-12-23.** Run 51372642312 (166b7d30) had its deploy cancelled at 16:01:08Z, while run 51372561428 (its parent, 9c9ccdd7) went on to deploy.

**Smallest fix**, both parts: group by `github.sha`, and tag `nightly` only when `git ls-remote origin refs/heads/main` still equals `$GITHUB_SHA`.

**Reproduced** by `test_deploys_of_two_commits_do_not_share_a_concurrency_group` in `scripts/tests/test_ci_workflow.py`. It covers the concurrency group, not the `nightly` tag.

## Summary of Changes

Each commit's deploy has its own concurrency group, so none displaces another. `nightly` is moved once all of a commit's images are pushed, and only if no newer commit on `main` has published its own. That replaces the suggested comparison with the head of `main`, which would have left `nightly` behind whenever the newest commit only edited `.beans/`, since that deploys nothing.
