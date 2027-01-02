---
# wf-zpmf
title: 'feat(ci): fail when a fuzz workspace''s lockfile is stale'
status: todo
type: task
tags:
    - agent::infra
created_at: 2027-01-02T03:31:36Z
updated_at: 2027-01-02T03:31:36Z
---

CI passes `--locked` for the board workspaces but builds no `libs/*/fuzz` workspace, so a fuzz lockfile goes stale on any PR that changes a dependency of the crate it fuzzes. It has happened twice: `libs/wayfinder-linksec/fuzz` after #742 (fixed in #755) and `libs/ieee802154/fuzz` (filed as its own bug). A check needs no build: run `cargo metadata --locked --offline --format-version 1 >/dev/null` (or without `--offline` after a fetch) in each `libs/*/fuzz` and fail on a non-zero exit.
