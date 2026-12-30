---
# wf-ppn5
title: 'fix(ci): images that jobs with secrets pull by tag can change under us'
status: draft
type: bug
priority: low
tags:
    - area::ci
    - area::infra
    - type::security
    - effort::S
created_at: 2026-12-30T11:13:48Z
updated_at: 2026-12-30T11:13:48Z
---

wf-r26t pinned the actions and `wrangler` that CI runs with secrets. The container images are still named by tags their owners can move:

- `deploy` (pushes to ghcr, and holds the sccache bucket's key): `docker/setup-buildx-action` starts `moby/buildkit:buildx-stable-1`, and `containers/Dockerfile` names `docker/dockerfile:1`, `rust:…-slim-bookworm`, `debian:bookworm-slim` and `gcr.io/distroless/cc-debian12`.
- `image` (pushes to ghcr): `rust:…-slim` in `containers/testenv.Dockerfile`.
- `secret-scan` and `lint-pr-title` (a read-only token): `zricethezav/gitleaks:v8.30.1`, and `commitlint/commitlint` with no tag at all.

**The trade-off, for Ben.** A digest also freezes Debian's security fixes in the shipped images until someone moves it.

1. Pin only the images that build: buildkit, the Dockerfile frontend, `rust` and the two linters. Leave `debian` and `distroless`, whose newest version is what a deploy should ship.
2. Pin everything, and add a scheduled job or Dependabot to move the digests.

Recommended: 1. It covers what runs with the most access, and needs no new automation.

Found by reading the files on 2026-12-30. Nobody has seen a tag moved maliciously here.
