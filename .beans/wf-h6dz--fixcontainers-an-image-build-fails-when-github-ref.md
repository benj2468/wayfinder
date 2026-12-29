---
# wf-h6dz
title: 'fix(containers): an image build fails when github refuses to serve the binstall script'
status: todo
type: bug
priority: normal
tags:
    - area::ci
    - area::infra
    - effort::S
created_at: 2026-12-29T01:04:14Z
updated_at: 2026-12-29T01:04:14Z
---

Two of 53 deploys from `main` failed (`ba85a629` and `ec820daf`), both because `raw.githubusercontent.com` answered 503 for the `cargo-binstall` install script. The dashboard image and those built after it (the static ones) were never published for those two commits, and `nightly` did not move to them.

`containers/Dockerfile` pipes that script into `bash` from the `main` branch of another repository, with no version and no hash, while building the dashboard image we publish. `containers/testenv.Dockerfile` does the same for the image that every container job runs in, and installs its tools with no version.

Download a pinned release of `cargo-binstall` (or of `cargo-leptos` itself), check its hash, and let `curl` retry.

Measured for wf-pttm: the 300 runs of `ci.yml` from 2026-12-24 19:19 to 2026-12-29 00:42 UTC.
