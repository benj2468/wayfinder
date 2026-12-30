---
# wf-h6dz
title: 'fix(containers): an image build fails when github refuses to serve the binstall script'
status: completed
type: bug
priority: normal
tags:
    - area::ci
    - area::infra
    - effort::S
created_at: 2026-12-29T01:04:14Z
updated_at: 2026-12-30T00:16:42Z
---

Two of 53 deploys from `main` failed (`ba85a629` and `ec820daf`), both because `raw.githubusercontent.com` answered 503 for the `cargo-binstall` install script. The dashboard image and those built after it (the static ones) were never published for those two commits, and `nightly` did not move to them.

`containers/Dockerfile` pipes that script into `bash` from the `main` branch of another repository, with no version and no hash, while building the dashboard image we publish. `containers/testenv.Dockerfile` does the same for the image that every container job runs in, and installs its tools with no version.

Download a pinned release of `cargo-binstall` (or of `cargo-leptos` itself), check its hash, and let `curl` retry.

Measured for wf-pttm: the 300 runs of `ci.yml` from 2026-12-24 19:19 to 2026-12-29 00:42 UTC.

## Summary of Changes

- Both Dockerfiles now fetch each prebuilt tool with `curl --retry`, at a fixed version, and check its hash before unpacking it. `cargo-binstall` is gone. CI builds `containers/testenv.Dockerfile` in the `image` job and `containers/Dockerfile` in `deploy`.
- In `containers/Dockerfile` this covers `sccache` and `zig` too, which `ADD` fetched with a hash but no retry, and the `wasm-bindgen` and `wasm-opt` that `cargo-leptos` used to download for itself with neither.
- `containers/testenv.Dockerfile` no longer installs `cargo-ndk` and `maturin`, which nothing in it runs. `uv` is pinned by version.
- `scripts/tests/test_container_tools.py` fails if a download skips the hash check, or if `wasm-bindgen` differs from `Cargo.lock`.
