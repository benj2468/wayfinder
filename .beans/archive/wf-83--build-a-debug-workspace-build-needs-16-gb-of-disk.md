---
# wf-83
title: 'build: a debug workspace build needs ~16 GB of disk'
status: completed
type: task
priority: low
tags:
    - 'area::infra'
    - 'effort::S'
    - 'type::test-ci'
created_at: 2026-10-01T05:06:59Z
updated_at: 2026-10-03T16:03:12Z
---

A debug build of the root workspace plus `wayfinder-web` fills about 16 GB of `target/debug`, and the web dashboard's debug build alone reaches ~15 GB. On a machine with ~15 GB free, `just ci` fills the disk partway through `build-web`, and the linker fails with ENOSPC.

Setting `CARGO_PROFILE_DEV_DEBUG=0` keeps the same build and clippy coverage and fits comfortably; that's how #80 was verified.

**Options:**
- `debug = "line-tables-only"` in `[profile.dev]`, at least for dependencies (`[profile.dev.package."*"] debug = false`);
- have `just ci` build the web half in release only (its tests already run `--release`);
- note the disk requirement next to `just clean` in CLAUDE.md.

---

_Migrated from GitHub issue [#83](https://github.com/benj2468/wayfinder/issues/83), opened by benj2468._
