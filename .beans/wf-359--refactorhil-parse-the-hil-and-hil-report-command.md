---
# wf-359
title: 'refactor(hil): parse the hil and hil-report command lines with clap'
status: todo
type: task
created_at: 2026-12-16T04:20:59Z
updated_at: 2026-12-16T04:20:59Z
---

🤖 **hil-engineer**: filed at Ben's request on #355 (review comment on `libs/wayfinder-hil/src/bin/hil.rs:102`).

## Problem

`hil` (`libs/wayfinder-hil/src/bin/hil.rs`) parses its arguments by hand: `discover`'s `--inventory/--sys/--leases` loop, and `flash` with or without `--check`. `hil-report` does the same. Every new flag means more hand-written matching and another usage string to keep in sync by hand. `clap` 4 with `derive` is already a workspace dependency (root `Cargo.toml`), and `wayfinderctl` uses it.

## The one thing to get right: exit codes

`hil flash` and `hil-report` use exit codes as a contract with the job (design 43 §4.7): **0** clean, **1** the firmware's fault, **2** the rig's or the job's fault. On a usage error clap exits with **2** by default, which is the rig-fault code. That is close to right for `flash`, which today reports an unknown argument as a rig fault (exit 2, plus a `### Flash: rig fault` section on stdout). It is wrong for `discover`, which exits 1 on any error. A switch must:

- parse with `try_parse` and map the error itself instead of calling `parse()`, so each subcommand keeps the exit status it has today. `--help` and `--version` stay at 0;
- keep `flash`'s markdown rig-fault section on stdout for a bad argument, because the job summary is built from it;
- pin these with tests on the binaries (each subcommand, with a bad flag, `--help` and no arguments).

## Scope

`hil` and `hil-report`. `hil-devices` takes no arguments. Nothing else changes: same subcommands, flags and env vars (`WAYFINDER_HIL_FIRMWARE`, `WAYFINDER_HIL_CONFIG`).

---

_Migrated from GitHub issue [#359](https://github.com/benj2468/wayfinder/issues/359), opened by app/crew-benj2468._
