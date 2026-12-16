---
# wf-270
title: 'fix(ctl): --identity''s documented default seed is ignored unless --cert-from is given'
status: completed
type: bug
priority: low
tags:
    - 'area::ui'
    - 'effort::S'
created_at: 2026-12-10T06:51:22Z
updated_at: 2026-12-10T15:30:17Z
---

`wayfinderctl --help` says `--identity` "Defaults to `/var/lib/wayfinder/identity.seed`", which is what lets a client on the node's own host work with no flags (`ConnectArgs::DEFAULT_IDENTITY_PATH`). Outside one path it doesn't: on the HIL rig's NanoPi, with `wayfinder-tap` running and its seed at exactly that path,

```
$ wayfinder-ctl node-info
Error: no credential: pass --identity <seed-path>, or run `wayfinderctl login --user <name>`
$ WAYFINDER_IDENTITY=/var/lib/wayfinder/identity.seed wayfinder-ctl node-info
node 96:2f:ca:1c:97:33
...
```

## Cause

`build_endpoint` (`bins/wayfinder-ctl/src/lib.rs`) consults `identity_path()` — the flag-or-default — only on the `--cert-from` branch. The ordinary branch checks `cli.connection.identity` (the flag alone), and with no flag goes straight to the stored login session, so the default is never tried.

## Fix

Decide which is right and make help and behaviour agree:

- **Fall back to the default when no session is stored** (and the default file exists). Keeps an explicit `--identity` and a live session winning, and restores the "no flags on the node's own host" case the constant exists for. Probably this.
- Or drop the "Defaults to" sentence from the `--identity` help and say the default applies only with `--cert-from`.

## Failing test first

`build_endpoint` with no `--identity`, no stored session, and a seed at the default path resolves that seed rather than erroring. (The path is a constant, so the test likely wants it injectable, as the session `config_dir` already is.)

---

_Migrated from GitHub issue [#270](https://github.com/benj2468/wayfinder/issues/270), opened by benj2468._
