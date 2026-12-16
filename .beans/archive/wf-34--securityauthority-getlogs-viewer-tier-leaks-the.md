---
# wf-34
title: 'security(authority): GetLogs (viewer tier) leaks the account roster that ListUsers is admin-gated to protect'
status: completed
type: bug
priority: normal
tags:
    - 'area::auth'
    - 'effort::S'
    - 'type::security'
created_at: 2026-09-28T04:41:29Z
updated_at: 2026-09-28T04:41:31Z
---

> Imported from GitLab wf-32, opened 2026-08-28, closed 2026-09-06.

Found by the 2026-08 red-team sweep (management-API review). Severity: **low-medium**.

`ListUsers` is refused to the Viewer tier (`libs/wayfinder-protos/src/rpc.rs:394`, restated `authz.rs:964`) with the reason that it "enumerates the accounts that can administer this mesh". But `GetLogs` is `[Admin, SelfKey, Viewer]` (`rpc.rs:287`), and the authority emits ~10 `info!`/`warn!` lines naming usernames and roles straight into the ring `GetLogs` serves:
`authority.rs:918` (role change), `:980` (enable/disable), `:1015` (password reset), `:1252` (invite minted, with `?role`), `:1410` (registration started / 2FA revealed), `:1520`, `:1799` (`warn!(%username, "drop: user authentication denied")`), `:1834`.

At the default `info` filter these are all in the ring, so a Viewer-tier session reconstructs the account roster, each account`s role, and every failed sign-in — the exact enumeration the admin gate on `ListUsers` exists to prevent. Two individually-correct tiers are inconsistent in combination.

## Fix
Either raise `GetLogs` to an admin-only tier, or move those account-administration lines from `info!` to `debug!`.

---

_Migrated from GitHub issue [#34](https://github.com/benj2468/wayfinder/issues/34), opened by benj2468._
