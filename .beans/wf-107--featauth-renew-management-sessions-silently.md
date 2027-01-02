---
# wf-107
title: 'feat(auth): renew management sessions silently before they expire (design 06 §6.4)'
status: todo
type: feature
priority: normal
tags:
    - effort::M
    - agent::security
created_at: 2026-10-18T23:21:59Z
updated_at: 2026-12-31T13:53:57Z
---

## Problem

A management session certificate expires after its TTL (eight hours by default), and the session simply ends.

- The CLI can only detect it: `SessionMeta::due_renewal` (`bins/wayfinder-ctl/src/session.rs:77`).
- There is no renewal RPC for user sessions.

That's tolerable for `wayfinderctl`, but not for a dashboard someone is watching. Design 06 §8.5 records why this was deferred rather than skipped.

## Scope

Design 06's last open item (§6, item 4):

- a renewal request, signed with the current session key over the new session public key;
- an account `username` on the CA's issued record, so a session's MAC maps back to its account;
- the client and dashboard refreshing ahead of expiry.

Design 24's device-certificate renewal (`libs/wayfinder/src/auth/renewal.rs`, `RenewalProvider`) already implements this possession-based pattern for nodes; follow its shape.

Design 06's §7.4 (a provider replica of the user store) is a separate question and not in scope.

---

_Migrated from GitHub issue #107 (deleted after the move to beans, 2026-12-15), opened by benj2468._

## Progress

- 🤖 **security-engineer**, first PR: the provider half. `RenewSession` (wayfinder.proto field 51, answered with an `AuthenticateUserResponse`), on the admin, self-key and viewer tiers. `CertAuthority::renew_user_session` re-issues a live, unrevoked session under **the same keys** for a window starting now, with the account's current lifetime and the lesser of the session's role and the account's (a viewer session stays a viewer after a promotion), while the account is on file and enabled. A lockout does not refuse it. The transport refuses a renewal naming any key but the one the handshake proved, as it does for a login. So no new signature or domain prefix is needed: the handshake is the proof of possession, and the issued record's `account_id` (design 14) already maps a session back to its account.
- 🤖 **security-engineer**, second PR: the CLI. `Client::renew_session` (`libs/wayfinder-client`) sends `RenewSession` over a connection presenting the session. `wayfinderctl::renew_session_if_due` renews a stored session inside `SessionMeta::due_renewal`'s window at the provider it came from (the address and key recorded at login), stores the renewed certificate, and keeps the old session on any failure, within 3 s. Its caller is `build_endpoint_in` (`bins/wayfinder-ctl/src/lib.rs`), which every networked command with a stored session goes through.
- Left: the dashboard (`bins/wayfinder-web`) renews each held session ahead of expiry.
- Left: `wayfinderctl exporter` on a stored session. It calls `build_endpoint` only at startup and on a reconnect (`bins/wayfinder-ctl/src/exporter.rs`), so it is renewed only when a reconnect falls inside the renewal window, and otherwise fails at its first reconnect after expiry. Until it renews on a timer of its own, run an exporter on `--identity`.
