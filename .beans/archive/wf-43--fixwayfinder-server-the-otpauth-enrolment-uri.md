---
# wf-43
title: 'fix(wayfinder-server): the otpauth:// enrolment URI interpolates an unvalidated username'
status: completed
type: bug
priority: low
tags:
    - 'area::auth'
    - 'effort::S'
created_at: 2026-09-28T04:42:23Z
updated_at: 2026-09-28T04:42:25Z
---

> Imported from GitLab wf-41, opened 2026-08-31, closed 2026-09-06.

Found while reviewing `bjc/web-join-details-and-register-qr` (the register-page QR code, wf-41). Severity: **low** — no untrusted input reaches it.

`totp_enrolment_uri` builds the `otpauth://` URI by plain interpolation, and there is no percent-encoding anywhere in the workspace:

```rust
// libs/wayfinder-server/src/users/store.rs:682
fn totp_enrolment_uri(issuer: &str, username: &str, secret: &[u8]) -> String {
    format!(
        "otpauth://totp/{issuer}:{username}?secret={}&issuer={issuer}&algorithm=SHA1&digits={}&period={}",
```

Nothing bounds or filters the username on the way in either. `check_name_available` (`libs/wayfinder-server/src/authority.rs:719`) rejects only an empty name, a taken one, and an already-invited one — no length, no charset. Neither `UserRecord::new` (`users/store.rs:448`) nor `UserInvite::new` (`:365`) adds one.

The codebase has already noticed the asymmetry from the other side: `bins/wayfinder-web/src/bundle.rs:80-86` bounds a username at 128 characters for an *uploaded* `.wfauth` file, and says in its own doc comment that "the authority puts no limit on a user name, so this is not a mirror of one".

## What goes wrong

A username containing `?`, `&`, `#`, `/` or `:` lands in the label and query components raw. A name like `x?secret=AAAA&issuer=Evil&` produces a URI carrying duplicate `secret=` and `issuer=` parameters, and an authenticator that takes first-wins enrols against the injected ones. The Key URI Format requires the label component to be percent-encoded; it isn't.

A username past ~2.3 kB is the second case. `bins/wayfinder-web/src/qr.rs` encodes at ECC Medium, which caps at 2,331 bytes, so `QrCode::encode_text` returns `DataTooLong`, `qr::svg` returns `None`, and the register page draws no code at all with nothing logged. The management request frame is 4 KiB (`libs/wayfinder-server/src/lib.rs:111`), so that length is reachable.

Either way the failure is silent, and it lands on the one step of registration that cannot be retried: the TOTP secret is shown once, and the invitation is spent by starting. The account's codes then simply never verify.

## What this is not

**Not a 2FA bypass.** The node validates submitted codes against the secret *it* stored, so an authenticator enrolled against an injected secret produces codes that fail. The outcome is a lockout, not an authentication that wrongly succeeds.

**Not attacker-controlled.** The username is chosen by an administrator — `CreateUser`, or the invite `create_user_invite` mints — never by the registrant, who is shown the name the invitation carries. This needs an admin to pick an unusual name, which is why it is filed P3 rather than higher.

## Fix

Percent-encode `issuer` and `username` in `totp_enrolment_uri` per the Key URI Format, and add a length and charset check to `check_name_available` so a name that cannot be rendered safely is refused at creation rather than at enrolment. A unit test with a `?`-bearing name pins it.

---

_Migrated from GitHub issue [#43](https://github.com/benj2468/wayfinder/issues/43), opened by benj2468._
