---
# wf-53
title: 'feat(embedded): a trusted time source for a bare-metal node'
status: completed
type: feature
priority: normal
tags:
    - 'area::auth'
    - 'area::embedded'
    - 'effort::L'
    - needs-design
created_at: 2026-09-28T04:43:05Z
updated_at: 2026-09-28T04:43:09Z
---

> Imported from GitLab wf-51, opened 2026-09-01, closed 2026-09-12.

Child of wf-52. **The blocker** — the rest of that epic is downstream of this.

## What

A board sits at `now_unix == 0` forever: `set_time` has one production caller,
the host driver (`libs/wayfinder-driver/src/driver.rs:569`), and
`wayfinder-embedded-driver` has no `now_unix` at all.

At zero, `verify_cert` rejects every certificate a real CA issues —
`if now_unix < not_before { return Err(AuthError::NotYetValid) }`
(`libs/wayfinder-auth/src/cert.rs:303`) against `not_before = self.now_unix()`
(`libs/wayfinder-server/src/authority.rs:633`). No test catches this: every
fixture issues with `not_before = 0`.

So this is not "the board's clock is approximate", it is "the board refuses all
credentials". Nothing else in the epic can be built on top of it.

## Why it needs design

An nRF52840 has no RTC and no NTP. The options are not equivalent, and the
choice shapes the rest of the epic:

1. **Operator-set clock over the management API.** Simple, and the mgmt port
   already exists. But the clock then becomes attacker-relevant state on a link
   that may itself be authenticated by the credential the clock gates — the
   bootstrap ordering needs care.
2. **A coarse persisted counter** over `wayfinder-storage`, advanced from the
   uptime clock and checkpointed. Survives reset, drifts freely, cannot be
   trusted against a determined attacker — but "monotonic and roughly right" is
   enough for expiry if the windows are generous.
3. **Make "unclocked" a distinct posture** rather than time zero. Today
   `now_unix == 0` is overloaded: `live_neighbor` reads it as "everything is
   live", `evict_expired_neighbors` as "evict nothing", `verify_cert` as
   "before every window", and `identity_conflict` (wf-50) as "no opinion". A node
   that cannot judge time could say so explicitly and let each call site
   decide — honest, but it touches every one of them.

Precedent to reuse rather than reinvent: the host already distinguishes a
*trusted* clock from an untrusted one (`driver.rs:136` passes `0` when the clock
is not trusted) and raises `AlarmKind::ClockUnsynchronized`.

## Done when

- A board can verify a certificate issued by the real CA.
- A test covers `verify_cert` against a **non-zero** `not_before` under whatever
  the unclocked posture turns out to be — the gap that hid this.
- The chosen posture is recorded in a design doc.

## GitHub discussion

### benj2468 — 2026-09-28

> GitLab comment, 2026-09-12.

Done — design 20 (`docs/design/implemented/20-embedded-clock-independence.md`), landed as `a2d2cb5`, with the durable half in design 22 / `7e91bb5`.

The answer was **option 3**, and more than the issue asked for: rather than making the board's clock trustworthy, the posture became explicit and the *dependence* on it was removed. `Clocked` (`libs/wayfinder-auth/src/clock.rs`) is three-valued — `At(t)` (a vouched-for reading), `AtLeast(t)` (a monotone floor, which is what a board has), `Unknown` — and every call site that used to overload `now_unix == 0` now asks a predicate that says what it can actually prove: `proves_past`, `proves_before`, `proves_reached`, `judges_windows`. A floor proves expiry and never earliness (`clock.rs:530` `at_least_proves_expiry_but_never_earliness`), which is exactly the asymmetry that makes an unclocked node safe to route rather than inert.

Against the issue's own done-when list:

- **A board can verify a certificate issued by the real CA.** Yes. `install_anchor` (`clock.rs:330`) anchors the floor from `installer_unix.max(cert.not_before)`, so installing a credential carries the time with it — the bootstrap-ordering worry in option 1 is answered by the credential and the clock arriving in the same act.
- **A test against a non-zero `not_before`.** `libs/wayfinder-embedded-driver/src/lib.rs:1524` `cert_for(keypair, not_before)` is parameterised on it, and the hardware tier pins it on the RC-oscillator hardware the objection was about: `libs/wayfinder-hil/tests/clock.rs` — `set_time_anchors_forward_and_refuses_to_roll_back`, `a_reset_restores_the_credential_and_the_clock`, `an_installed_credential_is_adopted_across_a_reset`, `a_second_reset_does_not_move_the_floor_backwards`.
- **Posture recorded in a design doc.** Design 20, §4.2 for the posture and §4.4 for the board's monotone floor.

The checkpoint that survives reset — design 20 §4.5's hard prerequisite on wf-54 — shipped there; see that issue.

---

_Migrated from GitHub issue [#53](https://github.com/benj2468/wayfinder/issues/53), opened by benj2468._
