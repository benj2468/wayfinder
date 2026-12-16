---
# wf-56
title: 'security(embedded): the live-identity lock is inert without a clock'
status: completed
type: bug
priority: low
tags:
    - 'area::auth'
    - 'area::embedded'
    - 'effort::S'
    - 'type::security'
created_at: 2026-09-28T04:43:26Z
updated_at: 2026-09-28T04:43:31Z
---

> Imported from GitLab wf-54, opened 2026-09-01, closed 2026-09-12.

Child of wf-52. Downstream of task 1 — the shape of the fix depends on what the
unclocked posture becomes.

## What

The live-identity lock landed for wf-50 refuses to replace a live member's
`ed_pubkey` with a different one, closing a measured 0/6-delivery denial of that
member's authenticated data plane. It is gated on a set clock:

```rust
// libs/wayfinder/src/auth.rs:2169
fn identity_conflict(&self, mac: Mac, ed_pubkey: &[u8; 32]) -> bool {
    let now = self.now_unix;
    if now == 0 { return false; }
    ...
}
```

So the rule is inert on any node that cannot judge certificate validity — which
today is every board. That was the deliberate choice in wf-50 (mirroring
`live_neighbor`'s zero-clock permissiveness would make an unclocked node refuse
a legitimate re-key *forever*), and it is correct given the alternatives
available at the time. It is latent rather than exploitable, because there is no
auth on embedded to attack yet — but the moment task 3 lands, it becomes real.

## Options

- If task 1 gives boards a usable wall clock, this closes for free — verify and
  close, no code.
- If it does not, the rule wants a release valve that is not the wall clock. The
  candidate is *recency*: pin the identity while the held entry has been
  re-verified within the last N seconds, judged on the shared uptime clock every
  target already has (`wayfinder-log`'s, which the alarm board reads). Costs a
  per-entry timestamp `NeighborKeys` does not carry — at 64 × 272 B that is a
  real budget on exactly the node it would protect, so it may argue for a
  smaller neighbour profile rather than a bigger struct.

## Also worth revisiting here

Two residuals recorded in `cache_neighbor`'s doc and design 09 §8.9, both
unchanged by this task but adjacent to it:

- The rule is **first-writer-wins**: at each release boundary (expiry,
  revocation, reboot, table-full eviction) the address is briefly open, and an
  attacker flooding beats a member on a Trickle cadence.
- The **table-full eviction branch** still takes a live slot without the identity
  check, bypassing the rule. Exploiting it costs a certificate per slot — a mass
  misissuance rather than the single one the rule is scoped to — and refusing to
  evict a live entry would mean a full table could never admit a new neighbour,
  which is a worse denial. Left deliberately; revisit if the profile shrinks.

## GitHub discussion

### benj2468 — 2026-09-28

> GitLab comment, 2026-09-12.

Closing on this issue's own first branch: **task 1 gave boards a usable clock posture, so this closes with no code of its own** — verified rather than assumed.

The rule is no longer gated on `now_unix == 0`. `libs/wayfinder/src/auth.rs:2729`:

```rust
fn identity_conflict(&self, mac: Mac, ed_pubkey: &[u8; 32]) -> bool {
    if !self.wall.judges_windows() { return false; }
    self.neighbors.iter().any(|n| {
        n.cert.mac == mac
            && !self.wall.proves_past(n.cert.not_after)
            && n.cert.ed_pubkey != *ed_pubkey
    })
}
```

`judges_windows()` is false only for `Clocked::Unknown` (`libs/wayfinder-auth/src/clock.rs:162`). A board that has been anchored sits at `AtLeast(floor)`, which judges windows — so the lock is **live on a board**, which is what this issue was about. And it stays live across a reset, because design 22 makes the floor durable.

The residual `Unknown` case is no longer the latent hole it was, because the two states now coincide: a board is `Unknown` exactly while it holds no credential, and installing one anchors the floor in the same act (`install_anchor`, `clock.rs:330`, taking `installer_unix.max(cert.not_before)`). A node with no credential has no authenticated data plane to deny, so there is nothing for the rule to protect there. The recency-based release valve the issue sketched — and the per-entry timestamp on `NeighborKeys` it would have cost, at 64 × 272 B on exactly the node that can least afford it — is not needed.

**The two residuals under "also worth revisiting" are unchanged and remain deliberate**, recorded where they were: first-writer-wins at each release boundary, and the table-full eviction branch taking a live slot without the identity check. Both are still the right call for the same reasons (refusing to evict a live entry means a full table can never admit a new neighbour, which is a worse denial; the eviction path costs a certificate per slot, i.e. a mass misissuance rather than the single one this rule is scoped to). See `cache_neighbor`'s doc comment and design 09 §8.9 — not lost by this closure.

---

_Migrated from GitHub issue [#56](https://github.com/benj2468/wayfinder/issues/56), opened by benj2468._
