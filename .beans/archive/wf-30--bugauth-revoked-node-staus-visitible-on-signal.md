---
# wf-30
title: 'bug(auth): Revoked node staus visitible on "Signal quality"'
status: completed
type: task
created_at: 2026-09-28T04:41:09Z
updated_at: 2026-09-28T04:41:13Z
---

> Imported from GitLab wf-28, opened 2026-08-28, closed 2026-08-28.

![Screenshot_2026-08-27_at_6.57.19_PM](https://git.haganah.net/benj2468/wayfinder/uploads/4257016c67c5bb1fe634636975e318b1/Screenshot_2026-08-27_at_6.57.19_PM.png){width=835 height=318}![Screenshot_2026-08-27_at_6.57.48_PM](https://git.haganah.net/benj2468/wayfinder/uploads/b7529308c25750b2365278ee8127e8da/Screenshot_2026-08-27_at_6.57.48_PM.png){width=835 height=318}![Screenshot_2026-08-27_at_6.58.02_PM](https://git.haganah.net/benj2468/wayfinder/uploads/3625757bfb19f7a6707380c34a0a21a7/Screenshot_2026-08-27_at_6.58.02_PM.png){width=835 height=318}

## GitHub discussion

### benj2468 — 2026-09-28

> GitLab comment, 2026-08-28.

## Root cause analysis (for whoever picks this up)

Confirmed a real bug. Three things stack up.

**1. Link-quality accounting is deliberately pre-auth.**
`CentralRouter::handle_frame_with_metrics` updates the table for `frame.src` at
`libs/wayfinder/src/lib.rs:991`, before any auth gate. The comment above it states the
intent: *"Done before any further processing so even frames that the upper layers drop
still contribute their signal information."* There is no revocation check on that path.
`self.record_rx(...)` at `lib.rs:1004` sits in the same position, so a revoked node also
still contributes to rx throughput counters. The only pre-gate is `auth_locked()`, which
is about *this* node holding no cert — nothing about the sender.

**2. The only thing that removes rows runs on the periodic tick.**
`CentralRouter::ingest_revocation` (`lib.rs:905`) does the right thing on the routing
side: `revoke_originators` + `purge_stale`, so the originator entry goes
(`libs/batman/src/engine.rs:896`). Link-quality rows are then pruned by
`LinkQualityTable::retain_live` at `lib.rs:1628`, which drops rows whose neighbor is no
longer in the originator table. But that only runs on the periodic tick, and (1)
re-creates the row on the very next received frame. A revoked node that is still on the
wire and still transmitting gets its row deleted at each tick and reinserted milliseconds
later — so essentially every `GetLinkQualityTable` read sees it.

**3. No filter at the read.**
`RouterAdapter::link_quality_table` (`libs/wayfinder-server/src/adapter.rs:591`) maps
every row verbatim. (Contrast the security view at `adapter.rs:701`, which lists revoked
nodes *on purpose* — that one is correct as-is and should not be changed.)

## Scope note: "revoked" does not currently mean "silenced"

`is_revoked` is consulted in exactly three places, all control plane:

- OGM verification — `libs/wayfinder/src/auth.rs:1067`
- keepalive verification — `auth.rs:1191`
- cert-request handling — `auth.rs:1347`

Data-plane frames are not authenticated at all. From `lib.rs:1050`: *"Data-plane frames
(BCAST/UNICAST/MCAST) are NOT authenticated yet — an outsider can still inject them until
the pairwise data-plane tag lands."* So after revocation a node loses its routes (no OGM
accepted -> no originator entry -> cannot be a next hop, nothing routes *to* it), but
frames *from* it are still demuxed and delivered locally. Fully closing that is §4 of
`docs/design/09-mesh-auth-gaps.md` (the pairwise data-plane tag) and is **not** in scope
for this ticket.

## Suggested fix

Gate on the sender in `handle_frame_with_metrics`, before the link-quality/rx update at
`lib.rs:991`: if auth is enabled and `is_revoked(frame.src)`, `trace!("drop: revoked
sender")` and return `RxOutcome::empty()`. This needs a small accessor on `OgmAuth` —
`is_revoked` is currently private (`auth.rs:578`); `revoked_macs()`/`revocation_not_after()`
are already public and could serve.

Preferred over merely filtering at the adapter, because it also stops a revoked node from
biasing the egress-interface decision through `best_interface_for` (`lib.rs:2104`) and
from inflating rx throughput. Note this is a *link-source* check (`frame.src`), not an
originator check, so it does not depend on the data-plane tag work.

Two things to get right:

- `frame.src` is the link-layer sender, so this drops frames a revoked node *relays* as
  well as ones it originates. That is the intended reading of revocation, but worth a test.
- Do not gate cert-control traffic (CertReq/CertReply) on it if that would wedge a node
  trying to recover — check the interaction with the lazy-cert-distribution path before
  placing the gate.

**Test-first** (repo convention, see `CLAUDE.md` / the `tdd` skill). The failing test to
write first, in `libs/wayfinder/src/auth.rs` tests or `libs/wayfinder-test`: after
`ingest_revocation` for a MAC, feeding a frame from that MAC must leave
`link_quality_records()` without a row for it — today the row is (re)created.

## Relationship to wf-29

`RevokeNode` already tries to revoke the VPN peer alongside mesh membership
(`libs/wayfinder-server/src/transport.rs:1187`, `revoke_vpn_alongside_mesh`). Fixing wf-29
makes this symptom disappear for VPN-linked nodes — which is why pulling the node off the
tailnet by hand worked: it cut the transport, the frames stopped, and nothing re-inserted
the row. But this ticket still needs its own fix, because a revoked node on a shared radio
segment has no tunnel to be removed from.

---

_Migrated from GitHub issue [#30](https://github.com/benj2468/wayfinder/issues/30), opened by benj2468._
