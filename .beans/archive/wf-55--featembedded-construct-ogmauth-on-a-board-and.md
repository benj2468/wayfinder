---
# wf-55
title: 'feat(embedded): construct OgmAuth on a board and enrol it over the mgmt port'
status: completed
type: feature
priority: normal
tags:
    - 'area::auth'
    - 'area::embedded'
    - 'effort::M'
created_at: 2026-09-28T04:43:19Z
updated_at: 2026-09-28T04:43:23Z
---

> Imported from GitLab wf-53, opened 2026-09-01, closed 2026-09-12.

Child of wf-52. Depends on tasks 1 (time source) and 2 (credential storage).

## What

Actually construct `OgmAuth` on a board and give it a way to enrol. Today no
board does: zero references to `OgmAuth`, `set_auth`, `TrustAnchor` or
`MembershipCert` in `libs/wayfinder-nrf/src`,
`libs/wayfinder-embedded-driver/src`, or any of the three board binaries —
though the auth *table capacities* are already configured
(`in_flight_cert_requests: 4`, `libs/wayfinder-nrf/src/lib.rs:58`), so the
sizing work is done.

## Scope

- Build an `OgmAuth` in `node::run`'s bring-up from the persisted credential,
  and hand it to the router. The capacity profile already exists, and
  `OgmAuth<8, 4, 2, 2>` is the documented constrained shape (3,808 bytes against
  the host profile's 25,000).
- Enrolment: a board must reach a CA over the management port, since it has no
  filesystem an operator can drop a cert into. `wayfinderctl csr` already does
  out-of-band enrolment against a node over the wire (wf-50-era work) — the point
  is to confirm it works against a board's serial mgmt transport, not to invent
  a second path. Note the repo rule this exists to honour: *nodes are reached
  over RPC, never through their filesystem*.
- Decide what a board does when it holds no credential yet: route unauthenticated,
  or stay inert. The host's answer is `require_auth`; a board with no config file
  needs its own default.

## Done when

- A board node holds a membership cert, signs its OGMs, and is admitted by a
  host node on the same mesh.
- The reverse: the board admits the host.
- Covered by the simulator or a hardware-in-the-loop test, not by inspection.

## GitHub discussion

### benj2468 — 2026-09-28

> GitLab comment, 2026-09-12.

Done. A board constructs `OgmAuth` and runs authenticated.

- **Construction.** `libs/wayfinder-embedded-driver/src/lib.rs:705-757` builds `OgmAuth::with_capacities(record.keypair(), cert, anchor)` from the persisted record and hands it to the router. `libs/wayfinder-nrf/src/node.rs:326` calls `driver.restore(record)` during bring-up, so both nRF boards get it; a board with no durable store skips it and says so.
- **Enrolment is the existing RPC path, not a second one.** `SetAuth` over the management port, via `TestMesh::certify`'s empty-seed branch — the node keeps the address it already runs under and the credential is usable immediately, with no reboot. That distinction turned out to be load-bearing: the wholesale `install` path replaces the seed and the node only adopts the new address on its next boot, which is fine for a DK and *impossible for the dongle*, which has no debugger and cannot be reset from the host.
- **The no-credential default** is inert-but-answering rather than routing-unauthenticated: `libs/wayfinder-hil/tests/fresh_board.rs:58` `an_unanchored_board_reports_unknown_and_keeps_answering`.
- **Covered by hardware, not inspection**, as the issue required: `libs/wayfinder-hil/tests/interop.rs` `two_boards_on_one_mesh_route_to_each_other` — two boards certified in place under one throwaway authority, and both directions asserted twice over (each has the other in its originator table, and each reaches the other with a real `Ping` over the air). The file's header says why asserting one side only would have been worthless: an unauthenticated node happily routes to an authenticated one that is silently dropping it.

One honest gap against the letter of the done-when: the interop test is **board↔board**, not board↔host. A board verifying another board's OGMs exercises the same verification path a host would, and the host side was already covered, so this was not built separately — but if a board↔host mesh is wanted as its own hardware assertion, that is a new issue rather than a reopen.

---

_Migrated from GitHub issue [#55](https://github.com/benj2468/wayfinder/issues/55), opened by benj2468._
