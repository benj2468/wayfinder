---
# wf-62
title: 'alarm: a fanned-out next-hop challenge raises unauthenticated_traffic against an honest neighbour'
status: completed
type: task
created_at: 2026-09-28T04:44:12Z
updated_at: 2026-09-28T04:44:14Z
---

> Imported from GitLab wf-60, opened 2026-09-10, closed 2026-09-11.

## Symptom

A node with more than one mesh interface raises `unauthenticated_traffic`
against its own honest, fully-enrolled neighbours **once per neighbour per
`seed_interval()`, forever**. Observed live: a USB-attached nRF52840 dongle
holding a steadily climbing alarm against the compose node —

```
unauthenticated_traffic  6e:87:51:58:09:40  x44  ~15s ago  body_len=18
```

incrementing every ~32 s, while the link itself is perfectly healthy:

```
5 probes attempted, 5 received, 0% loss
rtt min/avg/max/mdev = 0.145/0.393/0.541/0.137 ms
```

`body_len=18` is the tell: a 2-byte `BatmanNextHopChallengePacket` header plus a
16-byte nonce (`CHALLENGE_NONCE_LEN == TAG_LEN == 16`). It is a next-hop
challenge, and the rate is exactly `link schedule`'s 32000 ms.

## Cause

Three individually-correct behaviours compose into a false positive:

1. **`poll_due_challenges` emits every challenge on *every* interface**
   (`libs/wayfinder-driver-core/src/lib.rs:~971`). This is deliberate and well
   defended: `get_egress_interface` resolves through a link-quality table
   written on frame *receipt*, before any auth verdict, so letting the router
   choose where a challenge goes hands an attacker a DoS.
2. **The trailer is tagged with the destination's pairwise key** —
   `auth.tag_directed(dst, frame, trailer)` (`lib.rs:~477`).
3. **`strip_directed` runs at the very top of `handle_mesh_frame`**
   (`lib.rs:798`), verifying every directed frame from a neighbour *before*
   anything checks whether the frame is addressed to this node.

So on a node with interfaces A and B, a challenge aimed at the neighbour on A is
also emitted on B. The neighbour on B receives a frame tagged with a key it does
not hold, fails to verify it, and raises `UnauthenticatedTraffic` against a
peer that did nothing wrong.

Concretely here: the node's challenge candidates are `5e:94:…` (usb0) and
`b6:10:97:…` (vpn0) — `challenge_candidates` (`libs/batman/src/engine.rs:276`)
walks *every path's* `neighbor_ident`, not just chosen next hops, and `routes`
reports `PATHS=2` for every destination. The CA-bound challenge goes out usb0
too, where the dongle chokes on it every 32 s.

## Why it matters

Functionally benign — nothing is dropped that should have been routed, and the
alarm is `Severity::Info`. The damage is to the signal. `wayfinder-alarm`'s
design says an alarm system must not become the flood it reports; this makes
`unauthenticated_traffic` fire continuously in **normal operation**, so the one
alarm that would report a real attacker is permanently buried in expected noise.
An operator who sees this every 32 s learns to ignore it.

It is also not limited to the fan-out case. Any **shared medium** — a raw-L2
link on a real LAN segment, the LoRa broadcast medium, BLE advertising — means a
node routinely overhears its neighbours' unicasts addressed to *other*
neighbours, and each one takes the same path to the same false alarm.

## Suggested fix

Do not change the fan-out; it is load-bearing. Fix the receive side.

For legitimately forwarded traffic the link-layer `frame.dst` is *this node's*
MAC (it is the next hop); the BATMAN header's `dest` carries the final
destination. A frame whose link-layer `frame.dst` is neither this node nor a
group/broadcast address is therefore not for this hop at all — it is a fan-out
copy or shared-medium overhearing. Drop it at `trace!` **without** raising the
alarm, and keep the alarm for frames actually addressed to this node that fail
their proof.

Worth a test that a fanned-out challenge for a *third* neighbour, received on a
second interface, is dropped silently and raises nothing.

## Open question

The asymmetry is unexplained and may be a second finding: the compose node
raised this against the dongle exactly **once** (count=1, consistent with the
one-off restart re-anchor described in `required_proof`'s docs), while the
dongle raises it against the node every 32 s. If the dongle also relays for
`22:a4:…`/`96:19:…` over its radio, its own challenges to those should be
fanning out over USB and tripping the same false positive on the host — and they
are not. Either the dongle's only path neighbour is the host, or a
`link_may_tx` gate suppresses challenge tx on one of its links. Worth confirming
while fixing this, since it also decides whether the fix needs the board's
`LinkFeatures` path exercised.

---

_Migrated from GitHub issue [#62](https://github.com/benj2468/wayfinder/issues/62), opened by benj2468._
