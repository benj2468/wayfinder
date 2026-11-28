# Design 32: a replay window for directed frames

**Status:** Implemented — the pairwise replay guard in
`libs/wayfinder/src/auth/` accepts a late frame once. No wire change.

## Problem

The next hop accepted a directed frame only if its counter was strictly newer
than every one before it from that neighbor (#127). A frame overtaken by a newer
one was dropped. In the sim, a relay holding data for 300 ms while control
traffic passed cost an authenticated mesh about 15% of deliveries, and an open
mesh none (#126).

## Decision

An RFC 4303 §3.4.3 sliding window, per neighbor: the newest counter accepted and
a 64-bit map of the counters ending there. A directed or fan-out frame is
accepted if its counter is newer, or is inside the window and unspent. The tag or
signature is checked first, so a forgery spends nothing.

- **Width 64**, the RFC's recommended default and design 27's. The counter is one
  sequence for everything a node sends (design 17 §4.4), so frames to other
  neighbors use the window up too: a busy relay tolerates less delay than a quiet
  one.
- **Everything below the first counter is spent**, on a neighbor's first frame
  and after a proven restart. The receiver has no record of that range.
- **Keep-alives stay strictly increasing.** An overtaken keep-alive says nothing
  the newer frame did not.
- **A next-hop proof response not strictly newer still waits for its nonce.** A
  restarted peer's new counter can fall inside the window, and taking it as
  merely late would leave the high-water at the old session's value.

## What changes for an attacker

Before, a captured frame was dead once anything newer from its sender had been
accepted. Now a frame that was **never delivered** (the attacker held it, or
jammed the receiver and recorded it) can be delivered once, until this node
accepts a frame from that sender 64 or more counters newer. The distance is
measured from the newest counter accepted *here*, not the newest the sender has
issued. A frame already accepted is still refused. Time is not bounded: on a
quiet link that can take a long time, which was equally true of a held frame
when nothing newer had been accepted.

## Not covered

A proof response that is merely reordered, not from a restarted peer, still
rewinds the high-water to its counter. This is unchanged from before, and is
filed as
#155.

## Alternatives

- **Require in-order delivery from `LinkT`.** UDP and the VPN carrier cannot
  promise it.
- **A 128-bit window.** Twice the state for a delay nobody has measured.

## Cost

8 B per neighbor slot: 64 B at 8 slots (WL55, F411), 512 B at the default 64.
