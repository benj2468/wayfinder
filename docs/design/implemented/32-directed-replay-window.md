# Design 32: a replay window for directed frames

**Status:** Implemented — the pairwise replay guard in
`libs/wayfinder/src/auth/` accepts a late frame once, for one to two seconds
after it was overtaken. No wire change.

## Problem

The next hop accepted a directed frame only if its counter was strictly newer
than every one before it from that neighbor (#127). A frame overtaken by a newer
one was dropped. In the sim, a relay holding data for 300 ms while control
traffic passed cost an authenticated mesh about 15% of deliveries, and an open
mesh none (#126).

## Decision

An RFC 4303 §3.4.3 sliding window, per neighbor: the newest counter accepted and
a 64-bit map of the counters ending there. A directed or fan-out frame is
accepted if its counter is newer, or is inside the window, unspent and overtaken
recently. The tag or signature is checked first, so a forgery spends nothing.

- **A time bound, T = 1 s** (Ben's choice on #156). An overtaken frame is always
  accepted within T of being overtaken and never after 2T. The window alone
  bounds a held frame only by how much its sender transmits, which on a quiet
  link can be minutes. Per neighbor, the receiver notes the newest counter at
  the start of each T-long period of its monotonic clock, and on entering a
  period spends everything below the one noted a period earlier.
- **The clock must be current when a frame is verified.** The async drivers set
  it before sleeping, so they set it again when a frame wakes them. The tick
  driver already passes the current time.
- **T is fixed.** Learning it per link from traffic is possible future work.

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
jammed the receiver and recorded it) can be delivered once, if both hold:

- under 2 s have passed since this node first accepted something newer from that
  sender, and
- this node has accepted nothing from that sender 64 or more counters newer.

A frame already accepted is still refused. A held frame that nothing has
overtaken is accepted however old it is, exactly as before.

## An overtaken proof response (#155)

A response that is only reordered must not rewind the high-water: that would
reopen every counter accepted since. Each outstanding challenge records the
high-water at the moment it is issued. Within one boot session the response is
tagged after anything accepted by then, so:

- response counter **above** the mark: overtaken. The neighbor is proven, the
  counter is spent, the high-water stays.
- response counter **at or below** the mark: the counter started over. The
  high-water is re-anchored, as before.

A restarted peer's counter can land above the mark, if frames from its old
session are still accepted while the challenge is out. That round proves it
without re-anchoring, and its directed traffic stays refused until the next
round, whose mark covers the new counter. An attacker holding undelivered
old-session frames can repeat this, one newer frame per round. It could already
deny a restarted peer by injecting them after the re-anchor.

The mark costs 8 B per outstanding challenge.

## Alternatives

- **Require in-order delivery from `LinkT`.** UDP and the VPN carrier cannot
  promise it.
- **A 128-bit window.** Twice the state for a delay nobody has measured.
- **The window with no time bound.** Reordering needs tolerance for about a
  second, and the window alone also grants it for minutes.
- **A timestamp per counter.** Exact, but 64 times the time state.

## Cost

24 B per neighbor slot, 8 for the bitmap and 16 for the time bound: 192 B at 8
slots (WL55, F411), 1.5 KiB at the default 64, 24 KiB on the host profile. The
async drivers also set the auth clock once more for each received frame.

In the sim, a relay holding data while control traffic passed costs an
authenticated chain nothing at 300 ms or 1 s, and all of the held data at 5 s.
