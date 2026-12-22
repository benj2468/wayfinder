---
# wf-q2vd
title: 'fix(link-utils): reassembly mixes two messages when the message id wraps, and delivers repeats'
status: completed
type: bug
priority: high
tags:
    - area::embedded
created_at: 2026-12-22T04:05:00Z
updated_at: 2026-12-22T04:05:00Z
---

Found by reading `wayfinder-link-utils`, then reproduced on its `Reassembler`. It serves every fragmenting medium: LoRa (both kinds), IEEE 802.15.4 and BLE.

**Mixed messages.** A message that lost a fragment stayed in the table until four newer incomplete ones pushed it out. Its id comes round again after 256 frames, and the fragment left behind then completed the *new* message with old bytes. The result has a plausible length, and the right addresses if the header fragment was the new one. The other new fragment opened a slot of its own, so one lost fragment went on corrupting a frame every 256.

It is worst on a good link, where little else evicts the leftover. Two-fragment frames from one sender, ids counting up. Percentages are of frames sent:

| fragment loss | frames corrupted before | after |
|---|---|---|
| 0.1% | 0.90% | 0 |
| 0.5% | 0.55% | 0 |
| 1% | 0.21% | 0 |
| 3% and up | 0 | 0 |

On an authenticated mesh the tag or signature check drops the mixed frame, so a good frame is lost. On an open mesh the wrong bytes reach the host, and whatever checksum they carry is the only protection.

**Repeats.** A repeat of the fragment that completed a message counted as a new one. A one-fragment message was delivered once per copy, and a longer one left a slot nothing would fill. BLE advertising sends each fragment several times by design, and unicast has no deduplication of its own, so a relay would forward every copy. That last step is by reading; it needs a radio to observe.

## Summary of Changes

The reassembler gives up on a sender's incomplete message once it hears that sender's id more than 32 away. It also remembers its last few completing fragments, by key, index and a hash of the body, and ignores an exact repeat. The wire format is unchanged. It remembers as many completions as the medium has reassembly slots, at about 12 bytes each.

The loss table was measured with a throwaway program, not kept in the tree. The unit tests pin both behaviours.

**Not covered.** The rule needs the receiver to hear the sender move on. A sender that goes unheard until its id is back within 32 of the leftover, or restarts and reuses an id that close, can still have two messages joined. Both are much rarer than the steady-loss case measured above, by reasoning rather than measurement, and the `Reassembler` doc comment says so.
