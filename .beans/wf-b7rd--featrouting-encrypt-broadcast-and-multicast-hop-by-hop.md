---
# wf-b7rd
title: 'feat(routing): encrypt broadcast and multicast hop by hop'
status: in-progress
type: feature
priority: high
tags:
    - effort::L
    - agent::security
created_at: 2026-12-27T00:55:00Z
updated_at: 2026-12-31T13:53:57Z
parent: wf-w1rg
blocked_by:
    - wf-l5cy
---

🤖 Design 70 §3.1 and §3.3, design 27 §4.1. The router keeps the keys, and the driver core opens and seals, so the host, embedded and simulator drivers behave alike. It covers every frame with user data that is not already sealed end to end, and no routing message.

Done when:

- a broadcast relayed over several links is unreadable on each, and delivered once
- an outsider's or another mesh's broadcast is refused at the first hop. This completes wf-bc5t
- a silent mesh sends nothing extra, measured in the simulator, as is the airtime of a crowded LoRa channel in use
- revoking a neighbour changes the keys it held
- forged frames on a LoRa channel cause no more airtime than §3.3 says, in the simulator, and honest nodes still join
- after two revocations a minute apart on LoRa, every remaining neighbour's broadcasts are readable again without waiting for the budget's refill

## Progress

Done. `CentralRouter` owns the `LinkSec` keys; `wayfinder-driver-core`'s `receive_frame` and `protect_for` open and seal for the host, embedded and tick drivers. `wayfinder-tap` takes `encryption: {mode: strict|check}`. Broadcast, multicast and unicast are sealed on each hop, and routing messages are unchanged.

| Done when | state |
|---|---|
| relayed broadcast unreadable, delivered once | met (`wayfinder-test`, `encryption_tests.rs`) |
| outsider's or another mesh's broadcast refused at the first hop | met; wf-bc5t completed |
| silent mesh sends nothing extra; crowded LoRa airtime | met and measured (`sim/tests/test_encryption.py`): 157.1 s either way silent; 543 s plain, 568 s sealed in use |
| revoking a neighbour changes the keys it held | met |
| forged frames within §3.3's airtime, and honest nodes still join | **half met**: airtime holds (123.6 s quiet, 139.1 s attacked, 16.8 s allowed across four nodes); joining on a contended channel does not, with or without an attacker: wf-1q5e |
| two revocations a minute apart on LoRa | met in the collision-free harness only; wf-1q5e applies on a real channel |

Left: wf-1q5e, which needs a decision on the budget of design 70 §3.3.

Not done, and not checked:

- Encryption is the `encryption` Cargo feature of `wayfinder` and
  `wayfinder-embedded-driver`, which `wayfinder`'s `std` enables. No board
  does: wf-q8hw turns it on and pays for it then. Measured locally on the WL55
  (devShell nightly, against 4298f21b): flash +528 B, statics +40 B, deepest
  stack chain unchanged. The other boards were not built, CI's toolchain was
  not used, and no board has run this.
- `check` mode sends a neighbour that is not known to encrypt the sealed frame
  and then the plain one. It counts them
  (`CentralRouter::encryption_sent_plain`); reporting the count is wf-g3sx.
- The simulator tests were not rerun after the review fixes.
- Every unicast is sealed, also one whose inner type is `0x88B6`: the exemption belongs with end-to-end sealing (wf-t4nl).
- A sealed frame is 27 bytes longer. The default TAP MTU subtracts it and the multicast merge counts it; an explicit MTU, or a link's frame cap, is not adjusted.
- `check` mode forgets that a neighbour has sealed once its adverts time out.
- No `LinkSecClone` alarm. Status and CLI are wf-g3sx.

After #737's review tied a neighbour to its interface (`Membership::neighbor(iface, mac)`), the router keeps a bit per interface for each neighbour its own OGMs arrive on directly (`NeighborKeys::direct_ifaces`, set by `OgmAuth::note_direct_iface`). A bit is not cleared while the neighbour is still heard directly elsewhere (a `shortcut:` in `auth/mod.rs`).
