# 53 — Channel agility: leaving a jammed channel together

**Status:** Proposed. The rule in §4 runs in the simulator
(`sim/src/wayfinder_sim/agility.py`) and is measured in §2. Nothing here is on
a node yet.

**Scope:** a new `no_std` state machine beside the router (one per link), one
link-local BATMAN packet type, two defaulted methods on `LinkT`, a channel list
in `LinkConfig`, and an alarm kind. **Not touched:** the BATMAN engine's route
selection, OGM formats, any existing driver's framing. No new radio hardware,
and no clock shared between nodes.

---

## 1. Motivation

No node today notices that it is jammed, and no radio changes channel after
boot. One weak transmitter on the mesh's channel stops it for as long as it
stays on.

Ben's direction is anti-jam in software, on radios other people make. What such
a radio reliably offers is "change channel". The hard part is not changing
channel but doing it *as a mesh*: **the radio that is jammed is the one that
cannot hear the order to move.** If it leaves on its own it is cut off, and if
it stays it is jammed.

What helps is that jamming is one-sided. It drowns a *receiver*. The jammed
radio can still transmit, and neighbours out of the jammer's reach still hear
it. So the jammed radio is the one that gives the order.

This is channel surfing (Xu, Wood, Trappe and Zhang, *Channel Surfing and
Spatial Retreats*, WiSe 2004), which showed the idea on sensor motes. In that
paper a blocked node leaves silently, and the others learn of it by probing
neighbours that stopped answering and checking the next channel. Here the
blocked node calls out first; the probing survives as the fallback (§4.4, §4.5).

### 1.1 Why not hop all the time

Continuous hopping (`hopping_sweep.py`) needs every node to share a clock to a
fraction of a dwell, a radio that retunes in microseconds to milliseconds, and
flooding reworked around slots. Moving only when jammed needs none of these, so
it fits a Wi-Fi card, a LoRa module on AT commands and an 802.15.4 radio alike.
What it gives up: it pays an outage for every move, and a jammer that follows
keeps costing it one. The two can be combined later. This one comes first
because it works across radios.

## 2. What it does in simulation

`sim/scenarios/anti_jam_sweep.py`, forty random fields of 6 to 24 static radios
on sixteen channels at 1 Mbit/s, running the real router. The timings of §4 were
settled on seeds 0-11; the table is seeds 100-139.

| Attack | Response | Delivered during | Whole mesh on a clear channel | One mesh at the end |
|---|---|---|---|---|
| none | this design | 61.6% (61.5% without) | never left | 40/40 |
| one radio powers off | this design | 62.3% (62.4% without) | never left | 40/40 |
| weak jammer beside one radio | stay put | 35.2% | 0/40 | 40/40 |
| | each moves alone | 31.6% | 0/40 | **0/40** |
| | alone, then search | 33.0% | 0/40 | 31/40 |
| | **this design** | **59.1%** | **40/40, median 6.5 s, worst 7.5 s** | 40/40 |
| strong jammer over the whole field, one channel | stay put | 0.1% | 0/40 | 40/40 |
| | each moves alone | 54.4% | 37/40, median 5.5 s | 37/40 |
| | **this design** | **52.9%** | **40/40, median 6.5 s, worst 11.5 s** | 40/40 |
| the same, finding the mesh again every 15 s | stay put | 0.1% | | 40/40 |
| | each moves alone | 40.3% | | 37/40 |
| | **this design** | **36.2%** | | 40/40 |
| the same on all sixteen channels | stay put | 0.1% | not possible | 40/40 |
| | this design | 0.0% | not possible | 35/40 within 55 s; 40/40 within 95 s |

Before each attack the streams deliver about 61%: there are no link-layer
retries, and these fields are full of marginal links. In the 45 s of jamming, the
5 s before the alarm and the 1 s of announcing are most of what is lost.

Three things to take from it:

- **Announcing is what saves the lone jammed radio.** Moving alone is worse than
  staying jammed, because the radio is still gone after the jamming ends.
- **When every radio is jammed at once, moving alone does nearly as well**, and
  delivers slightly more by skipping the announcement. It still leaves radios
  behind in 3 fields of 40, and nobody can know in advance which attack it is.
- **Against a jammer on every channel this makes things slightly worse.**
  Staying put needs no regrouping. The rule scatters the mesh and takes a median
  of 9 s to collect it. That is the cost of not knowing the jammer is everywhere.

Not modelled: moving radios, a jammer over part of the channels, carrier sense
(§4.7), and forged or malicious moves (§6).

## 3. Goals and non-goals

**Goals**

- A mesh with any part jammed on one channel ends up whole on another, with no
  operator, no shared clock and no second radio.
- A mesh scattered by a jammer on every channel comes back together when it
  stops.
- Next to nothing on the air while nothing is wrong (at most 0.02% of the
  airtime in §2's undisturbed fields, from scouting after fading).
- One rule for every radio that can change channel; a radio that cannot is
  unaffected.

**Non-goals**

- **Beating a jammer that covers every channel.** Software cannot. The mesh
  should say so (§7) and regroup afterwards.
- **Beating a fast follower.** §2 gives the price: about 6 s of outage each time
  it finds the mesh.
- **Partly drowned radios.** A radio that still hears one neighbour raises no
  alarm (it does look around, §4.5). `jam_detect_sweep.py` shows a stricter rule
  false-alarms on fading links.
- **Moving radios.** Every field measured is static. A vehicle that drives out
  of earshot of everyone also raises the alarm, and since nobody hears it, it
  only starts a search. Phase 1 must measure mobile fields before a node ships
  this (§9).
- **Splitting the mesh on purpose**, with the jammed part on another channel and
  a bridge between them. One channel per segment keeps flooding as it is.

## 4. Design

### 4.1 Epochs and the plan

All members of a segment hold the same ordered **channel plan** of `N` channels.
An **epoch** is a `u32` counting moves; epoch `e` means channel `plan[e mod N]`.
The mesh starts at 0 and only goes up. **The higher epoch wins**, so two groups
that meet agree at once on which of them moves. No election, and no clock.

The plan's *order* comes from a secret (§6.2). Its *members* come from
configuration, because which channels are legal and usable depends on the radio
and the country.

### 4.2 The alarm

Each link keeps when it last heard each neighbour, from every frame that
arrives, not only OGMs. A node takes itself to be jammed when it held **two or
more neighbours and has heard none of them for `silence`** (2.5 times the
link's `i_max`: 5 s at the default 2 s). This is `jam_detect_sweep.py`'s rule
and setting.

With one neighbour, jamming and that neighbour powering off look identical. Such
a node goes looking (§4.4) but never announces, so it can cost itself a search
and cannot move the mesh.

### 4.3 Leaving

1. Send `ChannelState { epoch: e + 1 }` four times over one second, on the
   *old* channel.
2. Retune, and ask on the new channel whether anyone is there.

A node that hears an epoch above its own does the same two steps: **it passes
the announcement on before it follows it.** The move crosses the mesh as a
wave, about a second per hop at worst. A neighbour that the jammer also drowns
does not hear it, but it raises its own alarm at about the same moment and
picks the same channel, because the plan is shared.

A node already at a higher epoch answers a lower one with its own state, so a
node that missed a move is told on first contact. One answer is enough: a node
about to answer that hears another say the same thing stays quiet.

### 4.4 Searching

A node that hears nobody for `settle` (5 s) after a move, or that lost its only
neighbour, searches in rounds:

- first the last channel that worked, for 3 s;
- then the next few epochs, in random order, for 1 s each;
- then one channel from the rest of the plan, a different one each round.

On each it asks twice and listens. Only on the last channel that worked, and
only if it was jammed off it, does it then also repeat the announcement: it may
be surrounded by neighbours it cannot hear. It settles wherever it hears anyone.

Starting every round with the last channel that worked is what regroups a mesh
after a full-band jammer. Every node thrown off that channel shares it.

**Being sure.** Channels repeat every `N` epochs, so a node that finds the mesh
on a far channel knows where it is, not how often it has moved. It marks its
messages not `sure`, gives way to any node that is, and is followed by none. A
node that has just booted starts this way. Without this rule two radios that met
on a far channel held out against the rest with a higher, invented epoch: in 4
of 12 tuning fields they had not rejoined 55 s after the jamming stopped.

### 4.5 Scouting

Two groups can settle on different channels and each be content. So a node that
has moved, and is missing neighbours it was hearing when it left, leaves for one
second about every 20 s to ask on another channel. If it is ahead, those it
finds follow it home. If it is behind, it goes home, announces, and brings its
group.

The same trip covers a case the alarm misses. Two radios side by side can hear
each other through a jammer that has driven everyone else off. Neither is ever
silenced, so neither moves. A node that loses at least two neighbours, and half
of what it had, at once therefore scouts the next channel first. In 2 of 8
tuning fields under the blanket jammer this was the difference between a whole
mesh and a pair left behind.

### 4.6 The message

One link-local, single-hop BATMAN packet type, `ChannelState = 0x0f` (the next
free one; check again when implementing):

| Field | Bytes | |
|---|---|---|
| type, version | 2 | |
| flags | 1 | bit 0 `probe`, bit 1 `sure` |
| group | 1 | which radio group this is about (§4.8) |
| epoch | 4 | big-endian |
| signature | 64 | Ed25519 by the sender's membership key, over the above, the sender's MAC and a domain tag |

72 bytes and a 14-byte link header: 0.7 ms at 1 Mbit/s, and one LoRa packet. (The
simulator's is 6 bytes longer.) It is sent when a node moves, searches or
scouts, and to answer one; never as a beacon.

A signature rather than a pairwise tag, because the sender cannot hear who is
listening and has to reach all of them with one frame. Receivers verify it with
the sender's certificate, which they already hold for its OGMs.

### 4.7 What it needs from a radio

This is the whole contract with a radio somebody else makes:

| | Need | Why |
|---|---|---|
| **Must** | Change channel at run time, without losing its configuration, in well under a second | a 1 s visit must be mostly listening |
| **Must** | Broadcast on the channel it is on | the announcement |
| **Must for §4.3** | Send although the channel sounds busy (switch off or raise carrier sense, "CCA", for these frames) | a polite radio beside a jammer waits for ever and never announces; Pelechrinis et al. measured this on 802.11 |
| Useful | Report the energy it hears when no frame arrives | tells *jammed* from *alone* in milliseconds, not 2.5 `i_max` |
| Useful | Report corrupted frames | the same, more cheaply |

A radio that lacks the third row still works by its own alarm, §4.4 and §4.5,
but loses the property the design rests on. It should be the first thing checked
on any new radio.

What the radios in this repository offer, read from the drivers and not tested
on the air:

| Radio | Change channel | Send into noise |
|---|---|---|
| nRF52840 802.15.4 (`nrf-ieee802154`) | set once in `new`; needs a command to the radio task | uses `Cca::CarrierSense`, which looks for a *modulated* signal, so plain noise should not block it and a fake 802.15.4 signal would |
| AT86RF233 | `set_channel` exists, private, called once | CCA mode is in the same register; to check |
| ESP-NOW (design 38, PR 445) | the driver sets a constant channel at bring-up | no documented control found; **needs a bench test** |
| RYLR998 | `set_rf_frequency` exists, and can skip the flash write | the module decides; to check |
| Raw LoRa (`lora-link`, WL55) | frequency is an argument to the board's radio task | yes: it does not listen first |
| Linux Wi-Fi under `RawL2` | through `nl80211`, driver by driver | driver by driver |
| BLE advertising | no: it already spreads over fixed channels | not applicable |
| UDP, wired | not applicable | not applicable |

The seam is two defaulted methods on `LinkT`, so no existing driver changes:

```rust
/// How many channels this link can be tuned to, or `None` if it cannot.
fn channel_count(&self) -> Option<u8> { None }

/// Tune to `channel` (an index into the link's own list) and return once
/// the radio is listening there.
async fn set_channel(&mut self, channel: u8) -> Result<(), LinkError> {
    Err(LinkError::Unsupported) // new variant
}
```

"Send although busy" is the driver's job, for this packet type only.

### 4.8 A second radio

Where nodes have two radios, the announcement goes out on both, naming the group
it is about. A jammed Wi-Fi segment is then told where to go over LoRa, and the
LoRa neighbours that share the Wi-Fi group follow without either hearing the
other on Wi-Fi. This helps only if the second radio is in **another band**: 900
MHz LoRa is no fallback for 900 MHz Wi-Fi HaLow. It is an addition, not a
requirement, and is not simulated.

### 4.9 Where it lives

The state machine is a plain struct with an explicit clock: `heard(now, src)`,
`heard_state(now, src, state)`, `poll(now) -> actions`. `agility.py` is written
in that shape on purpose, so its unit tests can be ported as the failing tests
of the Rust one. State lives in `CentralRouter`, one per interface that reports
channels, with neighbours in a fixed-capacity table sized like the router's
own. `wayfinder-driver-core` feeds it from `handle_link_result` and polls it
from `poll_due_all`, so all three shells get it at once. Only the call to
`set_channel` is a shell's.

## 5. Correctness and edge cases

- **It ends.** A move needs an alarm, and an alarm needs two neighbours heard on
  the current channel and then silence. A mesh with nobody in earshot searches
  and never raises its epoch.
- **It converges.** Among nodes that are sure, the highest epoch in contact
  wins, and epochs only rise on an alarm. Once alarms stop, groups can only
  merge.
- **Routes survive.** Neighbours, interfaces and originators do not change in a
  move, and the outage is shorter than the router's purge, so traffic goes on
  without converging again.
- **A false alarm** costs the mesh a move: about a second's gap, on a channel
  as good as the last.
- **A slow link is slow.** `silence`, `settle` and the 3 s stay scale with
  `i_max`. A LoRa segment announcing once a minute notices after 2.5 minutes.
  Reading channel energy (§4.7) is the way to do better, not a shorter window.
- **Jamming that stops** does not bring the mesh back. Any channel is as good as
  another, and returning would be one more outage.
- **Reboot of every node** restarts at epoch 0. Reboot of one starts unsure.

## 6. Security

### 6.1 Moving the mesh is a power

- **Outsiders** cannot sign, so cannot announce. On an open mesh anybody could,
  so **the feature refuses to start without `require_auth`**.
- **A captured member** can. Today it can already black-hole traffic; this would
  let it move the whole mesh at will. Two limits: a sure node follows at most 8
  epochs ahead, so the count cannot be run to its end; and a node follows at
  most 4 announcements a minute, then stays put and raises an alarm naming the
  sender. It still moves on its own alarm. Revoking the member ends it, because
  its signature stops verifying. **The rate limit is not in the simulator.**
- **Replay.** Epochs only rise, so an old announcement is ignored by a mesh at
  or past it. After the whole mesh restarts at 0, a recording can move it once
  for each epoch ever reached, each a move and not a split. Accepted, so that no
  counter has to be stored.

### 6.2 Keeping the next channel secret

The order comes from a 16-byte **hop key** shared by the segment, through a
keyed shuffle. It stops a jammer from waiting on the next channel. It does not
stop one from listening until it finds the mesh, which is the follower of §2.
The epoch is sent in clear and says nothing without the key.

A captured node gives up the key, and with it the order. The follower's price is
then the worst case. Rotating the key after a revocation is left out (§9).

### 6.3 Regulation

This is not frequency hopping in the FCC 15.247 sense, and earns none of its
allowances. Every channel in the plan has to be legal on its own at the power
used. Wi-Fi channels that require radar detection must be left out, since a node
may not transmit there on arrival.

## 7. Observability

Per link, from the router, so that a board reports it too:

- current epoch and channel, and phase (`settled`, `leaving`, `searching`,
  `scouting`);
- moves and searches as decaying rates;
- time since the last move.

One alarm kind, `Jammed`, with the interface as its subject: raised by the
alarm, kept while the node searches, cleared when it settles. A node that has
been through its whole plan without hearing anyone raises it as critical, which
is how a full-band jammer shows. An operator who sees it needs to know that
software has nothing left to try.

## 8. Alternatives considered

- **Each node moves on its own alarm, with no message.** The `alone` rows of §2.
  It works when one jammer silences every radio at once, and strands the jammed
  radio when it silences only some.
- **The same, with searching but no message** (`search`). Searching finds the
  mesh again only once the jamming stops, since the mesh is still on the jammed
  channel.
- **"Move in N seconds".** A countdown would move everyone at one instant. It
  has to be long enough to cross the widest mesh and is thrown off by every
  lost frame. The wave needs neither.
- **An elected coordinator.** It may be the node that is jammed.
- **Carrying the epoch in OGMs.** It would reach every node, but wait for the
  next OGM, and cost bytes in every one for ever.
- **A fixed rally channel.** Simple, and the first place to jam.

## 9. Open decisions

1. **The hop key's source.** Recommended: a field in `LinkConfig`, set as the
   rest of a link's configuration is. Alternative: the authority hands it out
   with the certificate, which allows rotation but needs a wire change.
2. **Follow one jammed radio, or wait for two?** Recommended: one, as simulated.
   Waiting for a second would strand the single jammed radio, the case this
   exists for.
3. **The first radio.** Recommended: nRF52840 802.15.4. It has sixteen real
   channels, a one-line channel change, and carrier sense we control. ESP-NOW
   has three channels that do not overlap, and an open question on carrier
   sense.
4. **On by default?** Recommended: off, until it has run on hardware.

**Order of work:** (1) mobile fields, partial and moving jammers and the rate
limit in the simulator; (2) the state machine and packet in the router, tested
over `wayfinder-tick-driver`; (3) `set_channel` for the first radio; (4) two
boards and a third as the jammer, **at low power in a shielded box or over
cable: jamming on the air is illegal, including to test this**; (5) the
second-radio announcement.

## 10. Key files

- `sim/src/wayfinder_sim/agility.py`, `sim/tests/test_channel_agility.py`: the
  rule and its tests, to port.
- `sim/src/wayfinder_sim/scenario.py`: `Simulation.tune`, `on_frame`.
- `sim/scenarios/anti_jam_sweep.py`: §2.
- `libs/wayfinder/src/link.rs`: `LinkT`.
- `libs/batman/src/wire.rs`: `BatmanPacketType`.
- `libs/wayfinder/src/lib.rs`: `CentralRouter`, `handle_batman_frame`.
- `libs/wayfinder-driver-core/src/lib.rs`: `handle_link_result`, `poll_due_all`.
- `libs/wayfinder-alarm/src/lib.rs`: `AlarmKind`.
- `libs/nrf-ieee802154/src/lib.rs`: `radio_task`, for a channel command.
