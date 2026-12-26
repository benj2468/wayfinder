# 53 — Channel agility: leaving a jammed channel together

**Status:** Proposed. The rule in §4 runs in the simulator
(`sim/src/wayfinder_sim/agility.py`) and is measured in §2. Nothing here is on
a node yet.

**Scope:** a new `no_std` state machine beside the router (one per link), one
link-local BATMAN packet type, three defaulted methods on `LinkT`
(`channel_count`, `set_channel`, `send_into_noise`, §4.7), a channel list in
`LinkConfig`, one management request to install the hop key (§6.2), and an
alarm kind. **Not touched:** the BATMAN engine's route selection, OGM formats,
any existing driver's framing. No new radio hardware, and no clock shared
between nodes.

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
| one radio powers off | this design | 62.4% (62.4% without) | never left | 40/40 |
| weak jammer beside one radio | stay put | 35.2% | 0/40 | 40/40 |
| | each moves alone | 31.6% | 0/40 | **0/40** |
| | alone, then search | 33.0% | 0/40 | 31/40 |
| | **this design** | **59.3%** | **40/40, median 6.5 s, worst 7.0 s** | 40/40 |
| strong jammer over the whole field, one channel | stay put | 0.1% | 0/40 | 40/40 |
| | each moves alone | 54.4% | 37/40, median 5.5 s | 37/40 |
| | **this design** | **53.0%** | **40/40, median 6.5 s, worst 11.5 s** | 40/40 |
| the same, finding the mesh again every 15 s | stay put | 0.1% | | 40/40 |
| | each moves alone | 40.3% | | 37/40 |
| | **this design** | **36.2%** | | 40/40 |
| the same on all sixteen channels | stay put | 0.1% | not possible | 40/40 |
| | this design | 0.0% | not possible | 40/40, median 11.8 s, worst 54.5 s |

**Re-measured 2026-12-24**, with today's router and each seed drawing its own OGM
schedule (two draws of the same forty fields; before, every run shared one
schedule). The order of the responses is the same in every row, and delivery is
1 to 3 points higher (about 64% undisturbed). One result does not hold: after a
jammer on all sixteen channels, 40 of 40 fields whole within 55 s was too small a
sample. On 100 fields and two drawn schedules, the build that measured it gives
186 of 200, and a later one (05602d02) 190 of 200 (wf-r3gp). Most of the rest
need a minute or two, but the rule can also leave a radio or two on another
channel for minutes, in one run for as long as it was followed, 615 s (wf-7bj6).
The scenario's docstring has the current numbers.

**That is fixed (2026-12-25).** Radios searching together could settle together
on some channel, take each other for the mesh and stop looking for it. A search
now ends only on an answer, and beside another searcher only on the last channel
that worked (§4.4). On 110 runs (seeds 100-139 on two schedules, 300-329 on one)
11 were still apart when the run ended, 55 s after the jamming. Now none are, and
the median goes from 18 s to 7.5 s. The other rows do not change.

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
  of 12 s to collect it. That is the cost of not knowing the jammer is everywhere.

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

The alarm needs when each neighbour was last *really* heard on each interface.
**Only a frame that proves its sender and is current counts**: an OGM that passed
`OgmAuth` and the sequence-number check, or an answer to this node's own probe
(§4.4). The router makes these checks already. The link-quality table's
`last_heard` will not do as it is, because it is updated before any of them, so an
outsider could keep it fresh (§6.1). The table gains one more time per row,
updated after them; the alarm reads that and keeps no neighbour table of its own.
A node takes itself to be
jammed when it held **two or
more neighbours and has heard none of them for `silence`** (2.5 times the
link's `i_max`: 5 s at the default 2 s). This is `jam_detect_sweep.py`'s rule
and setting.

With one neighbour, jamming and that neighbour powering off look identical. Such
a node goes looking (§4.4) but never announces, so it can cost itself a search
and cannot move the mesh.

### 4.3 Leaving

1. Send `ChannelState { epoch: e + 1 }` four times over one second, on the
   *old* channel, with `send_into_noise` (§4.7).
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
be surrounded by neighbours it cannot hear. It settles where somebody answers its
question.

**Another searcher is not the mesh.** Searchers mark their answers `searching`,
and one searcher settles beside another only on the last channel that worked.
Anywhere else the two would be a second mesh: each hears the other, so neither
goes on looking for the first, and the mesh is not looking for them. They do
settle on that last channel, or nobody could be the first to come back to it when
the whole mesh is searching. Hearing a neighbour's other frames ends no search,
because a searcher sends those too.

Starting every round with the last channel that worked is what regroups a mesh
after a full-band jammer. Every node thrown off that channel shares it.

**Being sure.** Channels repeat every `N` epochs, so a node that finds the mesh
on a far channel knows where it is, not how often it has moved. It marks its
messages not `sure`, gives way to any node that is, and is followed by none. A
node that has just booted starts this way. Without this rule two radios that met
on a far channel held out against the rest with a higher, invented epoch: in 4
of 12 tuning fields they had not rejoined 55 s after the jamming stopped.

**Fresh answers.** A `ChannelState` is genuinely signed even when it is a recording,
so a node that does not know the epoch cannot tell a current one from an old one.
A probe therefore carries a random nonce, and the answer repeats it. A node that
is not sure, or that has searched and not been answered since, **follows only an
answer to its own last probe, within a second of it.** Hearing anything else worth following, it probes.
It also probes where it boots, or it would sit on the right channel and scout for
ever. A settled node that is sure needs none of this, because it
only ever goes forward.

**Booting all at once.** Then nobody is sure and nobody can be told, so every node
goes on scouting, away for about one second in four. The mesh works, worse than it
should. It must not be ended by a node simply deciding that it is sure after a
while: that was tried, and two groups that had each done so apart, on different
channels, never found each other again, since neither was looking. A better start
is part of step (1) of the order of work (§9), and is needed before a node ships
this.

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

One link-local, single-hop BATMAN packet type, `ChannelState = 0x13` (design 46
takes `0x0f` to `0x12`; check again when implementing):

| Field | Bytes | |
|---|---|---|
| type, version | 2 | |
| flags | 1 | bit 0 `probe`, bit 1 `sure`, bit 2 `searching` |
| group | 1 | which radio group this is about (§4.8) |
| epoch | 4 | big-endian |
| nonce | 8 | a probe: random and not zero. An answer: the probe's, copied. Otherwise zero |
| signature | 64 | Ed25519 by the sender's membership key, over `"wf-channel-state-v1"`, the sender's MAC (6 bytes) and the 16 bytes above |

80 bytes, the same in the simulator, and a 14-byte link header: 0.75 ms at
1 Mbit/s, about 3 ms at 802.15.4's 250 kbit/s. The nonce is 8 bytes and not 4
because an outsider can collect answers, even ask for them by replaying old
probes, and look up a nonce when a node draws one. A month's collection of two
million would match a 4-byte nonce once in about 2,000 probes. The signed message
is always 41 bytes, and its domain tag differs from `SIG_DOMAIN` and
`wf-nonce-session-v1`, so no other signature in the mesh can be read as this
one. It is sent when a node moves, searches or scouts, and to
answer one; never as a beacon.

**Always a link broadcast**, answers included. A build that predates this
type does not know `0x13` and routes such a frame by its link destination: a
broadcast is dropped, but one addressed to it would be handed up for local
delivery. So an old node ignores the feature safely, and never moves: it is
stranded on a jammed channel. With the feature off by default (§9) that is
accepted, and it has to be said, because boards are not upgraded together
with hosts.

A signature rather than a pairwise tag, because the sender cannot hear who is
listening and has to reach all of them with one frame. Receivers verify it with
the sender's certificate, which they usually hold already for its OGMs.

**Receiving, cheap checks first.** A receiver drops, before verifying anything:
a frame from a sender whose key it does not hold (with lazy certificate
distribution it may hold only a fingerprint, and a node new to a channel may
hold nothing); a group it does not have; an epoch that would change nothing and
asks for nothing. An unknown key fails closed: the frame is dropped and counted,
and the existing certificate-request path fetches the key, so a node that
reboots alone may need an OGM round before it can follow anyone. What passes is
verified within a per-link budget (on the order of 8 verifications a second),
since one Ed25519 verification is milliseconds on a 48 MHz Cortex-M4 and a
flood of forgeries must not starve the router beside it.

**Answering.** A node answers only a frame that verified, and at most a few
times a second per link, so that a replayed probe cannot keep every neighbour
signing and transmitting. "One answer is enough" (§4.3) saves airtime between
honest nodes and is no defence against a replayer; the per-link budget is.

### 4.7 What it needs from a radio

This is the whole contract with a radio somebody else makes:

| | Need | Why |
|---|---|---|
| **Must** | Change channel at run time, without losing its configuration, in well under a second | a 1 s visit must be mostly listening |
| **Must** | Broadcast on the channel it is on | the announcement |
| **Must for §4.3** | Send although the channel sounds busy (switch off or raise carrier sense, "CCA", for these frames) | a polite radio beside a jammer waits for ever and never announces; Pelechrinis et al. measured this on 802.11 |
| **Must** | A `recv` that is cancel-safe | `set_channel` takes `&mut self`, so on the embedded shell it runs between `select` rounds, after a `recv` future was dropped |
| Useful | Report the energy it hears when no frame arrives | tells *jammed* from *alone* in milliseconds, not 2.5 `i_max` |
| Useful | Report corrupted frames | the same, more cheaply |

A radio that lacks the third row still works by its own alarm, §4.4 and §4.5,
but loses the property the design rests on. It should be the first thing checked
on any new radio.

What the radios in this repository offer, read from the drivers and not tested
on the air:

| Radio | Change channel | Send into noise |
|---|---|---|
| nRF52840 802.15.4 (`nrf-ieee802154`) | set once in `new`; needs a command to the radio task, and the 11..=26 check `new` makes must run on that path too, since `Radio::set_channel` panics outside it | uses `Cca::CarrierSense`, which looks for a *modulated* signal, so plain noise should not block it and a fake 802.15.4 signal would |
| AT86RF233 | `set_channel` exists, private, called once | CCA mode is in the same register; to check |
| ESP-NOW (design 38, PR #455) | the driver sets a constant channel at bring-up | no documented control found; **needs a bench test** |
| RYLR998 | `set_rf_frequency` exists, and can skip the flash write | the module decides; to check |
| Raw LoRa (`lora-link`, WL55) | frequency is an argument to the board's radio task | yes: it does not listen first. **Not in the first phase**, see below |
| Linux Wi-Fi under `RawL2` | through `nl80211`, driver by driver | driver by driver |
| BLE advertising | no: it already spreads over fixed channels | not applicable |
| UDP, wired | not applicable | not applicable |

The seam is three defaulted methods on `LinkT`, so no existing driver changes
and every driver stays blind to what it carries:

```rust
/// How many channels this link can be tuned to, or `None` if it cannot.
fn channel_count(&self) -> Option<u8> { None }

/// Tune to `channel` (an index into the link's own list) and return once
/// the radio is listening there. Frames received on the old channel and not
/// yet returned by `recv` are dropped, partial reassemblies included: a
/// late one would count as hearing somebody on the new channel.
async fn set_channel(&mut self, channel: u8) -> Result<(), LinkError> {
    Err(LinkError::Unsupported) // new variant
}

/// `send`, without waiting for the channel to sound clear. A radio that
/// cannot skip carrier sense keeps this default, which is `send`.
async fn send_into_noise(&mut self, origin: Mac, data: &LinkFrameData<'_>)
    -> Result<usize, LinkError> {
    self.send(origin, data).await
}
```

The router, which knows the packet type, chooses `send_into_noise` for a
`ChannelState` and nothing else. So the driver never parses a BATMAN header and
`LinkT` stays fire-and-forget. A third method rather than a flag on
`LinkFrameData`, because a flag would touch every construction of that struct,
and rather than switching carrier sense off for the whole `leaving` phase
through `set_channel`, because the router's own traffic in that second should
stay polite. On the nRF52840 the method is a per-frame command to the radio
task, whose CCA is today set once at bring-up.

**LoRa is left out of the first phase.** §4's timings are for links that send a
frame in about a millisecond. At SF7/125 kHz one `ChannelState` is about 230 ms
on air, so four announcements fill most of a second, a 1 s search visit has no
room for an answer, and under a 1% duty cycle one announcement forbids the next
90 s of sending, with no airtime governor in the tree (design 25 §6.3). A LoRa
phase needs these timings restated in airtime, and that governor, first.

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
channels. It holds the epoch, the phase, its timers, and a snapshot of the
neighbours heard when it last left, which scouting (§4.5) compares against; who
is heard now it reads from the link-quality table (§4.2), so there is no second
table on a 64 KB board, only one more time per row. If it still
moves `CentralRouter`'s size, the implementation PR gives the footprint before
and after. `wayfinder-driver-core` feeds it from `handle_link_result` and polls it
from `poll_due_all`, so all three shells get it at once. Only the call to
`set_channel` is a shell's.

## 5. Correctness and edge cases

- **It ends.** A move needs an alarm, and an alarm needs two neighbours heard on
  the current channel and then silence. A mesh with nobody in earshot searches
  and never raises its epoch.
- **It converges.** Among nodes that are sure, the highest epoch in contact
  wins, and epochs only rise on an alarm. Once alarms stop, groups can only
  merge.
- **Routes usually survive.** Neighbours, interfaces and originators do not
  change in a move. The router purges an originator after `MAX_MISSED_OGMS` (6)
  times the interval it learned for that path, about 12 s at an `i_max` of 2 s,
  and less for a path learned while Trickle was still near `i_min`. A move costs
  `silence` (5 s), a second of announcing and the retune, which fits; §2's worst
  escape, 11.5 s, is at the edge. A node that falls into a search (§4.4: 3 s,
  then 1 s per channel) goes past it. Its originators are then purged and it
  converges again on the new channel, at `i_min`. That is correct, and the
  router in the simulator does exactly this, so §2's numbers include it. Either
  way the TQ window still counts the OGMs missed during the move, so path
  choice is skewed for a while after it.
- **The alarm needs Trickle never to fall silent.** §4.2 assumes a live
  neighbour is heard at least once per 2.5 `i_max`. That holds because this
  Trickle never suppresses. If redundancy suppression is added, the alarm will
  false-trigger in dense fields and must be revisited.
- **A false alarm** costs the mesh a move: about a second's gap, on a channel
  as good as the last.
- **A slow link is slow.** `silence`, `settle` and the 3 s stay scale with
  `i_max`. A LoRa segment announcing once a minute notices after 2.5 minutes.
  Reading channel energy (§4.7) is the way to do better, not a shorter window.
- **Jamming that stops** does not bring the mesh back. Any channel is as good as
  another, and returning would be one more outage.
- **Reboot.** A node starts at its stored epoch floor (§6.1), 0 on a first
  boot, and unsure.

## 6. Security

### 6.1 Moving the mesh is a power

- **Outsiders** cannot sign, so cannot announce. On an open mesh anybody could,
  so **the feature refuses to start unless a trust anchor is installed and
  `require_auth` is on**. `require_auth` alone only means "fail closed while
  holding no certificate".
- **A captured member** can. Today it can already black-hole traffic; this would
  let it move the whole mesh at will. Two limits: a sure node follows at most 8
  epochs ahead, so the count cannot be run to its end; and a node follows at
  most 4 announcements a minute on a link, from whoever they come, then stays
  put and raises an alarm naming the last sender. It still moves on its own alarm. Revoking the member ends it, because
  its signature stops verifying. **The rate limit is not in the simulator.**
- **Replay** needs no key: anyone who recorded an announcement can send it
  again. Epochs only rise, so a node at or past a recording's epoch ignores it.
  What is left:
  - *A node that is not sure* (just booted, or found the mesh far away). Were it
    to follow any sure announcement, one recorded frame would send it to a
    channel of the replayer's choosing and make it sure there. So it
    follows only an **answer** that carries the nonce of its own last probe
    (§4.4), received within a second of it, and nothing else tells it anything.
    In the simulator's agents, on an ideal channel, a recording replayed every 5 s
    at a node that boots, following it from channel to channel, costs it nothing
    measurable: 0 s off the mesh's channel if it booted there, and otherwise a
    median of 44 s of 300, against 43 s left alone (40 runs each).
  - *Faking company.* If any frame counted as hearing its sender, one radio could
    drown the real neighbours, send short frames under their addresses, and keep
    the alarm from ever going off: worse than jamming, which this design answers.
    That is why §4.2 counts only frames that are proven and current. What is left
    is relaying live frames from elsewhere (a wormhole), a gap the mesh
    already has (design 09, "Residual: wormhole").
  - *The whole mesh restarting.* Without a floor, a recording could move it once
    for each epoch it ever reached, and an outsider who followed it through `k`
    moves would learn `plan[1..k]` in clear and replay them to steer it onto
    channels it knows. So a node with a durable store (`wayfinder-storage`)
    keeps an **epoch floor**: when its epoch reaches a
    multiple of 8 it writes that multiple, and after a boot it starts there and
    ignores anything below it. One write per eight moves costs no flash wear
    worth counting. A recording can still move a restarted mesh through the
    fewer than 8 epochs above the floor it had reached. That is accepted.
  - *A node without a durable store* has floor 0, and the restart case is open
    for it. One board has none: `bins/wayfinder-stm32f411`, whose identity is a
    constant in `main.rs` and which does not depend on `wayfinder-storage`.
    Accepted, because the feature cannot start there: that board holds no
    credential, so the gate (trust anchor installed and `require_auth`) is
    never met, and it is LoRa-only, which is out of the first phase (§4.7).

  **The floor is not in the simulator**, and step (1) of the order of work adds it
  with the rate limit. The nonce rule is, and §2 is measured with it.

### 6.2 Keeping the next channel secret

The order comes from a 16-byte **hop key** shared by the segment, through a
keyed shuffle: Fisher–Yates over the configured channels, `i` from `N - 1` down
to 1, swapping `i` with `j` uniform in `0..=i`. `j` comes from a stream of
big-endian `u32` words, the BLAKE2s-256 outputs, keyed with the hop key, of
`"wf-hop-plan-v1" || group || block` for `block` = 0, 1, … (a `u32`,
big-endian); a word `w` is rejected while `w >= (2^32 / (i + 1)) * (i + 1)`,
and otherwise `j = w mod (i + 1)`. Step (2) of the order of work adds test
vectors for this derivation to this section before the Rust lands. It stops a jammer from waiting on the next channel. It does not
stop one from listening until it finds the mesh, which is the follower of §2.
The epoch is sent in clear and says nothing without the key.

A captured node gives up the key, and with it the order. The follower's price is
then the worst case. Rotating the key after a revocation is left out (§9).

The key is **installed over the management API**, by an admin-tier request,
and kept as runtime state the way `SetAuth` keeps the credential. It is not a
`LinkConfig` field: `nix/modules/wayfinder.nix` writes the config to the
world-readable Nix store, and the node logs its config at `debug!`. It is never
logged, and only whether one is installed is readable back.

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

1. **The hop key's source.** Recommended: installed over the management API
   and persisted as runtime state (§6.2), which works on a board with no config
   file and keeps it out of the Nix store. Rejected: a `LinkConfig` field, for
   that reason. Later: the authority hands it out with the certificate, which
   allows rotation.
2. **Follow one jammed radio, or wait for two?** Recommended: one, as simulated.
   Waiting for a second would strand the single jammed radio, the case this
   exists for.
3. **The first radio.** Recommended: nRF52840 802.15.4. It has sixteen real
   channels, a one-line channel change, and carrier sense we control. ESP-NOW
   has three channels that do not overlap, and an open question on carrier
   sense.
4. **On by default?** Recommended: off, until it has run on hardware.

**Order of work:** (1) mobile fields, partial and moving jammers, the rate
limit, the epoch floor and a quicker start for a mesh that boots all at once, in the simulator; (2) the hop-key test vectors (§6.2), then the
state machine and packet in the router, tested over `wayfinder-tick-driver`; (3) `set_channel` for the first radio; (4) two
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
