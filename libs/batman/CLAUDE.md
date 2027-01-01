# libs/batman

BATMAN-adv routing protocol implementation. `no_std`, heapless. Implements
`MeshRoutingEngine`.

## Types

- `BatmanEngine<MAX_ORIGINATORS, MAX_INTERFACES, MAX_MCAST_MEMBERS,
  MAX_LOCAL_MCAST>` — core engine: originator table, broadcast dedup table,
  per-interface OGM/keep-alive timer banks, and multicast membership tables
  (`local_mcast` / `mcast_members`). All but the first parameter default to the
  crate constants of the same name, so `BatmanEngine<N>` keeps host sizing.
  A constrained node picks a smaller profile instead: `BatmanEngine<16, 2, 8, 4>`
  is roughly an eighth of the host profile's footprint (`capacity_tests.rs`
  pins the ratio rather than the byte counts, which drift with every field
  added).

  **Runtime bounds must read the generic parameters, not the crate constants.**
  `configure_interface_ogm` / `configure_interface_keepalive` reject
  `idx >= MAX_INTERFACES` (the parameter); using `crate::MAX_INTERFACES` there
  would let a 2-interface profile accept index 7 and overflow its timer bank.
  `capacity_tests.rs` pins this, along with the defaults matching today's sizing.
- `BatmanOgmPacket` — Originator Messages (OGM) for topology discovery. Matches
  batman-adv's `batadv_ogm_packet` layout (`flags`, `reserved`, big-endian
  `tvlv_len`); can carry a variable-length TVLV tail after the fixed header.
- `BatmanTvlvHdr` + `find_tvlv` — Type-Version-Length-Value records in the OGM
  tail. `TvlvType::Mcast` announces the originator's joined multicast groups.
  The router adds `Cert` / `OgmSig` TVLVs for authentication; the engine
  preserves unknown TVLVs verbatim when re-flooding.
- `BatmanUnicastPacket` — unicast data packets with TTL and destination.
- `BatmanMcastPacket` — selectively-forwarded multicast copy (one per interested
  listener), routed toward `dest` like a unicast.
- `BatmanBroadcastPacket` — TTL-limited, seqno-deduplicated flooded broadcasts
  (e.g. ARP).
- `BatmanEchoPacket` — the reachability-probe pair (`EchoRequest`/`EchoReply`),
  the mesh's `ping`: no IP addresses here, so no ICMP. One header serves both
  halves, since a reply is the request with the addresses swapped and the hop
  counters carried forward. Routed toward `dest` like a unicast, with the one
  thing no other packet type does — **each relay increments `hops`**, so a probe
  carries its own path length home. `req_hops` is the forward count, frozen by
  the responder into the reply, and `hops` counts the leg in hand; both are
  reported because mesh paths are routinely asymmetric. No transmit timestamp on
  the wire: the originating node owns the ping session and already knows when it
  sent sequence *n*, so timing comes from local state rather than from bytes a
  peer handed back.
- `Trickle` (`trickle.rs`) — adaptive OGM emission timer (after RFC 6206). The
  interval doubles from `i_min` toward `i_max` while the topology is stable and
  snaps back to `i_min` on an inconsistency — near-silence in steady state,
  fast reconvergence on change. "Inconsistency" is narrower than it looks, and
  the boundary is deliberate: an OGM advertises **only this node's own state**,
  so a reset is warranted exactly when *that* changed. A new originator (we are
  likely newly reachable too), a route lost by `purge_stale` or by lapsed link
  evidence (`on_interface_emitted`, open mesh), and a change to
  our **own** multicast groups (`set_local_mcast_groups`) all reset it. A
  changed next hop toward some *other* originator does **not** — in a dense
  mesh, per-seqno TQ jitter would flip it every round and pin everyone at
  `i_min`. Neither does a *remote* originator's membership change: every
  neighbour that cares got the same OGM we did.
- `set_local_mcast_groups` / `mcast_listeners` — manage local memberships
  (announced in OGMs) and query learned `(group → originators)` memberships.

Protocol constants: `ETH_P_BATMAN` (0x4305) and the `BatmanPacketType`
`#[repr(u8)]` enum — `Ogm` (0x01), `Bcast` (0x02), `Unicast` (0x03), `Mcast`
(0x04), `CertReq` (0x05), `CertReply` (0x06), `Keepalive` (0x07),
`NextHopChallenge` (0x08), `NextHopResponse` (0x09), `EchoRequest` (0x0a),
`EchoReply` (0x0b), `RenewReq` (0x0c), `RenewReply` (0x0d), `OgmEcho` (0x0e),
`UnicastTracked` (0x0f), `DeliveryReport` (0x10), `UnicastTrackedOpen` (0x11),
`DeliveryReportOpen` (0x12), `RouteQuestion` (0x13), `RouteVouch` (0x14); 0x0f
to 0x12 are design 46's, relayed like a unicast. The last two are design 73
§4's, link-local and consumed like the next-hop proof.
Modelled as an
enum (not free consts) so the compiler guarantees the type bytes are unique;
`as_u8()` is the wire byte, `from_u8()` decodes a received one (`None` = a type
this build doesn't know, routed by destination). Header structs keep
`packet_type: u8` for exactly that reason. `TvlvType` gets the same treatment
for OGM-tail records (`BATADV_TVLV_MCAST` is `TvlvType::Mcast`, 0x06).

## Routing logic

The engine maintains an originator table tracking `neighbor_ident` (destination
node), `best_next_hop` (immediate neighbor to forward to), `max_tq` (Transmission
Quality, 0–255), and `paths` (up to 4 alternate paths via different neighbors).

**OGM processing** (`handle_rx`, `BatmanPacketType::Ogm` arm in `src/engine.rs`):

1. Drops own OGMs (loop prevention).
2. Creates or updates the originator record. The path the copy arrived on is
   learned even when its seqno is behind the originator's high-water, as long
   as it is newer than what that neighbor's own path holds (#164): an
   originator's interfaces share one counter, so a later number heard directly
   can overtake a relayed earlier one every round. A full record gives its
   weakest path's slot to a new one that ranks above it, never the next hop's,
   and only on a current OGM (`displace_weakest`,
   `docs/design/implemented/43-path-slot-admission.md`). Re-flooding and membership
   freshness still follow the high-water.
3. Computes path quality (TQ −= 10 per hop). On an open mesh, ranking, the
   re-flood and `max_tq` all read `effective_tq`, which scales a path's TQ by
   the square root of the share of our own OGMs its neighbour echoes. TQ alone
   describes only the frames that arrived, so a link losing four in five
   ranked like a clean one (#227,
   `docs/design/implemented/41-path-reception-ratio.md`).
4. Selects the best path: a neighbour this node can send data to (not one
   reached only on `tx_data`-off links, `sends_no_data_to`, nor, on a node with
   such a link, one silent for `SINK_AFTER_OGMS` of its intervals), then one that has
   not missed its keep-alives, then a path that is not late (two rounds missed while another path
   delivered them, `docs/design/implemented/34-late-path-ranking.md`; or silent
   for `SINK_AFTER_OGMS` of its intervals while another path holds a newer
   number, `docs/design/62-fading-silent-routes-and-links.md`), then one the
   router does not call failing (`note_failing`, a bit per slot of `paths`, so
   drop paths only through `OriginatorRecord::retain_paths`;
   `docs/design/implemented/71-route-around-failing-hops.md`), then the
   highest effective TQ, then, only where that is 0, the highest TTL its OGM
   arrived with, which is the shortest path
   (`docs/design/implemented/66-long-paths-by-hop-count.md`), a tie keeping the
   next hop in use. A neighbour the
   router refuses for not delivering (`note_refused`, design 36) goes behind
   every route in good order, but before one that is late or that another node
   offers as a last resort: taking one of those can close a loop. "Last resort"
   is the route status in the `RouteVia` record's `version` byte
   (`docs/design/73-mark-a-route-given-up.md`): 2 in good order, `0x80` plus
   seven bits of the node that gave it up, 1 unsaid (an older relay), for which
   the guess stays (TQ 0 after too few hops to explain it). The status decides
   only where a path to that destination is refused or marked; elsewhere every short
   path at TQ 0 is read by the guess, or design 66's grid loops. A marked
   route given up by a node with lower bits ranks between good order and the
   refused neighbour; after a re-flood a node compares offers with the status
   it sent (`advertised_status`). A relay writes the status by §3.2's rules
   (`status_to_send`), never below the mark its hop came with. Its own numbers, like those of a neighbour this
   node sends no data to, make another path late only if that path's neighbour
   has gone quiet. Once this node has re-flooded a seqno, and until it re-floods
   a newer one
   (`note_reflooded`, called by the router when the frame leaves), it only
   moves to a neighbour that offered more for that seqno than it advertised
   (TQ, or TTL where both are 0), or a loop can close that nobody hears about
   (`docs/design/implemented/47-loop-free-selection.md` §11). A refused next hop
   that still brings the newest number any usable neighbour has holds it to the same, and before the
   re-flood it yields only to an offer of that number (design 36 §11.1). So does
   a failing one, but by rank: an older offer goes behind it. One selection
   serves both forwarding (`next_hop`) and the reported `best_next_hop`/
   `max_tq` cache; a second rule for either lets a node report a route its
   traffic does not take (#117).
5. Folds the OGM's multicast TVLV into `mcast_members` (authoritative per
   originator, so dropped groups are pruned).
6. Re-floods the first copy of each seqno with decremented TTL, preserving the
   TVLV tail verbatim. A copy from a neighbour this node cannot send data to
   (unproven, not shown to hear us, or on a `tx_data`-off link) does not count
   as the first, and the number stays owed until one that it can brings it
   (`carries_data`, `unflooded`), even after a newer number has overtaken it:
   passing it on would put a new number on an
   old offer, which keeps a ring of three alive. The re-flood describes the path this node would forward
   on, not the one the copy arrived on: `RouteVia` is `next_hop(orig)`, the TQ
   is clamped to that path's, and with no next hop, or one this node sends no
   data to, nothing is sent. At TQ 0 the
   TTL is clamped the same way (`cap_ttl`), and nothing is sent if that leaves
   none; above 0 it must stay the copy's, or an originator misses its echo. A
   copy from a refused neighbour, or one that says the route was given up (TQ 0
   after few hops), does not count as the first while a better route is in use,
   unless no other came for `SINK_AFTER_OGMS` numbers; it then goes out at TQ 0.
   A refused neighbour carries data, so where it is the only way its copy goes
   out at once, at TQ 0. The two counts are not one: `unflooded` is every number
   owed since the last re-flood, lost ones and those of the originator's other
   radios included, and says which offer binds selection. `withheld` is those of
   them that a refused or given-up copy brought, each counted once however often it
   is repeated (`last_withheld`), and ends the wait. Only a number
   going out (`pass_on`) or a restarted high-water resets `withheld`. The bound
   (`advertised_tq`, `advertised_ttl`) is cleared by those two, and by
   `unflooded` saturating, never by a number that is only owed or withheld.
   Naming the copy's sender looped two nodes across a one-way link (#120,
   `docs/design/implemented/29-relay-advertises-its-own-path.md`). The router
   then holds the re-flood for a random time, and `refresh_reflood` rewrites
   those fields as it leaves (design 61).

**Asking before believing a mark** (design 73 §4, §10.2). On an authenticated
mesh, a copy from a proven neighbour that says the route was given up (a mark,
or status 1 at TQ 0), where another path to that destination is through a
refused neighbour, queues a `RouteQuestion` (at most four,
`take_route_question`). Until the answer, the mark counts. A vouch
(`note_route_vouch`) counts only for a question sent, while the path still holds
that number; the path then reads in good order and further copies of the number
from that neighbour cannot undo it. A node `vouches` only if the last advert it
passed on was in good order or above TQ 0, and its next hop is fine, unmarked and
not the asker. The router owns the frames and their tags.

**Silence** (`path_late`, `path_stale`): a route sinks first and is dropped
later. The drop waits for `MAX_MISSED_OGMS` learned intervals, or for as long as
two lost OGMs take while the sender is still backing off, whichever is longer.

**A unicast that comes back ends the loop** (`relay_log.rs`, design 62 §3.3).
The relay ranks the path it used last until that path's next OGM, by zeroing its
TQ and TTL together, and sends the packet by another path once. It never gives way
to a refused neighbour like that, or a member could fake a loop to win a route back.

**Relays never send a packet back** (`relay_next_hop`): unicast, probes,
credential packets and multicast skip the neighbour that handed the packet over,
take the next best usable path, and drop the packet when there is none. A new
relayed packet type must ask `relay_next_hop`, not `next_hop`; only packets this
node originates use the latter (design 62).

**Link symmetry** (`symmetry.rs`, open meshes only, i.e. while proof is not
required): a path is selectable only through a neighbor that has shown it hears
this node, by re-flooding one of our OGMs straight from us or by answering one
with an `OgmEcho`, within the last `MAX_MISSED_ECHOES` emissions on an
interface. A direct OGM that is not re-flooded is echoed, or two new neighbors
would each wait for the other. A cold link therefore carries a relayed route
from the second OGM round. Egress prefers the verified interfaces. See
`docs/design/implemented/30-open-mesh-link-symmetry.md`. The evidence is a
bitmap of those emissions, so it also gives `echo_ratio`. A new neighbor,
like one that lapsed, starts at the one echo heard and earns its ratio over a
full window, so either takes about 16 emissions to rank in full.

When authentication is enabled, the router's `OgmAuth::verify_ogm` runs *before*
the engine sees an incoming OGM (rejecting unsigned/forged/foreign OGMs) and
`augment_ogm` appends the cert + signature TVLVs *after* the engine builds one;
the engine itself is unchanged. See `libs/wayfinder` for `OgmAuth`.

**Multicast forwarding** (`handle_rx`, `BatmanPacketType::Mcast` arm +
`CentralRouter`):

1. Each node announces its locally-joined groups in its OGM's
   `TvlvType::Mcast` tail; receivers record `(group → originator)` in
   `mcast_members`.
2. To send, `CentralRouter::mcast_plan` chooses `Unicast` (1..=`MCAST_FANOUT`
   known listeners) or `Flood`. For unicast, the executor sends one
   `BatmanPacketType::Mcast` copy per listener via `handle_local_mcast`.
3. A `BatmanPacketType::Mcast` packet routes like a unicast: delivered locally
   when `dest` is self, else forwarded toward the next hop with TTL decremented.

**Broadcast flooding** (`handle_rx`, `BatmanPacketType::Bcast` arm):

1. Drops own broadcasts (loop prevention).
2. Deduplicates on `(orig, seqno)` via the engine's `broadcast_seqno` table —
   duplicates/stale are dropped.

   **Both halves of that key come from inside the payload, and no ingress
   check authenticates a `Bcast`** (only OGMs and keep-alives are gated; a
   held revocation and a link's `rx_data` flag do drop frames at ingress, but
   neither authenticates anything and neither looks at `orig`). So this is the
   one routing table an outsider writes to directly, choosing both which entry
   to touch and what goes in it.

   What makes that survivable is *not* a check on the frame — a keyless
   attacker passes every check available. It is that
   `BroadcastSeqnoEntry::admit` makes any wrong high-water self-correcting,
   whatever put it there. `admit` sorts an incoming seqno into three bands
   (`SeqnoVerdict`), and the third is the whole defence:

   - **Advance** — within `BROADCAST_SEQNO_WINDOW` ahead. Moves the high-water,
     clears any watch.
   - **Duplicate** — at or within `BROADCAST_SEQNO_REORDER_TOLERANCE` behind.
     The same flood by a second path; dropped. An exact copy touches nothing.
     One behind opens a watch as well, and a *newer* one that arrives after the
     run has persisted completes it. Otherwise an originator that restarts
     against a high-water inside this band, or climbs into it, is refused until
     its counter passes the old value (`wf-r3sn`).
   - **Implausible** — anything else. Opens a `SeqnoResyncWatch`, and once that
     run has persisted for `BROADCAST_SEQNO_RESET_PROTECTION` the high-water
     resynchronises **to the seqno that opened the run**, not to whichever
     frame trips the deadline.

   Three properties there are load-bearing, and issue #31's history is the
   argument for each — the first cut of the fix had only the first of them and
   was still exploitable:

   - **The behind-band is narrow.** A forgery needs no implausible leap: one
     *inside* the window is accepted as an advance, and every genuine broadcast
     the victim then sends sits behind it. If that band were merely "duplicate,
     drop", the victim would stay silent until its own counter climbed past the
     forged value — thousands of frames, hours at ARP rates, from one frame.
   - **The resync restores the seqno that opened the run.** Restoring whichever
     frame arrives at the deadline lets a third party wait out a run an honest,
     rebooting originator earned and substitute its own number — failure mode B
     again, from two frames thirty seconds apart.
   - **A full table evicts its least-recently-updated entry** rather than
     refusing the packet, which used to deny broadcast to every originator not
     already present for the life of the process. The re-seeded entry takes its
     first seqno on trust; that is deliberate (an attacker can force a first
     sighting at will, so a check would buy nothing) and safe only because of
     the band above.

   Note the asymmetry in what each failure mode costs an attacker: pinning one
   named member took a *single* frame, saturating the table takes about
   `MAX_ORIGINATORS` of them.

   The residual, which only authentication closes (design 09 §8 item 6): an
   attacker injecting *continuously*, faster than the victim broadcasts, keeps
   advancing the high-water and so keeps clearing the watch. That is a
   sustained flood, which an outsider can mount here anyway; what it can no
   longer be is a one-shot with permanent effect.

   Five `sim/scenarios/red_team.py` attacks pin this surface, and each was
   checked to report `GAP` when the property it guards is removed rather than
   merely passing: `attack_broadcast_seqno_blackhole` and
   `attack_broadcast_dedup_table_exhaustion` for the two original failure
   modes, and `attack_broadcast_seqno_in_window_jump`,
   `attack_broadcast_resync_hijack` and `attack_broadcast_evict_then_reseed`
   for the three ways the first cut of the fix was still exploitable.

   The `frame.src`-based gate that keeps suggesting itself here is *not* the
   answer and has been rejected twice (issue #31, and
   `docs/design/implemented/09-mesh-auth-gaps.md` §3's "What does *not* fix
   it"): an outsider copies a member MAC off the air, and the damage is keyed
   on `orig` anyway.

3. If TTL expired, returns `DeliverLocal` (deliver, no re-flood).
4. Otherwise writes a re-flood (TTL−1, inner frame preserved) into the reply
   buffer and returns `DeliverLocalAndForward(BROADCAST)`. The caller delivers
   the inner frame locally *and* forwards the re-flood.

**Next-hop proof** (`handle_rx`, `NextHopChallenge`/`NextHopResponse` arms):
both are `Consumed` — the engine never routes or re-floods one. They are
link-local by construction (`BatmanNextHopChallengePacket` /
`BatmanNextHopResponsePacket` carry no `dest` and no `ttl`), and the router owns
the pairwise key material the nonce and tag are checked against, keeping the
engine free of any crypto dependency. See `libs/wayfinder`'s `OgmAuth` and
`docs/design/implemented/09-mesh-auth-gaps.md` §4.

**Reachability probes** (`handle_rx`, `EchoRequest`/`EchoReply` arms →
`handle_echo`): the `handle_credential_control` twin — delivered locally at `dest` (a
request so the router can answer it, a reply so the router can credit it),
relayed toward the next live hop otherwise, dropped at `ttl <= 1`. The relay
also increments `hops`, saturating rather than wrapping: a rolled-over count
would report a two-hop path as a 258-hop one, and `ttl` is what actually bounds
the relay. Measurement-free at this layer, in the same spirit as
`handle_credential_control` being crypto-free — what a probe *means* (a session, an interval, a round-trip
time) lives in `libs/wayfinder`'s `ping.rs`.

**Unicast forwarding** (`handle_rx`, `BatmanPacketType::Unicast` arm):

1. Checks if the packet is for the local node (`DeliverLocal`).
2. Validates TTL > 1.
3. Looks up the next hop in the originator table.
4. Rebuilds the frame into `reply`, addressed to that neighbor with the TTL
   decremented, and returns `Consumed`.

**A sub-type this build does not know is dropped.** It has no hop limit this
node can read, and relaying without one never ends: on a shared radio every
neighbour that overhears a copy re-sends it (`wf-x7un`).

## Fuzzing

`fuzz/` is an independent `cargo-fuzz` workspace (see `libs/wayfinder/CLAUDE.md`
for the general setup/conventions). `find_tvlv` fuzzes `find_tvlv`/`iter_tvlv`
over all four `TvlvType`s — the scanner every OGM tail (multicast, cert,
signature, revocation records) is parsed through. No seed corpus: it's pure
structural scanning with no crypto barrier, so libFuzzer explores it fully on
its own (millions of exec/s locally).

`handle_rx` fuzzes the dispatch every received frame goes through, on an engine
with one route, and checks what a relay may change: the hop limit and nothing
else. Add a new type that a relay passes on to its list.
