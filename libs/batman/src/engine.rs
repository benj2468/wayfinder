use core::cmp::Reverse;

use interfaces::engine::FrameSink;
use interfaces::engine::MeshRoutingEngine;
use interfaces::engine::RoutingAction;
use interfaces::frame::LinkFrame;
use interfaces::frame::LinkFrameData;
use interfaces::frame::LinkFrameDataMut;
use interfaces::frame::Mac;
use interfaces::time::Millis;
use tracing::debug;
use tracing::info;
use tracing::trace;
use tracing::warn;
use zerocopy::FromBytes;
use zerocopy::Immutable;
use zerocopy::IntoBytes;

use crate::relay_log::Pass;
use crate::relay_log::RelayLog;
use crate::wire::ROUTE_IN_ORDER;
use crate::wire::ROUTE_UNSAID;
use crate::wire::route_given_up_by;
use crate::wire::route_marked;

/// Log a field-free drop of a remotely-supplied frame, with `reason` as a
/// field.
///
/// One cold callsite for the whole module instead of one `trace!` per drop
/// site (design 37 §5.2, accepted under §8.1). Every `trace!` callsite
/// compiles its own record-building code into a board image, about 230 B of
/// flash each on the WL55, whether or not the record is ever enabled; seven
/// field-free sites cost about 1.6 KB, and this costs one. It stays in
/// `batman::engine`, so a `batman::engine=trace` filter still selects it.
/// What is given up is a distinct message and line number per site, which
/// the `reason` replaces.
///
/// Only for drops whose record carries no other field: a site that logs
/// fields of its own keeps its own `trace!`.
#[cold]
#[inline(never)]
fn trace_drop(reason: &'static str) {
    trace!(reason, "drop");
}

/// The oldest a stored [`Millis`] stamp is allowed to get, in milliseconds.
///
/// **This is a type precondition, not a routing decision.**
/// [`Millis::elapsed_since`] answers on the *signed* wrapping difference, so it
/// is correct only while the two stamps lie within 24.8 days of each other —
/// half the `u32` millisecond range. Past that the sign flips and an ancient
/// stamp reads as **zero elapsed**, which every caller here takes to mean "just
/// now". A proof that should have expired reads as current and stops being
/// re-challenged; a neighbour dead for a month reports a live heartbeat.
///
/// The originator table cannot reach it — `purge_stale` prunes paths on their
/// own learned cadence, in minutes. `proven`, `challenged` and `keepalive` can:
/// each is otherwise removed only when its table is full, on a revocation, or
/// on a re-anchor, so an entry for a neighbour that walked away sits untouched
/// for as long as the node runs.
///
/// A day is chosen to be far past every real ageing rule in this engine (the
/// longest is `MAX_MISSED_OGMS` × a 128 s Trickle `i_max`, under fourteen
/// minutes) and far short of the 24.8-day limit it defends. So dropping at this
/// point is never the decision that ages something out — by a day every one of
/// these entries is long since stale by its own rule — it only stops a stamp
/// living long enough to lie.
///
/// **This works because `purge_stale` runs far more often than the half-range,
/// not because it can detect a stamp that already wrapped.** Age is measured
/// with the same `elapsed_since` the ceiling defends, so a stamp already past
/// 24.8 days reads as zero and is unreachable. Every shell calls `purge_stale`
/// on its periodic tick — seconds to minutes — so an entry is caught at a day
/// and never approaches the limit. `the_ceiling_needs_purge_to_run_before_the_
/// half_range` pins that boundary rather than leaving it to be discovered.
const STAMP_AGE_CEILING_MS: u32 = 24 * 60 * 60 * 1000;

/// A configured interval as whole milliseconds, saturating.
///
/// The inputs are Trickle bounds and the crate's default intervals — values of
/// seconds, set by configuration rather than measured — so saturating at 49.7
/// days is unreachable in practice and is the safe direction if it ever were:
/// an over-long seed makes a path age out later, never sooner.
///
/// Distinct from [`Millis::from_duration`], which *wraps* because it converts a
/// monotonic `now` that legitimately runs past the rollover.
fn as_millis_u32(d: core::time::Duration) -> u32 {
    d.as_millis().min(u128::from(u32::MAX)) as u32
}

use crate::BatmanEngine;
use crate::BroadcastSeqnoEntry;
use crate::EMIT_TTL;
use crate::EvictedSeqno;
use crate::FullTable;
use crate::HVec;
use crate::KeepAliveStats;
use crate::MAX_MCAST_DESTS;
use crate::NeighborStats;
use crate::OriginatorRecord;
use crate::Proof;
use crate::TrickleTimer;
use crate::wire::BATMAN_VERSION;
use crate::wire::BatmanBroadcastPacket;
use crate::wire::BatmanCertReplyPacket;
use crate::wire::BatmanCertReqPacket;
use crate::wire::BatmanDeliveryReportOpenPacket;
use crate::wire::BatmanDeliveryReportPacket;
use crate::wire::BatmanEchoPacket;
use crate::wire::BatmanOgmEchoPacket;
use crate::wire::BatmanOgmPacket;
use crate::wire::BatmanPacketType;
use crate::wire::BatmanRenewReplyPacket;
use crate::wire::BatmanRenewReqPacket;
use crate::wire::BatmanTvlvHdr;
use crate::wire::BatmanUnicastPacket;
use crate::wire::BatmanUnicastTrackedOpenPacket;
use crate::wire::BatmanUnicastTrackedPacket;
use crate::wire::ETH_P_BATMAN;
use crate::wire::MCAST_HEADER_LEN;
use crate::wire::McastAuthForm;
use crate::wire::McastPacketView;
use crate::wire::TvlvType;
use crate::wire::find_tvlv;
use crate::wire::groups_left_out;
use crate::wire::write_mcast;

/// How good a path is, as [`BatmanEngine::rank`] judges it. The greatest wins.
///
/// **The order of the fields is the ranking.** The derived `Ord` compares them
/// from top to bottom, and a later field only decides between paths equal in
/// every earlier one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct PathRank {
    /// Data can be sent to the neighbor.
    gets_data: bool,
    /// 3 for a path in good order, 2 for one given up by a node this one may
    /// follow (design 73 §3.4), 1 for one through a refused neighbor that is
    /// alive, 0 for the rest.
    tier: u8,
    /// The neighbor has not missed its keep-alives.
    alive: bool,
    /// No packet has come back by this path since its last OGM.
    not_looped: bool,
    /// The path's next OGM is not overdue.
    on_time: bool,
    /// The next hop in use is not failing, or this is it, or this path brought
    /// the newest number.
    safe_to_leave_for: bool,
    /// Data sent by this path arrives, as far as this node knows.
    delivers: bool,
    /// The TQ after what this node knows of the link.
    tq: u8,
    /// The TTL of the path's last OGM where `tq` is 0, and 0 otherwise.
    ttl: u8,
}

/// Paths to one originator that are weighed against each other: those of a full
/// record, and one that wants a slot in it.
type Paths<'a> = HVec<&'a NeighborStats, 5, u8>;

/// Gather `paths`, so that what weighs them is compiled once and not once per
/// iterator type: about 1 KB of a board's flash.
fn gathered<'a>(paths: impl Iterator<Item = &'a NeighborStats>) -> Paths<'a> {
    let mut out = Paths::new();
    for path in paths {
        let _ = out.push(path);
    }
    out
}

/// Whether any record holds a path through `neighbor`.
fn has_path_through<'a>(
    mut records: impl Iterator<Item = &'a OriginatorRecord>,
    neighbor: Mac,
) -> bool {
    records.any(|r| r.paths.iter().any(|p| p.neighbor_ident == neighbor))
}

impl<
    const MAX_ORIGINATORS: usize,
    const MAX_INTERFACES: usize,
    const MAX_MCAST_MEMBERS: usize,
    const MAX_LOCAL_MCAST: usize,
> BatmanEngine<MAX_ORIGINATORS, MAX_INTERFACES, MAX_MCAST_MEMBERS, MAX_LOCAL_MCAST>
{
    /// Actively queries the BATMAN routing table for a given destination.
    /// Returns the immediate next-hop MAC address if a route exists.
    ///
    /// This returns the cached `best_next_hop`: what
    /// [`next_hop`](Self::next_hop) answered when this record was last
    /// refreshed. Forwarding asks `next_hop` itself, which also sees paths,
    /// proofs and keep-alives that have lapsed since.
    ///
    /// Deliberately **not** `pub`: it takes no `now`, so it cannot answer the
    /// time-dependent question of whether the cached hop's proof is still
    /// current. Every production caller wants [`next_hop`](Self::next_hop);
    /// this exists for tests that assert on the cache itself.
    #[cfg(test)]
    pub(crate) fn lookup_route(&self, destination: Mac) -> Option<Mac> {
        // O(1) keyed lookup of the destination's record.  `best_next_hop` is
        // already `None` for a record whose paths are all unproven, so the
        // proof gate needs no separate check here.
        self.originator_table
            .get(&destination)
            .and_then(|record| record.best_next_hop)
    }

    /// The best next hop toward `destination` as of `now`, ignoring any path
    /// that has gone stale — one not refreshed within [`MAX_MISSED_OGMS`] of its
    /// own learned emission interval.  Returns `None` when the destination is
    /// unknown or every path to it is stale, so a caller never forwards toward a
    /// neighbor that has gone silent, even between periodic sweeps.
    ///
    /// Also `None` when a route exists but no live path's neighbor holds a
    /// current next-hop proof (authenticated meshes only). That is a *distinct*
    /// state from "destination unknown", and callers must not conflate the two
    /// — doing so is how the `unwrap_or(dest)` fallback this gate removed gets
    /// reintroduced. See [`CentralRouter::resolve_next_hop`] for the split.
    ///
    /// [`CentralRouter::resolve_next_hop`]: ../wayfinder/struct.CentralRouter.html
    ///
    /// Among the surviving (non-OGM-stale) paths, selection uses
    /// [`effective_tq`](Self::effective_tq) rather than the raw
    /// [`NeighborStats::last_tq`] — so a path whose neighbor has missed its
    /// keep-alive budget loses to any live alternative even if its
    /// OGM-advertised TQ was higher, without being evicted outright the way
    /// OGM staleness is.
    ///
    /// [`MAX_MISSED_OGMS`]: crate::MAX_MISSED_OGMS
    pub fn next_hop(&self, now: core::time::Duration, destination: Mac) -> Option<Mac> {
        let record = self.originator_table.get(&destination)?;
        self.select_path(now, record, None)
            .map(|p| p.neighbor_ident)
    }

    /// The one next-hop selection: what [`next_hop`](Self::next_hop) forwards
    /// on and what [`refresh_selection`](Self::refresh_selection) caches for
    /// reporting. Two rules here would let a node report a route its traffic
    /// does not take (#117).
    ///
    /// Drops paths that are stale, whose neighbor holds no current proof, or
    /// (open mesh) whose neighbor has not shown it hears us, then takes the
    /// [`best_ranked`](Self::best_ranked) of the rest.
    ///
    /// Once this node has re-flooded an OGM of the originator's, and until it
    /// re-floods a newer one, the rest is only the next hop it named and the paths
    /// that cannot run back through this node
    /// ([`note_reflooded`](Self::note_reflooded)): those that brought a number
    /// since, or offered more for that one. If that next hop
    /// is no longer usable the bound is dropped, because a loop until the next
    /// OGM costs less than no route (design 47 §11).
    ///
    /// A next hop that is [refused](Self::note_refused) but still brings the
    /// newest number any usable neighbor has is a route, so the bound stays, and
    /// before the re-flood only an offer of that number will do. Nodes that share a relay refuse it
    /// together, and each still holds what the others offered while they used
    /// it (design 36 §11.1).
    ///
    /// `not_via` leaves one neighbor out, as if it offered no path. A relay
    /// passes the one that handed it the packet
    /// ([`relay_next_hop`](Self::relay_next_hop)).
    fn select_path<'a>(
        &self,
        now: core::time::Duration,
        record: &'a OriginatorRecord,
        not_via: Option<Mac>,
    ) -> Option<&'a NeighborStats> {
        let seed_ms = self.seed_interval_ms();
        let now_ms = Millis::from_duration(now);
        let usable = |p: &NeighborStats| {
            Some(p.neighbor_ident) != not_via
                && !Self::path_stale(now_ms, p, seed_ms)
                && self.selectable(now, p.neighbor_ident)
        };
        let eligible = gathered(record.paths.iter().filter(|p| usable(p)));
        let current = record.best_next_hop;
        let in_use = eligible.iter().find(|p| {
            Some(p.neighbor_ident) == current
                && !self.sends_no_data_to(p.neighbor_ident)
                && !Self::looped(p)
                && !self.keepalive_missed(now, p.neighbor_ident)
        });
        let refused = in_use.is_some_and(|p| self.refused(p.neighbor_ident));
        let behind = |p: &NeighborStats| record.last_seqno.wrapping_sub(p.last_seqno);
        let holds = in_use.is_some_and(|p| {
            if refused {
                // Not against `last_seqno`, which a neighbour this node cannot
                // use may have brought.
                !eligible
                    .iter()
                    .any(|q| behind(q) < behind(p) && !self.sends_no_data_to(q.neighbor_ident))
            } else {
                !self.path_late(now_ms, p, &eligible, seed_ms)
            }
        });
        let bound = record.advertised_tq.filter(|_| holds);
        // How far past the advertised number the originator, and a path, are.
        let since = |seqno: u32| seqno.wrapping_sub(record.reflooded_seqno());
        let allowed = |p: &NeighborStats| {
            if !usable(p) {
                return false;
            }
            if Some(p.neighbor_ident) == current {
                return true;
            }
            if refused && holds && in_use.is_some_and(|used| behind(p) > behind(used)) {
                return false;
            }
            bound.is_none_or(|advertised| {
                // Of the number this node passed on, the status it sent decides
                // what it may move to (design 73 §3.3).
                if p.last_seqno == record.reflooded_seqno() {
                    let sent = record.advertised_status;
                    if route_marked(p.route_status) {
                        return route_marked(sent) && p.route_status < sent;
                    }
                    if route_marked(sent) && p.route_status == ROUTE_IN_ORDER {
                        return true;
                    }
                    // It may be built on a mark that an older relay removed.
                    if sent != ROUTE_UNSAID && p.route_status == ROUTE_UNSAID && p.last_tq == 0 {
                        return false;
                    }
                }
                (1..=since(record.last_seqno)).contains(&since(p.last_seqno))
                    || (p.last_seqno == record.reflooded_seqno()
                        && if p.last_tq > 0 {
                            p.last_tq.saturating_add(crate::HOP_PENALTY) > advertised
                        } else {
                            // The penalty may have taken off less than all of
                            // itself, so the TQ offered is unknown. The TTL is
                            // not (design 66).
                            advertised == 0 && p.last_ttl > record.advertised_ttl
                        })
            })
        };
        self.best_ranked(now, record, &allowed, seed_ms)
    }

    /// Note that this node has a packet to send toward `destination`, its own
    /// or one it relays, which keeps the route when the table is full
    /// ([`OriginatorRecord::idle_rounds`]). Does nothing for an unknown one.
    pub fn note_used(&mut self, destination: Mac) {
        if let Some(record) = self.originator_table.get_mut(&destination) {
            record.idle_rounds = 0;
        }
    }

    /// The next hop toward `destination` for a packet relayed on behalf of
    /// `from`, the neighbor that handed it over: [`next_hop`](Self::next_hop),
    /// but never `from` itself.
    ///
    /// `from` chose this node to get the packet closer, so sending it back can
    /// only start a loop (design 62 §3). When the best path leads back, the
    /// best of the other usable ones is taken, sunk ones included, and `None`
    /// means the packet must be dropped.
    ///
    /// Every relay goes through this. A packet this node originates uses
    /// [`next_hop`](Self::next_hop).
    fn relay_next_hop(
        &mut self,
        now: core::time::Duration,
        destination: Mac,
        from: Mac,
    ) -> Option<Mac> {
        self.note_used(destination);
        let record = self.originator_table.get(&destination)?;
        let best = self.select_path(now, record, None)?.neighbor_ident;
        if best != from {
            return Some(best);
        }
        let detour = self
            .select_path(now, record, Some(from))
            .map(|p| p.neighbor_ident);
        trace!(?destination, ?from, ?detour, "best path leads back");
        detour
    }

    /// The best of `record`'s paths that `keep` admits, by the one ranking every
    /// selection shares: a neighbor this node
    /// [can send data to](Self::sends_no_data_to), then one that has not missed
    /// its keep-alives, then a path no packet has [come back](Self::looped) by,
    /// then one that is not [late](Self::path_late), then one that data is not
    /// known to [get lost](Self::note_failing) on, then the highest
    /// [`effective_tq`](Self::effective_tq), and between paths where that is 0,
    /// the one whose OGM has come the fewest hops (design 66), with refused
    /// neighbors placed as [`rank`](Self::rank) says. A tie goes to the next hop
    /// in use, and failing that to the later path.
    ///
    /// Lateness only orders. A late path is still chosen when nothing better
    /// is left, so it never costs a route (design 34).
    ///
    /// On a node with a link that sends no data, a path that has been
    /// [silent](Self::path_silent) does not count as one data can be sent on.
    /// Nodes whose links to the originator all stopped sending would otherwise
    /// hold each other's old offers, a loop, until those age out.
    ///
    /// While the next hop in use is failing and the newest number has not been
    /// re-flooded, a path without that number ranks below it and below every path
    /// with the number. Nodes that share a relay find it failing together, and
    /// each still holds what the others offered while they used it (design 71 §5).
    /// After the re-flood [`select_path`](Self::select_path) has its own bound.
    ///
    /// `keep` is `dyn` so that the ranking is compiled once, not once per
    /// caller: about 1.1 KB of a board's flash.
    fn best_ranked<'a>(
        &self,
        now: core::time::Duration,
        record: &'a OriginatorRecord,
        keep: &dyn Fn(&NeighborStats) -> bool,
        seed_ms: u32,
    ) -> Option<&'a NeighborStats> {
        let current = record.best_next_hop;
        let leaving =
            record.advertised_tq.is_none() && current.is_some_and(|hop| record.is_failing(hop));
        let eligible = gathered(record.paths.iter().filter(|p| keep(p)));
        eligible.iter().copied().max_by_key(|p| {
            let in_use = Some(p.neighbor_ident) == current;
            let rank = PathRank {
                safe_to_leave_for: !leaving || in_use || p.last_seqno == record.last_seqno,
                delivers: !record.is_failing(p.neighbor_ident),
                ..self.rank(now, p, &eligible, seed_ms)
            };
            (rank, in_use)
        })
    }

    /// Where `path` ranks among `others`, highest best: the key
    /// [`best_ranked`](Self::best_ranked) selects by and
    /// [`displace_weakest`](Self::displace_weakest) admits by.
    ///
    /// A path in good order comes first, then one through a
    /// [refused](Self::note_refused) neighbor, then the rest. The refused one
    /// goes before a path that is late, or that another node
    /// [offers as a last resort](Self::offered_as_last_resort), because either
    /// may lead back through this node. That would be a loop, and with every
    /// offer in it at TQ 0 nothing would end it.
    ///
    /// A path a packet has [come back](Self::looped) by goes behind every path
    /// that is alive, late ones included, unless one of `others` is refused. Then
    /// it stays in good order: a member can make an honest path look like a loop
    /// (design 62 §3.3), and one that swallows data would win the route back.
    ///
    /// Says nothing of whether data [arrives](Self::note_failing) by the path,
    /// which `best_ranked` adds. So that does not decide who gets a slot.
    fn rank(
        &self,
        now: core::time::Duration,
        path: &NeighborStats,
        others: &Paths,
        seed_ms: u32,
    ) -> PathRank {
        let now_ms = Millis::from_duration(now);
        let gets_data = self.no_data == 0
            || (!self.sends_no_data_to(path.neighbor_ident)
                && !Self::path_silent(now_ms, path, seed_ms));
        let alive = !self.keepalive_missed(now, path.neighbor_ident);
        let not_looped = !Self::looped(path);
        let no_loop = not_looped || others.iter().any(|p| self.refused(p.neighbor_ident));
        let on_time = !self.path_late(now_ms, path, others, seed_ms);
        let fit = alive && no_loop && on_time;
        // The status decides only against a refused neighbour or a mark, which
        // is what it is for. Without either, every short path at TQ 0 ranks
        // alike, by TTL, as before: one in good order would otherwise go before a
        // shorter one that says nothing, and two nodes can each take the other's
        // (design 66). A mark counts too: a node beside the one that refused
        // must not read the honest path by the guess and follow the mark back.
        let given_up = if others
            .iter()
            .any(|p| self.refused(p.neighbor_ident) || route_marked(p.route_status))
        {
            self.given_up(path)
        } else {
            route_marked(path.route_status)
                || Self::offered_as_last_resort(path.last_tq, path.last_ttl)
        };
        let tier = if self.refused(path.neighbor_ident) {
            u8::from(alive)
        } else if fit && !given_up {
            3
        } else if fit && self.may_follow(path.route_status) {
            2
        } else {
            0
        };
        let tq = self.effective_tq(now, path);
        let ttl = if tq == 0 { path.last_ttl } else { 0 };
        PathRank {
            gets_data,
            tier,
            alive,
            not_looped,
            on_time,
            safe_to_leave_for: true,
            delivers: true,
            tq,
            ttl,
        }
    }

    /// Whether some node on the path that a copy with `tq` and `ttl` describes
    /// offered it as a last resort: at TQ 0, after too few hops for the hop
    /// penalty to explain that. The node's next hop is [unfit](Self::unfit). A
    /// poor link under a short path reads the same.
    fn offered_as_last_resort(tq: u8, ttl: u8) -> bool {
        let hops = u32::from(crate::EMIT_TTL.saturating_sub(ttl)) + 1;
        tq == 0 && hops * u32::from(crate::HOP_PENALTY) < u32::from(u8::MAX)
    }

    /// Whether `path` says its route was given up: by a mark, or for a path that
    /// says nothing, by the [guess](Self::offered_as_last_resort) from TQ and TTL
    /// that an older relay leaves (design 73 §3.3).
    fn given_up(&self, path: &NeighborStats) -> bool {
        route_marked(path.route_status)
            || (path.route_status == ROUTE_UNSAID
                && Self::offered_as_last_resort(path.last_tq, path.last_ttl))
    }

    /// Whether this node may take a route marked `status` over a refused next
    /// hop: only one given up by a node whose bits are lower than its own. Nodes
    /// that share a relay refuse it together, and the order keeps them from
    /// following each other round (design 73 §3.4). Equal bits do not count.
    fn may_follow(&self, status: u8) -> bool {
        route_marked(status) && status < route_given_up_by(self.self_ident)
    }

    /// The route status a re-flood of `seqno` over `via` says (design 73 §3.2).
    /// `copy` is the status of the copy being passed on: a mark there counts
    /// when `via` itself carries none.
    fn status_to_send(
        &self,
        now: core::time::Duration,
        via: &NeighborStats,
        seqno: u32,
        copy: u8,
    ) -> u8 {
        // Rule 1: an older relay may have removed a mark from this path.
        if via.route_status == ROUTE_UNSAID && via.last_tq == 0 {
            return ROUTE_UNSAID;
        }
        // Rules 2 and 3: never below the mark the hop came with.
        let own = if self.unfit(now, via.neighbor_ident) {
            route_given_up_by(self.self_ident).max(via.route_status)
        } else {
            via.route_status
        };
        if route_marked(own) {
            own
        } else if route_marked(copy) {
            // Rule 4.
            copy
        } else if own == ROUTE_IN_ORDER && via.last_seqno == seqno {
            // Rule 5: a path that brought an older number says nothing of this one.
            ROUTE_IN_ORDER
        } else {
            ROUTE_UNSAID
        }
    }

    /// Give `newcomer` the slot of the weakest path in `orig`'s full record, if
    /// selection would rank it above that path were there room for five
    /// (design 43 §3). Otherwise nothing changes.
    ///
    /// The next hop in use never loses its slot, so this cannot move traffic by
    /// itself. A path selection could not use at all goes before any it could,
    /// so an unproven sender cannot push out a proven backup.
    pub(crate) fn displace_weakest(
        &mut self,
        now: core::time::Duration,
        orig: Mac,
        newcomer: NeighborStats,
    ) {
        // The cache must name the hop in use as of now to protect it: the one
        // it names may have aged out since the last OGM.
        self.refresh_selection(now, orig);
        let seed_ms = self.seed_interval_ms();
        let now_ms = Millis::from_duration(now);
        let Some(record) = self.originator_table.get(&orig) else {
            return;
        };
        let fresh = |p: &NeighborStats| !Self::path_stale(now_ms, p, seed_ms);
        let all = record.paths.iter().chain(core::iter::once(&newcomer));
        let usable = gathered(all.filter(|p| fresh(p) && self.selectable(now, p.neighbor_ident)));
        let worth = |p: &NeighborStats| {
            (
                fresh(p),
                self.selectable(now, p.neighbor_ident),
                self.rank(now, p, &usable, seed_ms),
            )
        };
        let weakest = record
            .paths
            .iter()
            .enumerate()
            .filter(|(_, p)| Some(p.neighbor_ident) != record.best_next_hop)
            .map(|(slot, p)| (worth(p), Reverse(now_ms.elapsed_since(p.last_heard)), slot))
            .min();
        let Some((weakest_worth, _, slot)) = weakest else {
            return;
        };
        if worth(&newcomer) <= weakest_worth {
            return;
        }
        // It borrows the table, until it is dropped.
        drop(usable);
        if let Some(record) = self.originator_table.get_mut(&orig)
            && let Some(path) = record.paths.get_mut(slot)
        {
            trace!(?orig, displaced = ?path.neighbor_ident, by = ?newcomer.neighbor_ident, "path slot taken");
            *path = newcomer;
            record.failing &= !(1 << slot);
            self.path_displacements = self.path_displacements.saturating_add(1);
        }
    }

    /// Whether `path` is overdue while one of `others` has newer news, so that
    /// it ranks below every path that is not. Either of two things makes it so:
    ///
    /// - It missed two of its rounds while another path delivered them: it is
    ///   overdue by more than one and a half of its own intervals, and the
    ///   other holds a number at least [`LATE_SEQNO_LAG`] newer that it heard
    ///   that much later (design 34).
    ///   The numbers of a [refused](Self::note_refused) neighbor, or of one
    ///   this node [sends no data to](Self::sends_no_data_to), do not count
    ///   here against one that is still heard from, about any originator. A
    ///   wormhole delivers every advert, and so makes an honest path that loses
    ///   some look late beside it (design 36 §11.1). A neighbor on a link that
    ///   carries no data can do the same, and a late path then ranks behind a
    ///   refused one (wf-jcoh).
    /// - It has been silent for more than [`SINK_AFTER_OGMS`] of its intervals,
    ///   and another path holds any newer number (design 62). This is what puts
    ///   a silent route at the bottom long before
    ///   [`path_stale`](Self::path_stale) drops it.
    ///
    /// A dead relay's path keeps the TQ of its last OGM until it ages out, and
    /// would win selection back whenever the live path's TQ dips below that.
    /// The first rule needs both halves of its comparison: numbers alone count
    /// a multi-homed originator's interfaces, not its rounds, and time alone is
    /// fooled by Trickle's jitter (design 34 §3). Neither rule ever sinks a
    /// path below one with the *same* number, or two nodes that each hold the
    /// other's old route would pick each other (design 62 §3.2).
    ///
    /// [`LATE_SEQNO_LAG`]: crate::LATE_SEQNO_LAG
    /// [`SINK_AFTER_OGMS`]: crate::SINK_AFTER_OGMS
    fn path_late(&self, now: Millis, path: &NeighborStats, others: &Paths, seed_ms: u32) -> bool {
        let interval_ms = Self::expected_interval_ms(path.interval_estimate_ms, seed_ms);
        let late_ms = interval_ms.saturating_add(interval_ms / 2);
        let silent_ms = now.elapsed_since(path.last_heard);
        let sunk = Self::path_silent(now, path, seed_ms);
        let own_refused = self.refused(path.neighbor_ident);
        silent_ms > late_ms
            && others.iter().any(|q| {
                let ahead = q.last_seqno.wrapping_sub(path.last_seqno) as i32;
                (sunk && ahead > 0)
                    || (ahead >= crate::LATE_SEQNO_LAG
                        && q.last_heard.elapsed_since(path.last_heard) > late_ms
                        && (own_refused
                            || !(self.refused(q.neighbor_ident)
                                || self.sends_no_data_to(q.neighbor_ident))
                            || !self.heard_within(now, path.neighbor_ident, late_ms)))
            })
    }

    /// Whether a packet this node sent along `path` came back to it since the
    /// last OGM there ([`note_loop`](Self::note_loop)). No OGM leaves a path
    /// like this, because a relay sends none with a TTL of 0.
    fn looped(path: &NeighborStats) -> bool {
        path.last_tq == 0 && path.last_ttl == 0
    }

    /// Note that a packet for `destination` came back after this node sent it
    /// to `via` at `sent`, so what `via` last offered is no longer true. The
    /// path ranks below every other until its next OGM, and is still used if it
    /// is all there is.
    ///
    /// `false` if `via` has sent an OGM since: the packet says nothing about
    /// what that one offers, and the path is left alone.
    fn note_loop(
        &mut self,
        now: core::time::Duration,
        destination: Mac,
        via: Mac,
        sent: Millis,
    ) -> bool {
        self.loops_met = self.loops_met.saturating_add(1);
        trace!(?destination, ?via, "a relayed packet came back");
        if let Some(path) = self
            .originator_table
            .get_mut(&destination)
            .and_then(|record| record.paths.iter_mut().find(|p| p.neighbor_ident == via))
        {
            let now_ms = Millis::from_duration(now);
            if now_ms.elapsed_since(path.last_heard) < now_ms.elapsed_since(sent) {
                return false;
            }
            path.last_tq = 0;
            path.last_ttl = 0;
        }
        self.refresh_selection(now, destination);
        true
    }

    /// Note whether the data this node sends to `destination` through `neighbor`
    /// is failing to arrive. While it is, any other path in good order is used
    /// instead; it is still used if it is all there is.
    ///
    /// Only for the router to say, from end-to-end reports it has verified.
    /// Ignored without a path through `neighbor`, so say it again when one is
    /// learned.
    pub fn note_failing(
        &mut self,
        now: core::time::Duration,
        destination: Mac,
        neighbor: Mac,
        failing: bool,
    ) {
        let Some(record) = self.originator_table.get_mut(&destination) else {
            return;
        };
        let mut paths = record.paths.iter();
        let Some(slot) = paths.position(|p| p.neighbor_ident == neighbor) else {
            return;
        };
        let bits = record.failing & !(1 << slot) | u8::from(failing) << slot;
        if bits != record.failing {
            debug!(
                ?destination,
                ?neighbor,
                failing,
                "next hop delivery changed"
            );
            record.failing = bits;
            self.refresh_selection(now, destination);
        }
    }

    /// Whether `neighbor` has brought an OGM, of any originator, in the last
    /// `within_ms`.
    fn heard_within(&self, now: Millis, neighbor: Mac, within_ms: u32) -> bool {
        self.originator_table
            .values()
            .flat_map(|record| &record.paths)
            .any(|p| p.neighbor_ident == neighbor && now.elapsed_since(p.last_heard) <= within_ms)
    }

    /// Whether `path` has brought no OGM for more than [`SINK_AFTER_OGMS`] of
    /// its intervals.
    ///
    /// [`SINK_AFTER_OGMS`]: crate::SINK_AFTER_OGMS
    fn path_silent(now: Millis, path: &NeighborStats, seed_ms: u32) -> bool {
        let interval_ms = Self::expected_interval_ms(path.interval_estimate_ms, seed_ms);
        now.elapsed_since(path.last_heard) > interval_ms.saturating_mul(crate::SINK_AFTER_OGMS)
    }

    /// Whether selection may use a path through `neighbor` at all: it holds a
    /// current proof, or on an open mesh has shown it hears us.
    fn selectable(&self, now: core::time::Duration, neighbor: Mac) -> bool {
        self.proof_current(now, neighbor) && self.hears_us(neighbor)
    }

    /// Whether the link-symmetry check admits `neighbor`: it has shown it
    /// hears us on some interface, or the check is off because next-hop proof
    /// is required and already covers it.
    fn hears_us(&self, neighbor: Mac) -> bool {
        #[cfg(test)]
        if self.assume_two_way {
            return true;
        }
        self.require_proof || self.symmetry.verified_mask(neighbor) != 0
    }

    /// Set whether this node sends data on interface `iface`. All do until told
    /// otherwise. Selection reads it at once; a caller with a running engine
    /// follows up with [`recompute_all_best`](Self::recompute_all_best).
    pub fn set_sends_data(&mut self, iface: usize, sends: bool) {
        if iface < MAX_INTERFACES {
            self.no_data = self.no_data & !(1 << iface) | u16::from(!sends) << iface;
        }
    }

    /// The interfaces this node sends no data on, one bit each.
    pub fn no_data_interfaces(&self) -> u16 {
        self.no_data
    }

    /// Whether `neighbor` is known to be reachable only on interfaces this node
    /// sends no data on. `false` when nothing shows where it is reachable.
    fn sends_no_data_to(&self, neighbor: Mac) -> bool {
        let reached = if self.require_proof {
            self.proven.get(&neighbor).map_or(0, |p| 1 << p.iface)
        } else {
            self.symmetry.verified_mask(neighbor)
        };
        reached != 0 && reached & !self.no_data == 0
    }

    /// Whether this node can send data by way of `neighbor`. A sequence number
    /// is re-flooded only once such a neighbour brings it
    /// ([`OriginatorRecord::unflooded`]).
    ///
    /// A copy from any other says nothing about the path this node offers.
    /// Passing its number on would make an old offer look new, and nodes that
    /// route in a ring would renew it on every OGM they hear from the
    /// originator itself.
    fn carries_data(&self, now: core::time::Duration, neighbor: Mac) -> bool {
        self.selectable(now, neighbor) && !self.sends_no_data_to(neighbor)
    }

    /// The path to offer neighbours in a re-flood: the one this node forwards
    /// on, or `None` if it sends no data that way.
    fn offered_path<'a>(
        &self,
        now: core::time::Duration,
        record: &'a OriginatorRecord,
    ) -> Option<&'a NeighborStats> {
        self.select_path(now, record, None)
            .filter(|p| !self.sends_no_data_to(p.neighbor_ident))
    }

    /// The interfaces `neighbor` has shown it receives our transmissions on,
    /// one bit each. Zero on an authenticated mesh, where proof decides.
    pub fn verified_interfaces(&self, neighbor: Mac) -> u16 {
        if self.require_proof {
            0
        } else {
            self.symmetry.verified_mask(neighbor)
        }
    }

    /// Whether `neighbor` has shown it receives what we send on `iface`.
    pub fn verified_on(&self, neighbor: Mac, iface: usize) -> bool {
        iface < MAX_INTERFACES && self.verified_interfaces(neighbor) & (1 << iface) != 0
    }

    /// How many of our last OGMs `neighbor` echoed, as `(echoed, sent)`, on the
    /// interface where that share is highest. At most the last
    /// [`MAX_MISSED_ECHOES`](crate::MAX_MISSED_ECHOES) count, and the newest
    /// only once it is echoed.
    ///
    /// This is a round trip: our OGM arrived there and the echo arrived here.
    /// Selection scales the TQ of every path through `neighbor` by its square
    /// root (design 41). `None` when nothing is known, which ranks as clean,
    /// and always on an authenticated mesh, where echoes are not counted.
    pub fn echo_ratio(&self, neighbor: Mac) -> Option<(u8, u8)> {
        if self.require_proof {
            None
        } else {
            self.symmetry.echo_ratio(neighbor)
        }
    }

    /// How many neighbours are heard but verified on no interface: a one-way
    /// link, seen from the receiving end. Read from the paths and the evidence
    /// selection itself reads. Zero on an authenticated mesh.
    pub fn unverified_neighbors(&self) -> usize {
        let mut seen: heapless::Vec<Mac, MAX_ORIGINATORS> = heapless::Vec::new();
        let mut count = 0;
        for record in self.originator_table.values() {
            for path in &record.paths {
                let neighbor = path.neighbor_ident;
                if !self.hears_us(neighbor) && !seen.contains(&neighbor) {
                    count += 1;
                    // Past capacity a neighbor may be counted twice rather
                    // than not at all.
                    let _ = seen.push(neighbor);
                }
            }
        }
        count
    }

    /// `neighbor` showed it heard our OGM `seqno`. A verification that makes
    /// a neighbor usable re-runs selection. It does not reset Trickle: what we
    /// advertise has not changed.
    pub(crate) fn note_echo(&mut self, now: core::time::Duration, neighbor: Mac, seqno: u32) {
        if self.require_proof {
            return;
        }
        let was = self.hears_us(neighbor);
        let table = &self.originator_table;
        self.symmetry
            .echo(neighbor, seqno, |m| has_path_through(table.values(), m));
        if !was && self.hears_us(neighbor) {
            self.recompute_all_best(now);
        }
    }

    /// Count `neighbor` as verified on `iface`, where this node sends no OGMs
    /// and so can receive no echo. Call before handing over the OGM it sent.
    pub fn note_exempt(&mut self, neighbor: Mac, iface: usize) {
        if !self.require_proof {
            let table = &self.originator_table;
            self.symmetry
                .exempt(neighbor, iface, |m| has_path_through(table.values(), m));
        }
    }

    /// Drop the exempt marks on `iface`, because this node now sends OGMs there
    /// and can ask for an echo. A cached next hop that rested on one is cleared
    /// at once; the next OGM or sweep picks any replacement.
    pub fn clear_exempt(&mut self, iface: usize) {
        self.symmetry.clear_exempt(iface);
        if self.require_proof {
            return;
        }
        for record in self.originator_table.values_mut() {
            if record
                .best_next_hop
                .is_some_and(|hop| self.symmetry.verified_mask(hop) == 0)
            {
                record.best_next_hop = None;
                record.max_tq = 0;
            }
        }
    }

    /// Write an `OgmEcho` into `reply` if `frame` is an OGM heard straight from
    /// its originator that has not been answered yet. For the caller to use
    /// when that OGM will not be re-flooded. Returns whether one was written.
    ///
    /// Without a record for the originator (an interface that discards its
    /// OGMs) every direct copy is answered: one frame out per frame in.
    pub fn echo_direct_ogm(&mut self, frame: &LinkFrame, reply: &mut LinkFrameDataMut<'_>) -> bool {
        let Ok((ogm, _)) = BatmanOgmPacket::read_from_prefix(&frame.payload) else {
            return false;
        };
        let orig = ogm.orig;
        if self.require_proof
            || ogm.version != BATMAN_VERSION
            || orig != frame.src
            || orig == self.self_ident
        {
            return false;
        }
        let echo = BatmanOgmEchoPacket {
            packet_type: BatmanPacketType::OgmEcho.as_u8(),
            version: BATMAN_VERSION,
            orig,
            seqno: ogm.seqno,
        };
        let Some(out) = reply.payload.get_mut(..core::mem::size_of_val(&echo)) else {
            return false;
        };
        if let Some(record) = self.originator_table.get_mut(&orig) {
            let seqno = u32::from_be(ogm.seqno);
            if record.last_echoed == seqno {
                return false;
            }
            record.last_echoed = seqno;
        }
        out.copy_from_slice(echo.as_bytes());
        reply.dst = Mac::BROADCAST;
        reply.protocol = ETH_P_BATMAN;
        true
    }

    /// Take the evidence from an `OgmEcho` answering one of our own OGMs.
    fn handle_ogm_echo(&mut self, now: core::time::Duration, frame: &LinkFrame) -> RoutingAction {
        if let Ok((echo, _)) = BatmanOgmEchoPacket::read_from_prefix(&frame.payload) {
            let (orig, seqno) = (echo.orig, u32::from_be(echo.seqno));
            if orig == self.self_ident {
                trace!(neighbor = ?frame.src, seqno, "rx OGM echo");
                self.note_echo(now, frame.src, seqno);
            }
        } else {
            trace_drop("malformed OGM echo");
        }
        RoutingAction::Consumed
    }

    /// Re-derive `orig`'s cached `best_next_hop`/`max_tq` from
    /// [`select_path`](Self::select_path).
    ///
    /// **Clears** both when no path is selectable, so a cached next hop never
    /// outlives the path or proof behind it.
    ///
    /// Returns whether that clearing took a route away: there was a next hop,
    /// and now there is none.
    pub(crate) fn refresh_selection(&mut self, now: core::time::Duration, orig: Mac) -> bool {
        let selected = self
            .originator_table
            .get(&orig)
            .and_then(|record| self.select_path(now, record, None))
            .map(|p| (p.neighbor_ident, self.effective_tq(now, p)));
        let Some(record) = self.originator_table.get_mut(&orig) else {
            return false;
        };
        let lost = record.best_next_hop.is_some() && selected.is_none();
        record.best_next_hop = selected.map(|(hop, _)| hop);
        record.max_tq = selected.map_or(0, |(_, tq)| tq);
        lost
    }

    /// The best next hop toward `destination` as of `now`, **ignoring the proof
    /// gate** — the same selection [`next_hop`](Self::next_hop) makes, minus
    /// the requirement that the relay have proven itself.
    ///
    /// Exists for the certificate-control plane alone, and is a deliberate
    /// hole. Proving a neighbor needs its pairwise key, which needs its
    /// certificate; under lazy cert distribution that certificate may itself
    /// have to be fetched over the mesh. Gating the fetch on proof deadlocks
    /// bootstrap: nobody can prove anything because nobody can obtain the keys
    /// to prove with.
    ///
    /// Safe precisely because of what travels this path. A certificate is
    /// public data and a `CertReq` carries the requester's own signed cert, so
    /// an attacker attracting this traffic learns nothing it could not read off
    /// the air, and can at worst blackhole cert distribution — which it could
    /// already do by jamming. **The data plane must never use this.**
    pub fn next_hop_unproven_ok(&self, now: core::time::Duration, destination: Mac) -> Option<Mac> {
        let seed_ms = self.seed_interval_ms();
        let record = self.originator_table.get(&destination)?;
        let fresh = |p: &NeighborStats| !Self::path_stale(Millis::from_duration(now), p, seed_ms);
        self.best_ranked(now, record, &fresh, seed_ms)
            .map(|p| p.neighbor_ident)
    }

    /// Record that `neighbor` has just proven itself a legitimate next hop.
    ///
    /// Called by the router when a challenge response verifies; the engine
    /// holds the timestamp but never the key material.
    pub fn note_proven(&mut self, now: core::time::Duration, neighbor: Mac, iface: usize) {
        let now_ms = Millis::from_duration(now);
        let proof = Proof {
            at: now_ms,
            iface: iface as u8,
            refused: self.proven.get(&neighbor).is_some_and(|p| p.refused),
        };
        if self.proven.insert(neighbor, proof).is_err() {
            // Table full: evict the least-recently-proven to make room, rather
            // than refusing a fresh proof and stranding the route it unlocks.
            //
            // "Least recently" is the *largest* elapsed rather than the
            // smallest stamp: stamps wrap every 49.7 days, and a raw `min`
            // would then evict the freshest entry. See `interfaces::time`.
            if let Some(oldest) = self
                .proven
                .iter()
                .max_by_key(|(_, p)| now_ms.elapsed_since(p.at))
                .map(|(m, _)| *m)
            {
                self.proven.remove(&oldest);
                let _ = self.proven.insert(neighbor, proof);
            }
        }
        // The peer answered, so whatever backoff its unanswered attempts had
        // grown is spent: the next renewal starts from `i_min` again. Without
        // this, one bad patch would permanently slow every future renewal of an
        // otherwise healthy neighbor.
        //
        // Dropped outright rather than zeroed, so the *next* attempt is the
        // first of a new run rather than the second of the old one. Nothing is
        // challenged early as a result: `proof_needs_refresh` is false for a
        // neighbor that has just proven itself, and it is the later of the two
        // waits that governs in `next_challenge_after`.
        self.challenged.remove(&neighbor);
        // A fresh proof can unlock a route immediately; don't make it wait for
        // the next periodic sweep.
        self.recompute_all_best(now);
    }

    /// Record whether `neighbor` is now being refused for not delivering, which
    /// marks the proof it holds. Call it after [`note_proven`](Self::note_proven).
    ///
    /// A refused neighbor stays selectable, but only as a last resort: behind
    /// every neighbor that offers a route in good order, whatever their TQ
    /// ([`rank`](Self::rank)). It cannot keep one of those out of a full record
    /// either. So refusing one never cuts this node off, and nothing has to
    /// decide whether it is the only way. Does nothing for a neighbor without a
    /// proof.
    pub fn note_refused(&mut self, now: core::time::Duration, neighbor: Mac, refused: bool) {
        if let Some(proof) = self.proven.get_mut(&neighbor)
            && proof.refused != refused
        {
            proof.refused = refused;
            self.recompute_all_best(now);
        }
    }

    /// The next route question to send, marked sent (design 73 §4). The
    /// router sends it under the pairwise tag; only a sent question lets a
    /// vouch in.
    pub fn take_route_question(&mut self) -> Option<crate::RouteQuestion> {
        let (question, sent) = self.route_questions.iter_mut().find(|(_, sent)| !*sent)?;
        *sent = true;
        Some(*question)
    }

    /// Whether a route question is waiting to be sent.
    pub fn route_question_due(&self) -> bool {
        self.route_questions.iter().any(|(_, sent)| !*sent)
    }

    /// Queue a question to `neighbor` about the copy of `orig`'s number `seqno`
    /// it just brought, if design 73 §4 says to ask: the mesh is
    /// authenticated, `neighbor` is proven and carries data, another path to
    /// `orig` is through a refused neighbour, and the copy says the route was
    /// given up, by a mark or by status 1 at TQ 0. A forger can write either,
    /// and without the question the refused hop keeps the route.
    fn ask_before_believing(
        &mut self,
        now: core::time::Duration,
        orig: Mac,
        neighbor: Mac,
        seqno: u32,
    ) {
        if !self.require_proof
            || !self.proof_current(now, neighbor)
            || self.keepalive_missed(now, neighbor)
            || !self.carries_data(now, neighbor)
        {
            return;
        }
        let Some(record) = self.originator_table.get(&orig) else {
            return;
        };
        // A refused neighbour to fall back on, in use or not: once a vouch has
        // moved the route off it, the forger marks the next number from the
        // hop now in use, and unasked that sends the route back every number.
        if !record
            .paths
            .iter()
            .any(|p| p.neighbor_ident != neighbor && self.refused(p.neighbor_ident))
        {
            return;
        }
        let Some(path) = record.paths.iter().find(|p| p.neighbor_ident == neighbor) else {
            return;
        };
        if path.last_seqno != seqno || !self.given_up(path) {
            return;
        }
        let question = crate::RouteQuestion {
            neighbor,
            destination: orig,
            seqno,
        };
        // A question about a number its path has moved past can no longer be
        // answered usefully; it gives up its place.
        let table = &self.originator_table;
        self.route_questions.retain(|(q, _)| {
            table.get(&q.destination).is_some_and(|r| {
                r.paths
                    .iter()
                    .any(|p| p.neighbor_ident == q.neighbor && p.last_seqno == q.seqno)
            })
        });
        if self.route_questions.iter().any(|(q, _)| *q == question) {
            return;
        }
        if self.route_questions.push((question, false)).is_err() {
            trace!(?orig, ?neighbor, seqno, "drop: route question queue full");
        }
    }

    /// Credit `neighbor`'s vouch that it passed on `destination`'s number
    /// `seqno` in good order (design 73 §4). Counts only for a question this
    /// node sent, while `neighbor`'s path to `destination` still holds that
    /// number; the path then reads in good order, and further copies of the
    /// number from `neighbor` cannot say otherwise. Returns whether it counted.
    ///
    /// The router calls this only for a vouch whose pairwise tag verified, so
    /// the sender is `neighbor` and the frame is not a replay.
    pub fn note_route_vouch(
        &mut self,
        now: core::time::Duration,
        neighbor: Mac,
        destination: Mac,
        seqno: u32,
    ) -> bool {
        let vouch = crate::RouteQuestion {
            neighbor,
            destination,
            seqno,
        };
        let Some(idx) = self
            .route_questions
            .iter()
            .position(|(q, sent)| *sent && *q == vouch)
        else {
            trace!(
                ?neighbor,
                ?destination,
                seqno,
                "drop: vouch for no question asked"
            );
            return false;
        };
        self.route_questions.swap_remove(idx);
        let Some(path) = self
            .originator_table
            .get_mut(&destination)
            .and_then(|r| r.paths.iter_mut().find(|p| p.neighbor_ident == neighbor))
            .filter(|p| p.last_seqno == seqno)
        else {
            trace!(
                ?neighbor,
                ?destination,
                seqno,
                "drop: vouch for a number moved past"
            );
            return false;
        };
        path.route_status = ROUTE_IN_ORDER;
        if self.route_vouched.is_full() {
            self.route_vouched.pop_front();
        }
        let _ = self.route_vouched.push_back(vouch);
        debug!(
            ?neighbor,
            ?destination,
            seqno,
            "neighbour vouched for its route"
        );
        self.refresh_selection(now, destination);
        true
    }

    /// Whether `neighbor` has vouched for `destination`'s number `seqno`.
    fn vouched(&self, neighbor: Mac, destination: Mac, seqno: u32) -> bool {
        self.route_vouched
            .iter()
            .any(|v| v.neighbor == neighbor && v.destination == destination && v.seqno == seqno)
    }

    /// Whether this node vouches to `asker` for its route to `destination`
    /// (design 73 §4): the last advert it passed on for it was in good order
    /// or had a TQ above 0, and its next hop is still neither unfit nor marked,
    /// and is not `asker`. A node that gave the route up is silent, so honest
    /// nodes get no new way to loop.
    ///
    /// Speaks of the last number passed on, whatever number was asked about: a
    /// vouch can be one number out of date, as any advert can (§5).
    pub fn vouches(&self, now: core::time::Duration, asker: Mac, destination: Mac) -> bool {
        let Some(record) = self.originator_table.get(&destination) else {
            return false;
        };
        let in_order = match record.advertised_tq {
            Some(tq) => tq > 0 || record.advertised_status == ROUTE_IN_ORDER,
            None => false,
        };
        if !in_order {
            return false;
        }
        let Some(hop) = self.next_hop(now, destination) else {
            return false;
        };
        hop != asker
            && !self.unfit(now, hop)
            && record
                .paths
                .iter()
                .find(|p| p.neighbor_ident == hop)
                .is_some_and(|p| !route_marked(p.route_status))
    }

    /// Whether `neighbor` should carry traffic only for want of a better one:
    /// it has missed its keep-alives, or is [refused](Self::note_refused).
    ///
    /// This node then offers the route at TQ 0. A neighbor with a way of its
    /// own goes back to it and offers it here, which it could not while its
    /// route ran through this node.
    fn unfit(&self, now: core::time::Duration, neighbor: Mac) -> bool {
        self.keepalive_missed(now, neighbor) || self.refused(neighbor)
    }

    /// Whether `neighbor` is [refused](Self::note_refused).
    fn refused(&self, neighbor: Mac) -> bool {
        self.proven.get(&neighbor).is_some_and(|p| p.refused)
    }

    /// [`refresh_selection`](Self::refresh_selection) for every record.
    ///
    /// Run after paths age out, the moment a neighbor proves itself or loses
    /// its proof, when a missed keep-alive resumes, and when an interface starts
    /// or stops sending data: waiting for the next
    /// OGM would leave the management API reporting a route that forwarding
    /// has already left.
    ///
    /// Returns whether any record lost its route; only
    /// [`purge_stale`](Self::purge_stale) acts on that.
    pub fn recompute_all_best(&mut self, now: core::time::Duration) -> bool {
        let originators: heapless::Vec<Mac, MAX_ORIGINATORS> =
            self.originator_table.keys().copied().collect();
        let mut lost = false;
        for orig in originators {
            lost |= self.refresh_selection(now, orig);
        }
        lost
    }

    /// Whether `neighbor`'s proof is current as of `now`.
    ///
    /// Always `true` when proof is not required (see
    /// [`set_require_proof`](Self::set_require_proof)), so an unauthenticated
    /// mesh — which has no pairwise keys and therefore no way to prove
    /// anything — routes exactly as it did before.
    pub fn proof_current(&self, now: core::time::Duration, neighbor: Mac) -> bool {
        if !self.require_proof {
            return true;
        }
        let seed_ms = self.seed_interval_ms();
        self.proven.get(&neighbor).is_some_and(|proof| {
            !Self::is_stale(
                Millis::from_duration(now),
                proof.at,
                0,
                seed_ms,
                crate::MAX_MISSED_PROOFS,
            )
        })
    }

    /// How long a next-hop proof stays current after the neighbor answers.
    pub fn proof_lifetime(&self) -> core::time::Duration {
        let ms = self
            .seed_interval_ms()
            .saturating_mul(crate::MAX_MISSED_PROOFS);
        core::time::Duration::from_millis(u64::from(ms))
    }

    /// The interface `neighbor` most recently answered a challenge on, if its
    /// proof is still current.
    ///
    /// What egress resolution pins to, in preference to the link-quality
    /// table — see the `proven` field for why that table cannot be
    /// trusted to locate a peer under attack.
    pub fn proven_interface(&self, now: core::time::Duration, neighbor: Mac) -> Option<usize> {
        if !self.require_proof {
            return None;
        }
        let seed_ms = self.seed_interval_ms();
        self.proven.get(&neighbor).and_then(|proof| {
            (!Self::is_stale(
                Millis::from_duration(now),
                proof.at,
                0,
                seed_ms,
                crate::MAX_MISSED_PROOFS,
            ))
            .then_some(usize::from(proof.iface))
        })
    }

    /// Set whether a next hop must prove itself before it can be selected.
    ///
    /// The router turns this on exactly when mesh authentication is enabled.
    pub fn set_require_proof(&mut self, require: bool) {
        self.require_proof = require;
    }

    /// Whether `neighbor`'s proof should be renewed now.
    ///
    /// True well *before* [`proof_current`](Self::proof_current) goes false —
    /// after one expected interval against that call's
    /// [`MAX_MISSED_PROOFS`](crate::MAX_MISSED_PROOFS). Refreshing only once a
    /// proof has already lapsed would drop the route for however long the
    /// round trip takes, so a steady-state mesh would flap its next hop on
    /// every proof cycle. The gap between the two thresholds is the margin the
    /// exchange gets to complete in.
    ///
    /// Also true at once when the neighbor proved itself where this node no
    /// longer sends data: challenges go only where it does, so the answer moves
    /// the proof to a link that works.
    fn proof_needs_refresh(&self, now: core::time::Duration, neighbor: Mac) -> bool {
        let seed_ms = self.seed_interval_ms();
        match self.proven.get(&neighbor) {
            None => true,
            Some(proof) => {
                self.sends_no_data_to(neighbor)
                    || Self::is_stale(Millis::from_duration(now), proof.at, 0, seed_ms, 1)
            }
        }
    }

    /// Every neighbor offering a path whose proof is missing, lapsed, or due
    /// for renewal — the set a driver should challenge.
    ///
    /// Empty when proof is not required. Yields each neighbor once even when it
    /// relays for several originators, so a driver does not challenge the same
    /// peer repeatedly in one pass.
    pub fn challenge_candidates(
        &self,
        now: core::time::Duration,
    ) -> impl Iterator<Item = Mac> + '_ {
        let mut seen: heapless::Vec<Mac, MAX_ORIGINATORS> = heapless::Vec::new();
        self.originator_table
            .values()
            .flat_map(|r| r.paths.iter())
            .map(|p| p.neighbor_ident)
            .filter(move |m| {
                if !self.require_proof || seen.contains(m) || !self.proof_needs_refresh(now, *m) {
                    return false;
                }
                // Back off between attempts at the same neighbor, so a peer
                // that never answers costs one challenge per `seed_interval`
                // rather than one per driver tick — but reach that rate by
                // doubling from `i_min`, not by starting there. See the
                // `challenged` field for why the first attempt is the one that
                // most often needs a prompt retry.
                if let Some((last, misses)) = self.challenged.get(m)
                    && Millis::from_duration(now).elapsed_since(*last)
                        < self.challenge_backoff_ms(*misses)
                {
                    return false;
                }
                let _ = seen.push(*m);
                true
            })
    }

    /// Whether to challenge a neighbor whose directed frame has just verified:
    /// its proof is missing, lapsed or due for renewal, and it was not
    /// challenged within the last `i_min`.
    ///
    /// The doubling backoff of [`challenge_candidates`](Self::challenge_candidates)
    /// does not apply. It is for a neighbor that may not be there.
    pub fn sender_challenge_due(&self, now: core::time::Duration, neighbor: Mac) -> bool {
        self.require_proof
            && self.proof_needs_refresh(now, neighbor)
            && self.challenged.get(&neighbor).is_none_or(|(last, _)| {
                Millis::from_duration(now).elapsed_since(*last) >= self.challenge_backoff_ms(0)
            })
    }

    /// Record that `neighbor` has just been challenged, extending its retry
    /// backoff by one doubling. Called by the router when it puts a challenge
    /// on the wire.
    ///
    /// The miss count only grows here and is cleared in
    /// [`note_proven`](Self::note_proven), so it counts *consecutive
    /// unanswered* attempts: an attempt that is answered before the next one
    /// is issued never lengthens the backoff. It saturates rather than wraps,
    /// which is what keeps a long-silent peer's backoff at the cap instead of
    /// snapping back to `i_min`.
    pub fn note_challenged(&mut self, now: core::time::Duration, neighbor: Mac) {
        let now_ms = Millis::from_duration(now);
        let misses = self
            .challenged
            .get(&neighbor)
            .map_or(0, |(_, n)| n.saturating_add(1));
        // Evicted by largest elapsed, not smallest stamp -- see `note_proven`.
        if self.challenged.insert(neighbor, (now_ms, misses)).is_err()
            && let Some(oldest) = self
                .challenged
                .iter()
                .max_by_key(|(_, (t, _))| now_ms.elapsed_since(*t))
                .map(|(m, _)| *m)
        {
            self.challenged.remove(&oldest);
            let _ = self.challenged.insert(neighbor, (now_ms, misses));
        }
    }

    /// Whether `neighbor` has let a challenge go unanswered since it last
    /// proved itself, not counting the newest one, which may still be in
    /// flight.
    pub fn challenge_missed(&self, neighbor: Mac) -> bool {
        self.challenged.get(&neighbor).is_some_and(|(_, n)| *n > 0)
    }

    /// How long to wait after a challenge that has gone unanswered `misses`
    /// times before trying again: `i_min << misses`, capped at
    /// [`seed_interval`](Self::seed_interval).
    ///
    /// The floor is the *smallest* configured `i_min` for the same reason
    /// `seed_interval` takes the largest `i_max` — a node challenges out every
    /// interface at once (see `poll_due_challenges`), so the cadence that
    /// matters is the one of the fastest link carrying the attempt, and the
    /// budget that matters is the one of the slowest.
    fn challenge_backoff_ms(&self, misses: u32) -> u32 {
        let cap_ms = self.seed_interval_ms();
        let floor_ms = as_millis_u32(
            self.ogm_timers
                .iter()
                .map(|t| t.i_min())
                .min()
                .unwrap_or(crate::DEFAULT_OGM_INTERVAL),
        )
        .min(cap_ms);
        // `checked_mul` rather than a shift: the doubling reaches the cap after
        // a handful of misses and must saturate there, not overflow into a
        // short wait.
        1u32.checked_shl(misses)
            .and_then(|factor| floor_ms.checked_mul(factor))
            .unwrap_or(cap_ms)
            .min(cap_ms)
    }

    /// How long until the soonest next-hop challenge falls due, or `None` when
    /// there is nothing to challenge.
    ///
    /// What a driver's periodic arm sleeps on, alongside the OGM and keep-alive
    /// deadlines. Without it the proof exchange rides the OGM timer, and a
    /// newly discovered originator is not challenged until the next Trickle
    /// deadline — up to a full `i_max` after the path was learned, on a mesh
    /// that has settled. `Some(ZERO)` means one is due now.
    ///
    /// Counts only neighbors `can_challenge` accepts. The caller passes whether
    /// it holds the neighbor's key: without one a challenge cannot be made, and
    /// its deadline would stay due and keep the driver awake.
    pub fn next_challenge_after(
        &self,
        now: core::time::Duration,
        can_challenge: impl Fn(Mac) -> bool,
    ) -> Option<core::time::Duration> {
        if !self.require_proof {
            return None;
        }
        let now_ms = Millis::from_duration(now);
        let mut seen: heapless::Vec<Mac, MAX_ORIGINATORS> = heapless::Vec::new();
        let mut soonest: Option<core::time::Duration> = None;
        for neighbor in self
            .originator_table
            .values()
            .flat_map(|r| r.paths.iter())
            .map(|p| p.neighbor_ident)
        {
            if seen.contains(&neighbor) {
                continue;
            }
            let _ = seen.push(neighbor);
            if !can_challenge(neighbor) {
                continue;
            }
            // Two independent waits, and the later one governs: a proof that is
            // still fresh is not due however long ago it was last attempted,
            // and an attempt inside its backoff is not due however stale the
            // proof is.
            let refresh_ms = match self.proven.get(&neighbor) {
                None => 0,
                Some(_) if self.sends_no_data_to(neighbor) => 0,
                Some(proof) => self
                    .seed_interval_ms()
                    .saturating_sub(now_ms.elapsed_since(proof.at)),
            };
            let retry_ms = match self.challenged.get(&neighbor) {
                None => 0,
                Some((last, misses)) => self
                    .challenge_backoff_ms(*misses)
                    .saturating_sub(now_ms.elapsed_since(*last)),
            };
            let due = core::time::Duration::from_millis(u64::from(refresh_ms.max(retry_ms)));
            soonest = Some(soonest.map_or(due, |s: core::time::Duration| s.min(due)));
        }
        soonest
    }

    /// What `path` ranks at: `path.last_tq` scaled by how well its neighbor
    /// hears us, and hard-zeroed when this path's relaying neighbor is
    /// [`unfit`](Self::unfit) — guaranteeing such a path
    /// can never outrank any live alternative with a nonzero TQ, matching the
    /// deprioritization-not-eviction contract unconditionally. A **read-time
    /// overlay** used only for ranking: it never mutates `path.last_tq`, so it
    /// is self-healing the instant a keep-alive resumes and needs no periodic
    /// decay/reset.
    ///
    /// The scale is the square root of [`echo_ratio`](Self::echo_ratio), which
    /// turns a round trip into one way (exactly so on a symmetric link).
    /// Without it, a path heard once in a while keeps the TQ of the one OGM
    /// that got through and outranks one that delivers everything (design 41).
    pub(crate) fn effective_tq(&self, now: core::time::Duration, path: &NeighborStats) -> u8 {
        if self.unfit(now, path.neighbor_ident) {
            return 0;
        }
        match self.echo_ratio(path.neighbor_ident) {
            None => path.last_tq,
            Some((echoed, sent)) => {
                // 0..=256, so a neighbor that echoes everything changes nothing.
                let scale = ((u32::from(echoed) << 16) / u32::from(sent)).isqrt();
                ((u32::from(path.last_tq) * scale) >> 8) as u8
            }
        }
    }

    /// Whether a `(last_heard, interval_estimate_ms)` pair has aged out as of
    /// `now`: true once `now` has advanced more than `max_missed` of the
    /// *expected* interval past the last refresh. The expected interval is the
    /// learned cadence (`interval_estimate_ms`), or `seed` until a second sample
    /// has been measured. Saturating arithmetic keeps the budget finite.
    /// Shared by [`keepalive_missed`](Self::keepalive_missed) (keep-alive
    /// heartbeats) and the next-hop proofs. OGM paths get a longer budget while
    /// their sender backs off: see [`path_stale`](Self::path_stale).
    fn is_stale(
        now: Millis,
        last_heard: Millis,
        interval_estimate_ms: u32,
        seed_ms: u32,
        max_missed: u32,
    ) -> bool {
        let expected_ms = Self::expected_interval_ms(interval_estimate_ms, seed_ms);
        now.elapsed_since(last_heard) > expected_ms.saturating_mul(max_missed)
    }

    /// The interval to expect of a signal: the learned one, or `seed_ms` while
    /// no gap has been measured yet (an estimate of zero).
    fn expected_interval_ms(interval_estimate_ms: u32, seed_ms: u32) -> u32 {
        match interval_estimate_ms {
            0 => seed_ms,
            learned => learned,
        }
    }

    /// Whether `path` has aged out as of `now`: it has been silent for more
    /// than [`MAX_MISSED_OGMS`] of its expected interval *and* for longer than
    /// two OGMs lost in a row can explain while its sender backs off.
    ///
    /// The second wait is what a young path needs. Trickle doubles the sender's
    /// interval up to `i_max`, and each gap is at least half the interval it
    /// was drawn from, so with `est` the learned gap the next three are at most
    /// `4 est`, `8 est` and `16 est`, each capped at `i_max` (`seed_ms`, our
    /// own; a sender with a longer one gets less of the benefit). A path that
    /// has learned its sender's settled interval is past that ramp, and its
    /// budget is exactly [`MAX_MISSED_OGMS`] intervals (design 62 §3.1).
    ///
    /// Keeping a dead path this long costs little, because
    /// [`path_late`](Self::path_late) sinks it well before. Saturating
    /// arithmetic keeps the budget finite.
    ///
    /// [`MAX_MISSED_OGMS`]: crate::MAX_MISSED_OGMS
    fn path_stale(now: Millis, path: &NeighborStats, seed_ms: u32) -> bool {
        let interval_ms = Self::expected_interval_ms(path.interval_estimate_ms, seed_ms);
        let backoff_ms = [4, 8, 16]
            .map(|doubled| interval_ms.saturating_mul(doubled).min(seed_ms))
            .into_iter()
            .fold(0, u32::saturating_add);
        let budget_ms = interval_ms
            .saturating_mul(crate::MAX_MISSED_OGMS)
            .max(backoff_ms);
        now.elapsed_since(path.last_heard) > budget_ms
    }

    /// Whether nothing has been heard of an originator for longer than
    /// [`SINK_AFTER_OGMS`](crate::SINK_AFTER_OGMS) intervals on any of its
    /// paths: the silence after which design 62 stops preferring a path.
    fn silent(now: Millis, record: &OriginatorRecord, seed_ms: u32) -> bool {
        record.paths.iter().all(|p| {
            let interval_ms = Self::expected_interval_ms(p.interval_estimate_ms, seed_ms);
            now.elapsed_since(p.last_heard) > interval_ms.saturating_mul(crate::SINK_AFTER_OGMS)
        })
    }

    /// The interval to seed a freshly-heard neighbor's keep-alive miss budget
    /// with, before a second heartbeat provides a real gap to measure: the
    /// largest configured keep-alive `i_max` across interfaces (the quietest
    /// cadence a stable link settles into), or
    /// [`DEFAULT_KEEPALIVE_INTERVAL`](crate::DEFAULT_KEEPALIVE_INTERVAL) if no
    /// interface has keep-alive configured.
    fn keepalive_seed_interval_ms(&self) -> u32 {
        as_millis_u32(
            self.keepalive_timers
                .iter()
                .filter_map(|t| t.as_ref())
                .map(|t| t.i_max())
                .max()
                .unwrap_or(crate::DEFAULT_KEEPALIVE_INTERVAL),
        )
    }

    /// Whether `neighbor` has missed its keep-alive budget as of `now`.
    /// `false` when we have never heard a keep-alive from `neighbor` at all —
    /// the opt-in-by-observation contract: a neighbor (or link) not running
    /// this feature is never penalized for silence it was never expected to
    /// break. Otherwise ages the neighbor's last heartbeat against
    /// [`MAX_MISSED_KEEPALIVES`](crate::MAX_MISSED_KEEPALIVES) of its learned
    /// (or seeded) cadence, via the same [`is_stale`](Self::is_stale) rule
    /// [`path_stale`](Self::path_stale) uses for OGM paths.
    ///
    /// `pub` (not just used internally by [`effective_tq`](Self::effective_tq)):
    /// also the basis of `CentralRouter`'s keep-alive observability, so an
    /// operator/app can see a link's direct liveness degrade before it shows
    /// up as a route switching away.
    pub fn keepalive_missed(&self, now: core::time::Duration, neighbor: Mac) -> bool {
        match self.keepalive.get(&neighbor) {
            None => false,
            Some(stats) => Self::is_stale(
                Millis::from_duration(now),
                stats.last_heard,
                stats.interval_estimate_ms,
                self.keepalive_seed_interval_ms(),
                crate::MAX_MISSED_KEEPALIVES,
            ),
        }
    }

    /// The interval to seed a freshly discovered path's purge budget with, before
    /// its own cadence has been measured: the quietest cadence a stable neighbor
    /// settles into, i.e. the largest `i_max` across configured interfaces.
    /// Falls back to [`DEFAULT_OGM_INTERVAL`] when no interface is configured.
    ///
    /// [`DEFAULT_OGM_INTERVAL`]: crate::DEFAULT_OGM_INTERVAL
    fn seed_interval_ms(&self) -> u32 {
        as_millis_u32(
            self.ogm_timers
                .iter()
                .map(|t| t.i_max())
                .max()
                .unwrap_or(crate::DEFAULT_OGM_INTERVAL),
        )
    }

    /// Fold a freshly observed inter-OGM `gap` into a path's cadence estimate as
    /// a slow-decaying **peak hold**: `max(gap, old × 7/8)`.
    ///
    /// The estimate tracks the *slowest* cadence the path settles into, not its
    /// average.  This is deliberate, and the crux of stable convergence: a
    /// multi-interface node emits a burst of distinct-seqno OGMs each Trickle
    /// round, so a path sees many tiny intra-burst gaps interleaved with the real
    /// inter-round gap.  An average (EWMA) would collapse toward the tiny gaps and
    /// shrink the purge budget below the real cadence, purging a live neighbor the
    /// instant its Trickle interval doubled — which then re-discovers it, resets
    /// the timers, and pins the whole mesh at `i_min`.  Holding the peak instead
    /// keeps the budget at `MAX_MISSED_OGMS ×` the largest recent gap or more:
    /// while the backoff grows, [`path_stale`](Self::path_stale) adds what two
    /// lost OGMs take, so only a neighbor that has genuinely gone silent ages
    /// out.  The gentle
    /// `×7/8` decay lets the estimate relax back down after a transient long gap.
    fn blend_interval_ms(old_ms: u32, gap_ms: u32) -> u32 {
        if old_ms == 0 {
            return gap_ms;
        }
        // Decay the held peak by 1/8, then hold the max against the freshly
        // observed gap. Widened to `u64` for the multiply so the decay of a
        // near-`u32::MAX` estimate cannot overflow.
        let decayed_ms = (u64::from(old_ms) * 7 / 8) as u32;
        decayed_ms.max(gap_ms)
    }

    /// Drop routing state that has aged out as of `now`: any individual path
    /// that is [stale](Self::path_stale) is pruned,
    /// `best_next_hop` / `max_tq` recomputed from what remains, and any
    /// originator left with no live path is evicted entirely.  Runs off the hot
    /// path, on the periodic-broadcast tick, to reclaim table slots and keep the
    /// cached best hop honest after a neighbor disappears.
    ///
    /// Latches [`topology_changed`](BatmanEngine::topology_changed), so the
    /// Trickle timers reset and the node re-announces promptly, only when a
    /// route was lost: an originator record was evicted, or one that had a next
    /// hop has none left. Pruning an alternate, or the selected path when
    /// another takes over, changes nothing this node advertises (design 33).
    ///
    /// [`MAX_MISSED_OGMS`]: crate::MAX_MISSED_OGMS
    pub fn purge_stale(&mut self, now: core::time::Duration) {
        let seed_ms = self.seed_interval_ms();
        let before = self.originator_table.len();

        for record in self.originator_table.values_mut() {
            record.retain_paths(&|p| !Self::path_stale(Millis::from_duration(now), p, seed_ms));
        }
        self.forget_disabled_keepalives(seed_ms);
        self.symmetry.realign();
        let lost_next_hop = self.recompute_all_best(now);

        // An originator reachable on no live path is gone; drop the record.
        self.originator_table.retain(|_, r| !r.paths.is_empty());
        let table = &self.originator_table;
        self.symmetry
            .retain_exempt(|m| has_path_through(table.values(), m));
        // Its multicast memberships go with it: a listener that left would
        // otherwise be sent every frame for its groups, hold a slot a new one
        // needs, and count towards the fan-out that turns a send into a flood.
        self.mcast_members.retain(|(_, m)| table.contains_key(m));

        // And forget an evicted originator once it has been gone as long as a
        // record whose interval was never learned would survive (#104). Not a
        // topology change: nothing routable was held.
        let now_ms = Millis::from_duration(now);
        let budget_ms = seed_ms.saturating_mul(crate::MAX_MISSED_OGMS);
        self.retain_evicted(|e| now_ms.elapsed_since(e.evicted_at) <= budget_ms);

        if self.originator_table.len() != before || lost_next_hop {
            self.topology_changed = true;
        }

        // Bound the age of every stamp the engine still holds, so
        // `Millis::elapsed_since`'s signed half-range is never approached. See
        // [`STAMP_AGE_CEILING_MS`] — this enforces a precondition of the
        // timestamp type rather than making a routing judgement, and by a day
        // each of these is already stale under its own rule.
        //
        // Deliberately *not* folded into the ageing above: these tables are
        // keyed by neighbour rather than by originator and have their own
        // freshness rules (`proof_current`, `keepalive_missed`), which stay
        // exactly as they were. Nothing observable changes at any age below the
        // ceiling.
        let now_ms = Millis::from_duration(now);
        let recent = |stamp: &Millis| now_ms.elapsed_since(*stamp) < STAMP_AGE_CEILING_MS;
        self.proven.retain(|_, proof| recent(&proof.at));
        self.challenged.retain(|_, (last, _)| recent(last));
        self.keepalive.retain(|_, s| recent(&s.last_heard));
    }

    /// Drop routing state that has aged out as of `now`, as
    /// [`purge_stale`](Self::purge_stale) does, and if that lost a route, reset
    /// the Trickle timers so this node re-announces promptly.
    ///
    /// The periodic tick does this itself while producing an OGM. A shell calls
    /// it for an interface that is due but sends none.
    pub fn age_out(&mut self, now: core::time::Duration) {
        self.purge_stale(now);
        self.apply_topology_change(now);
    }

    /// Forget the keep-alives of a neighbor that has stopped sending them while
    /// its OGMs still arrive: they were switched off, so their absence no longer
    /// says anything about the link.
    ///
    /// The evidence is an OGM heard from it after more silence than would drop a
    /// path. A neighbor that died sends no such OGM, so
    /// [`keepalive_missed`](Self::keepalive_missed) holds until its paths age
    /// out. The path's budget is at least the unlearned one, and the keep-alives'
    /// own has to be spent too: a neighbor may send them more slowly than its
    /// OGMs, and forgetting it between two would keep their interval from ever
    /// being learned.
    fn forget_disabled_keepalives(&mut self, ogm_seed_ms: u32) {
        let keepalive_seed_ms = self.keepalive_seed_interval_ms();
        let originators = &self.originator_table;
        self.keepalive.retain(|neighbor, heartbeat| {
            let mut paths = originators.values().flat_map(|r| r.paths.iter());
            !paths.any(|p| {
                p.neighbor_ident == *neighbor
                    && Self::is_stale(
                        p.last_heard,
                        heartbeat.last_heard,
                        p.interval_estimate_ms.max(ogm_seed_ms),
                        ogm_seed_ms,
                        crate::MAX_MISSED_OGMS,
                    )
                    && Self::is_stale(
                        p.last_heard,
                        heartbeat.last_heard,
                        heartbeat.interval_estimate_ms,
                        keepalive_seed_ms,
                        crate::MAX_MISSED_KEEPALIVES,
                    )
            })
        });
    }

    /// How many sequence-number high-waters this node has resynchronised,
    /// across both the broadcast and OGM spaces — see
    /// [`seqno_resyncs`](Self::seqno_resyncs).
    ///
    /// A count rather than a rate, unlike most of this router's observability.
    /// A correction cannot fire more often than the bands' reset protection
    /// (30s), while `RateEstimator`'s memory is five seconds — so a rate would
    /// read zero at almost every poll and an operator would see nothing at all
    /// unless they happened to sample within a few seconds of the event. The
    /// same reasoning the existing `oversize_drops` counters were built on: for
    /// a rare fault, "how many so far" is the readable signal and "per second"
    /// is not.
    pub fn seqno_resyncs(&self) -> u32 {
        self.seqno_resyncs
    }

    /// How many OGMs this node declined to re-flood while an originator's
    /// high-water was under correction — see
    /// [`ogm_refloods_suppressed`](Self::ogm_refloods_suppressed).
    pub fn ogm_refloods_suppressed(&self) -> u32 {
        self.ogm_refloods_suppressed
    }

    /// How many times a better path took the slot of one a full record already
    /// held ([`OriginatorRecord::paths`] keeps four).
    ///
    /// A sustained climb means this node hears more than four routes to its
    /// originators. It never means the next hop moved: the path in use keeps
    /// its slot.
    pub fn path_displacements(&self) -> u32 {
        self.path_displacements
    }

    /// How many OGMs this node dropped as its own re-flood echoed back by a
    /// neighbour — a `RouteVia` record naming this node (see
    /// [`crate::wire::TvlvType::RouteVia`]).
    ///
    /// Steadily non-zero is normal and not a fault: it is the ordinary cost of
    /// flooding out every interface. What it is *for* is sizing that cost — a
    /// node whose echo count rivals its real OGM intake is spending a large
    /// share of a shared segment's airtime on frames that are discarded on
    /// arrival, which is an argument about topology rather than a bug here.
    ///
    /// Counts **frames**, not distinct phantom paths: one stub neighbour
    /// echoing every originator's OGM contributes many increments against the
    /// single path that is not learned. Read it against this node's OGM
    /// intake, not on its own.
    ///
    /// A count rather than a rate — but not for the reason
    /// [`seqno_resyncs`](Self::seqno_resyncs) is one, which is that a resync is
    /// rare and bounded by a 30-second window. This signal is the opposite,
    /// high-rate and continuous; it stays a count because the quantity an
    /// operator compares it against is another count.
    pub fn ogm_echoes_dropped(&self) -> u32 {
        self.ogm_echoes_dropped
    }

    /// How many OGMs this node refused to re-flood because the TVLV tail the
    /// sender supplied could not be parsed — a record claiming more bytes than
    /// the tail holds, or a stated `tvlv_len` its frame cannot back.
    ///
    /// Distinct from [`relay_oversize_drops`](Self::relay_oversize_drops) on
    /// purpose, because the two point an operator in opposite directions: an
    /// oversize drop is this node's own scratchpad being too small for a link
    /// it is relaying onto, and is fixed by sizing an MTU; a malformed tail is
    /// a *peer* emitting frames this node cannot forward, and no amount of
    /// buffer will help. Collapsing them into one counter — which an earlier
    /// draft of this guard did — makes the oversize metric climb for a reason
    /// resizing a buffer cannot fix.
    ///
    /// Any steady rate here means a peer is emitting frames no node in the
    /// mesh can relay, so unlike [`ogm_echoes_dropped`](Self::ogm_echoes_dropped)
    /// a persistently non-zero value *is* a fault worth chasing.
    pub fn ogm_tails_malformed(&self) -> u32 {
        self.ogm_tails_malformed
    }

    /// How many originators a full broadcast dedup table has evicted to make
    /// room for a new one.
    ///
    /// The companion the dedup occupancy gauge needs: with nothing ageing
    /// entries out, that gauge saturates on first contact and stays pinned, so
    /// it reads the same on a healthy busy mesh as under a ghost-originator
    /// flood. This counter is what tells them apart: it stays at zero while the
    /// node has heard no more distinct originators than the table holds, and a
    /// flood of fabricated ones drives it continuously. Nothing ages an entry
    /// out, so a long-running node on a churning mesh can also climb slowly
    /// with no attacker involved; it is the *rate* of climb that separates the
    /// two. Each eviction also costs at
    /// worst one duplicate re-flood of the victim's next broadcast, so a steady
    /// climb is airtime being spent as well as a signal.
    ///
    /// A count rather than a rate, for the same reason as
    /// [`ogm_tails_malformed`](Self::ogm_tails_malformed): on a healthy mesh
    /// it is zero, and "how many so far" is what an operator compares across
    /// polls.
    pub fn broadcast_dedup_evictions(&self) -> u32 {
        self.broadcast_dedup_evictions
    }

    /// The table that ran out of room since the last call, if one did, so the
    /// router can raise an alarm about it. Only the latest is kept.
    pub fn take_table_full(&mut self) -> Option<FullTable> {
        self.table_full.take()
    }

    /// How many flooded broadcasts this node refused because their seqno sat
    /// out of band against the originator's dedup high-water — a resync watch
    /// opening or continuing, or a completed resync that still did not admit
    /// the frame.
    ///
    /// This is the refusal that suppresses a member: once a high-water has been
    /// pushed out of band (most sharply by an outsider forging one frame with
    /// a far-ahead seqno), every honest broadcast from that originator lands
    /// here until [`BROADCAST_SEQNO_RESET_PROTECTION`](crate::BROADCAST_SEQNO_RESET_PROTECTION)
    /// has passed. An exact duplicate or an in-tolerance straggler is *not*
    /// counted: those are the same flood arriving by a second path, the
    /// ordinary cost of a redundant mesh, and would bury the signal. So on a
    /// healthy mesh this stays at zero, and an originator that reboots and
    /// restarts its counter is the one benign way to move it.
    ///
    /// A count rather than a rate for the same reason as
    /// [`seqno_resyncs`](Self::seqno_resyncs): broadcasts are sparse,
    /// application-driven traffic, so a five-second rate would read zero at
    /// most polls even while a suppression is under way.
    pub fn broadcast_seqno_refusals(&self) -> u32 {
        self.broadcast_seqno_refusals
    }

    /// How many next-hop proofs this node has dropped because the key behind
    /// them was no longer usable — see [`proofs_swept`](Self::proofs_swept).
    pub fn proofs_swept(&self) -> u32 {
        self.proofs_swept
    }

    /// Record one relayed frame dropped because it didn't fit the caller's
    /// `reply` scratchpad (e.g. relaying across a smaller-MTU link).  `trace!`
    /// only — never `warn!` — because unlike a locally originated oversize
    /// frame, this is reachable by any neighbor relaying traffic through this
    /// node and must not let a peer drive log volume.
    fn note_relay_oversize_drop(&mut self, kind: &'static str, total: usize, reply_len: usize) {
        trace!(
            kind,
            total, reply_len, "drop: relay too large for reply buffer"
        );
        self.relay_oversize_drops = self.relay_oversize_drops.saturating_add(1);
    }

    /// Replace the set of multicast groups the local host listens to.  These
    /// are announced to the mesh in the multicast TVLV of every OGM this node
    /// produces.  Groups beyond this engine's `MAX_LOCAL_MCAST` are dropped.
    pub fn set_local_mcast_groups(&mut self, now: core::time::Duration, groups: &[Mac]) {
        let before = self.local_mcast.clone();
        self.local_mcast.clear();
        for g in groups {
            if self.local_mcast.push(*g).is_err() {
                self.table_full = Some(FullTable::LocalMcastGroups);
                break; // table full; drop the rest
            }
        }
        // A change to the groups *we* advertise is an inconsistency in the
        // Trickle sense: our next OGM will say something new, so say it
        // promptly rather than up to `i_max` from now. This is what the reset
        // is for — see `handle_ogm`, which deliberately does *not* reset for
        // another originator's membership change.
        //
        // Reset here and now rather than latching `topology_changed`, because
        // the latch would not do what it looks like it does on this path.
        // `apply_topology_change` is only reached from `produce_periodic_broadcast`
        // (which the driver calls only once the timer is *already* due) and
        // from `handle_ogm` (an inbound frame). A local IGMP join is neither,
        // so a latch would leave the OGM that first carries the new group up
        // to `i_max` away — exactly the delay this is meant to remove — and
        // only bring forward the one after it.
        //
        // Safe to reset from here: the caller is the driver's local-frame arm,
        // a different `select!` branch from `poll_due_ogms`, so this cannot
        // land inside that loop's iteration.
        //
        // Guarded on an actual change so this is safe for *any* caller to
        // invoke unconditionally. The shipping caller already filters —
        // `plan_host_frame` only calls this when `McastSnooper::observe`
        // reported a change, so a repeated IGMP report never reaches here —
        // but this is `pub`, the filtering lives a crate away, and an
        // unguarded latch would pin the node at `i_min` for as long as
        // anything on the host is joined to a group.
        //
        // The comparison is element-wise (`heapless::Vec`), so it depends on
        // the caller passing a stable order; `McastSnooper::groups` sorts for
        // exactly this reason, and its doc comment carries the argument.
        if self.local_mcast != before {
            self.reset_ogm_timers(now);
        }
    }

    /// The multicast groups the local host currently listens to.
    pub fn local_mcast_groups(&self) -> &[Mac] {
        &self.local_mcast
    }

    /// Iterate the originators that have announced interest in `group`.
    /// Drives selective multicast forwarding.
    pub fn mcast_listeners(&self, group: Mac) -> impl Iterator<Item = Mac> + '_ {
        self.mcast_members
            .iter()
            .filter(move |(g, _)| *g == group)
            .map(|(_, m)| *m)
    }

    /// Replace `orig`'s recorded multicast memberships with the groups carried
    /// in `tail` (the TVLV region following an OGM header).  An OGM with no
    /// multicast TVLV prunes all of `orig`'s memberships, unless it says that
    /// they were [left out](crate::wire::OGM_SIG_GROUPS_LEFT_OUT).  Called when an OGM
    /// is accepted; keeps [`Self::mcast_members`] in sync with the latest
    /// announcement from each originator.
    ///
    /// Deliberately reports nothing back. It used to return whether `orig`'s
    /// group set had changed, so `handle_ogm` could treat that as a Trickle
    /// inconsistency — which was backwards (see the reset comment there), and
    /// cost a pair of sorted `heapless::Vec<Mac, MAX_MCAST_MEMBERS>` snapshots
    /// on every accepted OGM to compute an answer nothing should have acted on.
    fn update_mcast_membership(&mut self, orig: Mac, frame: &LinkFrame) {
        if groups_left_out(&frame.payload) {
            return;
        }
        let header_size = core::mem::size_of::<BatmanOgmPacket>();
        let tail = frame.payload.get(header_size..).unwrap_or(&[]);

        // Drop every membership currently attributed to this originator;
        // the incoming announcement is authoritative for it.
        let mut i = 0;
        while i < self.mcast_members.len() {
            if self.mcast_members[i].1 == orig {
                self.mcast_members.swap_remove(i);
            } else {
                i += 1;
            }
        }

        // Re-add the groups the originator now announces (6 bytes per MAC).
        if let Some(value) = find_tvlv(tail, TvlvType::Mcast) {
            for chunk in value.as_chunks::<6>().0 {
                if self.mcast_members.push((Mac(*chunk), orig)).is_err() {
                    self.table_full = Some(FullTable::McastMembers);
                    break; // table full; drop the rest
                }
            }
        }
    }

    // ── per-interface Trickle (adaptive OGM emission) ─────────────────────────

    /// Install (or replace) the adaptive OGM schedule for interface `idx`,
    /// supplying that link's `i_min`/`i_max` at runtime.  Slots between the
    /// current length and `idx` are back-filled with the same bounds so the
    /// table stays dense and index-addressable.  Interfaces at or beyond
    /// `MAX_INTERFACES` (this engine's parameter, not the crate default) are
    /// ignored.
    pub fn configure_interface_ogm(
        &mut self,
        idx: usize,
        i_min: core::time::Duration,
        i_max: core::time::Duration,
        now: core::time::Duration,
    ) {
        if idx >= MAX_INTERFACES {
            return;
        }
        let seed = self.jitter_seed(idx, 0);
        Self::backfill(
            &mut self.ogm_timers,
            idx,
            TrickleTimer::new(i_min, i_max, now, seed),
        );
        self.ogm_timers[idx] = TrickleTimer::new(i_min, i_max, now, seed);
    }

    /// Per-node, per-interface jitter seed: folds the node identity with the
    /// interface index so each interface — and each node — fires on its own
    /// offset. `salt` distinguishes independent timer schedules on the same
    /// interface (e.g. OGM vs keep-alive) so they don't jitter in lockstep;
    /// pass `0` for a schedule with no sibling to distinguish from.
    fn jitter_seed(&self, idx: usize, salt: u32) -> u32 {
        u32::from_le_bytes([
            self.self_ident.0[2],
            self.self_ident.0[3],
            self.self_ident.0[4],
            self.self_ident.0[5],
        ]) ^ (idx as u32).wrapping_mul(0x0100_0193)
            ^ salt
    }

    /// Grow `v` with clones of `fill` until it has at least `idx + 1`
    /// elements, so `v[idx]` can be written unconditionally afterward.
    fn backfill<T: Clone, const N: usize>(v: &mut heapless::Vec<T, N>, idx: usize, fill: T) {
        while v.len() <= idx {
            let _ = v.push(fill.clone());
        }
    }

    /// Time until the soonest interface is next due to emit an OGM, as of `now`.
    /// The owning driver sleeps for this long before the next emission.  With no
    /// interfaces configured there is nothing to emit, so this reports a long
    /// idle interval rather than busy-looping.
    pub fn next_broadcast_after(&self, now: core::time::Duration) -> core::time::Duration {
        self.ogm_timers
            .iter()
            .map(|t| t.time_until(now))
            .min()
            .unwrap_or(core::time::Duration::from_secs(3600))
    }

    /// The index of the interface most overdue to emit as of `now`, or `None`
    /// when none is yet due.  Drives the driver's per-interface OGM emission:
    /// the soonest-scheduled due interface fires first.
    pub fn due_interface(&self, now: core::time::Duration) -> Option<usize> {
        self.ogm_timers
            .iter()
            .enumerate()
            .filter(|(_, t)| t.due(now))
            .min_by_key(|(_, t)| t.time_until(now))
            .map(|(idx, _)| idx)
    }

    /// Snapshot the adaptive OGM schedule of every configured interface: its
    /// current emission interval (the live publish rate) and the `i_min`/`i_max`
    /// bounds it adapts between.  Yields one [`OgmScheduleEntry`] per interface
    /// in registration order; empty when no interface has been configured.
    pub fn ogm_schedule(&self) -> impl Iterator<Item = crate::OgmScheduleEntry> + '_ {
        self.ogm_timers
            .iter()
            .enumerate()
            .map(|(iface_idx, t)| crate::OgmScheduleEntry {
                iface_idx,
                current_interval: t.interval(),
                min_interval: t.i_min(),
                max_interval: t.i_max(),
            })
    }

    /// Record that interface `idx` just emitted an OGM at `now`, advancing that
    /// interface's Trickle schedule (and doubling its interval toward `i_max`).
    /// On an open mesh the emission can also lapse a neighbor's link evidence;
    /// if that leaves an originator with no route, every schedule resets.
    pub fn on_interface_emitted(&mut self, idx: usize, now: core::time::Duration) {
        if let Some(timer) = self.ogm_timers.get_mut(idx) {
            timer.on_emit(now);
        }
        // A number leaving the window can unverify a cached next hop. Only
        // those records are re-selected: this runs on every emission. A route
        // that leaves no verified survivor is lost, as one lost by
        // `purge_stale` is, and only this call sees it go (design 30 §9).
        if self.symmetry.emitted(idx, self.sequence_number) && !self.require_proof {
            let lapsed: heapless::Vec<Mac, MAX_ORIGINATORS> = self
                .originator_table
                .iter()
                .filter(|(_, r)| r.best_next_hop.is_some_and(|hop| !self.hears_us(hop)))
                .map(|(orig, _)| *orig)
                .collect();
            for orig in lapsed {
                self.topology_changed |= self.refresh_selection(now, orig);
            }
            self.apply_topology_change(now);
        }
    }

    /// Reset every interface's Trickle schedule to its `i_min`, used after an
    /// inconsistency so the node re-announces promptly on all links.
    pub fn reset_ogm_timers(&mut self, now: core::time::Duration) {
        for timer in self.ogm_timers.iter_mut() {
            timer.reset(now);
        }
    }

    /// Announce this node on every link at the next poll, unless its schedule
    /// is still at `i_min` and will do so shortly anyway. For a change that
    /// makes this node new to its neighbors, from a caller that has no `now`.
    ///
    /// Not to be called part-way through an emission round: it makes links
    /// that have already emitted due again.
    pub fn announce(&mut self) {
        for timer in self.ogm_timers.iter_mut() {
            timer.reset_due();
        }
    }

    // ── per-interface keep-alive (fixed-cadence heartbeat) ────────────────────

    /// Install (or replace) interface `idx`'s keep-alive transmit schedule.
    /// `Some(interval)` arms a fixed-cadence timer (built as a [`TrickleTimer`]
    /// with equal `i_min`/`i_max`, so it jitters each fire but never backs
    /// off); `None` disarms it — that interface then never appears from
    /// [`due_keepalive_interface`](Self::due_keepalive_interface). Slots
    /// between the current length and `idx` are back-filled with `None` so
    /// the table stays dense and index-addressable. Interfaces at or beyond
    /// `MAX_INTERFACES` (this engine's parameter, not the crate default) are
    /// ignored.
    pub fn configure_interface_keepalive(
        &mut self,
        idx: usize,
        interval: Option<core::time::Duration>,
        now: core::time::Duration,
    ) {
        if idx >= MAX_INTERFACES {
            return;
        }
        let seed = self.jitter_seed(idx, 0x9e3779b9);
        Self::backfill(&mut self.keepalive_timers, idx, None);
        self.keepalive_timers[idx] = interval.map(|iv| TrickleTimer::new(iv, iv, now, seed));
    }

    /// Time until the soonest interface is next due to emit a keep-alive, as
    /// of `now`. With no interface configured for keep-alive there is nothing
    /// to emit, so this reports a long idle interval rather than
    /// busy-looping (mirrors [`next_broadcast_after`](Self::next_broadcast_after)).
    pub fn next_keepalive_after(&self, now: core::time::Duration) -> core::time::Duration {
        self.keepalive_timers
            .iter()
            .filter_map(|t| t.as_ref())
            .map(|t| t.time_until(now))
            .min()
            .unwrap_or(core::time::Duration::from_secs(3600))
    }

    /// The index of the interface most overdue to emit a keep-alive as of
    /// `now`, or `None` when none is configured or due. Mirrors
    /// [`due_interface`](Self::due_interface) for the keep-alive schedule.
    pub fn due_keepalive_interface(&self, now: core::time::Duration) -> Option<usize> {
        self.keepalive_timers
            .iter()
            .enumerate()
            .filter_map(|(idx, t)| t.as_ref().map(|t| (idx, t)))
            .filter(|(_, t)| t.due(now))
            .min_by_key(|(_, t)| t.time_until(now))
            .map(|(idx, _)| idx)
    }

    /// Record that interface `idx` just emitted a keep-alive at `now`,
    /// advancing that interface's fixed-cadence schedule. A no-op if `idx`
    /// has no keep-alive timer configured.
    pub fn on_keepalive_emitted(&mut self, idx: usize, now: core::time::Duration) {
        if let Some(Some(timer)) = self.keepalive_timers.get_mut(idx) {
            timer.on_emit(now);
        }
    }

    /// Drop all *learned* routing state — the originator table, the
    /// broadcast-dedup table, and learned multicast memberships.  The node's own
    /// sequence numbers (kept monotonic so peers don't reject its next OGM as
    /// stale), locally-joined multicast groups, and per-interface Trickle timers
    /// are preserved, so the node keeps emitting on its normal schedule and
    /// simply re-learns the topology from the OGMs it now receives.
    ///
    /// Used when the node's authentication changes at runtime
    /// ([`CentralRouter::set_auth`](../wayfinder/struct.CentralRouter.html)), so
    /// routes learned under the previous (or no) auth regime are not retained
    /// under the new identity/anchor.
    ///
    /// Deliberately does *not* latch a topology change: that flag is consumed
    /// part-way through a per-interface emission round and would reset the other
    /// interfaces' timers mid-round, skipping their emission. A caller whose
    /// neighbors have to learn this node anew calls [`announce`](Self::announce)
    /// as well.
    pub fn reset(&mut self) {
        self.originator_table.clear();
        self.evicted_seqnos.clear();
        self.forgotten_floods.clear();
        self.broadcast_seqno.clear();
        self.mcast_members.clear();
        // A proof answered (or a challenge issued) under the previous auth
        // regime's pairwise key material says nothing about the one just
        // installed — the same reasoning that drops routes/link-quality/ident
        // mappings above. Leaving it behind would let a MAC proven under a
        // stale key keep carrying data for up to `MAX_MISSED_PROOFS` proof
        // cycles after re-anchoring.
        self.proven.clear();
        self.challenged.clear();
        self.symmetry.clear();
        self.route_questions.clear();
        self.route_vouched.clear();
    }

    /// Drop every next-hop proof whose neighbor `usable` no longer admits, and
    /// recompute route selection against what is left.
    ///
    /// A proof is a claim about a neighbor that was answered *with a pairwise
    /// key*, so it is only worth as much as this node's ability to still use
    /// that key. When the key goes — a certificate lapsing, most often, but
    /// equally an entry evicted from a full neighbor cache — the proof it
    /// backed becomes a statement the data plane cannot act on, and leaving it
    /// standing is worse than having no proof at all: selection keeps choosing
    /// the hop while every directed frame over it is dropped at dispatch for
    /// want of a key to tag it with. The route reports healthy and the traffic
    /// vanishes (`docs/design/implemented/09-mesh-auth-gaps.md` §8.10).
    ///
    /// Written as a reconciliation against the key material rather than as a
    /// handler for one eviction event, because the ways a key can go are not a
    /// closed set and the two states must agree however it went. The engine
    /// cannot judge `usable` itself — key material lives in `wayfinder`'s
    /// `OgmAuth`, a crate this one does not depend on — so whoever holds both
    /// supplies it; see `CentralRouter::set_auth_time`.
    ///
    /// `challenged` is deliberately left alone — unlike
    /// [`revoke_originators`](Self::revoke_originators), which clears it and
    /// can afford to, because it deletes the record and the MAC stops being a
    /// challenge candidate at all. Here the neighbor stays a candidate, and
    /// `challenged` is the retry *backoff*: a neighbor with no key is exactly
    /// one whose challenges will keep failing closed, so clearing it would
    /// un-throttle the retries rather than tidy anything up. It clears on its
    /// own the moment the neighbor proves itself again
    /// ([`note_proven`](Self::note_proven)).
    pub fn retain_proven(&mut self, now: core::time::Duration, usable: impl Fn(Mac) -> bool) {
        // Capacity matched to `proven`'s own, so the collect can never
        // truncate. `heapless` truncates *silently*, and a truncated sweep
        // would leave exactly the stale proofs this exists to remove — so if
        // the two capacities are ever decoupled, this needs a different shape,
        // not a bigger number.
        let doomed: heapless::Vec<Mac, MAX_ORIGINATORS> = self
            .proven
            .keys()
            .filter(|m| !usable(**m))
            .copied()
            .collect();
        if doomed.is_empty() {
            return;
        }
        self.proofs_swept = self.proofs_swept.saturating_add(doomed.len() as u32);
        for mac in &doomed {
            debug!(neighbor = ?mac, "dropping next-hop proof: its key is gone");
            self.proven.remove(mac);
        }
        // The cached next hop is what the management API and the forwarding
        // fast path read, so it has to be re-derived here rather than left to
        // the next OGM or periodic sweep — that gap is the whole defect.
        self.recompute_all_best(now);
    }

    /// Revoke all originators that have been marked as stale.
    pub fn revoke_originators(&mut self, revoked: impl Iterator<Item = Mac>) {
        for revoked_mac in revoked {
            debug!(revoked = ?revoked_mac, "revoking originator");
            self.originator_table.retain(|mac, _| revoked_mac != *mac);
            self.retain_evicted(|e| e.orig != revoked_mac);
            for record in self.originator_table.values_mut() {
                record.retain_paths(&|path| revoked_mac != path.neighbor_ident);
            }
            // A revoked neighbor's next-hop proof is worthless: it was
            // answered before the revocation, and must not keep carrying data
            // on that strength for up to `MAX_MISSED_PROOFS` more cycles.
            self.proven.remove(&revoked_mac);
            self.challenged.remove(&revoked_mac);
            self.symmetry.forget(revoked_mac);
            // Nor is it a listener any more: until the next purge it would
            // still be sent its groups, and could stop them being flooded.
            self.mcast_members.retain(|(_, m)| revoked_mac != *m);
        }
    }

    /// Remember the sequence-number state of an originator evicted for room,
    /// dropping the oldest remembered one when the memory is full (#104). That
    /// one leaves its last OGM's fingerprint behind (wf-m16s).
    fn remember_evicted(&mut self, orig: Mac, record: &OriginatorRecord, now: Millis) {
        if self.evicted_seqnos.is_full()
            && let Some(oldest) = self.evicted_seqnos.pop_front()
        {
            if self.forgotten_floods.is_full() {
                let _ = self.forgotten_floods.pop_front();
            }
            let _ = self.forgotten_floods.push_back(crate::flood_fingerprint(
                oldest.orig,
                oldest.last_seqno.wrapping_sub(u32::from(oldest.unflooded)),
            ));
        }
        let _ = self.evicted_seqnos.push_back(EvictedSeqno {
            orig,
            last_seqno: record.last_seqno,
            unflooded: record.unflooded,
            resync_watch: record.resync_watch,
            evicted_at: now,
        });
    }

    /// Keep only the remembered evictions `keep` accepts, preserving order.
    fn retain_evicted(&mut self, keep: impl Fn(&EvictedSeqno) -> bool) {
        for _ in 0..self.evicted_seqnos.len() {
            let Some(entry) = self.evicted_seqnos.pop_front() else {
                break;
            };
            if keep(&entry) {
                let _ = self.evicted_seqnos.push_back(entry);
            }
        }
    }

    /// Take the remembered state of `orig`, if it was evicted for room recently
    /// enough to still be held. Linear over [`EVICTED_SEQNO_MEMORY`] entries,
    /// and only on the path that admits an originator new to the table.
    fn take_evicted(&mut self, orig: Mac) -> Option<EvictedSeqno> {
        let mut found = None;
        for _ in 0..self.evicted_seqnos.len() {
            let Some(entry) = self.evicted_seqnos.pop_front() else {
                break;
            };
            if found.is_none() && entry.orig == orig {
                found = Some(entry);
            } else {
                let _ = self.evicted_seqnos.push_back(entry);
            }
        }
        found
    }

    /// If a topology change was latched, clear it and reset all Trickle timers
    /// so emission accelerates back to `i_min`.  Called at the end of OGM
    /// processing and of the periodic broadcast.
    fn apply_topology_change(&mut self, now: core::time::Duration) {
        if core::mem::take(&mut self.topology_changed) {
            self.reset_ogm_timers(now);
        }
    }

    // ── per-packet-type receive handlers ──────────────────────────────────────
    //
    // [`handle_rx`](MeshRoutingEngine::handle_rx) is a thin dispatcher: it
    // applies the protocol filter, reads the BATMAN sub-type tag, and forwards
    // to one of these handlers.  Each owns the routing logic for a single packet
    // type — parsing its own wire header up front, then acting — so the business
    // logic stays separate from the dispatch and each type can be read in
    // isolation.

    /// Route an incoming OGM (`BatmanPacketType::Ogm`): learn/refresh the originator's
    /// paths and their observed cadence, fold in its multicast memberships,
    /// latch any topology change, and re-flood the OGM once per fresh sequence
    /// number.  OGMs are control traffic, so this always returns
    /// [`Consumed`](RoutingAction::Consumed); a re-flood is written into `reply`.
    fn handle_ogm<'rx, 'tx>(
        &mut self,
        now: core::time::Duration,
        frame: &'tx LinkFrame,
        local_quality: Option<u8>,
        reply: &mut LinkFrameDataMut<'rx>,
    ) -> RoutingAction {
        let now_ms = Millis::from_duration(now);
        let Ok((ogm, _)) = BatmanOgmPacket::read_from_prefix(&frame.payload) else {
            trace_drop("malformed OGM");
            return RoutingAction::Consumed;
        };
        trace!(
            orig = ?ogm.orig,
            seqno = u32::from_be(ogm.seqno),
            ttl = ogm.ttl,
            tq = ogm.tq,
            tvlv_len = u16::from_be(ogm.tvlv_len),
            "rx OGM"
        );

        // Our own frame heard back: a path through this node leads nowhere.
        if frame.src == self.self_ident {
            trace_drop("OGM from our own address");
            return RoutingAction::Consumed;
        }

        let orig_ident = ogm.orig;

        // Rule 1: Drop our own looped back OGMs
        if orig_ident == self.self_ident {
            // Dropped, but first noted: a neighbour re-flooding our own OGM
            // straight from us has shown it hears us.
            if ogm.ttl == EMIT_TTL - 1 {
                self.note_echo(now, frame.src, u32::from_be(ogm.seqno));
            }
            return RoutingAction::Consumed;
        }

        // This OGM's TVLV region, bounded by the length the OGM itself states
        // rather than by everything after the header. Two reasons, and the
        // second is why a length the frame cannot back is refused outright
        // instead of being read as an empty tail:
        //
        //   * A buffer a frame was parsed out of can carry trailing bytes this
        //     OGM does not claim, and scanning those would let padding an
        //     attacker chose be read as a record.
        //   * `tvlv_len` is a remote-supplied `u16` that nothing else on the
        //     receive path validates. Treating an over-claiming one as an
        //     *empty* tail would let the re-flood below stamp that empty region
        //     and forward it — silently stripping the certificate, signature,
        //     memberships and revocations the originator sent, and leaving
        //     every downstream neighbour on an authenticated mesh to reject the
        //     laundered copy for a missing signature. One malformed frame per
        //     interval would then suppress an originator through this relay.
        let ogm_hdr_len = core::mem::size_of::<BatmanOgmPacket>();
        let Some(ogm_tail) = frame
            .payload
            .get(ogm_hdr_len..ogm_hdr_len.saturating_add(u16::from_be(ogm.tvlv_len) as usize))
        else {
            trace!(
                tvlv_len = u16::from_be(ogm.tvlv_len),
                payload_len = frame.payload.len(),
                "drop: OGM tvlv_len exceeds the frame",
            );
            self.ogm_tails_malformed = self.ogm_tails_malformed.saturating_add(1);
            return RoutingAction::Consumed;
        };

        // Rule 1b: drop an OGM from a neighbour whose route runs through us.
        //
        // The sender stamped its own next hop toward `orig`; naming us means
        // it is offering our path back to us. Learning from it would
        // manufacture a path that does not exist — and selecting that path is a
        // loop, since the sender forwards right back here.
        //
        // A relay that has not upgraded stamps the neighbour it heard the copy
        // from instead. That is not proof of its route, so a genuine
        // independent path is sometimes dropped with the phantoms, until a
        // later seqno re-tests it.
        //
        // Checked before the originator record is touched, so a laundered echo
        // cannot create a record or occupy one of the four `paths` slots. Nor
        // can a dropped one refresh an eviction key. An OGM with no stamp (an
        // originated one, or a peer too old to write it) is unaffected, which
        // is what keeps this compatible with a mesh that has not fully
        // upgraded.
        //
        // The exception is an echo that arrives while our own route is dead:
        // the sender is sending into it and may have another. That echo goes
        // on to the re-flood below, which offers our route at TQ 0. No path is
        // learned from it, and `dead_route_owes` needs a record to exist, so
        // it creates none. It does touch the one there is, as the same OGM
        // without the stamp would: the high-water mark, `last_heard`, the
        // eviction key and the memberships.
        let echoed = crate::wire::route_via(ogm_tail) == Some(self.self_ident);
        if echoed {
            self.withdraw_echoed_path(now, orig_ident, frame.src, u32::from_be(ogm.seqno));
            if !self.dead_route_owes(now, orig_ident, u32::from_be(ogm.seqno)) {
                trace!(
                    orig = ?orig_ident,
                    relay = ?frame.src,
                    "drop: OGM we forwarded, echoed back by a neighbour",
                );
                self.ogm_echoes_dropped = self.ogm_echoes_dropped.saturating_add(1);
                return RoutingAction::Consumed;
            }
        }

        let incoming_seqno = u32::from_be(ogm.seqno);

        // Find or create the originator's record, keyed by its MAC.
        // A freshly discovered originator is itself a topology change.
        let is_new_orig = !self.originator_table.contains_key(&orig_ident);
        // Whether making room for it meant evicting someone. Past the table's
        // capacity this is what churn looks like, and it decides whether the
        // arrival resets Trickle below (#104).
        let mut evicted_for_room = false;
        // The sequence-number state it had when last evicted for room, if this
        // is a re-learn rather than a first sighting (#104).
        let mut restored: Option<EvictedSeqno> = None;
        // Whether this is a copy of the last OGM flooded for an originator
        // forgotten by both the table and the eviction memory (wf-m16s).
        let mut already_flooded = false;
        if is_new_orig {
            restored = self.take_evicted(orig_ident);
            let fingerprint = crate::flood_fingerprint(orig_ident, incoming_seqno);
            already_flooded =
                restored.is_none() && self.forgotten_floods.iter().any(|f| *f == fingerprint);
            // Table full: make room rather than dropping this newly heard one.
            // A silent originator goes first, however busy: it may be dead, and
            // `path_stale` is about to drop it. Then the one that has gone
            // longest without carrying traffic, so a live route in use is not
            // given up for one nobody sends to. Among equals it is the least recently heard,
            // which is the *largest* elapsed, not the smallest stamp -- see
            // `note_proven` and `interfaces::time`.
            let seed_ms = self.seed_interval_ms();
            if self.originator_table.len() >= MAX_ORIGINATORS
                && let Some(victim) = self
                    .originator_table
                    .values()
                    .max_by_key(|r| {
                        (
                            Self::silent(now_ms, r, seed_ms),
                            r.idle_rounds,
                            now_ms.elapsed_since(r.last_heard),
                        )
                    })
                    .map(|r| r.neighbor_ident)
            {
                trace!(orig = ?victim, "originator table full, evicting least-recently-used");
                if let Some(evicted) = self.originator_table.remove(&victim) {
                    self.remember_evicted(victim, &evicted, now_ms);
                }
                evicted_for_room = true;
                self.table_full = Some(FullTable::Originators);
            }
            let new_record = OriginatorRecord {
                last_heard: now_ms,
                neighbor_ident: orig_ident,
                // Deliberately not `Some(frame.src)`: a first-contact sender
                // is exactly what must not be installed before the proof gate
                // has had a chance to run. `refresh_selection` below fills this in
                // if — and only if — the path is selectable.
                best_next_hop: None,
                max_tq: 0,
                advertised_tq: None,
                advertised_ttl: 0,
                advertised_status: ROUTE_UNSAID,
                unflooded: restored.map_or(0, |r| r.unflooded),
                withheld: 0,
                last_withheld: 0,
                failing: 0,
                // A re-learn continues the evicted record's high-water, so a
                // copy of a seqno already flooded is a stale copy below. A first
                // sighting has none, and is seeded from this OGM's own number.
                last_seqno: restored.map_or(0, |r| r.last_seqno),
                resync_watch: restored.and_then(|r| r.resync_watch),
                paths: heapless::Vec::new(),
                last_echoed: 0,
                idle_rounds: crate::NEVER_USED,
            };
            // Past capacity the same originators are evicted and re-learned
            // every round, which must not be an `info!` line per OGM.
            if evicted_for_room || restored.is_some() {
                debug!(orig = ?orig_ident, "learned originator into a full table");
            } else {
                info!(orig = ?orig_ident, "discovered new originator");
            }
            let _ = self.originator_table.insert(orig_ident, new_record);
        }

        // Our dead route is owed to neighbours whoever says so.
        let from_usable = echoed || self.carries_data(now, frame.src);
        let from_refused = self.refused(frame.src);

        // Attenuate the advertised path TQ by one hop, then clamp it by our
        // locally-measured link quality to the relaying neighbor: a node
        // cannot make a path look better than the physical link we actually
        // observe to it, which blunts an attacker advertising an inflated TQ
        // to attract traffic.
        let computed_tq = ogm.tq.saturating_sub(crate::HOP_PENALTY);
        let computed_tq = match local_quality {
            Some(local) => computed_tq.min(local),
            None => computed_tq,
        };
        // A mark means TQ 0, whatever TQ came with it (design 73 §3.2).
        let copy_status = crate::wire::route_status(ogm_tail);
        // A number its neighbour vouched for reads in good order, whatever a
        // further copy says (design 73 §4): the forger repeats hers.
        let copy_status = if self.vouched(frame.src, orig_ident, incoming_seqno) {
            ROUTE_IN_ORDER
        } else {
            copy_status
        };
        let computed_tq = if route_marked(copy_status) {
            0
        } else {
            computed_tq
        };

        // `orig_ident` is now guaranteed present: either it already existed
        // (`is_new_orig` false) or the block above just inserted it (eviction,
        // if any, only ever removes a *different* key since `orig_ident` was
        // absent at that point).
        #[expect(
            clippy::expect_used,
            reason = "orig_ident was just looked up or inserted above"
        )]
        let record = self
            .originator_table
            .get_mut(&orig_ident)
            .expect("orig_ident was just looked up or inserted above");

        // Rule 2: judge this sequence number against the originator's
        // high-water, which decides three separate things.
        //
        // *Whether to re-flood.* Only a number that advances the high-water is
        // forwarded, so this node repeats each `(originator, seqno)` once and a
        // copy reaching us by a second neighbor does not circulate until its TTL
        // drains. A first sighting has no high-water to judge against, so it
        // seeds one from the OGM's own number rather than being classified
        // against zero: a member already far past `OGM_SEQNO_WINDOW` when first
        // heard would otherwise read as out of band on contact.
        //
        // *Whether to learn the path it arrived on.* Almost always yes — and
        // deliberately **not** conditioned on the high-water advancing. The
        // high-water is keyed on the originator named inside the OGM, not on the
        // forwarder, so anyone who can repeat a member's signed OGM writes it;
        // letting it decide path learning is what turned one replayed frame into
        // a targeted route denial
        // (`docs/design/implemented/09-mesh-auth-gaps.md` §8.11). The one
        // exception is a number strictly behind the high-water, inside the
        // reorder tolerance, that is also no newer than what this neighbor's
        // own path already holds: a stale copy of something already seen, so
        // the *frame* is what is disbelieved. Behind the high-water alone is
        // not enough. An originator numbers each interface's OGM from one
        // counter, so the copy off its second interface can arrive directly
        // before a relayed copy of the first, every round (#164). Outside it — a leap too far forward, or far enough
        // behind — the frame is admitted for topology purposes and
        // `admit_seqno` opens a run against the high-water; the run, not this
        // frame, is what eventually decides which of the two was wrong.
        //
        // *Whether to believe what it asserts.* Multicast memberships are state
        // the originator claims rather than something this node observed, so
        // they follow the freshest OGM and no other: an out-of-date copy must
        // not be able to revert a live member's groups.
        // A re-learn is judged against the high-water it continues, exactly as
        // if the record had never left; only a first sighting is seeded.
        let previous_seqno = record.last_seqno;
        let previous_reflooded = record.reflooded_seqno();
        let admission = if is_new_orig && restored.is_none() {
            // Taken on trust, exactly as `BroadcastSeqnoEntry::seeded` takes a
            // first broadcast, and safe for the same reason rather than in
            // spite of it: a wrong seed is corrected by the originator's own
            // next OGMs within `OGM_SEQNO_RESET_PROTECTION`. An outsider can no
            // longer force one by evicting the live record: within the
            // eviction memory's horizon the re-learn continues the real
            // high-water and is judged by `admit_seqno` below (#104).
            record.last_seqno = incoming_seqno;
            crate::SeqnoAdmission::Advanced
        } else {
            crate::admit_seqno(
                &mut record.last_seqno,
                &mut record.resync_watch,
                incoming_seqno,
                now,
                &crate::SeqnoBands::OGM,
            )
        };
        let is_new_seqno = admission.advanced();
        if is_new_seqno {
            record.idle_rounds = record.idle_rounds.saturating_add(1);
        }
        if admission.high_water_written() {
            let restarted = (is_new_orig && restored.is_none())
                || matches!(admission, crate::SeqnoAdmission::Resynchronised { .. });
            record.unflooded = if restarted {
                // The count starts again with the high-water, owing this OGM
                // alone.
                u8::from(is_new_seqno && !already_flooded)
            } else {
                let newer = record.last_seqno.wrapping_sub(previous_seqno);
                u32::from(record.unflooded)
                    .saturating_add(newer)
                    .min(u32::from(crate::MAX_UNFLOODED)) as u8
            };
            // Neighbours still route on what was offered for the last number
            // passed on, so a newer one that is only owed leaves that bound.
            if restarted {
                record.withheld = 0;
            }
            if restarted || record.reflooded_seqno() != previous_reflooded {
                record.advertised_tq = None;
                record.advertised_ttl = 0;
            }
        }
        if matches!(admission, crate::SeqnoAdmission::Resynchronised { .. }) {
            self.seqno_resyncs = self.seqno_resyncs.saturating_add(1);
        }
        // Counted only while a correction is actually in flight: an ordinary
        // duplicate is not re-flooded either, and is the common case carrying
        // no information at all. What this names is the interval in which this
        // node keeps a route to a member for itself while silently declining to
        // pass its OGMs on — which no node behind this one can observe.
        if matches!(admission, crate::SeqnoAdmission::Watching) && ogm.ttl > 1 {
            self.ogm_refloods_suppressed = self.ogm_refloods_suppressed.saturating_add(1);
        }

        // Judged per path, in wrapping arithmetic: a neighbor with no path
        // yet, or a number newer than the last one it brought, is news about
        // that path even when another path has already delivered a later one.
        let is_stale_for_path = admission.is_stale_copy()
            && record.paths.iter().any(|p| {
                p.neighbor_ident == frame.src
                    && incoming_seqno.wrapping_sub(p.last_seqno).cast_signed() <= 0
            });

        if is_stale_for_path {
            trace!(
                orig = ?orig_ident,
                incoming_seqno,
                high_water = record.last_seqno,
                "drop: stale OGM copy"
            );
        }

        // Re-flood each sequence number once, on the first copy from a
        // neighbour this node can send data to. A copy just behind the
        // high-water counts, if nothing newer has been re-flooded: a number
        // heard from an unusable neighbour may have overtaken it.
        let owed = !is_stale_for_path && from_usable && record.owes_reflood(incoming_seqno);
        // A copy that may have to wait for a better one is only passed on once
        // the selection below has shown which route is in use.
        let doubtful = from_refused
            || route_marked(copy_status)
            || (copy_status == ROUTE_UNSAID && Self::offered_as_last_resort(computed_tq, ogm.ttl));
        if owed && !doubtful {
            // Before the selection, which the old offer no longer binds.
            record.pass_on(incoming_seqno);
        }

        if !is_stale_for_path {
            // Hearing this originator keeps the whole record alive — but only
            // on a *current* OGM. This field is purely the eviction key
            // (`min_by_key` when a new originator needs a slot), and the rule
            // its broadcast counterpart states applies unchanged here: an
            // attacker's stream of non-advancing frames must not be able to pin
            // a record at the top of the eviction order. Leaving it alone while
            // a high-water is under correction is also the useful direction —
            // a jammed record then sorts old. Being evicted no longer reseeds
            // it (#104): the eviction memory carries the high-water *and* its
            // resync watch across, so the watch corrects the jam on its
            // original deadline, the same bound a record that stayed in the
            // table gets. Path liveness is tracked separately
            // in `NeighborStats::last_heard` below and is what routing reads.
            if admission.contents_are_current() {
                record.last_heard = now_ms;
            }

            // Track the path via this specific immediate neighbor.  Stamp it with
            // `now`, and on each genuinely newer seqno fold the observed gap into
            // the path's EWMA cadence estimate — so the path ages on the rate we
            // actually hear *it* (its own Trickle pacing, however fast or slow),
            // not on how fast this node happens to emit.
            if echoed {
                // The sender has no path of its own to offer.
            } else if let Some(path) = record
                .paths
                .iter_mut()
                .find(|p| p.neighbor_ident == frame.src)
            {
                // Only a genuinely newer number on *this* path measures a
                // cadence: an originator that has restarted its counter is
                // still heard, but the gap across the restart is not an
                // interval it will ever emit at again.
                if incoming_seqno > path.last_seqno {
                    let gap_ms = now_ms.elapsed_since(path.last_heard);
                    path.interval_estimate_ms =
                        Self::blend_interval_ms(path.interval_estimate_ms, gap_ms);
                }
                path.last_tq = computed_tq;
                path.last_ttl = ogm.ttl;
                path.route_status = copy_status;
                path.last_seqno = incoming_seqno;
                path.last_heard = now_ms;
            } else {
                let newcomer = NeighborStats {
                    neighbor_ident: frame.src,
                    last_tq: computed_tq,
                    last_ttl: ogm.ttl,
                    route_status: copy_status,
                    last_seqno: incoming_seqno,
                    last_heard: now_ms,
                    // Unsampled until a second OGM gives a gap to measure; the
                    // seed budget covers the gap (see `path_stale`).
                    interval_estimate_ms: 0,
                };
                // Only a current OGM displaces, or a recording of an old one
                // could push out live backups.
                if let Err(newcomer) = record.paths.push(newcomer)
                    && admission.contents_are_current()
                {
                    self.displace_weakest(now, orig_ident, newcomer);
                }
            }

            // Re-select over the paths as they now stand, by the rule
            // forwarding uses.
            self.refresh_selection(now, orig_ident);
            if !echoed {
                self.ask_before_believing(now, orig_ident, frame.src, incoming_seqno);
            }
            let withheld = owed
                && doubtful
                && self.withhold(
                    now,
                    orig_ident,
                    incoming_seqno,
                    from_refused,
                    route_marked(copy_status),
                );
            if owed && doubtful && !withheld {
                if let Some(record) = self.originator_table.get_mut(&orig_ident) {
                    record.pass_on(incoming_seqno);
                }
                self.refresh_selection(now, orig_ident);
            }

            // Fold this originator's multicast memberships (carried in the OGM's
            // TVLV tail) into the membership table.  The `record` borrow has
            // ended above, so taking `&mut self` here is fine.
            //
            // Gated on the OGM being current, unlike the path learning above,
            // because this is *content* the originator asserts rather than an
            // observation this node made: a replayed old OGM would otherwise
            // revert a live member's groups to whatever they were when it was
            // captured. While a wrong high-water is being corrected the groups
            // simply hold, which is the conservative direction.
            if admission.contents_are_current() {
                self.update_mcast_membership(orig_ident, frame);
            } else {
                trace!(
                    orig = ?orig_ident,
                    incoming_seqno,
                    "drop: OGM memberships not current, holding groups"
                );
            }

            // Reset the Trickle backoff only for changes to *our own advertised
            // state* — which, on this path, means gaining a neighbor and
            // nothing else: we are likely newly reachable too, so neighbors
            // have something new to hear from us.
            //
            // Two things deliberately do NOT reset it, for the same reason.
            // Our OGM advertises only ourselves, so re-announcing faster tells
            // neighbors nothing they did not already have:
            //
            // * A change to our chosen next hop toward some *other*
            //   originator. In a dense mesh the per-seqno TQ jitter from
            //   varying flood paths would otherwise flip `best_next_hop` every
            //   round, pinning the whole mesh at `i_min` and never letting it
            //   quieten.
            // * A change to *that originator's* multicast membership (folded
            //   in by `update_mcast_membership` just above), rather than ours. Every neighbor of ours that cares about it received
            //   the very same OGM we just did. Resetting on it meant any one
            //   node's join pinned every other node near `i_min`, which is
            //   exactly the pinning the backoff exists to prevent, and it grew
            //   worse the denser the mesh got. Our *own* membership changing
            //   is the case that genuinely warrants a reset, and that is
            //   handled where it happens, in `set_local_mcast_groups`,
            //   which resets the timers directly.
            //
            // * An originator learned into a *full* table (#104). Past capacity
            //   a node evicts an originator to make room
            //   and hears it again a round later; counting each re-learn as
            //   new reset every churning node, pinned the whole mesh at
            //   `i_min`, and collapsed it — 6x the control traffic and 36%
            //   delivery at 144 nodes against a 128-entry table. Capacity
            //   churn says nothing about us. A genuinely new *neighbor* is the
            //   exception, since gaining one is exactly the change above, full
            //   table or not — but a neighbor *re-learned* from the eviction
            //   memory is not new: eviction ranks neighbors like any other
            //   originator, so past the edge they churn as well.
            //
            // A genuinely lost route still resets via [`purge_stale`], and
            // forwarding always follows the current best live path regardless.
            let is_relearn = restored.is_some();
            // Past the eviction memory as well, a neighbor we knew comes back
            // looking new (wf-m16s). One that has shown it hears us has nothing
            // new to learn from us, so it does not count either. The proof
            // stands in for that evidence where proof is required.
            let shown_to_hear_us = if self.require_proof {
                self.proof_current(now, frame.src)
            } else {
                self.symmetry.verified_mask(frame.src) != 0
            };
            let is_new_neighbor =
                orig_ident == frame.src && !is_relearn && !(evicted_for_room && shown_to_hear_us);
            let is_first_sighting = !is_relearn && !evicted_for_room;
            if is_new_orig && (is_first_sighting || is_new_neighbor) {
                self.topology_changed = true;
            }

            // --- REACTIVE STEP: Forward OGM (Flood Routing Propagation) ---
            if owed && !withheld && ogm.ttl > 1 {
                // The re-flood describes the path *this node* would forward
                // on, which need not be the one this copy arrived on: its next
                // hop to `orig`, by the same selection forwarding makes, and a
                // TQ no better than that path ranks at. With no next hop, or one
                // this node sends no data to, there is no path to offer, and offering the copy's own let two
                // nodes settle on each other (#120, design 29).
                // A copy from a refused neighbour goes out only once the wait
                // for a better one has run out: the route was given up.
                let copy = if from_refused {
                    route_given_up_by(self.self_ident)
                } else {
                    copy_status
                };
                let Some((via, via_tq, via_ttl, via_status)) = self
                    .originator_table
                    .get(&orig_ident)
                    .and_then(|record| self.offered_path(now, record))
                    .map(|p| {
                        (
                            p.neighbor_ident,
                            self.effective_tq(now, p),
                            p.last_ttl,
                            self.status_to_send(now, p, incoming_seqno, copy),
                        )
                    })
                else {
                    trace!(
                        orig = ?orig_ident,
                        relay = ?frame.src,
                        "drop: no usable route to originator, OGM not re-flooded",
                    );
                    self.apply_topology_change(now);
                    return RoutingAction::Consumed;
                };

                let mut outbound_ogm = ogm;
                outbound_ogm.ttl -= 1;
                // If no better copy came for `SINK_AFTER_OGMS` numbers, the route in use may be this node's
                // own, handed round in a circle under each new number. Passing
                // this one on at TQ 0 ends that.
                outbound_ogm.tq = if from_refused || route_marked(via_status) {
                    0
                } else {
                    computed_tq.min(via_tq)
                };
                Self::cap_ttl(&mut outbound_ogm, via_ttl);
                if outbound_ogm.ttl == 0 {
                    trace_drop("route has no ttl left to offer, OGM not re-flooded");
                    self.apply_topology_change(now);
                    return RoutingAction::Consumed;
                }

                // Build the outgoing TVLV tail directly in the caller's
                // scratchpad: every record the originator sent propagates
                // unchanged except revocations, which go one hop (design 68
                // §3.1), with our `RouteVia` stamp rewritten onto it. Naming our next hop is what lets *that* neighbour see
                // our route runs through it and discard the copy (see Rule
                // 1b) — the guard is useless unless every forwarder stamps.
                //
                // The tail is written before the header because the header
                // carries its length, which is only known once the rewrite has
                // run: `stamp_route_via` drops any stamp the previous hop
                // left and any revocation, so the tail can shrink as well as grow.
                let size = core::mem::size_of::<BatmanOgmPacket>();

                // Ask how long the rewrite will be before attempting it, which
                // is what lets the two ways it can fail be reported as the
                // different faults they are: a tail this node cannot parse
                // (a peer's problem, no buffer size fixes it) versus a reply
                // scratchpad too small for the result (this node's own, e.g.
                // received on a large-MTU link and re-flooded onto a smaller
                // one). Both used to arrive as a single "oversize" drop, which
                // sent an operator to resize an MTU that was never at fault.
                let Some(out_tvlv_len) = crate::wire::stamped_len(ogm_tail) else {
                    trace!(
                        relay = ?frame.src,
                        tvlv_len = ogm_tail.len(),
                        "drop: OGM tail malformed, not re-flooded",
                    );
                    self.ogm_tails_malformed = self.ogm_tails_malformed.saturating_add(1);
                    self.apply_topology_change(now);
                    return RoutingAction::Consumed;
                };

                // Exact, not an upper bound: `stamped_len` has already
                // accounted for the records the rewrite leaves out, so this is the number an operator
                // would size a link by.
                let needed = size + out_tvlv_len;
                let stamped = reply
                    .payload
                    .get_mut(size..)
                    .filter(|out| out.len() >= out_tvlv_len)
                    .and_then(|out| crate::wire::stamp_route_via(ogm_tail, out, via, via_status))
                    .and_then(|len| u16::try_from(len).ok());

                if let Some(wire_len) = stamped {
                    outbound_ogm.tvlv_len = wire_len.to_be();
                    reply.dst = Mac::BROADCAST;
                    reply.protocol = ETH_P_BATMAN;
                    reply.payload[..size].copy_from_slice(&outbound_ogm.as_bytes()[..size]);
                } else {
                    self.note_relay_oversize_drop("ogm_reflood", needed, reply.payload.len());
                }

                self.apply_topology_change(now);
                return RoutingAction::Consumed;
            }
        }
        self.apply_topology_change(now);
        RoutingAction::Consumed
    }

    /// Whether the copy of `orig`'s number `seqno` that was just noted must wait
    /// for a better one. If so, counts the number
    /// ([`OriginatorRecord::withheld`]), once, however many copies of it come
    /// and whoever brings them. Ask only about a number still owed, and a copy
    /// from a [refused](Self::note_refused) neighbor (`from_refused`) or one
    /// that says the route was given up, by a mark (`marked_copy`) or by the
    /// guess.
    ///
    /// A copy from a refused neighbor says nothing about a better route in use,
    /// and a wormhole's always comes first. Nor does the TQ 0 that a node beside
    /// the wormhole makes of it: passed on, it comes back to that node as "the
    /// honest way was given up". So wait for another neighbor's copy, for as
    /// many numbers as a silent route keeps its place.
    fn withhold(
        &mut self,
        now: core::time::Duration,
        orig: Mac,
        seqno: u32,
        from_refused: bool,
        marked_copy: bool,
    ) -> bool {
        let Some(record) = self.originator_table.get(&orig) else {
            return false;
        };
        let better_in_use = self.offered_path(now, record).is_some_and(|via| {
            !self.unfit(now, via.neighbor_ident)
                && (from_refused
                    || if marked_copy {
                        // A route in use that is not marked itself is better
                        // than a mark, at TQ 0 too (design 73 §3.3).
                        !route_marked(via.route_status)
                    } else {
                        self.effective_tq(now, via) > 0
                    })
        });
        // Counted by number, not by who brought it: copies are free to repeat.
        let counted = record.last_seqno.wrapping_sub(record.last_withheld)
            <= record.last_seqno.wrapping_sub(seqno);
        if !better_in_use || (!counted && u32::from(record.withheld) >= crate::SINK_AFTER_OGMS) {
            return false;
        }
        if !counted && let Some(record) = self.originator_table.get_mut(&orig) {
            record.withheld += 1;
            record.last_withheld = seqno;
        }
        trace_drop("copy refused or given up, waiting for a better one");
        true
    }

    /// Keep a re-flood at TQ 0 from claiming more TTL than the path it offers,
    /// which arrived with `via_ttl`, has left.
    ///
    /// At TQ 0 neighbours choose by TTL. The copy that triggered the re-flood
    /// may have come a shorter way over a link this node cannot use, and passing
    /// on its TTL draws in the nodes this one routes through (design 66 §4).
    /// With TQ left the TTL is left alone, because lowering a 49 hides an echo
    /// from the originator.
    fn cap_ttl(ogm: &mut BatmanOgmPacket, via_ttl: u8) {
        if ogm.tq == 0 {
            ogm.ttl = ogm.ttl.min(via_ttl.saturating_sub(1));
        }
    }

    /// Write `held`, a re-flood this engine produced earlier, into `out` as it
    /// should read now, and return its length. `None` if there is no longer a
    /// route to its originator to offer, that route leaves it no TTL, or `out`
    /// is too small.
    ///
    /// The next hop is the one forwarding would use now. So is the TQ, unless
    /// that path last spoke for some other sequence number: then the held one
    /// still caps it, or an old copy's TQ would go out as this one's.
    pub fn refresh_reflood(
        &self,
        now: core::time::Duration,
        held: &[u8],
        out: &mut [u8],
    ) -> Option<usize> {
        let (mut ogm, tail) = BatmanOgmPacket::read_from_prefix(held).ok()?;
        let path = self.offered_path(now, self.originator_table.get(&ogm.orig)?)?;
        let via_tq = self.effective_tq(now, path);
        let seqno = u32::from_be(ogm.seqno);
        // The held copy's status is what this node worked out when it came;
        // only a mark of it still counts against another path.
        let copy = if path.last_seqno == seqno {
            ROUTE_UNSAID
        } else {
            crate::wire::route_status(tail)
        };
        let status = self.status_to_send(now, path, seqno, copy);
        ogm.tq = if route_marked(status) {
            0
        } else if path.last_seqno == seqno {
            via_tq
        } else {
            ogm.tq.min(via_tq)
        };
        Self::cap_ttl(&mut ogm, path.last_ttl);
        if ogm.ttl == 0 {
            return None;
        }
        let size = core::mem::size_of::<BatmanOgmPacket>();
        let tail_len =
            crate::wire::stamp_route_via(tail, out.get_mut(size..)?, path.neighbor_ident, status)?;
        ogm.tvlv_len = u16::try_from(tail_len).ok()?.to_be();
        out.get_mut(..size)?.copy_from_slice(ogm.as_bytes());
        Some(size + tail_len)
    }

    /// Record that `ogm`, a re-flood this engine wrote, is leaving now.
    ///
    /// A neighbour that takes the path it offers may be routing through this
    /// node until this one passes on a newer number. So until then selection moves
    /// off the next hop named here only to a neighbour that offered more than
    /// this did: one that offered less may have built its offer on ours, and
    /// taking it closes a loop that no later copy of this number undoes
    /// (design 47 §11).
    ///
    /// Call it once per interface, at the same `now` the re-flood was written
    /// at. Anything that is not an OGM, or not the newest number passed on, is
    /// ignored.
    pub fn note_reflooded(&mut self, now: core::time::Duration, ogm: &[u8]) {
        let Ok((ogm, tail)) = BatmanOgmPacket::read_from_prefix(ogm) else {
            return;
        };
        if ogm.packet_type != BatmanPacketType::Ogm.as_u8() {
            return;
        }
        let status = crate::wire::route_status(tail);
        // Forwarding may have moved since the cache was written. What was
        // stamped on this OGM is what must be held to.
        self.refresh_selection(now, ogm.orig);
        if let Some(record) = self.originator_table.get_mut(&ogm.orig)
            && record.reflooded_seqno() == u32::from_be(ogm.seqno)
        {
            // In good order counts before unsaid, and unsaid before a mark: the
            // numbers are in that order, but for good order (design 73 §3.3).
            record.advertised_status = match (record.advertised_tq, record.advertised_status) {
                (None, _) => status,
                (Some(_), ROUTE_IN_ORDER) => ROUTE_IN_ORDER,
                _ if status == ROUTE_IN_ORDER => ROUTE_IN_ORDER,
                (Some(_), sent) => sent.min(status),
            };
            record.advertised_tq = record.advertised_tq.max(Some(ogm.tq));
            record.advertised_ttl = record.advertised_ttl.max(ogm.ttl);
        }
    }

    /// Whether the next hop to `orig` is [unfit](Self::unfit) and neighbours
    /// have not been told so for `seqno`, which is newer than any seen or still
    /// [owed](OriginatorRecord::unflooded) a re-flood.
    ///
    /// Without this a dead route holds itself up (wf-g8wy). Neighbours that
    /// route through this node name it on every re-flood, so their paths are
    /// withdrawn here and the dead one is all that is left, and with nothing
    /// from this node they keep its old offer until that ages out.
    fn dead_route_owes(&self, now: core::time::Duration, orig: Mac, seqno: u32) -> bool {
        self.originator_table.get(&orig).is_some_and(|record| {
            (seqno.wrapping_sub(record.last_seqno).cast_signed() > 0 || record.owes_reflood(seqno))
                && self
                    .select_path(now, record, None)
                    .is_some_and(|p| self.unfit(now, p.neighbor_ident))
        })
    }

    /// Forget the path to `orig` via `neighbor`, which has just echoed back
    /// `seqno` stamped with our address: its route to `orig` now runs through
    /// us (#286).
    ///
    /// Dropping the echo alone is not enough. The path via `neighbor` was
    /// learned from an earlier re-flood, when its route did not run through
    /// us, and would otherwise keep that copy's TQ until it aged out (six of
    /// its learned intervals). Selecting it in that time is the very loop the
    /// stamp reports, and a dip on any other path to `orig` selects it. Two
    /// neighbours that each heard `orig` directly could then hold each other
    /// as next hop for seconds.
    ///
    /// Only a copy newer than the path already holds counts, by the same
    /// per-path freshness rule a normal copy is judged by: an old frame says
    /// nothing about where the neighbour routes now. A copy that new could
    /// equally have set the path's TQ to zero, so this hands a forger nothing
    /// it lacked. The record itself stays, with its high-water, even if this
    /// empties it; `purge_stale` removes an empty record as it does a
    /// fully aged one.
    pub(crate) fn withdraw_echoed_path(
        &mut self,
        now: core::time::Duration,
        orig: Mac,
        neighbor: Mac,
        seqno: u32,
    ) {
        let Some(record) = self.originator_table.get_mut(&orig) else {
            return;
        };
        let before = record.paths.len();
        record.retain_paths(&|p| {
            p.neighbor_ident != neighbor || seqno.wrapping_sub(p.last_seqno).cast_signed() <= 0
        });
        if record.paths.len() != before {
            trace!(
                ?orig,
                ?neighbor,
                "path withdrawn: neighbour routes through us"
            );
            // Losing the last route is a change to what we advertise, as when
            // `purge_stale` ages one out; moving onto another path is not
            // (design 33).
            if self.refresh_selection(now, orig) {
                self.topology_changed = true;
                self.apply_topology_change(now);
            }
        }
    }

    /// Route an incoming keep-alive heartbeat (`BatmanPacketType::Keepalive`): link-local
    /// only — never forwarded, never delivered locally, no reply written.
    /// Records that `frame.src` is alive as of `now` so
    /// [`next_hop`](Self::next_hop) can deprioritize routes through it the
    /// instant it goes quiet, without waiting for OGM-interval-based
    /// staleness. Always [`Consumed`](RoutingAction::Consumed).
    ///
    /// Only accepted for a neighbor already known via a real OGM
    /// (`orig_ident` in [`originator_table`](Self::originator_table)) — a
    /// keep-alive proves the link is physically alive, not that the sender
    /// is a validated originator, and this table is what the management
    /// API's keep-alive query surfaces as neighbor liveness. Without this
    /// gate a neighbor whose OGMs never reach this node (an asymmetric or
    /// otherwise broken link) could still show as "alive" purely off
    /// heartbeats, despite never appearing as a routable destination.
    fn handle_keepalive(&mut self, now: core::time::Duration, frame: &LinkFrame) -> RoutingAction {
        let Ok((_hdr, _)) = crate::wire::BatmanKeepAlivePacket::read_from_prefix(&frame.payload)
        else {
            trace_drop("malformed keepalive");
            return RoutingAction::Consumed;
        };
        if frame.src != self.self_ident {
            if self.originator_table.contains_key(&frame.src) {
                let resumed = self.keepalive_missed(now, frame.src);
                self.note_keepalive(now, frame.src);
                if resumed {
                    self.recompute_all_best(now);
                }
            } else {
                trace!(neighbor = ?frame.src, "drop: keepalive from a neighbor with no OGM-established route");
            }
        }
        RoutingAction::Consumed
    }

    /// Record one keep-alive heartbeat from `neighbor` at `now`: folds the
    /// observed gap into its learned cadence via the same peak-hold technique
    /// as OGM paths ([`blend_interval_ms`](Self::blend_interval_ms)) on any second
    /// or later heartbeat, or arms a fresh entry on first sight. Evicts the
    /// least-recently-heard neighbor when the table is full, mirroring
    /// [`handle_ogm`](Self::handle_ogm)'s originator-table eviction.
    fn note_keepalive(&mut self, now: core::time::Duration, neighbor: Mac) {
        let now_ms = Millis::from_duration(now);
        if let Some(stats) = self.keepalive.get_mut(&neighbor) {
            let gap_ms = now_ms.elapsed_since(stats.last_heard);
            stats.interval_estimate_ms =
                Self::blend_interval_ms(stats.interval_estimate_ms, gap_ms);
            stats.last_heard = now_ms;
            return;
        }

        // Least-recently-heard is the largest elapsed -- see `note_proven`.
        if self.keepalive.len() >= MAX_ORIGINATORS
            && let Some(oldest) = self
                .keepalive
                .iter()
                .max_by_key(|(_, s)| now_ms.elapsed_since(s.last_heard))
                .map(|(m, _)| *m)
        {
            self.keepalive.remove(&oldest);
        }
        let _ = self.keepalive.insert(
            neighbor,
            KeepAliveStats {
                last_heard: now_ms,
                interval_estimate_ms: 0,
            },
        );
    }

    /// Route an incoming flooded broadcast (`BatmanPacketType::Bcast`): drop our own and
    /// duplicates, deliver locally, and re-flood with a decremented TTL until it
    /// expires.  Returns [`DeliverLocalAndForward`] when it both delivers and
    /// re-floods (the re-flood is written into `reply`).
    ///
    /// The dedup step is the security-relevant half: a `Bcast` reaches here
    /// with no authenticator, keyed on fields inside that unauthenticated
    /// payload.  [`BroadcastSeqnoEntry::admit`](crate::BroadcastSeqnoEntry::admit)
    /// is what keeps that from being a denial of service.
    ///
    /// [`DeliverLocalAndForward`]: RoutingAction::DeliverLocalAndForward
    fn handle_broadcast<'rx, 'tx>(
        &mut self,
        now: core::time::Duration,
        frame: &'tx LinkFrame,
        reply: &mut LinkFrameDataMut<'rx>,
    ) -> RoutingAction {
        let Ok((bcast, inner)) = BatmanBroadcastPacket::read_from_prefix(&frame.payload) else {
            trace_drop("malformed broadcast");
            return RoutingAction::Consumed;
        };
        trace!(
            orig = ?bcast.orig,
            seqno = u32::from_be(bcast.seqno),
            ttl = bcast.ttl,
            "rx broadcast"
        );

        let orig_ident = bcast.orig;

        // Rule 1: never act on our own broadcast looping back.
        if orig_ident == self.self_ident {
            return RoutingAction::Consumed;
        }

        let incoming_seqno = u32::from_be(bcast.seqno);

        // Rule 2: deduplicate on (orig, seqno).  A broadcast arriving via several
        // paths must be flooded onward only once, or it would circulate forever
        // on a cyclic mesh.
        //
        // Both halves of that key are read from inside the payload and nothing
        // authenticated them, so an outsider chooses which entry to touch and
        // what to write into it.  What makes that survivable is not a check on
        // the frame — a keyless attacker passes every check available — but that
        // `admit` makes any wrong high-water self-correcting, and that a full
        // table evicts rather than refusing.  See `BroadcastSeqnoEntry`.
        if let Some(entry) = self.broadcast_seqno.get_mut(&orig_ident) {
            let admission = entry.admit(incoming_seqno, now);
            if matches!(admission, crate::SeqnoAdmission::Resynchronised { .. }) {
                self.seqno_resyncs = self.seqno_resyncs.saturating_add(1);
            }
            if !admission.advanced() {
                if !matches!(admission, crate::SeqnoAdmission::Duplicate { .. }) {
                    self.broadcast_seqno_refusals = self.broadcast_seqno_refusals.saturating_add(1);
                }
                trace!(?orig_ident, incoming_seqno, "drop: broadcast not admitted");
                return RoutingAction::Consumed;
            }
        } else {
            // A full table must make room rather than refuse the packet: refusing
            // black-holes every originator not already present, for the life of
            // the process, and the entries crowding it out need no credential to
            // create.  Evicting costs at worst a duplicate re-flood, which the
            // TTL bounds — per eviction, though a sustained flood sustains the
            // churn.
            //
            // Least-recently-updated, matching `handle_ogm`'s originator-table
            // eviction and `note_keepalive`'s.  Under a saturation flood no
            // recency policy helps (the attacker's entries are always the
            // freshest); the property that matters there is that the damage is
            // transient, which `admit` provides, not which entry goes.
            if self.broadcast_seqno.len() >= MAX_ORIGINATORS
                && let Some(evicted) = self
                    .broadcast_seqno
                    .iter()
                    .max_by_key(|(_, e)| Millis::from_duration(now).elapsed_since(e.last_updated))
                    .map(|(m, _)| *m)
            {
                trace!(orig = ?evicted, "broadcast dedup table full, evicting least-recently-updated");
                self.broadcast_seqno.remove(&evicted);
                self.broadcast_dedup_evictions = self.broadcast_dedup_evictions.saturating_add(1);
                self.table_full = Some(FullTable::BroadcastDedup);
            }
            // Infallible: the eviction above guarantees a free slot, and
            // `MAX_ORIGINATORS` is a non-zero power of two (a `heapless` map
            // requirement, asserted at compile time).  Traced rather than
            // ignored so that if a future edit breaks that reasoning it does not
            // become a silent, self-sustaining re-flood loop.
            if self
                .broadcast_seqno
                .insert(orig_ident, BroadcastSeqnoEntry::seeded(incoming_seqno, now))
                .is_err()
            {
                trace!(
                    ?orig_ident,
                    "drop: broadcast dedup insert failed after eviction"
                );
                return RoutingAction::Consumed;
            }
        }

        // Rule 3: TTL exhausted — deliver to the local node but do not re-flood
        // (mirrors OGM TTL expiry).
        if bcast.ttl <= 1 {
            return RoutingAction::DeliverLocal;
        }

        // Rule 4: re-flood with a decremented TTL.  The inner frame is copied
        // verbatim after the header so the next hop can deliver it too.  The
        // local delivery of the inner frame is the caller's responsibility — it
        // strips this header off `frame`.
        let mut outbound = bcast;
        outbound.ttl -= 1;

        let header_size = core::mem::size_of::<BatmanBroadcastPacket>();
        let total = header_size + inner.len();

        // As above: the reply scratchpad may not have room for a large frame
        // relayed toward a smaller-MTU link. Skip the re-flood rather than
        // panic; local delivery still happens from `frame`, independent of
        // `reply`.
        if total <= reply.payload.len() {
            reply.dst = Mac::BROADCAST;
            reply.protocol = ETH_P_BATMAN;
            reply.payload[..header_size].copy_from_slice(&outbound.as_bytes()[..header_size]);
            reply.payload[header_size..total].copy_from_slice(inner);
        } else {
            self.note_relay_oversize_drop("broadcast_reflood", total, reply.payload.len());
        }

        RoutingAction::DeliverLocalAndForward(Mac::BROADCAST)
    }

    /// Route an incoming unicast, tracked unicast or delivery report: deliver
    /// locally when it is addressed to us, otherwise relay toward the next live
    /// hop with a decremented TTL (written into `reply`).  Dropped when the TTL is
    /// exhausted, no live route to the destination is known, or the packet is
    /// shorter than `header_len`, the size of its own type's header.
    ///
    /// A packet that comes back is sent on by another path once
    /// ([`RelayLog`]).
    ///
    /// One body for all of them, because they share the fields a relay reads
    /// ([`BatmanUnicastPacket`]'s, pinned in `wire.rs`) and a copy per type is
    /// flash on every board.
    fn handle_unicast<'rx, 'tx>(
        &mut self,
        now: core::time::Duration,
        frame: &'tx LinkFrame,
        reply: &mut LinkFrameDataMut<'rx>,
        header_len: usize,
    ) -> RoutingAction {
        let Some((unicast_hdr, _)) = (frame.payload.len() >= header_len)
            .then(|| BatmanUnicastPacket::read_from_prefix(&frame.payload).ok())
            .flatten()
        else {
            trace_drop("malformed unicast");
            return RoutingAction::Consumed;
        };
        trace!(dest = ?unicast_hdr.dest, ttl = unicast_hdr.ttl, "rx unicast");
        let dst = unicast_hdr.dest;

        // Rule 1: Is this packet meant for US?
        if dst == self.self_ident {
            // Yes! Return a modified action so the central router knows to strip
            // the header and deliver just the inner application data payload.
            return RoutingAction::DeliverLocal;
        }

        // Rule 2: Check TTL to prevent infinite routing bouncing
        if unicast_hdr.ttl <= 1 {
            return RoutingAction::Consumed; // Drop packet, expired
        }

        // Rule 3: A packet we have relayed before went round a loop. Send it by
        // another path once, and drop it if that brings it back too.
        let packet = RelayLog::name(&frame.payload);
        let came_back_from = match self.relay_log.pass(packet, unicast_hdr.ttl) {
            Pass::First => None,
            Pass::Returned { via, sent } => self.note_loop(now, dst, via, sent).then_some(via),
            Pass::ReturnedAgain => {
                trace_drop("unicast came round a loop twice");
                return RoutingAction::Consumed;
            }
        };

        // Rule 4: We are an intermediate relay node. Look up the next live hop
        // for the final destination (stale hops are skipped, and so is the
        // neighbour that handed us the packet).
        if let Some(next) = self.relay_next_hop(now, dst, frame.src) {
            if Some(next) == came_back_from {
                trace_drop("unicast came round a loop, no other path");
                return RoutingAction::Consumed;
            }
            // The destination keeps what it is handed, so no loop runs through
            // it. Remembering the packet would only let a copy of it, repeated
            // or forged, take a direct link out of use.
            if next != dst {
                self.relay_log.note(
                    packet,
                    unicast_hdr.ttl,
                    next,
                    Millis::from_duration(now),
                    came_back_from.is_some(),
                );
            }
            // Re-write the mutable scratchpad/response buffer with the updated
            // header and preserve the inner application payload after the header.
            let mut updated_hdr = unicast_hdr;
            updated_hdr.ttl -= 1;

            let size = core::mem::size_of::<BatmanUnicastPacket>();
            let inner = frame.payload.get(size..).unwrap_or(&[]);
            let total = size + inner.len();

            // As above: skip the relay rather than panic if it doesn't fit the
            // reply scratchpad (e.g. relaying toward a smaller-MTU link).
            if total <= reply.payload.len() {
                reply.dst = next;
                reply.protocol = ETH_P_BATMAN;
                reply.payload[..size].copy_from_slice(updated_hdr.as_bytes());
                reply.payload[size..total].copy_from_slice(inner);
            } else {
                self.note_relay_oversize_drop("unicast_relay", total, reply.payload.len());
            }
        }

        RoutingAction::Consumed // Route unknown, drop packet
    }

    /// Route an incoming multicast frame, which names an **explicit list of
    /// destinations** rather than one listener (design 17 §4.3).
    ///
    /// At every hop: deliver if this node is named, remove itself from the
    /// list, split the rest by next hop, and emit one frame per group into
    /// `out`. The list therefore strictly shrinks along any path, and because
    /// the grouping is a partition a destination appears in exactly one
    /// outgoing frame — which is why this needs no deduplication.
    ///
    /// A frame carrying [`McastAuthForm::Signature`] is delivered and **never
    /// forwarded**: one transmission already carried it to every next hop, and
    /// the merge that produced it discarded the per-next-hop grouping, so
    /// forwarding the remainder would storm the medium.
    ///
    /// Nothing is written to `reply` — the outgoing frames are shorter than the
    /// one that caused them and there may be several, which is what `out`
    /// exists for. `scratch` is borrowed to build each frame in turn.
    fn handle_mcast(
        &mut self,
        now: core::time::Duration,
        frame: &LinkFrame,
        out: &mut dyn FrameSink,
        scratch: &mut [u8],
    ) -> RoutingAction {
        let Some(view) = McastPacketView::parse(&frame.payload) else {
            trace_drop("malformed multicast");
            return RoutingAction::Consumed;
        };
        trace!(
            n_dests = view.dests.len(),
            form = ?view.form,
            ttl = view.header.ttl,
            "rx multicast"
        );

        // A list longer than this node can group is refused whole rather than
        // processed in part. An honest sender never exceeds `MCAST_FANOUT`
        // (past it the group is flooded instead), so this is only reachable
        // from a member forging a list, and the number of groups is bounded by
        // the number of destinations — bounding one bounds the other.
        if view.dests.len() > MAX_MCAST_DESTS {
            self.mcast_oversize_lists = self.mcast_oversize_lists.saturating_add(1);
            trace!(
                n_dests = view.dests.len(),
                max = MAX_MCAST_DESTS,
                "drop: multicast destination list past capacity"
            );
            return RoutingAction::Consumed;
        }

        // Rule 1: deliver if this node is named, and take itself out of the
        // list. The sender excludes itself for the same reason, which is why
        // nothing is ever sent back toward the originator.
        let deliver = view.dests.contains(&self.self_ident);

        // Rule 2: **a fan-out frame is never forwarded.** One transmission
        // carried it to every next hop at once, and the merge that produced it
        // discarded the per-next-hop grouping — so a receiver cannot tell which
        // of the remaining destinations are its to carry and which were already
        // delivered to a neighbour beside it. It would forward to all of them,
        // and so would every other receiver, storming the medium the fan-out
        // exists to spare.
        //
        // The driver only ever merges groups whose destination *is* their next
        // hop, so nothing in such a frame needs onward routing and this costs
        // no delivery. Enforced here rather than trusted: the rule must hold
        // against a frame some other node built, and a forwarding storm is a
        // far worse failure than a dropped multicast.
        if view.form == McastAuthForm::Signature {
            trace!("fan-out multicast: delivered only, never forwarded");
            return if deliver {
                RoutingAction::DeliverLocal
            } else {
                RoutingAction::Consumed
            };
        }

        // Rule 3: the TTL is a loop backstop. Nothing sizes it to the
        // topology; it only bounds a transient loop during reconvergence.
        if view.header.ttl > 1 {
            // Resolve each remaining destination to its next hop. A pair list
            // rather than a map of groups: at most `MAX_MCAST_DESTS` entries of
            // twelve bytes, against a nested list that would cost the square of
            // that on a stack an embedded node shares with everything else.
            let mut routed: heapless::Vec<(Mac, Mac), MAX_MCAST_DESTS> = heapless::Vec::new();
            for &dest in view.dests {
                if dest == self.self_ident {
                    continue;
                }
                let Some(next) = self.relay_next_hop(now, dest, frame.src) else {
                    // The quiet failure of the whole scheme, so it is counted:
                    // the rest of the list is still forwarded.
                    self.mcast_unroutable_dests = self.mcast_unroutable_dests.saturating_add(1);
                    trace!(?dest, "drop: no route for multicast destination");
                    continue;
                };
                let _ = routed.push((next, dest));
            }

            // Emit one frame per distinct next hop, carrying only that group's
            // destinations. The grouping is a partition, so a destination
            // appears in exactly one outgoing frame and traverses exactly one
            // path — which is what makes this need no dedup.
            let mut done: heapless::Vec<Mac, MAX_MCAST_DESTS> = heapless::Vec::new();
            for &(next, _) in routed.iter() {
                if done.contains(&next) {
                    continue;
                }
                let _ = done.push(next);

                let mut group: heapless::Vec<Mac, MAX_MCAST_DESTS> = heapless::Vec::new();
                for &(n, dest) in routed.iter() {
                    if n == next {
                        let _ = group.push(dest);
                    }
                }

                // One next hop is a directed frame like any other and keeps the
                // pairwise tag. Collapsing several next hops onto one
                // transmission is the driver's call (it owns `LinkT::fan_out`),
                // so the engine always emits per next hop and marks the frame
                // for the tag it will carry unless the driver merges it.
                let Some(len) = write_mcast(
                    view.header.ttl - 1,
                    McastAuthForm::Tag,
                    &group,
                    view.inner,
                    scratch,
                ) else {
                    self.note_relay_oversize_drop(
                        "mcast_relay",
                        MCAST_HEADER_LEN + group.len() * 6 + view.inner.len(),
                        scratch.len(),
                    );
                    continue;
                };

                if !out.push(LinkFrameData {
                    dst: next,
                    protocol: ETH_P_BATMAN,
                    payload: &scratch[..len],
                }) {
                    // Never silent: this is the overflow the design exists to
                    // avoid, so it is counted and warned rather than dropped.
                    self.mcast_emit_overflows = self.mcast_emit_overflows.saturating_add(1);
                    // `trace!`, not `warn!`: reachable from a received
                    // multicast, which is arbitrary remote input on a per-frame
                    // path, and a `warn!` there evicts the bounded log ring a
                    // probe-less board depends on. The counter above is the
                    // observability.
                    trace!(
                        ?next,
                        group = group.len(),
                        "drop: no room to emit a multicast destination group"
                    );
                }
            }
        }

        if deliver {
            RoutingAction::DeliverLocal
        } else {
            RoutingAction::Consumed
        }
    }

    /// Route one of the four credential-control packets — the
    /// `CertReq`/`CertReply` pair that lazy cert distribution moves, and the
    /// `RenewReq`/`RenewReply` pair design 24 renews a board with.
    ///
    /// All four are structurally one thing: a unicast-shaped header carrying a
    /// `dest` and a `ttl`, an opaque body, and the same three outcomes —
    /// deliver locally when `dest` is us (so the router's auth state can act on
    /// it), drop at `ttl <= 1`, otherwise decrement and relay toward the next
    /// live hop, exactly like [`handle_unicast`](Self::handle_unicast). They
    /// share one implementation rather than four copies of the same nine lines
    /// because the copies are what drift: a fourth arm that forgot its
    /// decrement is a renewal that circulates forever on a mesh with a
    /// transient loop, and nothing else here would catch it.
    ///
    /// Crypto-free by construction. The engine only moves bytes; every
    /// signature, certificate and revocation check in these packets belongs to
    /// the router, which is the layer that holds the keys. That is what keeps
    /// `libs/batman` linkable on a board that will never be an authority.
    ///
    /// `what` names the packet in the drop accounting and the trace line, and
    /// is a `&'static str` rather than the packet type so the label reads the
    /// same in both.
    fn handle_credential_control<'rx, 'tx, H>(
        &mut self,
        now: core::time::Duration,
        frame: &'tx LinkFrame,
        reply: &mut LinkFrameDataMut<'rx>,
        what: &'static str,
    ) -> RoutingAction
    where
        H: CredentialControlHeader,
    {
        let Ok((hdr, _)) = H::read_from_prefix(&frame.payload) else {
            trace!(packet = what, "drop: malformed credential-control packet");
            return RoutingAction::Consumed;
        };
        let dst = hdr.dest();
        trace!(
            packet = what,
            ?dst,
            ttl = hdr.ttl(),
            "rx credential control"
        );

        if dst == self.self_ident {
            return RoutingAction::DeliverLocal;
        }
        if hdr.ttl() <= 1 {
            return RoutingAction::Consumed; // Drop packet, expired
        }
        if let Some(next) = self.relay_next_hop(now, dst, frame.src) {
            let mut updated_hdr = hdr;
            updated_hdr.decrement_ttl();

            let size = core::mem::size_of::<H>();
            let inner = frame.payload.get(size..).unwrap_or(&[]);
            let total = size + inner.len();

            if total <= reply.payload.len() {
                reply.dst = next;
                reply.protocol = ETH_P_BATMAN;
                reply.payload[..size].copy_from_slice(updated_hdr.as_bytes());
                reply.payload[size..total].copy_from_slice(inner);
            } else {
                self.note_relay_oversize_drop(what, total, reply.payload.len());
            }
        }

        RoutingAction::Consumed // Route unknown, drop packet
    }

    /// Route one half of the reachability-probe pair
    /// ([`BatmanPacketType::EchoRequest`] / [`BatmanPacketType::EchoReply`]):
    /// deliver locally when addressed to us — a request so the router can
    /// answer it, a reply so the router can credit it against the probe it
    /// answers — otherwise relay toward the next live hop for `dest`, exactly
    /// like [`handle_unicast`](Self::handle_unicast).
    ///
    /// One thing sets it apart from every other relay here: it increments the
    /// header's `hops`, so a probe carries its own path length to the far end
    /// and back. Saturating rather than wrapping, since a rolled-over count
    /// would report a two-hop path as a 258-hop one; `ttl` is what actually
    /// bounds the relay, and it expires long before `hops` could saturate.
    ///
    /// Measurement-free at this layer, in the same spirit as
    /// [`handle_credential_control`](Self::handle_credential_control) being
    /// crypto-free: the engine
    /// counts hops and moves bytes, while what a probe *means* — a session, an
    /// interval, a round-trip time — lives in the router.
    fn handle_echo<'rx, 'tx>(
        &mut self,
        now: core::time::Duration,
        frame: &'tx LinkFrame,
        reply: &mut LinkFrameDataMut<'rx>,
    ) -> RoutingAction {
        let Ok((hdr, _)) = BatmanEchoPacket::read_from_prefix(&frame.payload) else {
            trace_drop("malformed echo packet");
            return RoutingAction::Consumed;
        };
        trace!(
            packet_type = hdr.packet_type,
            dest = ?hdr.dest,
            orig = ?hdr.orig,
            seqno = u16::from_be(hdr.seqno),
            ttl = hdr.ttl,
            hops = hdr.hops,
            "rx echo packet"
        );
        let dst = hdr.dest;

        if dst == self.self_ident {
            return RoutingAction::DeliverLocal;
        }
        if hdr.ttl <= 1 {
            return RoutingAction::Consumed; // Drop packet, expired
        }
        if let Some(next) = self.relay_next_hop(now, dst, frame.src) {
            let mut updated_hdr = hdr;
            updated_hdr.ttl -= 1;
            updated_hdr.hops = hdr.hops.saturating_add(1);

            let size = core::mem::size_of::<BatmanEchoPacket>();
            let inner = frame.payload.get(size..).unwrap_or(&[]);
            let total = size + inner.len();

            if total <= reply.payload.len() {
                reply.dst = next;
                reply.protocol = ETH_P_BATMAN;
                reply.payload[..size].copy_from_slice(updated_hdr.as_bytes());
                reply.payload[size..total].copy_from_slice(inner);
            } else {
                self.note_relay_oversize_drop("echo_relay", total, reply.payload.len());
            }
        } else {
            // Traced, unlike the equivalent drop in `handle_unicast`, because
            // this is the one frame an operator is running *specifically* to
            // find out where it dies. A probe that vanishes with no record on
            // the relay leaves them with the one answer the tool exists to
            // improve on: "somewhere".
            trace!(?dst, "drop: no live route to relay this probe toward");
        }

        RoutingAction::Consumed // Route unknown, drop packet
    }
}

impl<
    const MAX_ORIGINATORS: usize,
    const MAX_INTERFACES: usize,
    const MAX_MCAST_MEMBERS: usize,
    const MAX_LOCAL_MCAST: usize,
> MeshRoutingEngine
    for BatmanEngine<MAX_ORIGINATORS, MAX_INTERFACES, MAX_MCAST_MEMBERS, MAX_LOCAL_MCAST>
{
    #[tracing::instrument(skip(self, frame, reply, out), fields(ident = ?self.self_ident), level = "info")]
    fn handle_rx<'rx, 'tx>(
        &mut self,
        now: core::time::Duration,
        frame: &'tx LinkFrame,
        local_quality: Option<u8>,
        reply: &mut LinkFrameDataMut<'rx>,
        out: &mut dyn FrameSink,
    ) -> RoutingAction {
        trace!(
            src = ?frame.src,
            dst = ?frame.dst,
            protocol = %format_args!("0x{:04x}", frame.protocol.get()),
            payload_len = frame.payload.len(),
            "rx frame"
        );

        // Core protocol routing filter: only BATMAN frames with a sub-type byte
        // and a version field behind it.
        if frame.protocol.get() != ETH_P_BATMAN || frame.payload.len() < 2 {
            return RoutingAction::Consumed;
        }

        // Every BATMAN header puts `version` at byte 1, so one check covers
        // every sub-type.
        //
        // Dropping rather than guessing is the point: a peer speaking another
        // version disagrees about what the bytes *after* the header mean, and a
        // misparse there is a garbage MAC routed as if it were real. `trace!`,
        // not `warn!` — this is remotely-supplied input, and a version-skewed
        // neighbour would otherwise flood the log at its OGM interval.
        if frame.payload[1] != BATMAN_VERSION {
            trace!(
                src = ?frame.src,
                version = frame.payload[1],
                expected = BATMAN_VERSION,
                "drop: unsupported protocol version"
            );
            return RoutingAction::Consumed;
        }

        // Dispatch on the BATMAN sub-type tag (first payload byte) to the handler
        // that owns that packet type's routing logic.  A tag this build does not
        // know (`None`) is not an error, since a newer peer may speak a type we
        // don't, but it can only be dropped: whatever hop limit it carries sits
        // in a header we cannot read, and relaying without one loops forever.
        match BatmanPacketType::from_u8(frame.payload[0]) {
            Some(BatmanPacketType::Ogm) => {
                let action = self.handle_ogm(now, frame, local_quality, reply);
                // Nothing to re-flood, for whatever reason: the originator
                // still has to learn we heard it, or two new neighbors each
                // wait for the other and no route ever forms.
                if reply.protocol == 0 {
                    self.echo_direct_ogm(frame, reply);
                }
                action
            }
            Some(BatmanPacketType::OgmEcho) => self.handle_ogm_echo(now, frame),
            Some(BatmanPacketType::Bcast) => self.handle_broadcast(now, frame, reply),
            Some(BatmanPacketType::Unicast) => {
                self.handle_unicast(now, frame, reply, size_of::<BatmanUnicastPacket>())
            }
            Some(BatmanPacketType::UnicastTracked) => {
                self.handle_unicast(now, frame, reply, size_of::<BatmanUnicastTrackedPacket>())
            }
            Some(BatmanPacketType::UnicastTrackedOpen) => self.handle_unicast(
                now,
                frame,
                reply,
                size_of::<BatmanUnicastTrackedOpenPacket>(),
            ),
            Some(BatmanPacketType::DeliveryReport) => {
                self.handle_unicast(now, frame, reply, size_of::<BatmanDeliveryReportPacket>())
            }
            Some(BatmanPacketType::DeliveryReportOpen) => self.handle_unicast(
                now,
                frame,
                reply,
                size_of::<BatmanDeliveryReportOpenPacket>(),
            ),
            Some(BatmanPacketType::Mcast) => {
                // Multicast never uses `reply`: its outgoing frames are
                // shorter than the one that caused them (the list shrinks at
                // every hop) and there may be several, and `reply`'s forward
                // path trims to the *incoming* length. `reply.payload` is
                // borrowed purely as the scratchpad each frame is built in,
                // and handed to the sink — which copies — one frame at a time.
                self.handle_mcast(now, frame, out, reply.payload)
            }
            Some(BatmanPacketType::CertReq) => self
                .handle_credential_control::<BatmanCertReqPacket>(
                    now,
                    frame,
                    reply,
                    "cert_req_relay",
                ),
            Some(BatmanPacketType::CertReply) => self
                .handle_credential_control::<BatmanCertReplyPacket>(
                    now,
                    frame,
                    reply,
                    "cert_reply_relay",
                ),
            Some(BatmanPacketType::RenewReq) => self
                .handle_credential_control::<BatmanRenewReqPacket>(
                    now,
                    frame,
                    reply,
                    "renew_req_relay",
                ),
            Some(BatmanPacketType::RenewReply) => self
                .handle_credential_control::<BatmanRenewReplyPacket>(
                    now,
                    frame,
                    reply,
                    "renew_reply_relay",
                ),
            Some(BatmanPacketType::Keepalive) => self.handle_keepalive(now, frame),
            Some(BatmanPacketType::EchoRequest) | Some(BatmanPacketType::EchoReply) => {
                self.handle_echo(now, frame, reply)
            }
            // Next-hop proof frames are consumed here and handled by the router,
            // which owns the pairwise key material they are checked against.
            // Consumed rather than routed by destination: they are link-local by
            // construction (no `dest`, no `ttl`), and a proof the mesh would
            // relay on an attacker's behalf would prove nothing.
            Some(BatmanPacketType::NextHopChallenge)
            | Some(BatmanPacketType::NextHopResponse)
            | Some(BatmanPacketType::RouteQuestion)
            | Some(BatmanPacketType::RouteVouch) => RoutingAction::Consumed,
            None => {
                trace_drop("unknown packet type");
                RoutingAction::Consumed
            }
        }
    }

    #[tracing::instrument(skip(self, now, tx_buffer), fields(ident = ?self.self_ident), level = "info")]
    fn produce_periodic_broadcast<'tx>(
        &mut self,
        now: core::time::Duration,
        tx_buffer: &'tx mut [u8],
    ) -> Option<&'tx [u8]> {
        // Age out routes to neighbors that have gone quiet.  Done on this
        // periodic tick — off the receive hot path — so a stale next hop is
        // never left in the table for long.  A route lost here is a topology
        // change, so reset the Trickle timers to re-announce promptly.
        self.age_out(now);

        // Increment sequence allocation for this ticker frame
        self.sequence_number = self.sequence_number.wrapping_add(1);

        let header_size = core::mem::size_of::<BatmanOgmPacket>();
        let tvlv_hdr_size = core::mem::size_of::<BatmanTvlvHdr>();

        // A multicast TVLV is attached only when the local host has joined at
        // least one group; its value is those group MACs back-to-back.
        let mcast_value_len = self.local_mcast.len() * core::mem::size_of::<Mac>();
        let tvlv_len = if mcast_value_len == 0 {
            0
        } else {
            tvlv_hdr_size + mcast_value_len
        };

        let ogm = BatmanOgmPacket {
            packet_type: BatmanPacketType::Ogm.as_u8(),
            version: BATMAN_VERSION,
            ttl: EMIT_TTL,
            flags: 0,
            seqno: self.sequence_number.to_be(),
            orig: self.self_ident,
            reserved: 0,
            tq: 255, // Max link capability score from original anchor source
            tvlv_len: (tvlv_len as u16).to_be(),
        };

        tx_buffer[..header_size].copy_from_slice(ogm.as_bytes());

        if tvlv_len > 0 {
            let hdr = BatmanTvlvHdr {
                tvlv_type: TvlvType::Mcast.as_u8(),
                version: 1,
                len: (mcast_value_len as u16).to_be(),
            };
            tx_buffer[header_size..header_size + tvlv_hdr_size].copy_from_slice(hdr.as_bytes());
            let mut off = header_size + tvlv_hdr_size;
            for group in &self.local_mcast {
                tx_buffer[off..off + core::mem::size_of::<Mac>()].copy_from_slice(group.as_bytes());
                off += core::mem::size_of::<Mac>();
            }
        }

        Some(&tx_buffer[..header_size + tvlv_len])
    }
}

impl<
    const MAX_ORIGINATORS: usize,
    const MAX_INTERFACES: usize,
    const MAX_MCAST_MEMBERS: usize,
    const MAX_LOCAL_MCAST: usize,
> BatmanEngine<MAX_ORIGINATORS, MAX_INTERFACES, MAX_MCAST_MEMBERS, MAX_LOCAL_MCAST>
{
    /// Write a keep-alive heartbeat into `tx_buffer`, returning the produced
    /// slice. Stateless — no sequence number or timestamp on the wire, since
    /// a keep-alive only needs to prove *that* this node is alive, not carry
    /// any ordering information (it is never relayed, so there is nothing to
    /// deduplicate). Returns `None` if `tx_buffer` is too small to hold the
    /// (2-byte) packet.
    pub fn produce_keepalive<'tx>(&self, tx_buffer: &'tx mut [u8]) -> Option<&'tx [u8]> {
        let header_size = core::mem::size_of::<crate::wire::BatmanKeepAlivePacket>();
        if header_size > tx_buffer.len() {
            return None;
        }
        let pkt = crate::wire::BatmanKeepAlivePacket {
            packet_type: BatmanPacketType::Keepalive.as_u8(),
            version: BATMAN_VERSION,
        };
        tx_buffer[..header_size].copy_from_slice(pkt.as_bytes());
        Some(&tx_buffer[..header_size])
    }
}

/// The shape every credential-control packet header shares: a `dest` to route
/// toward and a `ttl` to bound the hops.
///
/// A private trait rather than four identical relay arms, so
/// [`BatmanEngine::handle_credential_control`] can be written once. It exists
/// only to name the two fields generically — `#[repr(C, packed)]` forbids
/// taking a reference to a field, so accessors are the way to read them, and
/// the impls below are the whole of it.
trait CredentialControlHeader: FromBytes + IntoBytes + Copy + Sized + Immutable {
    /// The node this packet is routed toward.
    fn dest(&self) -> Mac;
    /// The remaining hop budget.
    fn ttl(&self) -> u8;
    /// Spend one hop of that budget. Callers check `ttl() > 1` first, so this
    /// never underflows.
    fn decrement_ttl(&mut self);
}

/// Implement [`CredentialControlHeader`] for a header with the standard
/// `packet_type`/`version`/`ttl`/`dest` layout.
macro_rules! credential_control_header {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl CredentialControlHeader for $ty {
                fn dest(&self) -> Mac {
                    self.dest
                }
                fn ttl(&self) -> u8 {
                    self.ttl
                }
                fn decrement_ttl(&mut self) {
                    self.ttl -= 1;
                }
            }
        )+
    };
}

credential_control_header!(
    BatmanCertReqPacket,
    BatmanCertReplyPacket,
    BatmanRenewReqPacket,
    BatmanRenewReplyPacket,
);

#[cfg(test)]
mod tests {
    use super::*;

    fn mac(n: u8) -> Mac {
        Mac([0, 0, 0, 0, 0, n])
    }

    /// A neighbor we have never received a keep-alive from is never treated
    /// as having missed one — the opt-in-by-observation contract. True at
    /// `now == 0` and stays true arbitrarily far into the future, since there
    /// is no entry to age out.
    #[test]
    fn keepalive_missed_is_false_when_never_heard() {
        let engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        assert!(!engine.keepalive_missed(core::time::Duration::ZERO, mac(2)));
        assert!(!engine.keepalive_missed(core::time::Duration::from_secs(1_000_000), mac(2)));
    }

    fn keepalive_frame(src: u8, dst: u8) -> Vec<u8> {
        let pkt = crate::wire::BatmanKeepAlivePacket {
            packet_type: crate::wire::BatmanPacketType::Keepalive.as_u8(),
            version: BATMAN_VERSION,
        };
        let mut data = Vec::new();
        data.extend_from_slice(mac(dst).as_bytes());
        data.extend_from_slice(mac(src).as_bytes());
        data.extend_from_slice(&ETH_P_BATMAN.to_be_bytes());
        data.extend_from_slice(pkt.as_bytes());
        data
    }

    /// A one-hop OGM: `neighbor` is both the originator and the immediate
    /// sender, matching how a directly-heard neighbor's own OGM looks on the
    /// wire. Used to give a neighbor an originator-table entry before a test
    /// exercises keep-alive handling for it.
    fn ogm_frame(neighbor: u8, dst: u8, seqno: u32) -> Vec<u8> {
        let ogm = BatmanOgmPacket {
            packet_type: BatmanPacketType::Ogm.as_u8(),
            version: BATMAN_VERSION,
            ttl: 5,
            flags: 0,
            seqno: seqno.to_be(),
            orig: mac(neighbor),
            reserved: 0,
            tq: 200,
            tvlv_len: 0,
        };
        let mut data = Vec::new();
        data.extend_from_slice(mac(dst).as_bytes());
        data.extend_from_slice(mac(neighbor).as_bytes());
        data.extend_from_slice(&ETH_P_BATMAN.to_be_bytes());
        data.extend_from_slice(ogm.as_bytes());
        data
    }

    // ── a full originator table and the Trickle backoff (#104) ────────────────

    /// An OGM for originator `orig`, relayed to us by the neighbor `via` — the
    /// shape of every OGM about a node more than one hop away.
    fn relayed_ogm_frame(orig: u8, via: u8, dst: u8, seqno: u32) -> Vec<u8> {
        let ogm = BatmanOgmPacket {
            packet_type: BatmanPacketType::Ogm.as_u8(),
            version: BATMAN_VERSION,
            ttl: 5,
            flags: 0,
            seqno: seqno.to_be(),
            orig: mac(orig),
            reserved: 0,
            tq: 200,
            tvlv_len: 0,
        };
        let mut data = Vec::new();
        data.extend_from_slice(mac(dst).as_bytes());
        data.extend_from_slice(mac(via).as_bytes());
        data.extend_from_slice(&ETH_P_BATMAN.to_be_bytes());
        data.extend_from_slice(ogm.as_bytes());
        data
    }

    /// Feed one OGM frame to `engine` at `at_ms`, reporting whether it was
    /// re-flooded (the caller forwards `reply` only when its protocol is set).
    fn rx_at<const N: usize>(engine: &mut BatmanEngine<N>, at_ms: u64, frame: &[u8]) -> bool {
        let mut tx = [0u8; 256];
        let parsed = LinkFrame::ref_from_prefix(frame).unwrap().0;
        let mut reply: LinkFrameDataMut<'_> = (&mut tx[..]).into();
        engine.handle_rx(
            core::time::Duration::from_millis(at_ms),
            parsed,
            None,
            &mut reply,
            &mut (),
        );
        assert_originator_invariants(engine);
        reply.protocol != 0 && reply.payload[0] != BatmanPacketType::OgmEcho.as_u8()
    }

    /// Back interface 0's Trickle timer off past `I_MIN` and return the
    /// interval it settled at.
    fn back_off<const N: usize>(engine: &mut BatmanEngine<N>, at_ms: u64) -> core::time::Duration {
        for _ in 0..4 {
            engine.ogm_timers[0].on_emit(core::time::Duration::from_millis(at_ms));
        }
        let backed_off = engine.ogm_timers[0].interval();
        assert!(backed_off > I_MIN);
        backed_off
    }

    /// A 4-entry table holding neighbor 2 and the three originators it relays
    /// (10, 11, 12), with 2 heard most recently so it is never the eviction
    /// victim. Returns the time of the last OGM fed in.
    fn full_table(engine: &mut BatmanEngine<4>) -> u64 {
        engine.configure_interface_ogm(0, I_MIN, I_MAX, core::time::Duration::ZERO);
        rx_at(engine, 0, &ogm_frame(2, 1, 1));
        for (i, orig) in [10u8, 11, 12].into_iter().enumerate() {
            rx_at(
                engine,
                10 * (i as u64 + 1),
                &relayed_ogm_frame(orig, 2, 1, 1),
            );
        }
        rx_at(engine, 100, &ogm_frame(2, 1, 2));
        assert_eq!(engine.originator_table.len(), 4, "the table is full");
        100
    }

    /// Hand `engine` a unicast packet for `dest` to relay, from neighbor `via`.
    fn relay_unicast<const N: usize>(
        engine: &mut BatmanEngine<N>,
        at_ms: u64,
        via: u8,
        dest: u8,
    ) -> bool {
        let packet = BatmanUnicastPacket {
            packet_type: BatmanPacketType::Unicast.as_u8(),
            version: BATMAN_VERSION,
            ttl: 5,
            dest: mac(dest),
        };
        let mut data = Vec::new();
        data.extend_from_slice(mac(1).as_bytes());
        data.extend_from_slice(mac(via).as_bytes());
        data.extend_from_slice(&ETH_P_BATMAN.to_be_bytes());
        data.extend_from_slice(packet.as_bytes());
        rx_at(engine, at_ms, &data)
    }

    /// **wf-4s5x.** A relay with a full table gave up its route to the node all
    /// traffic went to, because that node happened to be heard longest ago, and
    /// kept ones nobody sent to. A 132-node mesh lost up to 10% of its packets
    /// that way.
    #[test]
    fn a_full_table_keeps_a_route_that_carries_traffic() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        let t = full_table(&mut engine);
        assert!(
            relay_unicast(&mut engine, t + 1, 3, 10),
            "10 was relayed to"
        );

        rx_at(&mut engine, t + 10, &relayed_ogm_frame(13, 2, 1, 1));

        assert!(
            engine.originator_table.contains_key(&mac(10)),
            "10 is heard longest ago but in use"
        );
        assert!(
            !engine.originator_table.contains_key(&mac(11)),
            "11, the oldest of the idle ones, makes room"
        );
        assert!(engine.originator_table.contains_key(&mac(13)));
    }

    /// Traffic does not hold a slot for a destination that has gone quiet. It
    /// may be dead, and its route is on the way out (design 62), so it makes
    /// room before any live one, however idle.
    #[test]
    fn a_silent_destination_gives_way_even_while_traffic_is_sent_to_it() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        // Everyone but 10 keeps announcing itself, once a second.
        full_table(&mut engine);
        let i_max_ms = I_MAX.as_millis() as u64;
        let mut t = 100;
        let silent_for = i_max_ms * u64::from(crate::SINK_AFTER_OGMS) + 1_000;
        let mut seqno = 3;
        while t < silent_for {
            t += 1_000;
            rx_at(&mut engine, t, &ogm_frame(2, 1, seqno));
            for orig in [11, 12] {
                rx_at(&mut engine, t, &relayed_ogm_frame(orig, 2, 1, seqno));
            }
            relay_unicast(&mut engine, t, 3, 10);
            seqno += 1;
        }
        assert!(
            engine.originator_table.contains_key(&mac(10)),
            "10 has not aged out by itself"
        );

        rx_at(&mut engine, t + 10, &relayed_ogm_frame(13, 2, 1, 1));

        assert!(!engine.originator_table.contains_key(&mac(10)));
        for kept in [2, 11, 12] {
            assert!(engine.originator_table.contains_key(&mac(kept)));
        }
    }

    /// A flood of invented originators cannot push out a route in use, which it
    /// could when the one heard longest ago went first. It still takes the
    /// slots of idle ones, as before.
    #[test]
    fn a_flood_of_invented_originators_does_not_evict_a_route_in_use() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        let t = full_table(&mut engine);
        relay_unicast(&mut engine, t, 3, 10);

        for fake in 20..=250 {
            let at = t + u64::from(fake);
            rx_at(&mut engine, at, &relayed_ogm_frame(fake, 2, 1, 1));
        }

        assert!(engine.originator_table.contains_key(&mac(10)));
    }

    /// Traffic does not delay ageing: a dead destination's route is dropped at
    /// the same moment whether or not packets are still sent to it.
    #[test]
    fn traffic_does_not_keep_a_dead_route_from_ageing_out() {
        let dropped_at = |send: bool| {
            let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
            full_table(&mut engine);
            (1..10_000u64)
                .map(|n| n * 100)
                .find(|&t| {
                    if send {
                        relay_unicast(&mut engine, t, 3, 10);
                    }
                    engine.purge_stale(core::time::Duration::from_millis(t));
                    !engine.originator_table.contains_key(&mac(10))
                })
                .expect("a dead route is dropped")
        };
        assert_eq!(dropped_at(true), dropped_at(false));
    }

    /// Use fades: a route that carried a packet once does not hold its slot
    /// against ones in use now, however recently its originator was heard.
    #[test]
    fn a_route_no_longer_used_gives_way_to_those_that_are() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        let t = full_table(&mut engine);
        for dest in [2, 10, 11, 12] {
            relay_unicast(&mut engine, t + 1, 3, dest);
        }
        for (i, seqno) in (2u32..5).enumerate() {
            rx_at(
                &mut engine,
                t + 10 * (i as u64 + 1),
                &relayed_ogm_frame(10, 2, 1, seqno),
            );
        }

        rx_at(&mut engine, t + 100, &relayed_ogm_frame(13, 2, 1, 1));

        assert!(
            !engine.originator_table.contains_key(&mac(10)),
            "10 has announced itself three times since its last packet"
        );
        for kept in [2, 11, 12] {
            assert!(engine.originator_table.contains_key(&mac(kept)));
        }
    }

    /// **#104.** Past the originator table's capacity a node evicts an
    /// originator to make room, then hears it again a round later. Treating that re-learn as a new originator reset Trickle on
    /// every node that churned, which pinned the whole mesh at `i_min`: the sim
    /// measured 6x the control traffic and 36% delivery at 144 nodes against a
    /// 128-entry table. Capacity churn tells our neighbors nothing new about
    /// us, so it must not reset the backoff.
    #[test]
    fn relearning_an_originator_evicted_for_room_does_not_reset_trickle() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        let t = full_table(&mut engine);
        let backed_off = back_off(&mut engine, t);

        // A fourth relayed originator: makes room by evicting 10, the oldest.
        rx_at(&mut engine, t + 10, &relayed_ogm_frame(13, 2, 1, 1));
        assert!(
            !engine.originator_table.contains_key(&mac(10)),
            "10 was evicted"
        );
        // 10 again, a round later: re-learned, evicting the next-oldest.
        rx_at(&mut engine, t + 20, &relayed_ogm_frame(10, 2, 1, 2));
        assert!(
            engine.originator_table.contains_key(&mac(10)),
            "10 was re-learned"
        );

        assert_eq!(
            engine.ogm_timers[0].interval(),
            backed_off,
            "capacity churn must not reset our backoff"
        );
    }

    /// **#104, the flood half.** Re-learning an originator used to seed its
    /// high-water from whatever copy arrived first, as for a stranger — so
    /// after a capacity eviction, the next copy of a sequence number this node
    /// had *already* flooded looked new and was flooded again. Past the edge
    /// every node thrashes its table every round, so each of a node's
    /// neighbors' copies became another flood. Re-learning must continue the
    /// evicted record's high-water instead.
    #[test]
    fn a_seqno_already_flooded_is_not_reflooded_after_its_originator_was_evicted() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        let t = full_table(&mut engine);

        // Evict 10 (the oldest) by admitting a fourth relayed originator.
        rx_at(&mut engine, t + 10, &relayed_ogm_frame(13, 2, 1, 1));
        assert!(!engine.originator_table.contains_key(&mac(10)));

        // Another neighbor's copy of 10's seqno 1, which we flooded already.
        assert!(
            !rx_at(&mut engine, t + 20, &relayed_ogm_frame(10, 3, 1, 1)),
            "a seqno this node already flooded must not be flooded again"
        );
    }

    /// Push originators through a full table from `t` until `first`'s entry has
    /// left the eviction memory, keeping neighbor 2 heard. Returns the new time.
    fn overflow_eviction_memory(engine: &mut BatmanEngine<4>, mut t: u64, first: u8) -> u64 {
        for i in 0..crate::EVICTED_SEQNO_MEMORY as u8 + 4 {
            t += 10;
            rx_at(engine, t, &ogm_frame(2, 1, 100 + u32::from(i)));
            rx_at(engine, t + 1, &relayed_ogm_frame(100 + i, 2, 1, 1));
        }
        assert!(!engine.originator_table.contains_key(&mac(first)));
        assert!(!engine.evicted_seqnos.iter().any(|e| e.orig == mac(first)));
        t
    }

    /// **wf-m16s.** With more originators outside the table than the eviction
    /// memory holds, a neighbor evicted and heard again looked new, and reset
    /// Trickle. Every node did it every round, so the whole mesh announced at
    /// `i_min`: 7x the advert traffic with 64 nodes and 32 slots. A neighbor
    /// that has echoed our OGM is not new, whatever the tables have forgotten.
    #[test]
    fn a_neighbor_that_hears_us_does_not_reset_trickle_once_forgotten() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        let t = full_table(&mut engine);
        rx_at(&mut engine, t + 10, &ogm_frame(3, 1, 1));
        let _ = engine.symmetry.emitted(0, 1);
        engine.note_echo(core::time::Duration::from_millis(t + 11), mac(3), 1);
        let t = overflow_eviction_memory(&mut engine, t + 20, 3);
        let backed_off = back_off(&mut engine, t);

        rx_at(&mut engine, t + 10, &ogm_frame(3, 1, 2));

        assert!(engine.originator_table.contains_key(&mac(3)));
        assert_eq!(engine.ogm_timers[0].interval(), backed_off);
    }

    /// The same on an authenticated mesh, where a neighbor's proof stands in
    /// for the echo.
    #[test]
    fn a_proven_neighbor_does_not_reset_trickle_once_forgotten() {
        let mut engine = BatmanEngine::<4>::new(mac(1));
        engine.set_require_proof(true);
        engine.note_proven(core::time::Duration::ZERO, mac(2), 0);
        let t = full_table(&mut engine);
        rx_at(&mut engine, t + 10, &ogm_frame(3, 1, 1));
        engine.note_proven(core::time::Duration::from_millis(t + 11), mac(3), 0);
        let t = overflow_eviction_memory(&mut engine, t + 20, 3);
        let backed_off = back_off(&mut engine, t);

        rx_at(&mut engine, t + 10, &ogm_frame(3, 1, 2));

        assert!(engine.originator_table.contains_key(&mac(3)));
        assert_eq!(engine.ogm_timers[0].interval(), backed_off);
    }

    /// **wf-m16s, the flood half.** A copy of an OGM this node already flooded
    /// is not flooded again after its originator has left the eviction memory
    /// as well as the table. A newer one still is.
    #[test]
    fn a_seqno_already_flooded_is_not_reflooded_once_its_originator_is_forgotten() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        let t = full_table(&mut engine);
        rx_at(&mut engine, t + 10, &relayed_ogm_frame(13, 2, 1, 1));
        let t = overflow_eviction_memory(&mut engine, t + 20, 10);

        assert!(!rx_at(&mut engine, t + 5, &relayed_ogm_frame(10, 3, 1, 1)));
        assert!(rx_at(&mut engine, t + 6, &relayed_ogm_frame(10, 3, 1, 2)));
    }

    /// Both memories are bounded: past [`crate::EVICTED_SEQNO_MEMORY`] evictions
    /// the oldest entry is reduced to a fingerprint, and past
    /// [`crate::FORGOTTEN_FLOODS`] more that goes too. Re-learning the
    /// originator is then a first sighting again, exactly as before #104.
    #[test]
    fn the_eviction_memory_keeps_only_the_most_recent_evictions() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        let mut t = full_table(&mut engine);
        let evictions = crate::EVICTED_SEQNO_MEMORY + crate::FORGOTTEN_FLOODS + 8;
        for orig in 0..evictions {
            t += 10;
            // Keep neighbor 2 the most recently heard, so it is never evicted.
            rx_at(&mut engine, t, &ogm_frame(2, 1, 3 + orig as u32));
            rx_at(
                &mut engine,
                t + 1,
                &relayed_ogm_frame(100 + orig as u8, 2, 1, 1),
            );
        }

        assert_eq!(engine.evicted_seqnos.len(), crate::EVICTED_SEQNO_MEMORY);
        assert_eq!(engine.forgotten_floods.len(), crate::FORGOTTEN_FLOODS);
        assert!(
            !engine.evicted_seqnos.iter().any(|e| e.orig == mac(10)),
            "the earliest eviction has been forgotten"
        );

        // A forgotten originator is a first sighting again: the seqno it was
        // flooded at is seeded and flooded anew.
        t += 10;
        rx_at(&mut engine, t, &ogm_frame(2, 1, 1000));
        assert!(rx_at(&mut engine, t + 1, &relayed_ogm_frame(100, 3, 1, 1)));
        // A remembered one still continues its high-water. The table holds
        // neighbor 2 and the three newest relays, so the newest eviction was
        // the one four back.
        let last = 100 + evictions as u8 - 4;
        assert!(engine.evicted_seqnos.iter().any(|e| e.orig == mac(last)));
        assert!(!rx_at(
            &mut engine,
            t + 2,
            &relayed_ogm_frame(last, 3, 1, 1)
        ));
    }

    /// An entry in the eviction memory lasts no longer than the record would
    /// have: once an originator has been silent past the purge budget it is
    /// gone, and when it returns — perhaps rebooted, at a low seqno — it is a
    /// first sighting, not held to a high-water it left behind (#104 review).
    #[test]
    fn an_eviction_memory_entry_expires_when_its_record_would_have() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        let t = full_table(&mut engine);
        rx_at(&mut engine, t + 10, &relayed_ogm_frame(13, 2, 1, 1));
        assert!(engine.evicted_seqnos.iter().any(|e| e.orig == mac(10)));

        let budget_ms = u64::from(crate::MAX_MISSED_OGMS) * I_MAX.as_millis() as u64;
        let later = t + 10 + budget_ms + 1;
        engine.purge_stale(core::time::Duration::from_millis(later));

        assert!(
            !engine.evicted_seqnos.iter().any(|e| e.orig == mac(10)),
            "a silent originator's memory expires with it"
        );
    }

    /// `reset` drops all learned routing state, the eviction memory with it.
    #[test]
    fn reset_clears_the_eviction_memory() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        let t = full_table(&mut engine);
        rx_at(&mut engine, t + 10, &relayed_ogm_frame(13, 2, 1, 1));
        assert!(!engine.evicted_seqnos.is_empty());

        engine.reset();

        assert!(engine.evicted_seqnos.is_empty());
    }

    /// A revoked originator is forgotten from the eviction memory as well as
    /// from the table, so nothing it left behind outlives the revocation.
    #[test]
    fn revoking_an_originator_forgets_its_eviction_memory() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        let t = full_table(&mut engine);
        rx_at(&mut engine, t + 10, &relayed_ogm_frame(13, 2, 1, 1));
        assert!(engine.evicted_seqnos.iter().any(|e| e.orig == mac(10)));

        engine.revoke_originators(core::iter::once(mac(10)));

        assert!(!engine.evicted_seqnos.iter().any(|e| e.orig == mac(10)));
    }

    /// A resync under way when an originator is evicted completes on its
    /// original deadline after the re-learn, rather than restarting — or an
    /// originator that churns through the table every round would never
    /// resynchronise, and this node would stop forwarding it for good.
    #[test]
    fn a_restored_resync_watch_completes_on_its_original_deadline() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        let t = full_table(&mut engine);
        // 10's counter jumps far out of band (a restart, seen from the other
        // side): not flooded, but a watch opens on the new run.
        let watch_opened = t + 2;
        assert!(!rx_at(
            &mut engine,
            watch_opened,
            &relayed_ogm_frame(10, 2, 1, 9_000)
        ));
        assert!(engine.originator_table[&mac(10)].resync_watch.is_some());

        // Refresh everyone else so 10 is the oldest, then evict it.
        rx_at(&mut engine, t + 3, &relayed_ogm_frame(11, 2, 1, 2));
        rx_at(&mut engine, t + 4, &relayed_ogm_frame(12, 2, 1, 2));
        rx_at(&mut engine, t + 5, &ogm_frame(2, 1, 3));
        rx_at(&mut engine, t + 6, &relayed_ogm_frame(13, 2, 1, 1));
        assert!(
            !engine.originator_table.contains_key(&mac(10)),
            "10 was evicted"
        );

        // Re-learned before the deadline: still under correction.
        assert!(!rx_at(
            &mut engine,
            t + 7,
            &relayed_ogm_frame(10, 2, 1, 9_001)
        ));
        // At the original deadline the run has persisted, and flooding resumes.
        let deadline = watch_opened + crate::OGM_SEQNO_RESET_PROTECTION.as_millis() as u64;
        assert!(
            rx_at(&mut engine, deadline, &relayed_ogm_frame(10, 2, 1, 9_002)),
            "the watch kept its original deadline across the eviction"
        );
    }

    /// The guard on the half above: a re-learned originator's genuinely newer
    /// OGM is still flooded, so continuing the high-water costs no reach.
    #[test]
    fn a_newer_seqno_is_still_flooded_after_its_originator_was_evicted() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        let t = full_table(&mut engine);
        rx_at(&mut engine, t + 10, &relayed_ogm_frame(13, 2, 1, 1));

        assert!(rx_at(&mut engine, t + 20, &relayed_ogm_frame(10, 3, 1, 2)));
    }

    /// The other side of #104: with room in the table, a genuinely new
    /// originator still resets Trickle, which is what makes a growing mesh
    /// converge quickly.
    #[test]
    fn a_new_originator_with_room_in_the_table_still_resets_trickle() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        engine.configure_interface_ogm(0, I_MIN, I_MAX, core::time::Duration::ZERO);
        rx_at(&mut engine, 0, &ogm_frame(2, 1, 1));
        let _ = back_off(&mut engine, 0);

        rx_at(&mut engine, 10, &relayed_ogm_frame(10, 2, 1, 1));

        assert_eq!(engine.ogm_timers[0].interval(), I_MIN);
    }

    /// A neighbor *re-learned* after a capacity eviction is not a new neighbor.
    /// Eviction ranks a neighbor no differently from a far originator, so past
    /// the edge neighbors churn through the table too; counting each re-learn
    /// as gaining one reset Trickle 4.4 times per node per second at 144 nodes
    /// in the sim, which kept the storm going after the first half of #104.
    #[test]
    fn a_neighbor_relearned_after_eviction_does_not_reset_trickle() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        let mut t = full_table(&mut engine);
        // Neighbor 3 joins (evicting 10), then is itself evicted by relays
        // heard after it.
        t += 10;
        rx_at(&mut engine, t, &ogm_frame(3, 1, 1));
        for orig in [20u8, 21, 22] {
            t += 10;
            rx_at(&mut engine, t, &ogm_frame(2, 1, 10 + u32::from(orig)));
            rx_at(&mut engine, t + 1, &relayed_ogm_frame(orig, 2, 1, 1));
        }
        assert!(
            !engine.originator_table.contains_key(&mac(3)),
            "3 was evicted"
        );
        let backed_off = back_off(&mut engine, t);

        rx_at(&mut engine, t + 10, &ogm_frame(3, 1, 2));

        assert!(
            engine.originator_table.contains_key(&mac(3)),
            "3 was re-learned"
        );
        assert_eq!(
            engine.ogm_timers[0].interval(),
            backed_off,
            "a re-learned neighbor must not reset our backoff"
        );
    }

    /// Gaining a *neighbor* changes what we advertise (we are likely newly
    /// reachable through it), so it resets Trickle even when making room for
    /// it meant evicting someone.
    #[test]
    fn a_new_neighbor_resets_trickle_even_when_the_table_is_full() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        let t = full_table(&mut engine);
        let _ = back_off(&mut engine, t);

        rx_at(&mut engine, t + 10, &ogm_frame(7, 1, 1));

        assert!(engine.originator_table.contains_key(&mac(7)));
        assert_eq!(engine.ogm_timers[0].interval(), I_MIN);
    }

    // ── purge_stale and the Trickle backoff (#145, design 33) ─────────────────

    /// An engine on a 10s `i_max`, so a path heard once ages out after 60s and
    /// a proof lapses after 30s.
    fn purge_engine() -> BatmanEngine<4> {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        engine.configure_interface_ogm(0, I_MIN, I_MAX, core::time::Duration::ZERO);
        engine
    }

    /// Purge at `at_s` with the backoff wound out and nothing latched,
    /// reporting whether the purge asked for a Trickle reset.
    fn purge_resets(engine: &mut BatmanEngine<4>, at_s: u64) -> bool {
        engine.topology_changed = false;
        engine.purge_stale(core::time::Duration::from_secs(at_s));
        assert_originator_invariants(engine);
        engine.topology_changed
    }

    /// The selected next hop and number of paths held for originator 10.
    fn route_to_10(engine: &BatmanEngine<4>) -> (Option<Mac>, usize) {
        let record = &engine.originator_table[&mac(10)];
        (record.best_next_hop, record.paths.len())
    }

    /// Pruning a path that was not selected changes nothing we advertise.
    #[test]
    fn pruning_an_alternate_path_does_not_reset_trickle() {
        let mut engine = purge_engine();
        rx_at(&mut engine, 0, &ogm_via(10, 2, 1, 100));
        rx_at(&mut engine, 30_000, &ogm_via(10, 3, 2, 200));
        assert_eq!(route_to_10(&engine), (Some(mac(3)), 2));

        assert!(!purge_resets(&mut engine, 65));

        assert_eq!(route_to_10(&engine), (Some(mac(3)), 1), "2 was pruned");
    }

    /// Losing the selected path while another takes over keeps the route, and a
    /// changed next hop toward another originator is not an inconsistency.
    #[test]
    fn pruning_the_selected_path_with_a_survivor_does_not_reset_trickle() {
        let mut engine = purge_engine();
        rx_at(&mut engine, 0, &ogm_via(10, 2, 1, 200));
        rx_at(&mut engine, 30_000, &ogm_via(10, 3, 2, 100));
        // The peak-hold selection still names 2: it has not aged out yet.
        assert_eq!(route_to_10(&engine), (Some(mac(2)), 2));

        assert!(!purge_resets(&mut engine, 65));

        assert_eq!(route_to_10(&engine), (Some(mac(3)), 1));
    }

    /// Pruning the last path loses the route.
    #[test]
    fn pruning_the_last_path_resets_trickle() {
        let mut engine = purge_engine();
        rx_at(&mut engine, 0, &ogm_via(10, 2, 1, 200));

        assert!(purge_resets(&mut engine, 65));

        assert!(!engine.originator_table.contains_key(&mac(10)));
    }

    /// A record that keeps a path which cannot be selected has lost its route
    /// too, even when the purge pruned nothing.
    #[test]
    fn a_route_lost_to_a_lapsed_proof_resets_trickle_with_nothing_pruned() {
        let mut engine = purge_engine();
        engine.set_require_proof(true);
        engine.note_proven(core::time::Duration::ZERO, mac(2), 0);
        rx_at(&mut engine, 1_000, &ogm_via(10, 2, 1, 200));
        assert_eq!(route_to_10(&engine), (Some(mac(2)), 1));

        assert!(purge_resets(&mut engine, 35));

        assert_eq!(route_to_10(&engine), (None, 1));
        // The route is already gone: purging again is not a second loss.
        assert!(!purge_resets(&mut engine, 36));
    }

    /// The same loss in a purge that also prunes a path.
    #[test]
    fn a_route_lost_to_a_lapsed_proof_resets_trickle_alongside_a_prune() {
        let mut engine = purge_engine();
        engine.set_require_proof(true);
        engine.note_proven(core::time::Duration::from_secs(5), mac(2), 0);
        rx_at(&mut engine, 5_000, &ogm_via(10, 3, 1, 100));
        rx_at(&mut engine, 30_000, &ogm_via(10, 2, 2, 200));
        assert_eq!(route_to_10(&engine), (Some(mac(2)), 2));

        assert!(purge_resets(&mut engine, 66));

        assert_eq!(route_to_10(&engine), (None, 1), "3 was pruned");
    }

    // ── multicast membership and the Trickle backoff ──────────────────────────

    /// An OGM from `neighbor` announcing interest in `groups`, so the engine
    /// records it as a multicast listener for them.
    fn ogm_frame_with_mcast(neighbor: u8, dst: u8, seqno: u32, groups: &[Mac]) -> Vec<u8> {
        let mut value = Vec::new();
        for g in groups {
            value.extend_from_slice(g.as_bytes());
        }
        let tvlv_hdr = BatmanTvlvHdr {
            tvlv_type: TvlvType::Mcast.as_u8(),
            version: 1,
            len: (value.len() as u16).to_be(),
        };
        let tvlv_total = core::mem::size_of::<BatmanTvlvHdr>() + value.len();
        let ogm = BatmanOgmPacket {
            packet_type: BatmanPacketType::Ogm.as_u8(),
            version: BATMAN_VERSION,
            ttl: 5,
            flags: 0,
            seqno: seqno.to_be(),
            orig: mac(neighbor),
            reserved: 0,
            tq: 200,
            tvlv_len: (tvlv_total as u16).to_be(),
        };
        let mut data = Vec::new();
        data.extend_from_slice(mac(dst).as_bytes());
        data.extend_from_slice(mac(neighbor).as_bytes());
        data.extend_from_slice(&ETH_P_BATMAN.to_be_bytes());
        data.extend_from_slice(ogm.as_bytes());
        data.extend_from_slice(tvlv_hdr.as_bytes());
        data.extend_from_slice(&value);
        data
    }

    /// A multicast group MAC (`01:00:5e:00:00:NN`).
    /// [`ogm_frame_with_mcast`] with the link-layer source split from the
    /// originator, so a relayed — or replayed — membership announcement can be
    /// built.
    fn ogm_mcast_via(orig: u8, src: u8, seqno: u32, groups: &[Mac]) -> Vec<u8> {
        let mut frame = ogm_frame_with_mcast(orig, 1, seqno, groups);
        frame[6..12].copy_from_slice(mac(src).as_bytes());
        frame
    }

    fn mcast_group(n: u8) -> Mac {
        Mac([0x01, 0x00, 0x5e, 0x00, 0x00, n])
    }

    const I_MIN: core::time::Duration = core::time::Duration::from_millis(100);
    const I_MAX: core::time::Duration = core::time::Duration::from_secs(10);

    /// An engine with interface 0 on a Trickle schedule already backed off
    /// well past `i_min`, so a reset is visible as the interval snapping back.
    fn engine_with_backed_off_timer() -> BatmanEngine<4> {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        engine.configure_interface_ogm(0, I_MIN, I_MAX, core::time::Duration::ZERO);
        for _ in 0..4 {
            engine.ogm_timers[0].on_emit(core::time::Duration::ZERO);
        }
        assert!(
            engine.ogm_timers[0].interval() > I_MIN,
            "the timer must be backed off for the reset to be observable"
        );
        engine
    }

    /// Joining a local multicast group changes what *this node's* OGMs
    /// advertise, so it is an inconsistency: the Trickle backoff resets and the
    /// mesh learns the new membership promptly rather than up to `i_max` later.
    ///
    /// The reset lands **immediately**, not on the next emission. That
    /// distinction is the whole point: latching `topology_changed` here would
    /// do nothing until `produce_periodic_broadcast` ran, and that only runs
    /// once the timer is *already* due — so the OGM that first carries the new
    /// group would still be up to `i_max` away, exactly as before, and only
    /// the one after it would come sooner. Asserted without calling
    /// `produce_periodic_broadcast` for that reason: a test that calls it
    /// bypasses the due-gate and passes either way.
    #[test]
    fn joining_a_local_group_resets_the_trickle_backoff_immediately() {
        let mut engine = engine_with_backed_off_timer();

        engine.set_local_mcast_groups(core::time::Duration::ZERO, &[mcast_group(5)]);

        assert_eq!(
            engine.ogm_timers[0].interval(),
            I_MIN,
            "a local join must snap the backoff back to i_min there and then"
        );
    }

    /// The join is also reflected in the *next* OGM the node emits, which is
    /// what the reset exists to bring forward.
    #[test]
    fn the_next_ogm_after_a_local_join_carries_the_group() {
        let mut engine = engine_with_backed_off_timer();
        let mut tx = [0u8; 256];

        engine.set_local_mcast_groups(core::time::Duration::ZERO, &[mcast_group(5)]);
        let ogm = engine
            .produce_periodic_broadcast(core::time::Duration::ZERO, &mut tx)
            .expect("an OGM is produced");

        assert!(
            ogm.windows(6).any(|w| w == mcast_group(5).as_bytes()),
            "the joined group must appear in the OGM's multicast TVLV"
        );
    }

    /// Re-announcing the *same* local groups changes nothing this node
    /// advertises, so it is not an inconsistency — otherwise every IGMP report
    /// the host repeats (they are periodic) would pin the mesh at `i_min`.
    #[test]
    fn re_announcing_the_same_local_groups_does_not_reset_the_backoff() {
        let mut engine = engine_with_backed_off_timer();
        engine.set_local_mcast_groups(core::time::Duration::ZERO, &[mcast_group(5)]);
        for _ in 0..4 {
            engine.ogm_timers[0].on_emit(core::time::Duration::ZERO);
        }
        let backed_off = engine.ogm_timers[0].interval();

        engine.set_local_mcast_groups(core::time::Duration::ZERO, &[mcast_group(5)]);

        assert_eq!(
            engine.ogm_timers[0].interval(),
            backed_off,
            "an unchanged membership set must leave the backoff where it was"
        );
    }

    /// A *remote* originator changing its multicast membership must NOT reset
    /// our Trickle backoff.
    ///
    /// Our OGM advertises only our own groups, so re-announcing faster tells
    /// our neighbors nothing they did not already get from that same
    /// originator's OGM. Resetting on it means any node's join pins every
    /// other node near `i_min` — the denser the mesh, the worse — which is
    /// precisely the pinning the Trickle backoff exists to avoid.
    #[test]
    fn a_remote_membership_change_does_not_reset_our_trickle_backoff() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        engine.configure_interface_ogm(0, I_MIN, I_MAX, core::time::Duration::ZERO);
        let mut tx = [0u8; 256];

        // Learn the originator first: a *new* originator is a genuine
        // inconsistency (we are likely newly reachable too), and that reset is
        // not what this test is about.
        let first = ogm_frame_with_mcast(2, 1, 1, &[mcast_group(5)]);
        let parsed = LinkFrame::ref_from_prefix(&first).unwrap().0;
        let mut reply: LinkFrameDataMut<'_> = (&mut tx[..]).into();
        engine.handle_rx(
            core::time::Duration::ZERO,
            parsed,
            None,
            &mut reply,
            &mut (),
        );

        for _ in 0..4 {
            engine.ogm_timers[0].on_emit(core::time::Duration::ZERO);
        }
        let backed_off = engine.ogm_timers[0].interval();
        assert!(backed_off > I_MIN);

        // Same originator, different groups: a real membership change, but
        // one that says nothing about us.
        let second = ogm_frame_with_mcast(2, 1, 2, &[mcast_group(6), mcast_group(7)]);
        let parsed = LinkFrame::ref_from_prefix(&second).unwrap().0;
        let mut reply: LinkFrameDataMut<'_> = (&mut tx[..]).into();
        engine.handle_rx(
            core::time::Duration::ZERO,
            parsed,
            None,
            &mut reply,
            &mut (),
        );

        assert_eq!(
            engine.ogm_timers[0].interval(),
            backed_off,
            "another node's membership change must not reset our backoff"
        );
        // The change is still recorded — this is about the timer, not about
        // dropping the announcement.
        let listeners: Vec<Mac> = engine.mcast_listeners(mcast_group(6)).collect();
        assert_eq!(listeners, vec![mac(2)]);
    }

    /// One keep-alive from a neighbor arms `keepalive_missed` (no longer
    /// unconditionally `false`); a second heartbeat folds the observed gap
    /// into the learned `interval_estimate_ms` via the same peak-hold technique
    /// as OGM paths.
    #[test]
    fn handle_rx_keepalive_arms_and_learns_gap() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        let mut tx = [0u8; 64];

        // A keep-alive is only accepted for a neighbor already known via a
        // real OGM.
        let ogm = ogm_frame(2, 1, 1);
        let parsed_ogm = LinkFrame::ref_from_prefix(&ogm).unwrap().0;
        let mut ogm_reply: LinkFrameDataMut<'_> = (&mut tx[..]).into();
        engine.handle_rx(
            core::time::Duration::ZERO,
            parsed_ogm,
            None,
            &mut ogm_reply,
            &mut (),
        );

        let frame1 = keepalive_frame(2, 1);
        let parsed1 = LinkFrame::ref_from_prefix(&frame1).unwrap().0;
        let mut reply: LinkFrameDataMut<'_> = (&mut tx[..]).into();
        engine.handle_rx(
            core::time::Duration::ZERO,
            parsed1,
            None,
            &mut reply,
            &mut (),
        );

        let stats = engine.keepalive.get(&mac(2)).expect("armed after 1st hb");
        assert_eq!(stats.last_heard, Millis::ZERO);
        assert_eq!(stats.interval_estimate_ms, 0);

        let frame2 = keepalive_frame(2, 1);
        let parsed2 = LinkFrame::ref_from_prefix(&frame2).unwrap().0;
        let mut reply2: LinkFrameDataMut<'_> = (&mut tx[..]).into();
        engine.handle_rx(
            core::time::Duration::from_secs(5),
            parsed2,
            None,
            &mut reply2,
            &mut (),
        );
        let stats = engine.keepalive.get(&mac(2)).unwrap();
        assert_eq!(stats.last_heard, Millis::from_millis(5_000));
        assert_eq!(stats.interval_estimate_ms, 5_000);
    }

    /// `Millis::elapsed_since` clamps a gap past its 24.8-day signed half-range
    /// to **zero**, which reads as "just now". That is the right answer for a
    /// clock that stepped backwards and exactly the wrong one for a stamp that
    /// is genuinely ancient — so nothing in these tables may be allowed to get
    /// that old.
    ///
    /// Only `purge_stale` can enforce it. `proven`, `challenged` and
    /// `keepalive` are otherwise removed only when their table is full, on a
    /// revocation, or on a re-anchor, so an entry for a neighbour that walked
    /// away sits untouched forever. Past the half-range its proof reads as
    /// current and it stops being re-challenged — the freshness gate silently
    /// `Millis::elapsed_since` clamps a gap past its 24.8-day signed half-range
    /// to **zero**, which reads as "just now". That is the right answer for a
    /// clock that stepped backwards and exactly the wrong one for a stamp that
    /// is genuinely ancient — so nothing in these tables may be allowed to get
    /// that old.
    ///
    /// Only `purge_stale` can enforce it. `proven`, `challenged` and
    /// `keepalive` are otherwise removed only when their table is full, on a
    /// revocation, or on a re-anchor, so an entry for a neighbour that walked
    /// away sits untouched for as long as the node runs. Past the half-range
    /// its proof reads as current and it stops being re-challenged — the
    /// freshness gate silently stops holding.
    #[test]
    fn a_day_old_proof_is_dropped_before_its_stamp_can_wrap() {
        let secs = core::time::Duration::from_secs;
        let mut engine: BatmanEngine<16> = crate::two_way(BatmanEngine::new(mac(1)));
        engine.set_require_proof(true);
        engine.note_proven(secs(0), mac(2), 0);
        assert!(
            engine.proof_current(secs(1), mac(2)),
            "fresh a second later"
        );

        engine.purge_stale(secs(25 * 3600));
        assert!(
            !engine.proven.contains_key(&mac(2)),
            "past the stamp ceiling the record is dropped, not left to wrap"
        );
        assert!(
            engine.proof_needs_refresh(secs(25 * 3600), mac(2)),
            "and the neighbour is challenged again rather than trusted"
        );
    }

    /// The ceiling is enforced while the stamp is still *readable*, which is
    /// why it lives on the periodic path. A single jump past the half-range
    /// cannot be detected — age is measured with the very function the ceiling
    /// defends — and no shell produces one, because every one of them purges
    /// on its Trickle tick. Pinned so the limitation is stated rather than
    /// discovered.
    #[test]
    fn the_ceiling_needs_purge_to_run_before_the_half_range() {
        let secs = core::time::Duration::from_secs;
        let mut engine: BatmanEngine<16> = crate::two_way(BatmanEngine::new(mac(1)));
        engine.note_proven(secs(0), mac(2), 0);

        engine.purge_stale(secs(30 * 24 * 3600));
        assert!(
            engine.proven.contains_key(&mac(2)),
            "not a bug to fix here but a precondition to keep: a shell that \
             skipped a month of ticks is outside what this can repair"
        );
    }

    /// The same ceiling for the keep-alive table, which feeds the liveness
    /// The same ceiling for the keep-alive table, which feeds the liveness
    /// overlay `next_hop` reads — and it must leave that table's own rule
    /// untouched at every age below it.
    #[test]
    fn a_day_old_keepalive_record_is_dropped_before_its_stamp_can_wrap() {
        let secs = core::time::Duration::from_secs;
        let mut engine: BatmanEngine<16> = crate::two_way(BatmanEngine::new(mac(1)));
        engine.note_keepalive(secs(0), mac(2));
        engine.note_keepalive(secs(5), mac(2));

        engine.purge_stale(secs(60));
        assert!(
            engine.keepalive.contains_key(&mac(2)),
            "still within the day"
        );
        assert!(
            engine.keepalive_missed(secs(60), mac(2)),
            "and still deprioritised by its own rule, which the ceiling leaves alone"
        );

        engine.purge_stale(secs(25 * 3600));
        assert!(
            !engine.keepalive.contains_key(&mac(2)),
            "past the ceiling it is dropped; left in place its stamp would wrap \
             and report a month-dead peer as live"
        );
    }

    /// A keep-alive from a neighbor with no OGM-established originator-table
    /// entry must not arm liveness state — a physically-heard heartbeat is
    /// not proof of a route, and the mgmt API's keep-alive table must never
    /// report a neighbor the routing table has never known.
    #[test]
    fn handle_rx_keepalive_dropped_for_unknown_originator() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        let mut tx = [0u8; 64];

        let frame = keepalive_frame(2, 1);
        let parsed = LinkFrame::ref_from_prefix(&frame).unwrap().0;
        let mut reply: LinkFrameDataMut<'_> = (&mut tx[..]).into();
        engine.handle_rx(
            core::time::Duration::ZERO,
            parsed,
            None,
            &mut reply,
            &mut (),
        );

        assert!(
            engine.keepalive.get(&mac(2)).is_none(),
            "a keep-alive from an unknown originator must not arm liveness state"
        );
    }

    /// A keep-alive frame truncated shorter than its 2-byte header is
    /// dropped rather than treated as a valid heartbeat — matching every
    /// sibling handler's malformed-input handling (see e.g.
    /// `handle_credential_control`).
    #[test]
    fn handle_rx_keepalive_drops_truncated_frame() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        let mut tx = [0u8; 64];

        // A 1-byte payload: just the type tag, no version byte.
        let mut data = Vec::new();
        data.extend_from_slice(mac(1).as_bytes());
        data.extend_from_slice(mac(2).as_bytes());
        data.extend_from_slice(&ETH_P_BATMAN.to_be_bytes());
        data.push(BatmanPacketType::Keepalive.as_u8());
        let frame = LinkFrame::ref_from_prefix(&data).unwrap().0;

        let mut reply: LinkFrameDataMut<'_> = (&mut tx[..]).into();
        engine.handle_rx(core::time::Duration::ZERO, frame, None, &mut reply, &mut ());

        assert!(
            engine.keepalive.get(&mac(2)).is_none(),
            "a truncated keep-alive must not arm liveness state"
        );
    }

    /// Once armed with a learned 5s cadence, `keepalive_missed` flips true
    /// once the budget (`MAX_MISSED_KEEPALIVES` × 5s = 15s) since the last
    /// heartbeat is exceeded, and flips back false the instant a fresh
    /// heartbeat arrives — no ratchet, purely self-healing.
    #[test]
    fn keepalive_missed_flips_past_budget_and_self_heals() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        let mut tx = [0u8; 64];

        // A keep-alive is only accepted for a neighbor already known via a
        // real OGM.
        let ogm = ogm_frame(2, 1, 1);
        let parsed_ogm = LinkFrame::ref_from_prefix(&ogm).unwrap().0;
        let mut ogm_reply: LinkFrameDataMut<'_> = (&mut tx[..]).into();
        engine.handle_rx(
            core::time::Duration::ZERO,
            parsed_ogm,
            None,
            &mut ogm_reply,
            &mut (),
        );

        // Two heartbeats 5s apart teach the engine a 5s cadence.
        for t in [0u64, 5] {
            let frame = keepalive_frame(2, 1);
            let parsed = LinkFrame::ref_from_prefix(&frame).unwrap().0;
            let mut reply: LinkFrameDataMut<'_> = (&mut tx[..]).into();
            engine.handle_rx(
                core::time::Duration::from_secs(t),
                parsed,
                None,
                &mut reply,
                &mut (),
            );
        }

        // Budget is 3 * 5s = 15s past last_heard (5s), i.e. stale after t=20s.
        assert!(!engine.keepalive_missed(core::time::Duration::from_secs(20), mac(2)));
        assert!(engine.keepalive_missed(core::time::Duration::from_secs(21), mac(2)));

        // A fresh heartbeat immediately clears the miss — self-healing, no
        // persisted ratchet from having been missed.
        let frame = keepalive_frame(2, 1);
        let parsed = LinkFrame::ref_from_prefix(&frame).unwrap().0;
        let mut reply: LinkFrameDataMut<'_> = (&mut tx[..]).into();
        engine.handle_rx(
            core::time::Duration::from_secs(30),
            parsed,
            None,
            &mut reply,
            &mut (),
        );
        assert!(!engine.keepalive_missed(core::time::Duration::from_secs(30), mac(2)));
    }

    /// Build an OGM for `orig` relayed by link-layer source `src`, with an
    /// explicit TQ — the two-path shape a next-hop contest needs.
    fn ogm_via(orig: u8, src: u8, seqno: u32, tq: u8) -> Vec<u8> {
        let ogm = BatmanOgmPacket {
            packet_type: BatmanPacketType::Ogm.as_u8(),
            version: BATMAN_VERSION,
            ttl: 5,
            flags: 0,
            seqno: seqno.to_be(),
            orig: mac(orig),
            reserved: 0,
            tq,
            tvlv_len: 0,
        };
        let mut data = Vec::new();
        data.extend_from_slice(mac(1).as_bytes());
        data.extend_from_slice(mac(src).as_bytes());
        data.extend_from_slice(&ETH_P_BATMAN.to_be_bytes());
        data.extend_from_slice(ogm.as_bytes());
        data
    }

    /// The steady-state relay case: an OGM that *already* carries someone
    /// else's stamp is forwarded with that stamp replaced by ours, and the
    /// header's `tvlv_len` follows the rewrite.
    ///
    /// The pure-function tests cover the replacement; this covers the header.
    /// Past hop two every OGM in the mesh takes this path, and `tvlv_len` is
    /// the one piece of arithmetic here that would corrupt all of them
    /// silently — a header still stating the *incoming* length leaves a
    /// `tvlv_len`-bounded reader parsing a truncated tail, losing the
    /// certificate and signature rather than just the stamp.
    #[test]
    fn a_relayed_ogm_replaces_the_previous_hops_stamp_and_restates_its_length() {
        let mut engine: BatmanEngine<4> = crate::two_way(BatmanEngine::new(mac(1)));
        let mut tx = [0u8; 256];
        let mut reply: LinkFrameDataMut<'_> = (&mut tx[..]).into();

        // A tail as hop two would emit it: a foreign record, then hop two's
        // own stamp naming hop one.
        let value = [7u8, 7, 7];
        let hdr = crate::wire::BatmanTvlvHdr {
            tvlv_type: TvlvType::Mcast.as_u8(),
            version: 1,
            len: (value.len() as u16).to_be(),
        };
        let mut tail = Vec::new();
        tail.extend_from_slice(hdr.as_bytes());
        tail.extend_from_slice(&value);
        let mut stamped = [0u8; 64];
        let stamped_len =
            crate::wire::stamp_route_via(&tail, &mut stamped, mac(9), crate::wire::ROUTE_UNSAID)
                .unwrap();

        let bytes = ogm_with_tail(3, 2, 1, 235, &stamped[..stamped_len]);
        let frame = LinkFrame::ref_from_prefix(&bytes).unwrap().0;
        engine.handle_rx(core::time::Duration::ZERO, frame, None, &mut reply, &mut ());

        let size = core::mem::size_of::<BatmanOgmPacket>();
        let out = BatmanOgmPacket::ref_from_prefix(reply.payload).unwrap().0;
        let out_len = u16::from_be(out.tvlv_len) as usize;
        let out_tail = &reply.payload[size..size + out_len];

        assert_eq!(reply.protocol, ETH_P_BATMAN);
        assert_eq!(
            out_len, stamped_len,
            "one stamp replaces another, so the tail is the same size — and \
             the header must say so"
        );
        assert_eq!(
            crate::wire::route_via(out_tail),
            Some(mac(2)),
            "the stamp names who *we* heard it from"
        );
        assert_eq!(
            crate::wire::find_tvlv(out_tail, TvlvType::Mcast),
            Some(&value[..]),
            "and the originator's record still rides along"
        );
        assert_eq!(
            count_records(out_tail, TvlvType::RouteVia),
            1,
            "exactly one stamp — records must not accumulate per hop"
        );
    }

    /// A re-flood that no longer fits the outgoing scratchpad once stamped is
    /// dropped and counted as oversize — the small-MTU relay case the stamp's
    /// wire cost actually bears on.
    #[test]
    fn a_reflood_that_does_not_fit_once_stamped_is_an_oversize_drop() {
        let mut engine: BatmanEngine<4> = crate::two_way(BatmanEngine::new(mac(1)));

        let value = [7u8; 8];
        let hdr = crate::wire::BatmanTvlvHdr {
            tvlv_type: TvlvType::Mcast.as_u8(),
            version: 1,
            len: (value.len() as u16).to_be(),
        };
        let mut tail = Vec::new();
        tail.extend_from_slice(hdr.as_bytes());
        tail.extend_from_slice(&value);

        // Exactly big enough for the OGM and its incoming tail, one byte short
        // of the stamp.
        let size = core::mem::size_of::<BatmanOgmPacket>();
        let mut tx = vec![0u8; size + tail.len() + crate::wire::ROUTE_VIA_RECORD_LEN - 1];
        let mut reply: LinkFrameDataMut<'_> = (&mut tx[..]).into();

        let bytes = ogm_with_tail(3, 2, 1, 235, &tail);
        let frame = LinkFrame::ref_from_prefix(&bytes).unwrap().0;
        engine.handle_rx(core::time::Duration::ZERO, frame, None, &mut reply, &mut ());

        assert_eq!(reply.protocol, 0, "it must not be truncated onto the wire");
        assert_eq!(engine.relay_oversize_drops(), 1);
        assert_eq!(
            engine.ogm_tails_malformed(),
            0,
            "the tail was well-formed; only the scratchpad was short"
        );
    }

    /// Count records of one type in a TVLV region.
    fn count_records(tail: &[u8], ty: TvlvType) -> usize {
        crate::wire::iter_tvlv(tail, ty).count()
    }

    /// [`ogm_via`], with an arbitrary TVLV tail and an honest `tvlv_len`.
    fn ogm_with_tail(orig: u8, src: u8, seqno: u32, tq: u8, tail: &[u8]) -> Vec<u8> {
        let ogm = BatmanOgmPacket {
            packet_type: BatmanPacketType::Ogm.as_u8(),
            version: BATMAN_VERSION,
            ttl: 5,
            flags: 0,
            seqno: seqno.to_be(),
            orig: mac(orig),
            reserved: 0,
            tq,
            tvlv_len: (tail.len() as u16).to_be(),
        };
        let mut data = Vec::new();
        data.extend_from_slice(mac(1).as_bytes());
        data.extend_from_slice(mac(src).as_bytes());
        data.extend_from_slice(&ETH_P_BATMAN.to_be_bytes());
        data.extend_from_slice(ogm.as_bytes());
        data.extend_from_slice(tail);
        data
    }

    /// An OGM whose `tvlv_len` claims more bytes than its frame carries is
    /// dropped outright, not forwarded with a fabricated tail.
    ///
    /// `tvlv_len` is a remote-supplied `u16` that nothing on the receive path
    /// validates against the frame, so a peer can state any length it likes.
    /// Treating an out-of-range slice as an *empty* tail is the dangerous
    /// reading: `stamp_route_via` then succeeds against nothing and the node
    /// re-floods an OGM whose TVLV region holds only its own stamp — the
    /// originator's certificate, signature, memberships and revocations all
    /// silently stripped. Downstream neighbours on an authenticated mesh then
    /// reject the laundered copy for a missing signature, so one malformed
    /// frame per interval suppresses an originator through this relay with
    /// nothing counted anywhere.
    ///
    /// It also disables Rule 1b, since the guard reads the same empty tail.
    #[test]
    fn an_ogm_whose_tvlv_len_exceeds_its_frame_is_dropped() {
        let mut engine: BatmanEngine<4> = crate::two_way(BatmanEngine::new(mac(1)));
        let mut tx = [0u8; 512];
        let mut reply: LinkFrameDataMut<'_> = (&mut tx[..]).into();

        let mut bytes = ogm_via(3, 2, 1, 235);
        // A real 10-byte Mcast record, but a `tvlv_len` that claims 0xFFFF.
        let value = [9u8; 6];
        let hdr = crate::wire::BatmanTvlvHdr {
            tvlv_type: TvlvType::Mcast.as_u8(),
            version: 1,
            len: (value.len() as u16).to_be(),
        };
        bytes.extend_from_slice(hdr.as_bytes());
        bytes.extend_from_slice(&value);
        let ogm_off = 2 * core::mem::size_of::<Mac>() + core::mem::size_of::<u16>();
        let tvlv_len_off = ogm_off + core::mem::size_of::<BatmanOgmPacket>() - 2;
        bytes[tvlv_len_off..tvlv_len_off + 2].copy_from_slice(&0xFFFFu16.to_be_bytes());

        let frame = LinkFrame::ref_from_prefix(&bytes).unwrap().0;
        let action = engine.handle_rx(core::time::Duration::ZERO, frame, None, &mut reply, &mut ());

        assert!(matches!(action, RoutingAction::Consumed));
        assert_eq!(
            reply.protocol, 0,
            "an OGM whose tvlv_len overruns its frame must not be re-flooded — \
             forwarding it strips every record the originator sent"
        );
        assert!(
            engine.originator_table.is_empty(),
            "nor may it be learned from"
        );
    }

    /// A malformed TVLV tail is reported as its own condition, not as the
    /// scratchpad being too small.
    ///
    /// Both reach the same `None` from `stamp_route_via`, but they are
    /// different faults with different fixes: an oversize drop tells an
    /// operator to look at an MTU, while a malformed tail tells them to look
    /// at a peer. Collapsing them makes `relay_oversize_drops` climb for a
    /// reason resizing a buffer cannot fix — and emits a self-refuting log
    /// line claiming 16 bytes did not fit a 512-byte buffer.
    #[test]
    fn a_malformed_tail_is_not_counted_as_an_oversize_drop() {
        let mut engine: BatmanEngine<4> = crate::two_way(BatmanEngine::new(mac(1)));
        let mut tx = [0u8; 512];
        let mut reply: LinkFrameDataMut<'_> = (&mut tx[..]).into();

        // One record claiming 200 value bytes while carrying 2; `tvlv_len` is
        // honest about the 6 bytes that follow the header.
        let hdr = crate::wire::BatmanTvlvHdr {
            tvlv_type: TvlvType::Mcast.as_u8(),
            version: 1,
            len: 200u16.to_be(),
        };
        let mut tail = Vec::new();
        tail.extend_from_slice(hdr.as_bytes());
        tail.extend_from_slice(&[1u8, 2]);

        let mut bytes = ogm_with_tail(3, 2, 1, 235, &tail);
        let ogm_off = 2 * core::mem::size_of::<Mac>() + core::mem::size_of::<u16>();
        let tvlv_len_off = ogm_off + core::mem::size_of::<BatmanOgmPacket>() - 2;
        bytes[tvlv_len_off..tvlv_len_off + 2].copy_from_slice(&(tail.len() as u16).to_be_bytes());

        let frame = LinkFrame::ref_from_prefix(&bytes).unwrap().0;
        engine.handle_rx(core::time::Duration::ZERO, frame, None, &mut reply, &mut ());

        assert_eq!(
            engine.relay_oversize_drops(),
            0,
            "the 512-byte scratchpad was never the problem"
        );
        assert_eq!(
            engine.ogm_tails_malformed(),
            1,
            "the malformed tail must be counted as itself"
        );
    }

    /// `stamp_route_via` refuses a tail whose record overruns it, rather
    /// than forwarding a truncated one.
    #[test]
    fn stamping_refuses_a_malformed_tail() {
        let hdr = crate::wire::BatmanTvlvHdr {
            tvlv_type: TvlvType::Mcast.as_u8(),
            version: 1,
            len: 200u16.to_be(),
        };
        let mut tail = Vec::new();
        tail.extend_from_slice(hdr.as_bytes());
        tail.extend_from_slice(&[1u8, 2]);

        let mut out = [0u8; 128];
        assert_eq!(
            crate::wire::stamp_route_via(&tail, &mut out, mac(4), crate::wire::ROUTE_UNSAID),
            None
        );
    }

    /// `stamp_route_via` refuses rather than truncates when `out` cannot
    /// hold the result.
    #[test]
    fn stamping_refuses_an_output_buffer_that_is_too_small() {
        let mut out = [0u8; crate::wire::ROUTE_VIA_RECORD_LEN - 1];
        assert_eq!(
            crate::wire::stamp_route_via(&[], &mut out, mac(4), crate::wire::ROUTE_UNSAID),
            None
        );
    }

    /// A `RouteVia` record whose value is not exactly one `Mac` is not a
    /// stamp, and must not be read as one.
    #[test]
    fn a_route_via_record_of_the_wrong_length_is_not_a_stamp() {
        let hdr = crate::wire::BatmanTvlvHdr {
            tvlv_type: TvlvType::RouteVia.as_u8(),
            version: 1,
            len: 4u16.to_be(),
        };
        let mut tail = Vec::new();
        tail.extend_from_slice(hdr.as_bytes());
        tail.extend_from_slice(&[1u8, 2, 3, 4]);

        assert_eq!(crate::wire::route_via(&tail), None);
    }

    /// A forwarded OGM names the neighbour it was heard from, so that
    /// neighbour can recognise its own re-flood coming back.
    ///
    /// The stamp is what the whole loop guard rests on: it is written by the
    /// forwarder and read by the node it is sent to, so a forwarder that
    /// omitted it would silently disable the guard on its neighbours rather
    /// than on itself.
    #[test]
    fn a_forwarded_ogm_names_the_neighbour_it_was_heard_from() {
        let mut engine: BatmanEngine<4> = crate::two_way(BatmanEngine::new(mac(1)));
        let mut tx = [0u8; 256];
        let mut reply: LinkFrameDataMut<'_> = (&mut tx[..]).into();

        // mac(2) relays mac(3)'s OGM to us.
        let bytes = ogm_via(3, 2, 1, 255);
        let frame = LinkFrame::ref_from_prefix(&bytes).unwrap().0;
        engine.handle_rx(core::time::Duration::ZERO, frame, None, &mut reply, &mut ());

        let size = core::mem::size_of::<BatmanOgmPacket>();
        assert_eq!(reply.protocol, ETH_P_BATMAN, "the OGM must be re-flooded");
        assert_eq!(
            crate::wire::route_via(&reply.payload[size..]),
            Some(mac(2)),
            "the stamp names who we heard it from, not ourselves"
        );
    }

    /// An OGM a neighbour echoes back to us — one whose stamp names *this*
    /// node — is dropped, and leaves no trace: no originator record, no path,
    /// no re-flood.
    ///
    /// This is the defect the guard exists for. Without it the echo is learned
    /// as a path to `orig`, which is a path that does not exist: the sender's
    /// own route to `orig` runs back through this node, so selecting it is a
    /// loop.
    #[test]
    fn an_ogm_we_forwarded_is_dropped_when_a_neighbour_echoes_it_back() {
        let mut engine: BatmanEngine<4> = crate::two_way(BatmanEngine::new(mac(1)));
        let mut tx = [0u8; 256];

        // mac(2) relays mac(3)'s OGM, stamped as having been heard from *us*.
        let bytes = ogm_via_stamped(3, 2, 1, 235, mac(1));
        let frame = LinkFrame::ref_from_prefix(&bytes).unwrap().0;
        let mut reply: LinkFrameDataMut<'_> = (&mut tx[..]).into();
        let action = engine.handle_rx(core::time::Duration::ZERO, frame, None, &mut reply, &mut ());

        assert!(matches!(action, RoutingAction::Consumed));
        assert_eq!(reply.protocol, 0, "an echo must not be re-flooded");
        assert!(
            engine.originator_table.is_empty(),
            "an echo must not even create an originator record, or it would \
             occupy a `paths` slot and refresh an eviction key"
        );
        assert_eq!(engine.ogm_echoes_dropped(), 1);
    }

    /// An echo also withdraws the path its sender offered us *earlier*, when
    /// its route to `orig` did not yet run through us (#286).
    ///
    /// Two neighbours that each hear `orig` directly also each learn a path
    /// via the other, from the other's re-flood. When one of them (here
    /// `mac(2)`) moves its route onto us, its next re-flood names us and is
    /// dropped as an echo — but before this fix the path via `mac(2)` kept
    /// the TQ of the last copy it brought, from when `mac(2)` still went
    /// direct. A dip on our own direct path then made us select `mac(2)`,
    /// whose route runs back through us: a two-node loop, lasting until one
    /// direct path recovered or the frozen path aged out (seconds).
    #[test]
    fn an_echo_withdraws_the_path_its_sender_offered_before() {
        let mut engine: BatmanEngine<4> = crate::two_way(BatmanEngine::new(mac(1)));

        // Round 1: `mac(3)` heard directly (TQ 190), and `mac(2)` re-floods
        // the same OGM from its own direct route (TQ 180 here). We go direct.
        feed_ms(&mut engine, 0, &ogm_via(3, 3, 1, 200));
        feed_ms(&mut engine, 10, &ogm_via_stamped(3, 2, 1, 190, mac(3)));
        assert_eq!(engine.next_hop(ms(10), mac(3)), Some(mac(3)));

        // Round 2: `mac(2)` has moved its route onto us, so its re-flood names
        // us. Then our own direct copy arrives weaker than the 180 that
        // `mac(2)` offered last round.
        feed_ms(&mut engine, 1_000, &ogm_via_stamped(3, 2, 2, 190, mac(1)));
        feed_ms(&mut engine, 1_010, &ogm_via(3, 3, 2, 170));

        assert_eq!(
            engine.next_hop(ms(1_010), mac(3)),
            Some(mac(3)),
            "`mac(2)` has told us its route to `mac(3)` runs through us; \
             forwarding to it is a loop"
        );
        assert!(
            engine.originator_table[&mac(3)]
                .paths
                .iter()
                .all(|p| p.neighbor_ident != mac(2)),
            "the path via the echoing neighbour is withdrawn, not kept at its \
             old TQ"
        );
    }

    /// The withdrawal is judged by the same freshness rule as any other copy:
    /// an echo no newer than what the path already holds is a stale copy (a
    /// late or replayed frame), and is not news about that neighbour's route.
    #[test]
    fn a_stale_echo_does_not_withdraw_a_path() {
        let mut engine: BatmanEngine<4> = crate::two_way(BatmanEngine::new(mac(1)));

        feed_ms(&mut engine, 0, &ogm_via(3, 3, 5, 150));
        feed_ms(&mut engine, 10, &ogm_via_stamped(3, 2, 5, 230, mac(3)));
        assert_eq!(engine.next_hop(ms(10), mac(3)), Some(mac(2)));

        // A copy of seqno 4, older than the 5 the path via `mac(2)` holds.
        feed_ms(&mut engine, 20, &ogm_via_stamped(3, 2, 4, 230, mac(1)));

        assert_eq!(
            engine.next_hop(ms(20), mac(3)),
            Some(mac(2)),
            "an old echo says nothing about `mac(2)`'s route now"
        );
    }

    /// An echo from the neighbour that held our *only* path to `orig` loses
    /// the route: that changes what we advertise, so Trickle resets, as when
    /// `purge_stale` ages the last path out. The record stays, with its
    /// high-water, and the neighbour's next unstamped copy re-learns the path.
    #[test]
    fn an_echo_that_takes_the_last_path_loses_the_route_and_resets_trickle() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        engine.configure_interface_ogm(0, I_MIN, I_MAX, core::time::Duration::ZERO);
        // `mac(3)` is reachable only via `mac(2)`.
        rx_at(&mut engine, 0, &ogm_via_stamped(3, 2, 1, 200, mac(3)));
        assert_eq!(engine.next_hop(ms(0), mac(3)), Some(mac(2)));
        back_off(&mut engine, 0);

        rx_at(&mut engine, 1_000, &ogm_via_stamped(3, 2, 2, 200, mac(1)));

        assert_eq!(engine.next_hop(ms(1_000), mac(3)), None);
        let record = &engine.originator_table[&mac(3)];
        assert!(record.paths.is_empty(), "the only path was withdrawn");
        assert_eq!(record.best_next_hop, None);
        assert_eq!(
            engine.ogm_timers[0].interval(),
            I_MIN,
            "losing the last route must reset the Trickle backoff"
        );

        // `mac(2)` moves its route off us again: its next copy names `mac(3)`.
        rx_at(&mut engine, 2_000, &ogm_via(3, 2, 3, 180));
        assert_eq!(engine.next_hop(ms(2_000), mac(3)), Some(mac(2)));
    }

    /// A neighbour that routes through us can only leave a dead route of ours
    /// if we tell it, so its echo is re-flooded at TQ 0 while our next hop has
    /// missed its keep-alives (wf-g8wy). It is still no path of ours.
    #[test]
    fn an_echo_is_answered_with_a_zero_tq_once_our_next_hop_is_dead() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        engine.configure_interface_ogm(0, I_MIN, I_MAX, core::time::Duration::ZERO);
        feed(&mut engine, 0, &ogm_via(2, 2, 1, 255));
        feed(&mut engine, 0, &keepalive_frame(2, 1));
        feed(&mut engine, 1, &keepalive_frame(2, 1));
        feed(&mut engine, 1, &ogm_via(3, 2, 1, 200));

        let echo = |seqno| ogm_via_stamped(3, 4, seqno, 170, mac(1));
        assert_eq!(reflood_claim(&mut engine, 2, &echo(2)), None);

        let dead = core::time::Duration::from_secs(10);
        assert!(engine.keepalive_missed(dead, mac(2)));
        assert_eq!(
            reflood_claim(&mut engine, 10, &echo(3)),
            Some((Some(mac(2)), 0))
        );
        // Once per number, however many neighbours echo it.
        assert_eq!(reflood_claim(&mut engine, 10, &echo(3)), None);
        assert_eq!(engine.originator_table[&mac(3)].paths.len(), 1);
        // The first and the last were dropped. The one passed on was not.
        assert_eq!(engine.ogm_echoes_dropped(), 2);
    }

    /// The same while our next hop is refused for not delivering. A neighbour
    /// that has a way of its own but routes through us offers us nothing, so
    /// the refused one would look like the only way there is.
    #[test]
    fn an_echo_is_answered_with_a_zero_tq_while_our_next_hop_is_refused() {
        let mut engine = proving_engine();
        engine.configure_interface_ogm(0, I_MIN, I_MAX, core::time::Duration::ZERO);
        feed(&mut engine, 0, &ogm_via(3, 2, 1, 200));
        engine.note_proven(core::time::Duration::ZERO, mac(2), 0);
        engine.note_refused(core::time::Duration::ZERO, mac(2), true);

        assert_eq!(
            reflood_claim(&mut engine, 1, &ogm_via_stamped(3, 4, 2, 170, mac(1))),
            Some((Some(mac(2)), 0))
        );
        assert_eq!(
            reflood_claim(&mut engine, 2, &ogm_via(3, 2, 3, 200)),
            Some((Some(mac(2)), 0))
        );
    }

    /// The same on a node with a link that sends no data, where a re-flood
    /// otherwise waits for a copy that brings a path.
    #[test]
    fn a_dead_route_is_owed_beside_a_link_that_sends_no_data() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        engine.configure_interface_ogm(0, I_MIN, I_MAX, core::time::Duration::ZERO);
        engine.set_sends_data(1, false);
        feed(&mut engine, 0, &ogm_via(2, 2, 1, 255));
        feed(&mut engine, 0, &keepalive_frame(2, 1));
        feed(&mut engine, 1, &keepalive_frame(2, 1));
        feed(&mut engine, 1, &ogm_via(3, 2, 1, 200));

        let echo = ogm_via_stamped(3, 4, 3, 170, mac(1));
        assert_eq!(
            reflood_claim(&mut engine, 10, &echo),
            Some((Some(mac(2)), 0))
        );
    }

    /// A number heard from a neighbour that gets no data from us is not passed
    /// on until one that does brings it, and then once. Passed on at once, it
    /// would make the older offer we route on look new.
    #[test]
    fn a_number_is_reflooded_once_a_neighbour_we_send_data_to_brings_it() {
        let mut engine = BatmanEngine::<4>::new(mac(1));
        engine.set_require_proof(true);
        for (neighbor, iface) in [(2, 0), (3, 1), (4, 1)] {
            engine.note_proven(core::time::Duration::ZERO, mac(neighbor), iface);
        }
        engine.set_sends_data(0, false);

        for seqno in 1..4 {
            let at = u64::from(seqno);
            let direct = ogm_via(2, 2, seqno, 255);
            assert_eq!(reflood_claim(&mut engine, at, &direct), None);
            let relayed = ogm_via(2, 3, seqno, 200);
            assert_eq!(
                reflood_claim(&mut engine, at, &relayed),
                Some((Some(mac(3)), 190))
            );
            let again = ogm_via(2, 4, seqno, 180);
            assert_eq!(reflood_claim(&mut engine, at, &again), None);
        }
    }

    /// The same for a neighbour this node cannot use at all, because it has not
    /// proven itself or, on an open mesh, has not shown that it hears us.
    #[test]
    fn a_number_is_reflooded_once_a_usable_neighbour_brings_it() {
        for authenticated in [true, false] {
            let mut engine = BatmanEngine::<4>::new(mac(1));
            engine.set_require_proof(authenticated);
            for neighbor in [3, 4] {
                if authenticated {
                    engine.note_proven(core::time::Duration::ZERO, mac(neighbor), 0);
                } else {
                    engine.note_exempt(mac(neighbor), 0);
                }
            }

            for seqno in 1..4 {
                let at = u64::from(seqno);
                let unusable = ogm_via(2, 2, seqno, 255);
                assert_eq!(reflood_claim(&mut engine, at, &unusable), None);
                let relayed = ogm_via(2, 3, seqno, 200);
                assert_eq!(
                    reflood_claim(&mut engine, at, &relayed),
                    Some((Some(mac(3)), 190))
                );
                let again = ogm_via(2, 4, seqno, 180);
                assert_eq!(reflood_claim(&mut engine, at, &again), None);
            }
        }
    }

    /// An originator numbers all its interfaces from one counter. Its number 11
    /// heard directly, from where we cannot send, must not stop the relayed 10
    /// from being passed on, or the nodes behind us never hear a number.
    #[test]
    fn a_number_overtaken_by_an_unusable_neighbours_is_still_reflooded() {
        let mut engine = BatmanEngine::<4>::new(mac(1));
        engine.set_require_proof(true);
        for round in 1..20 {
            let (at, seqno) = (u64::from(round), 2 * round);
            for neighbor in [3, 4] {
                engine.note_proven(core::time::Duration::from_secs(at), mac(neighbor), 0);
            }
            let direct = ogm_via(2, 2, seqno + 1, 255);
            assert_eq!(reflood_claim(&mut engine, at, &direct), None);
            let relayed = ogm_via(2, 3, seqno, 200);
            let claim = Some((Some(mac(3)), 190));
            // The first number seen is where the count starts.
            let expected = if round == 1 { None } else { claim };
            assert_eq!(reflood_claim(&mut engine, at, &relayed), expected);
            let again = ogm_via(2, 4, seqno, 180);
            assert_eq!(reflood_claim(&mut engine, at, &again), None);
        }
        // The newest is still owed, once, and nothing behind it is any more.
        let newest = ogm_via(2, 3, 39, 200);
        assert!(reflood_claim(&mut engine, 19, &newest).is_some());
        assert_eq!(
            reflood_claim(&mut engine, 19, &ogm_via(2, 4, 39, 180)),
            None
        );
        assert_eq!(
            reflood_claim(&mut engine, 19, &ogm_via(2, 4, 38, 180)),
            None
        );
    }

    /// What such a re-flood offered binds selection like any other: a neighbour
    /// that offered no more for that number may be routing through us.
    #[test]
    fn a_reflood_behind_the_newest_number_bounds_selection() {
        let mut engine = BatmanEngine::<4>::new(mac(1));
        engine.set_require_proof(true);
        for neighbor in [3, 4] {
            engine.note_proven(core::time::Duration::ZERO, mac(neighbor), 0);
        }
        feed(&mut engine, 1, &ogm_via(2, 3, 1, 200));
        feed(&mut engine, 2, &ogm_via(2, 2, 3, 255));
        let relayed = ogm_via(2, 3, 2, 200);
        assert_eq!(
            reflood_claim(&mut engine, 2, &relayed),
            Some((Some(mac(3)), 190))
        );
        let sent = ogm_via(2, 1, 2, 190);
        let now = core::time::Duration::from_secs(2);
        engine.note_reflooded(now, &LinkFrame::ref_from_prefix(&sent).unwrap().0.payload);
        feed(&mut engine, 2, &ogm_via(2, 4, 2, 190));

        let record = engine.originator_table.get_mut(&mac(2)).unwrap();
        let path = record.paths.iter_mut().find(|p| p.neighbor_ident == mac(3));
        path.unwrap().last_tq = 100;
        assert_eq!(engine.next_hop(now, mac(2)), Some(mac(3)));

        // A newer number of 4's own cannot have come through us.
        feed(&mut engine, 2, &ogm_via(2, 4, 3, 190));
        assert_eq!(engine.next_hop(now, mac(2)), Some(mac(4)));
    }

    /// A newer number heard from an unusable neighbour sends nothing, so our
    /// neighbours still route on the last offer and it must go on binding
    /// selection, until too many numbers are owed to know which it belongs to.
    #[test]
    fn a_number_that_is_not_passed_on_keeps_the_bound_of_the_last_reflood() {
        let mut engine = BatmanEngine::<4>::new(mac(1));
        engine.set_require_proof(true);
        for neighbor in [3, 4] {
            engine.note_proven(core::time::Duration::ZERO, mac(neighbor), 0);
        }
        feed(&mut engine, 1, &ogm_via(2, 3, 1, 200));
        let relayed = ogm_via(2, 3, 2, 200);
        assert_eq!(
            reflood_claim(&mut engine, 2, &relayed),
            Some((Some(mac(3)), 190))
        );
        let sent = ogm_via(2, 1, 2, 190);
        let now = core::time::Duration::from_secs(2);
        engine.note_reflooded(now, &LinkFrame::ref_from_prefix(&sent).unwrap().0.payload);
        feed(&mut engine, 2, &ogm_via(2, 4, 2, 190));

        let record = engine.originator_table.get_mut(&mac(2)).unwrap();
        let path = record.paths.iter_mut().find(|p| p.neighbor_ident == mac(3));
        path.unwrap().last_tq = 100;

        // The originator itself, heard one way.
        let last_kept = 2 + u32::from(crate::MAX_UNFLOODED);
        for seqno in 3..=last_kept {
            feed(&mut engine, 2, &ogm_via(2, 2, seqno, 255));
            assert_eq!(engine.next_hop(now, mac(2)), Some(mac(3)), "{seqno}");
            assert_eq!(engine.lookup_route(mac(2)), Some(mac(3)), "{seqno}");
        }
        feed(&mut engine, 2, &ogm_via(2, 2, last_kept + 1, 255));
        assert_eq!(engine.next_hop(now, mac(2)), Some(mac(4)));
        assert_eq!(engine.lookup_route(mac(2)), Some(mac(4)));
    }

    /// A number still owed when its originator is evicted is owed after it is
    /// learned again.
    #[test]
    fn an_owed_number_survives_eviction() {
        let mut engine = BatmanEngine::<4>::new(mac(1));
        engine.set_require_proof(true);
        engine.note_proven(core::time::Duration::ZERO, mac(3), 0);
        feed(&mut engine, 0, &ogm_via(2, 3, 1, 200));
        feed(&mut engine, 0, &ogm_via(2, 2, 2, 255));
        for orig in 10..14 {
            feed(&mut engine, 1, &ogm_via(orig, 3, 1, 200));
        }
        assert!(!engine.originator_table.contains_key(&mac(2)));
        let relayed = ogm_via(2, 3, 2, 200);
        assert!(reflood_claim(&mut engine, 1, &relayed).is_some());
        assert_eq!(reflood_claim(&mut engine, 1, &relayed), None);
    }

    /// A dead route is still owed to the neighbour that routes through us when
    /// one this node cannot use brought the number before its echo did.
    #[test]
    fn a_dead_route_is_owed_after_an_unusable_neighbour_brought_the_number() {
        let secs = core::time::Duration::from_secs;
        let mut engine = BatmanEngine::<4>::new(mac(1));
        engine.set_require_proof(true);
        engine.configure_interface_ogm(0, I_MIN, I_MAX, core::time::Duration::ZERO);
        engine.note_proven(secs(0), mac(2), 0);
        feed(&mut engine, 0, &ogm_via(2, 2, 1, 255));
        feed(&mut engine, 0, &keepalive_frame(2, 1));
        feed(&mut engine, 1, &keepalive_frame(2, 1));
        feed(&mut engine, 1, &ogm_via(3, 2, 1, 200));
        engine.note_proven(secs(10), mac(2), 0);
        assert!(engine.keepalive_missed(secs(10), mac(2)));

        let unusable = ogm_via(3, 3, 2, 255);
        assert_eq!(reflood_claim(&mut engine, 10, &unusable), None);
        let echo = ogm_via_stamped(3, 4, 2, 170, mac(1));
        assert_eq!(
            reflood_claim(&mut engine, 10, &echo),
            Some((Some(mac(2)), 0))
        );
        assert_eq!(reflood_claim(&mut engine, 10, &echo), None);
    }

    /// An echo from a neighbour that holds no path to `orig` withdraws nothing,
    /// so it changes no route and resets nothing.
    #[test]
    fn an_echo_from_a_neighbour_with_no_path_changes_nothing() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        engine.configure_interface_ogm(0, I_MIN, I_MAX, core::time::Duration::ZERO);
        // `mac(2)` is a known neighbour, but our only path to `mac(3)` is direct.
        rx_at(&mut engine, 0, &ogm_via(2, 2, 1, 200));
        rx_at(&mut engine, 0, &ogm_via(3, 3, 1, 200));
        let backed_off = back_off(&mut engine, 0);

        rx_at(&mut engine, 1_000, &ogm_via_stamped(3, 2, 2, 200, mac(1)));

        assert_eq!(engine.next_hop(ms(1_000), mac(3)), Some(mac(3)));
        assert_eq!(engine.originator_table[&mac(3)].paths.len(), 1);
        assert_eq!(engine.ogm_timers[0].interval(), backed_off);
        assert_eq!(engine.ogm_echoes_dropped(), 1);
    }

    fn ms(at: u64) -> core::time::Duration {
        core::time::Duration::from_millis(at)
    }

    /// [`feed`] on a millisecond clock.
    fn feed_ms(engine: &mut BatmanEngine<4>, at_ms: u64, frame: &[u8]) {
        let mut tx = [0u8; 128];
        let parsed = LinkFrame::ref_from_prefix(frame).unwrap().0;
        let mut reply: LinkFrameDataMut<'_> = (&mut tx[..]).into();
        engine.handle_rx(ms(at_ms), parsed, None, &mut reply, &mut ());
        assert_originator_invariants(engine);
    }

    /// A stamp from the previous hop is *replaced*, not accumulated, so the
    /// cost of the guard is flat rather than proportional to path length.
    #[test]
    fn stamping_replaces_the_previous_hops_record() {
        let mut out = [0u8; 128];
        let first =
            crate::wire::stamp_route_via(&[], &mut out, mac(7), crate::wire::ROUTE_UNSAID).unwrap();
        assert_eq!(first, crate::wire::ROUTE_VIA_RECORD_LEN);
        assert_eq!(crate::wire::route_via(&out[..first]), Some(mac(7)));

        // Re-stamping an already-stamped tail must not grow it.
        let tail = out[..first].to_vec();
        let mut out2 = [0u8; 128];
        let second =
            crate::wire::stamp_route_via(&tail, &mut out2, mac(9), crate::wire::ROUTE_UNSAID)
                .unwrap();
        assert_eq!(second, first, "a re-stamp replaces rather than appends");
        assert_eq!(crate::wire::route_via(&out2[..second]), Some(mac(9)));
    }

    /// Records the relay is not entitled to touch — the originator's cert, its
    /// signature, memberships — survive the rewrite byte-for-byte and in
    /// order. Reordering or dropping any of them would break signature
    /// verification downstream.
    #[test]
    fn stamping_preserves_every_other_record_in_order() {
        // Two foreign records around where the stamp lands.
        let mut tail = Vec::new();
        for (ty, value) in [
            (TvlvType::Mcast, &[9u8, 9, 9][..]),
            (TvlvType::Cert, &[1, 2]),
        ] {
            let hdr = crate::wire::BatmanTvlvHdr {
                tvlv_type: ty.as_u8(),
                version: 1,
                len: (value.len() as u16).to_be(),
            };
            tail.extend_from_slice(hdr.as_bytes());
            tail.extend_from_slice(value);
        }

        let mut out = [0u8; 128];
        let len = crate::wire::stamp_route_via(&tail, &mut out, mac(4), crate::wire::ROUTE_UNSAID)
            .unwrap();

        assert_eq!(
            len,
            tail.len() + crate::wire::ROUTE_VIA_RECORD_LEN,
            "an unstamped tail grows by exactly one record"
        );
        assert_eq!(
            &out[..tail.len()],
            &tail[..],
            "foreign records pass through"
        );
        assert_eq!(crate::wire::route_via(&out[..len]), Some(mac(4)));
        assert_eq!(
            crate::wire::find_tvlv(&out[..len], TvlvType::Mcast),
            Some(&[9u8, 9, 9][..])
        );
    }

    /// [`ogm_via`], plus a `RouteVia` stamp naming `heard_from` — an OGM as
    /// a relay actually puts it on the wire.
    fn ogm_via_stamped(orig: u8, src: u8, seqno: u32, tq: u8, heard_from: Mac) -> Vec<u8> {
        let mut tail = [0u8; 32];
        let tail_len =
            crate::wire::stamp_route_via(&[], &mut tail, heard_from, crate::wire::ROUTE_UNSAID)
                .unwrap();

        let ogm = BatmanOgmPacket {
            packet_type: BatmanPacketType::Ogm.as_u8(),
            version: BATMAN_VERSION,
            ttl: 5,
            flags: 0,
            seqno: seqno.to_be(),
            orig: mac(orig),
            reserved: 0,
            tq,
            tvlv_len: (tail_len as u16).to_be(),
        };
        let mut data = Vec::new();
        data.extend_from_slice(mac(1).as_bytes());
        data.extend_from_slice(mac(src).as_bytes());
        data.extend_from_slice(&ETH_P_BATMAN.to_be_bytes());
        data.extend_from_slice(ogm.as_bytes());
        data.extend_from_slice(&tail[..tail_len]);
        data
    }

    /// Every invariant the originator table has that its types do not express.
    /// Called after each `feed` below, per the repo's convention for stateful
    /// structures.
    fn assert_originator_invariants<const N: usize>(engine: &BatmanEngine<N>) {
        // An originator is either in the table or remembered as evicted, never
        // both, and is remembered at most once (#104).
        let mut remembered: Vec<Mac> = Vec::new();
        for entry in engine.evicted_seqnos.iter() {
            assert!(
                !engine.originator_table.contains_key(&entry.orig),
                "a re-learned originator must have been taken out of the eviction memory"
            );
            assert!(!remembered.contains(&entry.orig), "remembered twice");
            remembered.push(entry.orig);
        }
        for (orig, record) in engine.originator_table.iter() {
            assert_ne!(*orig, engine.self_ident, "own ident must never be tracked");
            if let Some(watch) = record.resync_watch {
                assert!(
                    watch.seqno != record.last_seqno
                        && crate::SeqnoBands::OGM.classify(record.last_seqno, watch.seqno)
                            != crate::SeqnoVerdict::Advance,
                    "a watch only ever holds a number that contradicts the \
                     high-water: a newer one would have advanced it, and an \
                     exact copy agrees with it"
                );
            }
            if let Some(hop) = record.best_next_hop {
                assert!(
                    record.paths.iter().any(|p| p.neighbor_ident == hop),
                    "the selected next hop must be one of the known paths"
                );
            }
        }
    }

    fn feed<const N: usize>(engine: &mut BatmanEngine<N>, now: u64, frame: &[u8]) {
        let mut tx = [0u8; 128];
        let parsed = LinkFrame::ref_from_prefix(frame).unwrap().0;
        let mut reply: LinkFrameDataMut<'_> = (&mut tx[..]).into();
        engine.handle_rx(
            core::time::Duration::from_secs(now),
            parsed,
            None,
            &mut reply,
            &mut (),
        );
        assert_originator_invariants(engine);
    }

    /// [`feed`], reporting whether the OGM was re-flooded: the caller forwards
    /// `reply` only when its protocol was filled in.
    fn feed_reflooded(engine: &mut BatmanEngine<4>, now: u64, frame: &[u8]) -> bool {
        let mut tx = [0u8; 128];
        let parsed = LinkFrame::ref_from_prefix(frame).unwrap().0;
        let mut reply: LinkFrameDataMut<'_> = (&mut tx[..]).into();
        engine.handle_rx(
            core::time::Duration::from_secs(now),
            parsed,
            None,
            &mut reply,
            &mut (),
        );
        assert_originator_invariants(engine);
        reply.protocol != 0 && reply.payload[0] != BatmanPacketType::OgmEcho.as_u8()
    }

    /// The high-water an originator's OGMs are judged against.
    fn ogm_high_water(engine: &BatmanEngine<4>, orig: u8) -> Option<u32> {
        engine
            .originator_table
            .get(&mac(orig))
            .map(|r| r.last_seqno)
    }

    /// What a re-flood claims about the path to its originator: the neighbour
    /// it names in `RouteVia`, and its TQ. `None` if nothing was re-flooded.
    fn reflood_claim<const N: usize>(
        engine: &mut BatmanEngine<N>,
        now: u64,
        frame: &[u8],
    ) -> Option<(Option<Mac>, u8)> {
        let mut tx = [0u8; 128];
        let parsed = LinkFrame::ref_from_prefix(frame).unwrap().0;
        let mut reply: LinkFrameDataMut<'_> = (&mut tx[..]).into();
        engine.handle_rx(
            core::time::Duration::from_secs(now),
            parsed,
            None,
            &mut reply,
            &mut (),
        );
        assert_originator_invariants(engine);
        if reply.protocol == 0 || reply.payload[0] == BatmanPacketType::OgmEcho.as_u8() {
            return None;
        }
        let ogm = BatmanOgmPacket::ref_from_prefix(reply.payload).unwrap().0;
        let size = core::mem::size_of::<BatmanOgmPacket>();
        let tail = &reply.payload[size..size + u16::from_be(ogm.tvlv_len) as usize];
        Some((crate::wire::route_via(tail), ogm.tq))
    }

    /// A re-flood describes the path this node would forward on, not the one
    /// the copy arrived on (design 29, #120). Naming the sender let the next hop
    /// select this node back: a two-node loop.
    #[test]
    fn a_reflood_names_the_next_hop_rather_than_the_sender() {
        let mut engine = proving_engine();
        engine.note_proven(core::time::Duration::ZERO, mac(2), 0);
        engine.note_proven(core::time::Duration::ZERO, mac(4), 0);
        assert_eq!(
            reflood_claim(&mut engine, 0, &ogm_via(3, 2, 1, 200)),
            Some((Some(mac(2)), 190))
        );

        assert_eq!(
            reflood_claim(&mut engine, 0, &ogm_via(3, 4, 2, 150)),
            Some((Some(mac(2)), 140)),
            "4 brought the number first, on a worse path"
        );
    }

    /// With no next hop to the originator there is no path to offer.
    #[test]
    fn an_originator_with_no_usable_next_hop_is_not_reflooded() {
        let mut engine = proving_engine();
        assert_eq!(reflood_claim(&mut engine, 0, &ogm_via(3, 2, 1, 255)), None);
    }

    /// A next hop past its keep-alive budget ranks at zero, and is advertised
    /// as that rather than at the TQ it last reported.
    #[test]
    fn a_reflood_through_a_silent_next_hop_advertises_a_zero_tq() {
        let secs = core::time::Duration::from_secs;
        let mut engine = proving_engine();
        feed(&mut engine, 0, &ogm_via(2, 2, 1, 255));
        feed(&mut engine, 0, &keepalive_frame(2, 1));
        feed(&mut engine, 1, &keepalive_frame(2, 1));
        engine.note_proven(secs(10), mac(2), 0);
        assert!(engine.keepalive_missed(secs(10), mac(2)));

        assert_eq!(
            reflood_claim(&mut engine, 10, &ogm_via(3, 2, 1, 255)),
            Some((Some(mac(2)), 0))
        );
    }

    /// An engine on an authenticated mesh, where a next hop must prove itself.
    fn proving_engine() -> BatmanEngine<4> {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        engine.set_require_proof(true);
        engine
    }

    // ── a copy behind the high-water that is news about its own path (#164) ──

    /// The sequence number and TQ held for the path to `orig` through `via`.
    fn path_via(engine: &BatmanEngine<4>, orig: u8, via: u8) -> Option<(u32, u8)> {
        engine
            .originator_table
            .get(&mac(orig))?
            .paths
            .iter()
            .find(|p| p.neighbor_ident == mac(via))
            .map(|p| (p.last_seqno, p.last_tq))
    }

    /// An originator numbers each interface's OGM from one counter, so the
    /// copy sent on its second interface can arrive directly before a relayed
    /// copy of the first one does. The relayed path is real and must be
    /// learned, or it is missed on every round.
    #[test]
    fn a_relayed_path_is_learned_from_a_copy_behind_the_high_water() {
        let mut engine = BatmanEngine::<4>::new(mac(1));

        for round in 0..3u32 {
            let first = 10 + 2 * round;
            let now = u64::from(round);
            feed(&mut engine, now, &ogm_via(2, 2, first + 1, 255));
            assert!(
                !feed_reflooded(&mut engine, now, &ogm_via(2, 3, first, 200)),
                "a number behind the high-water is still not re-flooded"
            );
            assert_eq!(
                path_via(&engine, 2, 3).map(|p| p.0),
                Some(first),
                "round {round}: the path through the relay is learned and kept fresh"
            );
        }
    }

    /// Behind the high-water, only a number newer than the path's own says
    /// anything about that path: an older or repeated one leaves it alone.
    #[test]
    fn a_copy_no_newer_than_its_path_leaves_the_path_alone() {
        let mut engine = BatmanEngine::<4>::new(mac(1));

        feed(&mut engine, 0, &ogm_via(2, 3, 12, 200));
        feed(&mut engine, 0, &ogm_via(2, 2, 13, 255));
        let learned = path_via(&engine, 2, 3);

        for stale in [11, 12] {
            feed(&mut engine, 1, &ogm_via(2, 3, stale, 90));
            assert_eq!(path_via(&engine, 2, 3), learned, "seqno {stale}");
        }
    }

    /// "Newer than the path" is judged in wrapping arithmetic.
    #[test]
    fn a_path_advances_across_the_seqno_wrap_while_behind_the_high_water() {
        let mut engine = BatmanEngine::<4>::new(mac(1));

        feed(&mut engine, 0, &ogm_via(2, 3, u32::MAX, 200));
        feed(&mut engine, 0, &ogm_via(2, 2, 2, 255));
        feed(&mut engine, 1, &ogm_via(2, 3, 1, 200));

        assert_eq!(path_via(&engine, 2, 3).map(|p| p.0), Some(1));
    }

    /// The gap-1/gap-2 fix, at its narrowest: a neighbor that has not answered
    /// a challenge is never forwarded to, however good its advertised metric.
    ///
    /// Both selection paths are asserted, because they are independent:
    /// `lookup_route` reads the cached `best_next_hop`, while `next_hop`
    /// recomputes from `paths` on the hot path. Gating only the cache would
    /// leave forwarding wide open.
    #[test]
    fn an_unproven_next_hop_is_never_selected() {
        let mut engine = proving_engine();
        feed(&mut engine, 0, &ogm_via(2, 2, 1, 255));

        assert_eq!(engine.next_hop(core::time::Duration::ZERO, mac(2)), None);
        assert_eq!(engine.lookup_route(mac(2)), None);
    }

    /// A proof whose key is gone is dropped, and the route it was holding up
    /// is re-derived on the spot rather than at the next sweep.
    ///
    /// The cached `best_next_hop` is what the management API and the
    /// forwarding fast path read, so leaving it standing until the next OGM is
    /// the whole of §8.10: the route reports healthy while every directed frame
    /// over it is dropped at dispatch for want of a key to tag it with.
    #[test]
    fn a_proof_whose_key_is_gone_is_dropped_and_the_route_recomputed() {
        let mut engine = proving_engine();
        engine.note_proven(core::time::Duration::ZERO, mac(2), 0);
        feed(&mut engine, 0, &ogm_via(2, 2, 1, 255));
        assert_eq!(engine.lookup_route(mac(2)), Some(mac(2)), "setup: routed");

        engine.retain_proven(core::time::Duration::from_secs(1), |m| m != mac(2));

        assert!(!engine.proof_current(core::time::Duration::from_secs(1), mac(2)));
        assert_eq!(
            engine.lookup_route(mac(2)),
            None,
            "the cached next hop must go in the same call, not at the next sweep"
        );
        assert!(
            engine.originator_table.contains_key(&mac(2)),
            "the path itself survives, so a renewed neighbor is re-challenged \
             rather than rediscovered"
        );
    }

    /// The sweep keeps a still-usable alternative rather than dropping the
    /// destination outright.
    #[test]
    fn a_sweep_falls_back_to_a_path_whose_key_is_still_live() {
        let mut engine = proving_engine();
        engine.note_proven(core::time::Duration::ZERO, mac(2), 0);
        engine.note_proven(core::time::Duration::ZERO, mac(3), 0);
        // Two paths to originator 4, the one via 2 preferred on TQ.
        feed(&mut engine, 0, &ogm_via(4, 2, 1, 255));
        feed(&mut engine, 0, &ogm_via(4, 3, 1, 200));
        assert_eq!(
            engine.lookup_route(mac(4)),
            Some(mac(2)),
            "setup: best path"
        );

        engine.retain_proven(core::time::Duration::from_secs(1), |m| m != mac(2));

        assert_eq!(
            engine.lookup_route(mac(4)),
            Some(mac(3)),
            "the surviving proven path takes over immediately"
        );
    }

    /// The sweep leaves the retry backoff alone.
    ///
    /// `challenged` is the throttle on re-probing, and a neighbor with no key
    /// is exactly one whose challenges keep failing closed — clearing it would
    /// un-throttle the retries rather than tidy anything up.
    #[test]
    fn a_sweep_does_not_reset_the_challenge_backoff() {
        let mut engine = proving_engine();
        engine.note_proven(core::time::Duration::ZERO, mac(2), 0);
        engine.note_challenged(core::time::Duration::ZERO, mac(2));

        engine.retain_proven(core::time::Duration::from_secs(1), |_| false);

        assert!(
            engine.challenged.contains_key(&mac(2)),
            "the backoff survives the proof it outlived"
        );
    }

    /// Discovery still has to work, or there would be nobody to challenge:
    /// the record and its path are recorded, they are simply not selectable.
    #[test]
    fn discovery_records_an_unproven_path_so_it_can_be_challenged() {
        let mut engine = proving_engine();
        feed(&mut engine, 0, &ogm_via(2, 2, 1, 255));

        let record = engine.originator_table.get(&mac(2)).expect("discovered");
        assert_eq!(record.paths.len(), 1, "the path is known");
        assert_eq!(record.best_next_hop, None, "but not selected");
        assert!(
            engine
                .challenge_candidates(core::time::Duration::ZERO)
                .any(|m| m == mac(2)),
            "and it is offered to the driver as a candidate to challenge"
        );
    }

    /// A replayed high sequence number must not deny a live originator its
    /// route (`docs/design/implemented/09-mesh-auth-gaps.md` §8.11).
    ///
    /// Eve holds no credential, so she cannot forge a sequence number — but she
    /// does not need to. She replays a *genuine* signed OGM she captured from
    /// hq at a high seqno, under her own link-layer source. The forged path "hq
    /// via eve" is correctly refused (she can never answer a challenge), yet the
    /// high-water is keyed on the originator inside the OGM rather than on the
    /// forwarder, so it takes the replayed number anyway. Every OGM the
    /// genuinely-adjacent hq emits afterwards then sits below it.
    ///
    /// The high-water's job is re-flood dedup, and nothing else: it must not be
    /// able to decide whether this node learns a path at all, or the one piece
    /// of per-originator state a keyless outsider can write becomes a targeted
    /// route denial against any member whose OGMs she once recorded.
    #[test]
    fn a_replayed_high_seqno_does_not_deny_a_live_originator_a_route() {
        let mut engine = proving_engine();

        // Eve (3) pins hq's (2) high-water with a captured high-seqno OGM.
        feed(&mut engine, 0, &ogm_via(2, 3, 5_000, 255));
        assert_eq!(
            engine.lookup_route(mac(2)),
            None,
            "the forged path via eve is refused: she cannot prove herself"
        );

        // hq is genuinely adjacent, has proven itself, and — having rebooted —
        // emits from a low sequence number again.
        engine.note_proven(core::time::Duration::from_secs(1), mac(2), 0);
        for seqno in 1..=3u32 {
            feed(
                &mut engine,
                1 + u64::from(seqno),
                &ogm_via(2, 2, seqno, 255),
            );
        }

        let at = core::time::Duration::from_secs(4);
        assert_eq!(
            engine.lookup_route(mac(2)),
            Some(mac(2)),
            "hq is present and proven, so the route must be acquired"
        );
        assert_eq!(
            engine.next_hop(at, mac(2)),
            Some(mac(2)),
            "and the recomputing selection path must agree"
        );
    }

    /// ...and the pinned high-water itself is corrected, so a relay resumes
    /// re-flooding the jammed member's OGMs to the nodes behind it.
    ///
    /// The route-denial half above is what the victim suffers directly; this is
    /// what it would otherwise inflict on everyone downstream of it, which no
    /// amount of local path learning reaches. Mirrors
    /// [`BroadcastSeqnoEntry::admit`](crate::BroadcastSeqnoEntry::admit), whose
    /// two load-bearing details carry over unchanged: a run of out-of-band
    /// numbers must *persist* before it is believed, and the high-water
    /// resynchronises to the number that **opened** the run rather than to
    /// whichever frame happens to trip the deadline — or a third party could
    /// substitute its own number for the one an honest originator earned.
    #[test]
    fn a_pinned_ogm_high_water_resynchronises_to_the_run_that_opened() {
        let mut engine = proving_engine();
        engine.note_proven(core::time::Duration::ZERO, mac(3), 0);

        // Eve's captured OGM is the first sighting, so it seeds the high-water
        // — there is nothing yet to judge it against.
        assert!(feed_reflooded(&mut engine, 0, &ogm_via(2, 3, 5_000, 255)));
        assert_eq!(ogm_high_water(&engine, 2), Some(5_000));

        // hq, restarted, emits from 1 again. A short run is not yet evidence
        // against the high-water, and is not re-flooded.
        assert!(!feed_reflooded(&mut engine, 1, &ogm_via(2, 2, 1, 255)));
        assert!(!feed_reflooded(&mut engine, 2, &ogm_via(2, 2, 2, 255)));
        assert_eq!(
            ogm_high_water(&engine, 2),
            Some(5_000),
            "a run that has not persisted must not move the high-water"
        );

        // Once it has persisted for `OGM_SEQNO_RESET_PROTECTION` the high-water
        // snaps back to the number the run opened at (1), and the frame that
        // tripped the deadline is then judged afresh against it.
        let deadline = 1 + crate::OGM_SEQNO_RESET_PROTECTION.as_secs();
        engine.note_proven(core::time::Duration::from_secs(deadline), mac(2), 0);
        assert!(feed_reflooded(
            &mut engine,
            deadline,
            &ogm_via(2, 2, 3, 255)
        ));
        assert_eq!(
            ogm_high_water(&engine, 2),
            Some(3),
            "resynchronised to the run, not to the replayed number"
        );

        // And hq's subsequent OGMs flow normally again.
        assert!(feed_reflooded(
            &mut engine,
            deadline + 1,
            &ogm_via(2, 2, 4, 255)
        ));
    }

    /// The three observability counters, at the edges that matter: zero when
    /// nothing has gone wrong, and counting the event rather than the frames
    /// around it.
    ///
    /// Zero is the load-bearing case. Each of these names a fault, so a healthy
    /// node must read `0` on all three — a counter that ticks during ordinary
    /// operation is one an operator learns to ignore.
    #[test]
    fn the_fault_counters_stay_at_zero_on_an_untroubled_node() {
        let mut engine = proving_engine();
        engine.note_proven(core::time::Duration::ZERO, mac(2), 0);
        for seqno in 1..=4u32 {
            feed(&mut engine, u64::from(seqno), &ogm_via(2, 2, seqno, 255));
        }
        // A same-seqno copy via a second neighbor: not re-flooded, but nothing
        // is wrong and nothing must be counted.
        feed(&mut engine, 5, &ogm_via(2, 3, 4, 255));

        assert_eq!(engine.seqno_resyncs(), 0);
        assert_eq!(
            engine.ogm_refloods_suppressed(),
            0,
            "an ordinary duplicate is not a suppressed re-flood"
        );
        assert_eq!(engine.proofs_swept(), 0);
    }

    /// A pinned high-water counts the OGMs it suppresses, then counts the
    /// correction that ends it.
    #[test]
    fn a_pinned_high_water_counts_its_suppression_and_its_correction() {
        let mut engine = proving_engine();
        feed(&mut engine, 0, &ogm_via(2, 3, 5_000, 255));

        // Three genuine OGMs refused while the run is still short.
        for seqno in 1..=3u32 {
            feed(&mut engine, u64::from(seqno), &ogm_via(2, 2, seqno, 255));
        }
        assert_eq!(
            engine.ogm_refloods_suppressed(),
            3,
            "each OGM this node declined to pass on is one nodes behind it lost"
        );
        assert_eq!(engine.seqno_resyncs(), 0, "no correction has fired yet");

        // Past the deadline the correction fires, and is counted once.
        let deadline = 1 + crate::OGM_SEQNO_RESET_PROTECTION.as_secs();
        feed(&mut engine, deadline, &ogm_via(2, 2, 4, 255));
        assert_eq!(engine.seqno_resyncs(), 1);
        assert_eq!(
            engine.ogm_refloods_suppressed(),
            3,
            "the frame that trips the correction is re-flooded, not suppressed"
        );
    }

    /// The counter spans both sequence-number spaces, because the failure and
    /// the machinery behind it are the same in each.
    #[test]
    fn a_broadcast_resync_counts_on_the_same_tally_as_an_ogm_one() {
        let secs = core::time::Duration::from_secs;
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        // Seed a high-water, then open a run far below it.
        assert!(flooded(rx_bcast(&mut engine, secs(0), 2, 2, 5_000)));
        assert!(!flooded(rx_bcast(&mut engine, secs(1), 2, 2, 1)));
        assert_eq!(engine.seqno_resyncs(), 0);

        let deadline = secs(1) + crate::BROADCAST_SEQNO_RESET_PROTECTION;
        assert!(flooded(rx_bcast(&mut engine, deadline, 2, 2, 3)));
        assert_eq!(
            engine.seqno_resyncs(),
            1,
            "the broadcast space has been equally silent since its own fix; one \
             tally covers both"
        );
    }

    /// A swept proof is counted per neighbor, not per sweep.
    #[test]
    fn proofs_swept_counts_neighbors_not_sweeps() {
        let mut engine = proving_engine();
        engine.note_proven(core::time::Duration::ZERO, mac(2), 0);
        engine.note_proven(core::time::Duration::ZERO, mac(3), 0);

        engine.retain_proven(core::time::Duration::from_secs(1), |_| true);
        assert_eq!(
            engine.proofs_swept(),
            0,
            "a sweep that drops nothing counts nothing"
        );

        engine.retain_proven(core::time::Duration::from_secs(2), |_| false);
        assert_eq!(engine.proofs_swept(), 2, "both neighbors, one sweep");
    }

    /// The OGM bands are exact at their edges, and are *not* the broadcast ones.
    ///
    /// Pins the *shape* — that each band is inclusive at its edge and exclusive
    /// one past it — not the widths, which it names symbolically and therefore
    /// cannot guard. The widths are pinned behaviourally by
    /// [`a_low_pin_does_not_read_a_restarted_originator_as_stale_copies`], which
    /// is the test that fails if the broadcast tolerance is inherited.
    #[test]
    fn ogm_seqno_bands_are_exact_at_their_edges() {
        use crate::SeqnoVerdict::Advance;
        use crate::SeqnoVerdict::Duplicate;
        use crate::SeqnoVerdict::Implausible;
        let b = crate::SeqnoBands::OGM;
        assert_eq!(b.classify(10_000, 10_001), Advance);
        assert_eq!(
            b.classify(10_000, 10_000 + crate::OGM_SEQNO_WINDOW),
            Advance
        );
        assert_eq!(
            b.classify(10_000, 10_000 + crate::OGM_SEQNO_WINDOW + 1),
            Implausible,
            "a leap past the window is evidence to be weighed, not a fresh number"
        );
        assert_eq!(b.classify(10_000, 10_000), Duplicate);
        assert_eq!(
            b.classify(10_000, 10_000 - crate::OGM_SEQNO_REORDER_TOLERANCE),
            Duplicate
        );
        assert_eq!(
            b.classify(10_000, 10_000 - crate::OGM_SEQNO_REORDER_TOLERANCE - 1),
            Implausible,
            "past the tolerance the high-water, not the frame, is what looks wrong"
        );
    }

    /// The bands are direction-aware across the `u32` wrap, so an originator
    /// whose counter crosses `u32::MAX` is not pinned by its own arithmetic —
    /// the latent non-attack bug the old plain `>=` comparison carried.
    #[test]
    fn ogm_seqno_bands_wrap_at_the_u32_boundary() {
        use crate::SeqnoVerdict::Advance;
        use crate::SeqnoVerdict::Duplicate;
        let b = crate::SeqnoBands::OGM;
        assert_eq!(
            b.classify(u32::MAX, 0),
            Advance,
            "one past the wrap is newer"
        );
        assert_eq!(b.classify(u32::MAX, 1), Advance);
        assert_eq!(
            b.classify(5, u32::MAX),
            Duplicate,
            "and a maxed number lands just *behind* a low high-water rather than \
             far ahead of it — near enough to read as a stale copy, which is the \
             arm that discards it outright"
        );
    }

    /// End to end over the engine: an originator whose counter wraps keeps being
    /// re-flooded across the boundary.
    #[test]
    fn an_ogm_seqno_wrapping_past_u32_max_keeps_reflooding() {
        let mut engine = proving_engine();
        engine.note_proven(core::time::Duration::ZERO, mac(2), 0);
        assert!(feed_reflooded(
            &mut engine,
            0,
            &ogm_via(2, 2, u32::MAX - 1, 255)
        ));
        assert!(feed_reflooded(
            &mut engine,
            1,
            &ogm_via(2, 2, u32::MAX, 255)
        ));
        assert!(
            feed_reflooded(&mut engine, 2, &ogm_via(2, 2, 0, 255)),
            "the wrap is one step forward, not a plunge backwards"
        );
        assert_eq!(ogm_high_water(&engine, 2), Some(0));
        assert!(feed_reflooded(&mut engine, 3, &ogm_via(2, 2, 1, 255)));
    }

    /// A third party's maxed sequence number is not a new high-water — the OGM
    /// twin of the `Bcast` fix: it lands *behind* a live high-water under the
    /// wrapping comparison, so the member's own next OGM still re-floods.
    #[test]
    fn a_replayed_max_ogm_seqno_does_not_become_the_high_water() {
        let mut engine = proving_engine();
        engine.note_proven(core::time::Duration::ZERO, mac(2), 0);
        feed(&mut engine, 0, &ogm_via(2, 2, 5, 255));
        feed(&mut engine, 1, &ogm_via(2, 3, u32::MAX, 255));
        assert_eq!(
            ogm_high_water(&engine, 2),
            Some(5),
            "the maxed number is behind, not ahead"
        );
        assert!(feed_reflooded(&mut engine, 2, &ogm_via(2, 2, 6, 255)));
    }

    /// Implementation note 1 of §8.11, as a behaviour rather than a comment: a
    /// pin only *tens* above a restarted originator must still be corrected.
    ///
    /// This is the case that fails if the broadcast reorder tolerance (64) is
    /// inherited — the restarted originator's numbers land inside the band,
    /// every one reads as an ordinary duplicate, no run is ever watched, and the
    /// correction never fires. It is also the shape the red-team scenario
    /// actually produces (a pin in the fifties), so the margin is pinned here
    /// rather than left to an emergent number in a simulation.
    #[test]
    fn a_low_pin_does_not_read_a_restarted_originator_as_stale_copies() {
        let mut engine = proving_engine();
        feed(&mut engine, 0, &ogm_via(2, 3, 56, 255));

        engine.note_proven(core::time::Duration::from_secs(1), mac(2), 0);
        for seqno in 1..=3u32 {
            feed(
                &mut engine,
                1 + u64::from(seqno),
                &ogm_via(2, 2, seqno, 255),
            );
        }
        assert_eq!(
            engine.lookup_route(mac(2)),
            Some(mac(2)),
            "a pin inside a too-wide tolerance would swallow these as duplicates"
        );

        // The run opened on hq's first genuine OGM, at t=2.
        let deadline = 2 + crate::OGM_SEQNO_RESET_PROTECTION.as_secs();
        engine.note_proven(core::time::Duration::from_secs(deadline), mac(2), 0);
        assert!(feed_reflooded(
            &mut engine,
            deadline,
            &ogm_via(2, 2, 4, 255)
        ));
        assert_eq!(ogm_high_water(&engine, 2), Some(4));
    }

    /// A third party must not cash in the run an honest originator earned.
    ///
    /// The claim the resync test's prose makes and could not itself show: the
    /// high-water snaps to the number that *opened* the run, so a frame an
    /// attacker times to arrive at the deadline is judged against that rather
    /// than installed as the new high-water.
    #[test]
    fn a_resync_does_not_admit_a_third_partys_seqno() {
        let mut engine = proving_engine();
        feed(&mut engine, 0, &ogm_via(2, 3, 5_000, 255));
        feed(&mut engine, 1, &ogm_via(2, 2, 1, 255));

        let deadline = 1 + crate::OGM_SEQNO_RESET_PROTECTION.as_secs();
        feed(&mut engine, deadline, &ogm_via(2, 3, 4_000, 255));
        assert_eq!(
            ogm_high_water(&engine, 2),
            Some(1),
            "restored to the run's opening number, with eve's own number judged \
             against it and refused rather than installed"
        );
    }

    /// A run must *persist* before it is believed: one tick short of the
    /// deadline the high-water still stands, or a single well-timed frame would
    /// be enough to force a correction.
    #[test]
    fn an_ogm_resync_waits_out_the_full_reset_protection() {
        let mut engine = proving_engine();
        feed(&mut engine, 0, &ogm_via(2, 3, 5_000, 255));
        feed(&mut engine, 1, &ogm_via(2, 2, 1, 255));

        let just_short = core::time::Duration::from_secs(1) + crate::OGM_SEQNO_RESET_PROTECTION
            - core::time::Duration::from_millis(1);
        let frame = ogm_via(2, 2, 2, 255);
        let parsed = LinkFrame::ref_from_prefix(&frame).unwrap().0;
        let mut tx = [0u8; 128];
        let mut reply: LinkFrameDataMut<'_> = (&mut tx[..]).into();
        engine.handle_rx(just_short, parsed, None, &mut reply, &mut ());
        assert_eq!(
            ogm_high_water(&engine, 2),
            Some(5_000),
            "one millisecond short of the deadline, the high-water still stands"
        );
    }

    /// A record whose high-water is under correction must not be pinned at the
    /// top of the eviction order by the very frames doing the pinning.
    ///
    /// The rule `BroadcastSeqnoEntry::last_updated` states, applied to the
    /// originator table: eviction is keyed on `last_heard`, and being evicted
    /// *reseeds* a jammed high-water — so holding a poisoned record in place
    /// with a stream of non-advancing frames must not be possible.
    #[test]
    fn an_out_of_band_ogm_does_not_refresh_the_eviction_key() {
        let mut engine = proving_engine();
        feed(&mut engine, 0, &ogm_via(2, 3, 5_000, 255));
        let seeded = engine
            .originator_table
            .get(&mac(2))
            .expect("seeded")
            .last_heard;

        feed(&mut engine, 10, &ogm_via(2, 2, 1, 255));
        let record = engine.originator_table.get(&mac(2)).expect("kept");
        assert_eq!(
            record.last_heard, seeded,
            "an OGM judged against a high-water under correction is heard, and \
             its path learned, but it does not restamp the eviction key"
        );
        assert_eq!(
            record.paths.len(),
            2,
            "the path really was learned — this is not the stale-copy path"
        );
    }

    /// A stale replayed OGM must not revert a live member's multicast groups.
    ///
    /// Memberships are state the originator *asserts*, unlike the arrival of a
    /// frame, which this node observes for itself — so they follow the freshest
    /// OGM and no other. Both refusal paths are covered: a straggler inside the
    /// reorder tolerance, dropped whole as a stale copy, and an out-of-band
    /// replay, which *is* believed about the topology and must still not be
    /// believed about the groups.
    #[test]
    fn a_stale_replayed_ogm_does_not_revert_a_live_members_mcast_groups() {
        let mut engine = proving_engine();
        let joined_g5 = ogm_mcast_via(2, 2, 100, &[mcast_group(5)]);

        feed(&mut engine, 0, &joined_g5);
        feed(&mut engine, 1, &ogm_mcast_via(2, 2, 101, &[mcast_group(6)]));
        assert_eq!(
            engine.mcast_listeners(mcast_group(6)).collect::<Vec<_>>(),
            vec![mac(2)],
            "the newer announcement landed"
        );
        assert_eq!(
            engine.mcast_listeners(mcast_group(5)).count(),
            0,
            "and replaced the older one"
        );

        // A straggler inside the reorder tolerance: dropped as a stale copy.
        feed(&mut engine, 2, &joined_g5);
        assert_eq!(
            engine.mcast_listeners(mcast_group(6)).collect::<Vec<_>>(),
            vec![mac(2)],
            "a stale copy must not revert the groups"
        );

        // Far out of band, under eve's own source: learned as topology
        // evidence, refused as content.
        feed(&mut engine, 3, &ogm_mcast_via(2, 3, 1, &[mcast_group(5)]));
        assert_eq!(
            engine.mcast_listeners(mcast_group(6)).collect::<Vec<_>>(),
            vec![mac(2)],
            "nor may a replay judged against a high-water under correction"
        );
    }

    /// The converse, so the freshness gate cannot be tightened into refusing
    /// current state: a copy *at* the high-water, arriving via a second
    /// neighbor, still carries current contents and must still be folded in.
    ///
    /// The two copies are given different group sets only to make the branch
    /// observable — a genuine second copy of one flood carries the same TVLV,
    /// so applying it is a no-op and nothing would distinguish the arms.
    #[test]
    fn an_equal_seqno_ogm_copy_still_refreshes_membership() {
        let mut engine = proving_engine();
        feed(&mut engine, 0, &ogm_mcast_via(2, 2, 100, &[mcast_group(5)]));
        feed(
            &mut engine,
            1,
            &ogm_mcast_via(2, 4, 100, &[mcast_group(5), mcast_group(6)]),
        );
        assert_eq!(
            engine.mcast_listeners(mcast_group(6)).collect::<Vec<_>>(),
            vec![mac(2)],
            "an equal-seqno copy is current, not stale"
        );
    }

    /// A restarted originator's OGMs are re-flooded again within one
    /// reset-protection interval — the reason the correction exists at all.
    ///
    /// This, not the replay attack, is what makes the resync load-bearing, and
    /// the argument is easy to get backwards. Before the high-water was
    /// decoupled from path learning, an originator that restarted its counter
    /// had its OGMs refused outright, so `NeighborStats::last_heard` was never
    /// refreshed, its paths aged out, and `purge_stale` dropped the record —
    /// whereupon the next OGM re-seeded a correct high-water. **Eviction was
    /// the self-healing path.** Decoupling deliberately refreshes those paths,
    /// which removes it: without the resync a restarted originator's
    /// high-water would stand forever and every relay in the mesh would stop
    /// forwarding its OGMs, permanently, with the route to it looking healthy
    /// one hop away. No attacker is involved.
    #[test]
    fn a_restarted_originator_is_reflooded_again_within_the_reset_protection() {
        let mut engine = proving_engine();
        engine.note_proven(core::time::Duration::ZERO, mac(2), 0);

        // A long-lived originator, then a restart back to a low counter.
        assert!(feed_reflooded(&mut engine, 0, &ogm_via(2, 2, 9_000, 255)));
        assert!(!feed_reflooded(&mut engine, 1, &ogm_via(2, 2, 1, 255)));

        // Its paths stay live throughout — which is precisely why eviction can
        // no longer be relied on to clear the stale high-water.
        engine.purge_stale(core::time::Duration::from_secs(2));
        assert!(
            engine.originator_table.contains_key(&mac(2)),
            "the record survives, so nothing evicts the wrong high-water"
        );

        let deadline = 1 + crate::OGM_SEQNO_RESET_PROTECTION.as_secs();
        engine.note_proven(core::time::Duration::from_secs(deadline), mac(2), 0);
        assert!(
            feed_reflooded(&mut engine, deadline, &ogm_via(2, 2, 2, 255)),
            "re-flooding must resume once the run has persisted"
        );
        assert_eq!(ogm_high_water(&engine, 2), Some(2));
    }

    /// Feed a restarted originator's OGMs, numbered from `first` and one every
    /// `gap` seconds, until one is re-flooded; returns the seconds that took.
    fn secs_until_reflooded(engine: &mut BatmanEngine<4>, from: u64, first: u32, gap: u64) -> u64 {
        for n in 0..64u32 {
            let elapsed = u64::from(n) * gap;
            let now = from + elapsed;
            engine.note_proven(core::time::Duration::from_secs(now), mac(2), 0);
            if feed_reflooded(engine, now, &ogm_via(2, 2, first + n, 255)) {
                return elapsed;
            }
        }
        panic!("never re-flooded");
    }

    /// A node that restarts soon after it booted counts from one against a
    /// high-water inside [`crate::OGM_SEQNO_REORDER_TOLERANCE`], so none of its
    /// OGMs is implausible. They must be evidence all the same: at the default
    /// `i_max` the counter takes minutes to climb past the old value, and
    /// until it does nothing behind this node has a route to it.
    #[test]
    fn an_originator_that_restarts_soon_after_boot_is_reflooded_within_the_reset_protection() {
        let mut engine = proving_engine();
        engine.note_proven(core::time::Duration::ZERO, mac(2), 0);
        assert!(feed_reflooded(&mut engine, 0, &ogm_via(2, 2, 14, 255)));

        let took = secs_until_reflooded(&mut engine, 1, 1, 8);
        assert!(
            took <= crate::OGM_SEQNO_RESET_PROTECTION.as_secs() + 8,
            "took {took} s"
        );
    }

    /// A run that opens implausibly far back must still complete once it has
    /// climbed into the reorder tolerance. A relay past the first hop always
    /// meets a restart this way: the hop before it holds the first numbers
    /// back, so what arrives has already climbed part of the way.
    #[test]
    fn a_restart_run_that_climbs_into_the_reorder_tolerance_still_completes() {
        let mut engine = proving_engine();
        engine.note_proven(core::time::Duration::ZERO, mac(2), 0);
        assert!(feed_reflooded(&mut engine, 0, &ogm_via(2, 2, 32, 255)));

        let took = secs_until_reflooded(&mut engine, 1, 13, 8);
        assert!(
            took <= crate::OGM_SEQNO_RESET_PROTECTION.as_secs() + 8,
            "took {took} s"
        );
    }

    /// Stragglers a redundant mesh delivers late never move the high-water,
    /// however long they keep coming, as long as they bring nothing newer than
    /// the one that opened the run.
    #[test]
    fn repeated_stragglers_do_not_rewind_the_ogm_high_water() {
        let mut engine = proving_engine();
        engine.note_proven(core::time::Duration::ZERO, mac(2), 0);
        assert!(feed_reflooded(&mut engine, 0, &ogm_via(2, 2, 100, 255)));

        for now in (1..120).step_by(5) {
            engine.note_proven(core::time::Duration::from_secs(now), mac(2), 0);
            assert!(!feed_reflooded(&mut engine, now, &ogm_via(2, 2, 99, 255)));
            assert!(!feed_reflooded(&mut engine, now, &ogm_via(2, 2, 100, 255)));
            assert_eq!(ogm_high_water(&engine, 2), Some(100));
        }
    }

    /// An unanswered challenge must be retried promptly, and only slow down if
    /// it keeps going unanswered.
    ///
    /// The regression this pins: the retry backoff was a flat
    /// [`seed_interval`](BatmanEngine::seed_interval) — the OGM `i_max`, the
    /// *configured worst case* — so a challenge lost for any reason was not
    /// retried for a full `i_max` even while the mesh was still emitting OGMs
    /// every second. That is not a corner case: a node's **first** challenge
    /// routinely races the lazy certificate exchange and is dropped by a peer
    /// that does not hold this node's certificate yet, which is exactly when
    /// the mesh is at `i_min` and a retry would be nearly free. Measured on
    /// the three-node sim, the hub challenged once at t=1.39 s, again at
    /// t=142.17 s, and carried no traffic in between.
    ///
    /// Retrying from `i_min` and doubling keeps the steady-state cost
    /// unchanged — a neighbor that never answers still settles at one frame
    /// per `seed_interval`, the rate the duty-cycle budget in
    /// `docs/design/implemented/09-mesh-auth-gaps.md` was written against.
    #[test]
    fn an_unanswered_challenge_is_retried_on_an_exponential_backoff() {
        let mut engine = proving_engine();
        engine.configure_interface_ogm(
            0,
            core::time::Duration::from_secs(1),
            core::time::Duration::from_secs(128),
            core::time::Duration::ZERO,
        );
        feed(&mut engine, 0, &ogm_via(2, 2, 1, 255));

        // A freshly discovered path is challenged at once.
        let mut at = core::time::Duration::ZERO;
        assert_eq!(
            engine.challenge_candidates(at).next(),
            Some(mac(2)),
            "a newly discovered path is challenged immediately"
        );
        engine.note_challenged(at, mac(2));

        // Unanswered: the retry falls due after `i_min`, not `i_max`.
        assert_eq!(
            engine
                .challenge_candidates(core::time::Duration::from_millis(500))
                .next(),
            None,
            "still inside the first backoff"
        );
        at = core::time::Duration::from_millis(1_500);
        assert_eq!(
            engine.challenge_candidates(at).next(),
            Some(mac(2)),
            "retried one i_min after the unanswered attempt, not one i_max"
        );
        engine.note_challenged(at, mac(2));

        // Still unanswered: the next wait is twice as long.
        assert_eq!(
            engine
                .challenge_candidates(at + core::time::Duration::from_millis(1_500))
                .next(),
            None,
            "the second backoff is longer than the first"
        );
        at += core::time::Duration::from_millis(2_500);
        assert_eq!(
            engine.challenge_candidates(at).next(),
            Some(mac(2)),
            "retried again after 2 x i_min"
        );
    }

    /// The doubling stops at `seed_interval()`, so a neighbor that never
    /// answers costs exactly what it cost before this backoff existed: one
    /// challenge per interval, forever. Without a cap the retry would drift
    /// past the point at which the proof itself lapses.
    #[test]
    fn the_challenge_backoff_is_capped_at_the_seed_interval() {
        let mut engine = proving_engine();
        engine.configure_interface_ogm(
            0,
            core::time::Duration::from_secs(1),
            core::time::Duration::from_secs(128),
            core::time::Duration::ZERO,
        );
        feed(&mut engine, 0, &ogm_via(2, 2, 1, 255));

        // Twenty unanswered attempts: 2^20 x i_min would be ~12 days uncapped.
        let mut at = core::time::Duration::ZERO;
        for _ in 0..20 {
            engine.note_challenged(at, mac(2));
            at += core::time::Duration::from_secs(200);
        }
        engine.note_challenged(at, mac(2));

        assert_eq!(
            engine
                .challenge_candidates(at + core::time::Duration::from_secs(127))
                .next(),
            None,
            "still inside the capped backoff"
        );
        assert_eq!(
            engine
                .challenge_candidates(at + core::time::Duration::from_secs(129))
                .next(),
            Some(mac(2)),
            "the backoff caps at seed_interval rather than doubling without bound"
        );
    }

    /// A neighbor that answers starts over: the next time its proof needs
    /// renewing, the first retry is an `i_min` away again, not wherever the
    /// backoff had climbed to. Otherwise one bad patch would permanently
    /// slow every future renewal of an otherwise healthy peer.
    #[test]
    fn proving_resets_the_challenge_backoff() {
        let mut engine = proving_engine();
        engine.configure_interface_ogm(
            0,
            core::time::Duration::from_secs(1),
            core::time::Duration::from_secs(128),
            core::time::Duration::ZERO,
        );
        feed(&mut engine, 0, &ogm_via(2, 2, 1, 255));

        // Four misses, so the backoff has grown to 8 x i_min.
        let mut at = core::time::Duration::ZERO;
        for _ in 0..4 {
            engine.note_challenged(at, mac(2));
            at += core::time::Duration::from_secs(60);
        }
        // Then it answers.
        engine.note_proven(at, mac(2), 0);

        // Once the proof is due for renewal again, the first retry after an
        // unanswered attempt is back to one i_min.
        at += core::time::Duration::from_secs(200);
        engine.note_challenged(at, mac(2));
        assert_eq!(
            engine
                .challenge_candidates(at + core::time::Duration::from_millis(1_500))
                .next(),
            Some(mac(2)),
            "an answered challenge resets the backoff to i_min"
        );
    }

    /// How long until the soonest challenge falls due — what a driver sleeps
    /// on so a proof is not welded to the OGM schedule.
    ///
    /// Before this existed, `poll_due_challenges` ran only on the OGM /
    /// keep-alive timer arm, so a newly discovered originator waited for the
    /// next Trickle deadline (up to `i_max`) before it was challenged at all,
    /// and a retry whose backoff had already expired waited there too.
    #[test]
    fn a_due_challenge_has_its_own_deadline() {
        let mut engine = proving_engine();
        engine.configure_interface_ogm(
            0,
            core::time::Duration::from_secs(1),
            core::time::Duration::from_secs(128),
            core::time::Duration::ZERO,
        );

        assert_eq!(
            engine.next_challenge_after(core::time::Duration::ZERO, |_| true),
            None,
            "nothing to challenge, so nothing to wake for"
        );

        feed(&mut engine, 0, &ogm_via(2, 2, 1, 255));
        assert_eq!(
            engine.next_challenge_after(core::time::Duration::ZERO, |_| true),
            Some(core::time::Duration::ZERO),
            "a freshly discovered path is due at once, not at the next OGM"
        );

        engine.note_challenged(core::time::Duration::ZERO, mac(2));
        assert_eq!(
            engine.next_challenge_after(core::time::Duration::ZERO, |_| true),
            Some(core::time::Duration::from_secs(1)),
            "after an attempt, due one i_min later — the retry backoff, not i_max"
        );

        engine.note_proven(core::time::Duration::ZERO, mac(2), 0);
        assert_eq!(
            engine.next_challenge_after(core::time::Duration::ZERO, |_| true),
            Some(core::time::Duration::from_secs(128)),
            "a proven neighbor is next due when its proof needs refreshing"
        );
    }

    /// A neighbour refused for not delivering is used only while nothing better
    /// is: a proven one takes over at once, however low its TQ.
    #[test]
    fn a_refused_next_hop_yields_to_any_that_delivers() {
        let now = core::time::Duration::ZERO;
        let mut engine = proving_engine();
        feed(&mut engine, 0, &ogm_via(4, 2, 1, 255));
        engine.note_proven(now, mac(2), 0);
        engine.note_refused(now, mac(2), true);
        assert_eq!(engine.next_hop(now, mac(4)), Some(mac(2)), "the only way");

        feed(&mut engine, 0, &ogm_via(4, 3, 1, 100));
        engine.note_proven(now, mac(3), 0);
        assert_eq!(engine.next_hop(now, mac(4)), Some(mac(3)));

        engine.note_refused(now, mac(2), false);
        assert_eq!(engine.next_hop(now, mac(4)), Some(mac(2)));
    }

    /// The same OGM as [`ogm_via`] makes, having come `hops` hops from its
    /// originator.
    fn ogm_after(orig: u8, src: u8, seqno: u32, tq: u8, hops: u8) -> Vec<u8> {
        let mut ogm = ogm_via(orig, src, seqno, tq);
        // Behind the link header: two addresses and an ethertype.
        ogm[14 + core::mem::offset_of!(BatmanOgmPacket, ttl)] = EMIT_TTL - hops;
        ogm
    }

    /// [`ogm_after`] at TQ 0, relayed by a node that says it gave the route up:
    /// its `RouteVia` record carries the mark of node `by` (design 73 §3.1).
    fn ogm_given_up(orig: u8, src: u8, seqno: u32, hops: u8, by: u8) -> Vec<u8> {
        let mut ogm = ogm_after(orig, src, seqno, 0, hops);
        let mut tail = [0u8; 16];
        let len = crate::wire::stamp_route_via(
            &[],
            &mut tail,
            mac(by),
            crate::wire::route_given_up_by(mac(by)),
        )
        .unwrap();
        ogm[14 + core::mem::offset_of!(BatmanOgmPacket, tvlv_len)..][..2]
            .copy_from_slice(&(len as u16).to_be_bytes());
        ogm.extend_from_slice(&tail[..len]);
        ogm
    }

    /// At TQ 0 after a few hops, some node on the way offers the route only as
    /// a last resort, and that node may be this one. Moving to it from a
    /// refused next hop would close a loop that nothing ends, since no offer
    /// can go below 0.
    #[test]
    fn a_refused_next_hop_does_not_yield_to_a_last_resort() {
        let now = core::time::Duration::ZERO;
        let mut engine = proving_engine();
        for via in [2, 3] {
            engine.note_proven(now, mac(via), 0);
        }
        engine.note_refused(now, mac(2), true);
        feed(&mut engine, 0, &ogm_given_up(4, 3, 1, 3, 3));
        assert_eq!(engine.next_hop(now, mac(4)), Some(mac(3)), "the only way");

        feed(&mut engine, 0, &ogm_after(4, 2, 1, 255, 1));
        assert_eq!(engine.next_hop(now, mac(4)), Some(mac(2)));
    }

    /// A long way also reads TQ 0, and there the hops explain it. It is a real
    /// way, so a refused next hop does yield to it.
    #[test]
    fn a_refused_next_hop_yields_to_a_long_way() {
        let now = core::time::Duration::ZERO;
        let mut engine = proving_engine();
        for via in [2, 3] {
            engine.note_proven(now, mac(via), 0);
        }
        engine.note_refused(now, mac(2), true);
        feed(&mut engine, 0, &ogm_after(4, 2, 1, 255, 1));
        feed(&mut engine, 0, &ogm_after(4, 3, 1, 0, 30));
        assert_eq!(engine.next_hop(now, mac(4)), Some(mac(3)));
    }

    /// What a neighbour offered while this node used the refused one may have
    /// been built on this node's own advert, or on the same relay that every
    /// node here is refusing now. Only an offer of the newest number that beats
    /// what this node advertised is free of that, so until one comes the refused
    /// neighbour stays in use (design 47 §11).
    #[test]
    fn a_refused_next_hop_does_not_yield_to_an_offer_that_may_lead_back() {
        let now = core::time::Duration::ZERO;
        let mut engine = proving_engine();
        engine.configure_interface_ogm(0, I_MIN, I_MAX, now);
        for via in [2, 3] {
            engine.note_proven(now, mac(via), 0);
        }
        feed(&mut engine, 0, &ogm_via(4, 2, 1, 200));
        let ogm = ogm_via(4, 1, 1, 190);
        engine.note_reflooded(now, &ogm[14..]);
        feed(&mut engine, 0, &ogm_via(4, 3, 1, 190));
        engine.note_refused(now, mac(2), true);
        assert_eq!(engine.next_hop(now, mac(4)), Some(mac(2)), "a poorer offer");

        feed(&mut engine, 1, &ogm_via(4, 2, 2, 200));
        let now = core::time::Duration::from_secs(1);
        assert_eq!(engine.next_hop(now, mac(4)), Some(mac(2)), "an old offer");

        feed(&mut engine, 1, &ogm_via(4, 3, 2, 190));
        assert_eq!(engine.next_hop(now, mac(4)), Some(mac(3)), "a new number");
    }

    /// The same when a neighbour this node cannot use hears each number before
    /// the refused one brings it. That number brings no route, so the refused
    /// next hop is still as current as any.
    #[test]
    fn a_number_heard_one_way_does_not_free_a_refused_next_hop() {
        let now = core::time::Duration::ZERO;
        let mut engine = proving_engine();
        for via in [2, 3] {
            engine.note_proven(now, mac(via), 0);
        }
        feed(&mut engine, 0, &ogm_via(4, 2, 1, 200));
        engine.note_reflooded(now, &ogm_via(4, 1, 1, 190)[14..]);
        feed(&mut engine, 0, &ogm_via(4, 3, 1, 190));
        engine.note_refused(now, mac(2), true);

        feed(&mut engine, 0, &ogm_via(4, 6, 2, 255));
        assert_eq!(engine.next_hop(now, mac(4)), Some(mac(2)), "a poorer offer");
        feed(&mut engine, 0, &ogm_via(4, 2, 2, 200));
        feed(&mut engine, 0, &ogm_via(4, 6, 3, 255));
        assert_eq!(engine.next_hop(now, mac(4)), Some(mac(2)), "an old offer");

        feed(&mut engine, 0, &ogm_via(4, 3, 3, 190));
        assert_eq!(engine.next_hop(now, mac(4)), Some(mac(3)), "a new number");
    }

    /// An engine that uses neighbour 3's route to originator 4, and refuses
    /// neighbour 2. The number both last brought is 1.
    fn engine_refusing_2_for_3() -> BatmanEngine<4> {
        let now = core::time::Duration::ZERO;
        let mut engine = proving_engine();
        engine.configure_interface_ogm(0, I_MIN, I_MAX, now);
        for via in [2, 3, 5] {
            engine.note_proven(now, mac(via), 0);
        }
        engine.note_refused(now, mac(2), true);
        feed(&mut engine, 0, &ogm_via(4, 3, 1, 200));
        feed(&mut engine, 0, &ogm_via(4, 2, 1, 255));
        assert_eq!(engine.next_hop(now, mac(4)), Some(mac(3)));
        engine
    }

    /// A wormhole is faster than the honest way, so its copy of each number
    /// comes first. Passing that on as worthless would tell the neighbours that
    /// this node has no way there, and send them back to the wormhole. The
    /// number goes out once, when the honest copy comes.
    #[test]
    fn a_refused_neighbours_copy_does_not_stand_in_for_a_better_one() {
        let mut engine = engine_refusing_2_for_3();
        for seqno in 2..10 {
            assert_eq!(
                reflood_claim(&mut engine, 0, &ogm_via(4, 2, seqno, 255)),
                None
            );
            assert_eq!(
                reflood_claim(&mut engine, 0, &ogm_via(4, 3, seqno, 200)),
                Some((Some(mac(3)), 190))
            );
            assert_eq!(
                reflood_claim(&mut engine, 0, &ogm_via(4, 5, seqno, 200)),
                None,
                "each number goes out once"
            );
        }
    }

    /// If the better copy does not come for three numbers, the route in use may
    /// lead back here. Three nodes that all refuse their one relay could hand
    /// its TQ round, each time under a new number, and send their data round
    /// with it. So the next one is passed on, at TQ 0 and not at the TQ of a
    /// route learned from an older number.
    #[test]
    fn a_refused_neighbours_copy_is_passed_on_at_zero_if_no_better_one_comes() {
        let mut engine = engine_refusing_2_for_3();
        for seqno in 2..5 {
            assert_eq!(
                reflood_claim(&mut engine, 0, &ogm_via(4, 2, seqno, 255)),
                None
            );
        }
        assert_eq!(
            reflood_claim(&mut engine, 0, &ogm_via(4, 2, 5, 255)),
            Some((Some(mac(3)), 0))
        );
    }

    /// Neighbour 5 refuses the wormhole, and passes on its copy at TQ 0. That
    /// reaches this node before the honest copy does. Passed on, it would come
    /// back to 5 as "the honest way was given up". It waits like the wormhole's
    /// own copy, and for as many numbers.
    #[test]
    fn a_route_given_up_does_not_stand_in_for_a_better_one() {
        let mut engine = engine_refusing_2_for_3();
        for seqno in 2..10 {
            let given_up = ogm_given_up(4, 5, seqno, 2, 5);
            assert_eq!(reflood_claim(&mut engine, 0, &given_up), None);
            assert_eq!(
                reflood_claim(&mut engine, 0, &ogm_via(4, 3, seqno, 200)),
                Some((Some(mac(3)), 190))
            );
        }
        for seqno in 10..13 {
            let given_up = ogm_given_up(4, 5, seqno, 2, 5);
            assert_eq!(reflood_claim(&mut engine, 0, &given_up), None);
        }
        assert_eq!(
            reflood_claim(&mut engine, 0, &ogm_given_up(4, 5, 13, 2, 5)),
            Some((Some(mac(3)), 0))
        );
    }

    /// A neighbour we send no data to brings every number first. Its copies are
    /// not passed on, so they neither end the wait for a better one nor make it
    /// start again.
    #[test]
    fn a_neighbour_that_gets_no_data_does_not_change_how_long_a_copy_waits() {
        let mut engine = engine_refusing_2_for_3();
        engine.set_sends_data(1, false);
        engine.note_proven(core::time::Duration::ZERO, mac(5), 1);

        for seqno in 2..5 {
            for via in [5, 2, 5] {
                let copy = ogm_via(4, via, seqno, 255);
                assert_eq!(reflood_claim(&mut engine, 0, &copy), None);
            }
        }
        assert_eq!(reflood_claim(&mut engine, 0, &ogm_via(4, 5, 5, 255)), None);
        assert_eq!(
            reflood_claim(&mut engine, 0, &ogm_via(4, 2, 5, 255)),
            Some((Some(mac(3)), 0))
        );
    }

    /// The same for a neighbour that has not proven itself. The wait is counted
    /// in numbers, whoever brought them first.
    #[test]
    fn an_unproven_neighbour_does_not_change_how_long_a_copy_waits() {
        let mut engine = engine_refusing_2_for_3();
        for seqno in 2..5 {
            for via in [6, 2, 6] {
                let copy = ogm_via(4, via, seqno, 255);
                assert_eq!(reflood_claim(&mut engine, 0, &copy), None);
            }
        }
        assert_eq!(reflood_claim(&mut engine, 0, &ogm_via(4, 6, 5, 255)), None);
        assert_eq!(
            reflood_claim(&mut engine, 0, &ogm_via(4, 2, 5, 255)),
            Some((Some(mac(3)), 0))
        );
    }

    /// Two copies that both wait are one number.
    #[test]
    fn a_number_two_neighbours_gave_up_counts_once() {
        let mut engine = engine_refusing_2_for_3();
        for seqno in 2..5 {
            let given_up = ogm_given_up(4, 5, seqno, 2, 5);
            assert_eq!(reflood_claim(&mut engine, 0, &given_up), None);
            let refused = ogm_via(4, 2, seqno, 255);
            assert_eq!(reflood_claim(&mut engine, 0, &refused), None);
        }
        assert_eq!(
            reflood_claim(&mut engine, 0, &ogm_via(4, 2, 5, 255)),
            Some((Some(mac(3)), 0))
        );
    }

    /// A wormhole can repeat genuine bytes as often as it likes, and a relay
    /// heard on two links brings each number twice. Neither shortens the wait.
    #[test]
    fn repeated_copies_of_a_number_count_once() {
        let copies: [fn(u32) -> Vec<u8>; 2] = [
            |seqno| ogm_via(4, 2, seqno, 255),
            |seqno| ogm_given_up(4, 5, seqno, 2, 5),
        ];
        for copy in copies {
            let mut engine = engine_refusing_2_for_3();
            for seqno in 2..10 {
                for _ in 0..5 {
                    assert_eq!(reflood_claim(&mut engine, 0, &copy(seqno)), None);
                }
                assert_eq!(
                    reflood_claim(&mut engine, 0, &ogm_via(4, 3, seqno, 200)),
                    Some((Some(mac(3)), 190))
                );
            }
            // Three numbers still end it, however often each came.
            for seqno in 10..13 {
                for _ in 0..5 {
                    assert_eq!(reflood_claim(&mut engine, 0, &copy(seqno)), None);
                }
            }
            assert_eq!(
                reflood_claim(&mut engine, 0, &copy(13)),
                Some((Some(mac(3)), 0))
            );
        }
    }

    /// The same where other neighbours hold the four path slots, so the
    /// record has no path that shows the refused one brought the number.
    #[test]
    fn repeated_copies_count_once_from_a_neighbour_without_a_path() {
        let now = core::time::Duration::ZERO;
        // Room for a proof of each of the five neighbours.
        let mut engine = crate::two_way(BatmanEngine::<8>::new(mac(1)));
        engine.set_require_proof(true);
        engine.configure_interface_ogm(0, I_MIN, I_MAX, now);
        for via in [2, 3, 5, 6, 7] {
            engine.note_proven(now, mac(via), 0);
        }
        engine.note_refused(now, mac(2), true);
        for via in [3, 5, 6, 7] {
            feed(&mut engine, 0, &ogm_via(4, via, 1, 200));
        }
        let via = engine.next_hop(now, mac(4)).unwrap();
        for _ in 0..5 {
            assert_eq!(reflood_claim(&mut engine, 0, &ogm_via(4, 2, 2, 100)), None);
        }
        let record = engine.originator_table.get(&mac(4)).unwrap();
        assert!(record.paths.iter().all(|p| p.neighbor_ident != mac(2)));
        assert_eq!(
            reflood_claim(&mut engine, 0, &ogm_via(4, via.0[5], 2, 200)),
            Some((Some(via), 190))
        );
    }

    /// An originator with four radios numbers them from one counter, so a node
    /// that hears one of them sees every fourth number. The three between were
    /// never held back, and must not use up the wait. This is why `withheld` is
    /// not `unflooded`.
    #[test]
    fn numbers_never_heard_do_not_shorten_the_wait() {
        let mut engine = engine_refusing_2_for_3();
        for seqno in (5..40).step_by(4) {
            assert_eq!(
                reflood_claim(&mut engine, 0, &ogm_via(4, 2, seqno, 255)),
                None
            );
            assert_eq!(
                reflood_claim(&mut engine, 0, &ogm_via(4, 3, seqno, 200)),
                Some((Some(mac(3)), 190))
            );
        }
    }

    /// A refused next hop still carries data. Where it is the only way its copy
    /// goes out at once, at TQ 0, also when an unproven neighbour was first.
    #[test]
    fn a_refused_only_way_is_passed_on_at_zero() {
        let now = core::time::Duration::ZERO;
        let mut engine = proving_engine();
        engine.configure_interface_ogm(0, I_MIN, I_MAX, now);
        engine.note_proven(now, mac(2), 0);
        engine.note_refused(now, mac(2), true);
        for seqno in 1..6 {
            let unproven = ogm_via(4, 6, seqno, 255);
            assert_eq!(reflood_claim(&mut engine, 0, &unproven), None);
            assert_eq!(
                reflood_claim(&mut engine, 0, &ogm_via(4, 2, seqno, 200)),
                Some((Some(mac(2)), 0))
            );
        }
    }

    /// A number that waits for a better copy sends nothing, so what this node
    /// last offered still binds its choice, until the wait ends.
    #[test]
    fn a_withheld_number_keeps_the_bound_of_the_last_reflood() {
        let now = core::time::Duration::ZERO;
        let mut engine = engine_refusing_2_for_3();
        assert_eq!(
            reflood_claim(&mut engine, 0, &ogm_via(4, 3, 2, 200)),
            Some((Some(mac(3)), 190))
        );
        engine.note_reflooded(now, &ogm_via(4, 1, 2, 190)[14..]);
        feed(&mut engine, 0, &ogm_via(4, 5, 2, 190));
        let record = engine.originator_table.get_mut(&mac(4)).unwrap();
        let path = record.paths.iter_mut().find(|p| p.neighbor_ident == mac(3));
        path.unwrap().last_tq = 100;

        for seqno in 3..6 {
            assert_eq!(
                reflood_claim(&mut engine, 0, &ogm_via(4, 2, seqno, 255)),
                None
            );
            assert_eq!(engine.next_hop(now, mac(4)), Some(mac(3)), "{seqno}");
            assert_eq!(engine.lookup_route(mac(4)), Some(mac(3)), "{seqno}");
        }
        // The wait is over, and the number goes out at TQ 0.
        assert_eq!(
            reflood_claim(&mut engine, 0, &ogm_via(4, 2, 6, 255)),
            Some((Some(mac(5)), 0))
        );
    }

    /// Where the only way has been given up, the nodes behind it still need to
    /// hear of it, so it is passed on at once.
    #[test]
    fn a_route_given_up_is_passed_on_at_once_if_it_is_the_only_one() {
        let now = core::time::Duration::ZERO;
        let mut engine = proving_engine();
        engine.configure_interface_ogm(0, I_MIN, I_MAX, now);
        engine.note_proven(now, mac(5), 0);
        for (seqno, tq) in [(1, 200), (2, 0), (3, 0)] {
            assert_eq!(
                reflood_claim(&mut engine, 0, &ogm_after(4, 5, seqno, tq, 2)),
                Some((Some(mac(5)), tq.saturating_sub(crate::HOP_PENALTY)))
            );
        }
    }

    /// A wormhole delivers every advert, so an honest path that lost two is late
    /// beside it. That is no reason to go back to it while the honest neighbour
    /// is there. It is one once that neighbour has fallen silent.
    #[test]
    fn a_refused_neighbour_makes_only_a_silent_one_late() {
        for (alive, expected) in [(true, 3), (false, 2)] {
            let mut engine = engine_refusing_2_for_3();
            feed(&mut engine, 10, &ogm_via(4, 2, 2, 255));
            if alive {
                feed(&mut engine, 18, &ogm_via(3, 3, 1, 255));
            }
            feed(&mut engine, 20, &ogm_via(4, 2, 3, 255));
            let now = core::time::Duration::from_secs(20);
            assert_eq!(engine.next_hop(now, mac(4)), Some(mac(expected)));
        }
    }

    /// A neighbour we send no data to can bring every number first, as a
    /// wormhole does, and must not make the honest path late beside it either:
    /// that put the refused one ahead of it (wf-jcoh). Once the honest
    /// neighbour has fallen silent it is late again.
    #[test]
    fn a_neighbour_that_gets_no_data_makes_only_a_silent_one_late() {
        for (alive, expected) in [(true, 3), (false, 2)] {
            let mut engine = engine_refusing_2_for_3();
            engine.set_sends_data(1, false);
            engine.note_proven(core::time::Duration::ZERO, mac(5), 1);
            feed(&mut engine, 10, &ogm_via(4, 5, 2, 255));
            if alive {
                feed(&mut engine, 18, &ogm_via(3, 3, 1, 255));
            }
            feed(&mut engine, 20, &ogm_via(4, 5, 3, 255));
            let now = core::time::Duration::from_secs(20);
            assert_eq!(
                engine.next_hop(now, mac(4)),
                Some(mac(expected)),
                "alive: {alive}"
            );
        }
    }

    /// Four refused neighbours fill the record. They must not keep out one that
    /// delivers, or this node would never leave them.
    #[test]
    fn refused_neighbours_cannot_fill_a_record() {
        let now = core::time::Duration::ZERO;
        let mut engine = proving_engine();
        for via in 2..=5 {
            feed(&mut engine, 0, &ogm_via(9, via, 1, 255));
            engine.note_proven(now, mac(via), 0);
            engine.note_refused(now, mac(via), true);
        }
        engine.note_proven(now, mac(6), 0);
        feed(&mut engine, 0, &ogm_via(9, 6, 1, 100));

        assert_eq!(engine.next_hop(now, mac(9)), Some(mac(6)));
    }

    /// Once proven, the same path is selectable by both routes.
    #[test]
    fn a_proven_next_hop_becomes_selectable() {
        let mut engine = proving_engine();
        feed(&mut engine, 0, &ogm_via(2, 2, 1, 255));
        engine.note_proven(core::time::Duration::ZERO, mac(2), 0);

        assert_eq!(
            engine.next_hop(core::time::Duration::ZERO, mac(2)),
            Some(mac(2))
        );
        assert_eq!(engine.lookup_route(mac(2)), Some(mac(2)));
    }

    /// A proof is not permanent. Past its budget the path stops being
    /// selectable again, so a neighbor that has gone away — or an attacker who
    /// stopped relaying — cannot hold a route open forever.
    #[test]
    fn a_lapsed_proof_demotes_the_path() {
        let mut engine = proving_engine();
        feed(&mut engine, 0, &ogm_via(2, 2, 1, 255));
        engine.note_proven(core::time::Duration::ZERO, mac(2), 0);
        assert!(
            engine
                .next_hop(core::time::Duration::ZERO, mac(2))
                .is_some()
        );

        // Past MAX_MISSED_PROOFS x the seeded interval.
        let late = core::time::Duration::from_secs(u64::from(crate::MAX_MISSED_PROOFS) + 2);
        feed(&mut engine, late.as_secs(), &ogm_via(2, 2, 2, 255));
        assert_eq!(
            engine.next_hop(late, mac(2)),
            None,
            "a lapsed proof must stop carrying the route"
        );
    }

    /// Timeout falls back rather than dropping: a worse but proven path beats
    /// a better unproven one, which is what keeps a mesh routing while a
    /// candidate is still being challenged.
    #[test]
    fn an_unproven_better_path_loses_to_a_proven_worse_one() {
        let mut engine = proving_engine();
        // orig 4 heard via neighbor 2 (weak) and neighbor 3 (strong).
        feed(&mut engine, 0, &ogm_via(4, 2, 1, 100));
        feed(&mut engine, 0, &ogm_via(4, 3, 1, 255));
        engine.note_proven(core::time::Duration::ZERO, mac(2), 0);

        assert_eq!(
            engine.next_hop(core::time::Duration::ZERO, mac(4)),
            Some(mac(2)),
            "the proven path carries traffic even though its TQ is lower"
        );
        assert_eq!(engine.lookup_route(mac(4)), Some(mac(2)));
    }

    /// An unauthenticated mesh has no pairwise keys, so nothing could ever be
    /// proven. Requiring proof there would break every route — the gate is off
    /// unless the router turns it on.
    #[test]
    fn proof_is_not_required_when_the_mesh_is_unauthenticated() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        feed(&mut engine, 0, &ogm_via(2, 2, 1, 255));

        assert_eq!(
            engine.next_hop(core::time::Duration::ZERO, mac(2)),
            Some(mac(2))
        );
        assert_eq!(engine.lookup_route(mac(2)), Some(mac(2)));
    }

    /// A next-hop proof frame is the router's business, not the engine's: the
    /// nonce and tag are checked against pairwise key material the engine has
    /// no dependency on. The engine's only job is to make sure one never
    /// *moves* — neither forwarded toward a destination nor re-flooded — since
    /// a proof that the mesh could relay for an attacker would defeat itself.
    #[test]
    fn next_hop_proof_frames_are_consumed_never_routed() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        let mut tx = [0u8; 64];

        for packet_type in [
            crate::wire::BatmanPacketType::NextHopChallenge,
            crate::wire::BatmanPacketType::NextHopResponse,
        ] {
            let mut data = Vec::new();
            data.extend_from_slice(mac(1).as_bytes());
            data.extend_from_slice(mac(2).as_bytes());
            data.extend_from_slice(&ETH_P_BATMAN.to_be_bytes());
            data.push(packet_type.as_u8());
            data.push(5);
            data.extend_from_slice(&[0xAB; 16]); // nonce or tag body
            let frame = LinkFrame::ref_from_prefix(&data).unwrap().0;

            let mut reply: LinkFrameDataMut<'_> = (&mut tx[..]).into();
            let action =
                engine.handle_rx(core::time::Duration::ZERO, frame, None, &mut reply, &mut ());
            assert!(
                matches!(action, RoutingAction::Consumed),
                "{packet_type:?} must not be routed by the engine"
            );
            assert_eq!(reply.protocol, 0, "{packet_type:?} must not be forwarded");
        }
    }

    /// A revoked neighbor's next-hop proof state must not survive the
    /// revocation, or it could keep carrying data on the strength of a proof
    /// answered before it was revoked, for up to `MAX_MISSED_PROOFS` proof
    /// cycles.
    #[test]
    fn revoking_an_originator_also_drops_its_proof_state() {
        let mut engine = proving_engine();
        engine.note_proven(core::time::Duration::ZERO, mac(2), 0);
        engine.note_challenged(core::time::Duration::ZERO, mac(2));
        assert!(engine.proven.contains_key(&mac(2)));
        assert!(engine.challenged.contains_key(&mac(2)));

        engine.revoke_originators(core::iter::once(mac(2)));

        assert!(
            !engine.proven.contains_key(&mac(2)),
            "a revoked neighbor's proof must not survive its revocation"
        );
        assert!(
            !engine.challenged.contains_key(&mac(2)),
            "a revoked neighbor's challenge state must not survive its revocation"
        );
    }

    /// A keep-alive is never forwarded or delivered locally — always
    /// `Consumed`, with an untouched reply buffer.
    #[test]
    fn handle_rx_keepalive_is_consumed_never_forwarded() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        let mut tx = [0u8; 64];
        let frame = keepalive_frame(2, 1);
        let parsed = LinkFrame::ref_from_prefix(&frame).unwrap().0;
        let mut reply: LinkFrameDataMut<'_> = (&mut tx[..]).into();
        let action = engine.handle_rx(
            core::time::Duration::ZERO,
            parsed,
            None,
            &mut reply,
            &mut (),
        );
        assert!(matches!(action, RoutingAction::Consumed));
        assert_eq!(reply.protocol, 0);
    }

    /// Once the keep-alive table is at capacity, a heartbeat from a new
    /// neighbor evicts the least-recently-heard entry rather than being
    /// dropped — mirroring `test_full_table_evicts_least_recently_heard`'s
    /// coverage of the (separate) originator table's own eviction.
    #[test]
    fn keepalive_table_evicts_least_recently_heard_when_full() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        let mut tx = [0u8; 64];

        // Fill the keep-alive table to capacity (4 neighbors), each first
        // heard at a distinct, increasing time. Each neighbor needs an OGM
        // first — a keep-alive is only accepted for a known originator.
        for (i, src) in (10..14).enumerate() {
            let t = core::time::Duration::from_secs(i as u64);
            let ogm = ogm_frame(src, 1, 1);
            let parsed_ogm = LinkFrame::ref_from_prefix(&ogm).unwrap().0;
            let mut ogm_reply: LinkFrameDataMut<'_> = (&mut tx[..]).into();
            engine.handle_rx(t, parsed_ogm, None, &mut ogm_reply, &mut ());

            let frame = keepalive_frame(src, 1);
            let parsed = LinkFrame::ref_from_prefix(&frame).unwrap().0;
            let mut reply: LinkFrameDataMut<'_> = (&mut tx[..]).into();
            engine.handle_rx(t, parsed, None, &mut reply, &mut ());
        }
        assert_eq!(engine.keepalive.len(), 4);
        assert!(engine.keepalive.contains_key(&mac(10)));

        // A new neighbor's heartbeat must be admitted, evicting the
        // least-recently-heard entry (neighbor 10, heard at t=0).
        let t = core::time::Duration::from_secs(100);
        let ogm = ogm_frame(20, 1, 1);
        let parsed_ogm = LinkFrame::ref_from_prefix(&ogm).unwrap().0;
        let mut ogm_reply: LinkFrameDataMut<'_> = (&mut tx[..]).into();
        engine.handle_rx(t, parsed_ogm, None, &mut ogm_reply, &mut ());

        let frame = keepalive_frame(20, 1);
        let parsed = LinkFrame::ref_from_prefix(&frame).unwrap().0;
        let mut reply: LinkFrameDataMut<'_> = (&mut tx[..]).into();
        engine.handle_rx(t, parsed, None, &mut reply, &mut ());

        assert_eq!(engine.keepalive.len(), 4, "table stays at capacity");
        assert!(
            !engine.keepalive.contains_key(&mac(10)),
            "the least-recently-heard neighbor must be evicted"
        );
        assert!(
            engine.keepalive.contains_key(&mac(20)),
            "the new neighbor must be admitted"
        );
    }

    /// `produce_keepalive` writes the minimal 2-byte packet with the correct
    /// type tag and version.
    #[test]
    fn produce_keepalive_writes_minimal_packet() {
        let engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        let mut buf = [0xffu8; 64];
        let produced = engine
            .produce_keepalive(&mut buf)
            .expect("buffer is plenty");
        assert_eq!(produced.len(), 2);
        assert_eq!(
            produced[0],
            crate::wire::BatmanPacketType::Keepalive.as_u8()
        );
        assert_eq!(produced[1], BATMAN_VERSION);
    }

    /// A buffer too small for the (2-byte) header yields `None` rather than
    /// panicking or writing a truncated packet.
    #[test]
    fn produce_keepalive_none_when_buffer_too_small() {
        let engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        let mut buf = [0u8; 1];
        assert_eq!(engine.produce_keepalive(&mut buf), None);
    }

    /// A flooded broadcast frame: `orig` is the node that generated it,
    /// `src` the immediate relay putting it on the wire, addressed to the
    /// link-layer broadcast address the way a real flood is.
    fn bcast_frame(orig: u8, src: u8, seqno: u32, ttl: u8) -> Vec<u8> {
        let pkt = BatmanBroadcastPacket {
            packet_type: BatmanPacketType::Bcast.as_u8(),
            version: BATMAN_VERSION,
            ttl,
            seqno: seqno.to_be(),
            orig: mac(orig),
        };
        let mut data = Vec::new();
        data.extend_from_slice(Mac::BROADCAST.as_bytes());
        data.extend_from_slice(mac(src).as_bytes());
        data.extend_from_slice(&ETH_P_BATMAN.to_be_bytes());
        data.extend_from_slice(pkt.as_bytes());
        // A token inner frame so the re-flood path has something to copy.
        data.extend_from_slice(&[0xaa; 8]);
        data
    }

    /// Every invariant the dedup table has that is not expressed in its types.
    /// Called after each `rx_bcast` below, per the repo's convention for
    /// stateful structures.
    fn assert_invariants<const N: usize>(engine: &BatmanEngine<N>) {
        assert!(
            engine.broadcast_seqno.len() <= N,
            "dedup table over capacity"
        );
        for (orig, entry) in engine.broadcast_seqno.iter() {
            assert_ne!(*orig, engine.self_ident, "own ident must never be tracked");
            if let Some(watch) = entry.resync_watch {
                assert!(
                    watch.since.is_at_or_after(entry.last_updated),
                    "a watch is opened by a refusal, which always postdates the \
                     last acceptance"
                );
            }
        }
    }

    /// Feed one broadcast into `engine` at `now` with the given TTL and report
    /// what it decided.
    fn rx_bcast_ttl<const N: usize>(
        engine: &mut BatmanEngine<N>,
        now: core::time::Duration,
        orig: u8,
        src: u8,
        seqno: u32,
        ttl: u8,
    ) -> RoutingAction {
        let frame = bcast_frame(orig, src, seqno, ttl);
        let parsed = LinkFrame::ref_from_prefix(&frame).unwrap().0;
        let mut tx = [0u8; 128];
        let mut reply: LinkFrameDataMut<'_> = (&mut tx[..]).into();
        let action = engine.handle_rx(now, parsed, None, &mut reply, &mut ());
        assert_invariants(engine);
        action
    }

    /// A broadcast with enough TTL to be re-flooded — the usual case.
    fn rx_bcast<const N: usize>(
        engine: &mut BatmanEngine<N>,
        now: core::time::Duration,
        orig: u8,
        src: u8,
        seqno: u32,
    ) -> RoutingAction {
        rx_bcast_ttl(engine, now, orig, src, seqno, 5)
    }

    /// Whether the broadcast was accepted for delivery *and* re-flooding.
    fn flooded(action: RoutingAction) -> bool {
        matches!(action, RoutingAction::DeliverLocalAndForward(_))
    }

    /// The high-water for `orig`, or `None` when it holds no dedup entry.
    fn bcast_high_water<const N: usize>(engine: &BatmanEngine<N>, orig: u8) -> Option<u32> {
        engine.broadcast_seqno.get(&mac(orig)).map(|e| e.last_seqno)
    }

    const PROTECTION: core::time::Duration = crate::BROADCAST_SEQNO_RESET_PROTECTION;
    const WINDOW: u32 = crate::BROADCAST_SEQNO_WINDOW;
    const TOLERANCE: u32 = crate::BROADCAST_SEQNO_REORDER_TOLERANCE;

    /// Baseline dedup, which nothing below may weaken: a genuinely newer seqno
    /// floods on, and a repeat or a slightly older copy of one already seen —
    /// the same flood arriving by a second path — is consumed.
    #[test]
    fn broadcast_dedup_consumes_repeat_and_older_seqnos() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        let t = core::time::Duration::ZERO;

        assert!(flooded(rx_bcast(&mut engine, t, 2, 3, 5)));
        assert!(!flooded(rx_bcast(&mut engine, t, 2, 4, 5)));
        assert!(!flooded(rx_bcast(&mut engine, t, 2, 4, 4)));
        assert!(flooded(rx_bcast(&mut engine, t, 2, 3, 6)));
        assert_eq!(bcast_high_water(&engine, 2), Some(6));
    }

    /// The three bands `classify` sorts the 32-bit space into, checked at their
    /// exact edges — the boundaries are one `<=` apart and a `RoutingAction`
    /// alone cannot tell a `Duplicate` from an `Implausible`, so this asserts
    /// on the verdict directly.
    #[test]
    fn broadcast_seqno_bands_are_exact_at_their_edges() {
        let entry = BroadcastSeqnoEntry::seeded(10_000, core::time::Duration::ZERO);
        use crate::SeqnoVerdict::*;

        assert_eq!(entry.classify(10_001), Advance);
        assert_eq!(entry.classify(10_000 + WINDOW), Advance);
        assert_eq!(entry.classify(10_000 + WINDOW + 1), Implausible);

        assert_eq!(entry.classify(10_000), Duplicate);
        assert_eq!(entry.classify(10_000 - TOLERANCE), Duplicate);
        assert_eq!(entry.classify(10_000 - TOLERANCE - 1), Implausible);
    }

    /// The wrapping comparison is direction-aware across the `u32` boundary: a
    /// counter stepping off the end of the space reads as one ahead, and the
    /// antipodal point — where a naive signed cast would misread the direction
    /// — is refused rather than accepted.
    #[test]
    fn broadcast_seqno_bands_wrap_at_the_u32_boundary() {
        use crate::SeqnoVerdict::*;
        let at_max = BroadcastSeqnoEntry::seeded(u32::MAX, core::time::Duration::ZERO);
        assert_eq!(at_max.classify(0), Advance);
        assert_eq!(at_max.classify(u32::MAX), Duplicate);

        let low = BroadcastSeqnoEntry::seeded(5, core::time::Duration::ZERO);
        assert_eq!(low.classify(u32::MAX), Duplicate, "six behind, wrapped");
        assert_eq!(low.classify(5u32.wrapping_add(1 << 31)), Implausible);
    }

    /// Failure mode A of issue #31: the dedup table is filled with fabricated
    /// originators, which used to make every *subsequent* originator's
    /// broadcasts undeliverable for the life of the process ("table full, drop
    /// packet").  A full table must evict its least-recently-updated entry
    /// instead, the way the originator and keep-alive tables already do.
    #[test]
    fn broadcast_dedup_table_evicts_least_recently_updated_when_full() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));

        // Saturate the table (capacity 4) with ghost origs, each updated at a
        // distinct, increasing time.
        for (i, orig) in (10..14).enumerate() {
            rx_bcast(
                &mut engine,
                core::time::Duration::from_secs(i as u64),
                orig,
                9,
                1,
            );
        }
        assert_eq!(engine.broadcast_seqno.len(), 4);
        assert_eq!(bcast_high_water(&engine, 10), Some(1));

        // A genuine originator not yet in the table must still be flooded.
        let t = core::time::Duration::from_secs(100);
        assert!(
            flooded(rx_bcast(&mut engine, t, 20, 21, 1)),
            "a saturated dedup table must not black-hole a new originator"
        );
        assert_eq!(engine.broadcast_seqno.len(), 4, "table stays at capacity");
        assert_eq!(
            bcast_high_water(&engine, 10),
            None,
            "the least-recently-updated entry must be the one evicted"
        );
        assert_eq!(bcast_high_water(&engine, 20), Some(1));
    }

    /// Issue #38: the dedup table's occupancy gauge saturates on first contact
    /// and stays pinned, so the only signal that separates a busy mesh from a
    /// ghost-originator flood is how often a full table has to evict. Filling
    /// the table and re-hearing a known originator must not count; each new
    /// originator admitted into a full table counts exactly once.
    #[test]
    fn broadcast_dedup_evictions_counts_each_full_table_eviction() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        assert_eq!(engine.broadcast_dedup_evictions(), 0);

        for (i, orig) in (10..14).enumerate() {
            rx_bcast(
                &mut engine,
                core::time::Duration::from_secs(i as u64),
                orig,
                9,
                1,
            );
        }
        assert_eq!(
            engine.broadcast_dedup_evictions(),
            0,
            "filling the table up to capacity evicts nothing"
        );

        // A known originator advancing its seqno updates in place.
        rx_bcast(&mut engine, core::time::Duration::from_secs(10), 13, 9, 2);
        assert_eq!(engine.broadcast_dedup_evictions(), 0);

        rx_bcast(&mut engine, core::time::Duration::from_secs(20), 20, 9, 1);
        assert_eq!(engine.broadcast_dedup_evictions(), 1);
        rx_bcast(&mut engine, core::time::Duration::from_secs(21), 21, 9, 1);
        assert_eq!(engine.broadcast_dedup_evictions(), 2);
        assert_eq!(engine.broadcast_seqno.len(), 4, "table stays at capacity");
    }

    /// Issue #38: a member whose broadcasts are being suppressed — its dedup
    /// high-water pushed out of band, so every honest frame it sends is refused
    /// until the resync watch completes — must be countable without trace
    /// logging. Only the out-of-band refusals count: an exact duplicate (the
    /// same flood by a second path) and an in-tolerance straggler are the
    /// ordinary cost of flooding a redundant mesh, and counting them would bury
    /// the signal under every healthy node's second-path arrivals.
    #[test]
    fn broadcast_seqno_refusals_count_only_out_of_band_frames() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        let secs = core::time::Duration::from_secs;
        assert_eq!(engine.broadcast_seqno_refusals(), 0);

        assert!(flooded(rx_bcast(&mut engine, secs(0), 2, 3, 1_000)));
        assert!(!flooded(rx_bcast(&mut engine, secs(0), 2, 4, 1_000)));
        assert!(!flooded(rx_bcast(
            &mut engine,
            secs(0),
            2,
            4,
            1_000 - TOLERANCE
        )));
        assert!(flooded(rx_bcast(&mut engine, secs(0), 2, 3, 1_001)));
        assert_eq!(
            engine.broadcast_seqno_refusals(),
            0,
            "duplicates and stragglers are benign and must not count"
        );

        // Out of band ahead: opens a resync watch, refused.
        let opening = 1_001 + WINDOW + 1;
        assert!(!flooded(rx_bcast(&mut engine, secs(1), 2, 3, opening)));
        assert_eq!(engine.broadcast_seqno_refusals(), 1);
        // Out of band behind: the watch continues, refused.
        assert!(!flooded(rx_bcast(
            &mut engine,
            secs(2),
            2,
            3,
            1_001 - TOLERANCE - 1
        )));
        assert_eq!(engine.broadcast_seqno_refusals(), 2);

        // The watch completes and the tripping frame advances past the rewound
        // high-water: admitted, so not a refusal.
        assert!(flooded(rx_bcast(
            &mut engine,
            secs(1) + PROTECTION,
            2,
            3,
            opening + 1
        )));
        assert_eq!(engine.seqno_resyncs(), 1);
        assert_eq!(engine.broadcast_seqno_refusals(), 2);
    }

    /// A stream of non-advancing frames must not keep a poisoned entry pinned
    /// in the eviction order.  `last_updated` therefore tracks the last
    /// *advance*, not the last frame seen — unlike the originator and
    /// keep-alive tables, where every frame heard refreshes the key.
    #[test]
    fn broadcast_dedup_eviction_key_tracks_advances_not_arrivals() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        let secs = core::time::Duration::from_secs;

        rx_bcast(&mut engine, secs(0), 2, 2, 5);
        // Duplicates of the same flood, arriving much later by other paths.
        rx_bcast(&mut engine, secs(50), 2, 3, 5);
        rx_bcast(&mut engine, secs(60), 2, 4, 5);

        let entry = engine.broadcast_seqno.get(&mac(2)).expect("entry");
        assert_eq!(
            entry.last_updated,
            Millis::ZERO,
            "a duplicate must not refresh the eviction key"
        );
    }

    /// Failure mode B of issue #31: one unauthenticated frame carrying a
    /// victim's `orig` and `seqno = u32::MAX` used to pin that victim's
    /// high-water at the maximum, silencing it forever.  Measured by wrapping
    /// distance, `u32::MAX` sits six *behind* a high-water of five, so it is
    /// discarded as a stale duplicate and the victim is untouched.
    #[test]
    fn broadcast_dedup_treats_a_forged_max_seqno_as_stale() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        let secs = core::time::Duration::from_secs;

        rx_bcast(&mut engine, secs(0), 2, 2, 5);
        assert!(!flooded(rx_bcast(&mut engine, secs(1), 2, 9, u32::MAX)));
        assert_eq!(
            bcast_high_water(&engine, 2),
            Some(5),
            "a forged seqno behind the high-water must not become it"
        );
        assert!(
            flooded(rx_bcast(&mut engine, secs(2), 2, 2, 6)),
            "one forged frame must not durably silence a member"
        );
    }

    /// The same forgery landing *before* the victim has ever broadcast, so it
    /// seeds the entry rather than updating one.  The victim's low seqnos are
    /// then a short wrapping distance *ahead* of `u32::MAX`, so they are
    /// admitted — the wrap the old strict `<=` comparison could not see.
    #[test]
    fn broadcast_dedup_survives_a_forged_max_seqno_seeding_the_entry() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        let secs = core::time::Duration::from_secs;

        rx_bcast(&mut engine, secs(0), 2, 9, u32::MAX);
        assert!(
            flooded(rx_bcast(&mut engine, secs(1), 2, 2, 1)),
            "a wrapped-around seqno must be read as newer, not stale"
        );
        assert_eq!(bcast_high_water(&engine, 2), Some(1));
    }

    /// The attack the first cut of this fix missed, and the reason the
    /// *behind* band has to be narrow: a forgery does not need an implausible
    /// leap, only one inside the window, which is accepted as a genuine
    /// advance.  Every genuine broadcast the victim then emits sits behind the
    /// poisoned high-water.  If that band were merely dropped as "duplicate",
    /// the victim would stay silent until its own counter climbed past the
    /// forged value — thousands of frames, hours at ARP rates, from one frame.
    /// It must instead be read as evidence the high-water is wrong, and heal.
    #[test]
    fn broadcast_dedup_heals_a_forged_in_window_jump() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        let secs = core::time::Duration::from_secs;

        rx_bcast(&mut engine, secs(0), 2, 2, 5);
        // Inside the window, so accepted — the attacker's best move.
        assert!(flooded(rx_bcast(&mut engine, secs(1), 2, 9, 5 + WINDOW)));
        assert_eq!(bcast_high_water(&engine, 2), Some(5 + WINDOW));

        // The victim keeps broadcasting; these are refused for now, but they
        // must open a watch rather than vanish.
        assert!(!flooded(rx_bcast(&mut engine, secs(2), 2, 2, 6)));
        assert!(!flooded(rx_bcast(&mut engine, secs(3), 2, 2, 7)));

        // Once the run has persisted, the high-water snaps back to where the
        // victim actually is and its broadcasts flow again.
        let healed = secs(2) + PROTECTION;
        assert!(
            flooded(rx_bcast(&mut engine, healed, 2, 2, 8)),
            "a forged in-window jump must heal within the protection window"
        );
        assert!(flooded(rx_bcast(&mut engine, healed, 2, 2, 9)));
    }

    /// Eviction must not become a way around the window: an attacker can force
    /// a victim's entry out of a full table cheaply, and the re-seeded entry
    /// takes its first seqno on trust.  That is deliberate — a check there
    /// would buy nothing — and it is safe only because the victim's own next
    /// frames correct it.
    #[test]
    fn broadcast_dedup_heals_after_eviction_reseeds_a_victim() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        let secs = core::time::Duration::from_secs;

        rx_bcast(&mut engine, secs(0), 2, 2, 5);
        for (i, ghost) in (10..14).enumerate() {
            rx_bcast(&mut engine, secs(1 + i as u64), ghost, 9, 1);
        }
        assert_eq!(bcast_high_water(&engine, 2), None, "victim evicted");

        // Re-seeded under the victim's name with an unreachable value.
        rx_bcast(&mut engine, secs(10), 2, 9, 1 << 31);
        assert!(!flooded(rx_bcast(&mut engine, secs(11), 2, 2, 6)));

        let healed = secs(11) + PROTECTION;
        assert!(
            flooded(rx_bcast(&mut engine, healed, 2, 2, 7)),
            "an evicted-and-reseeded entry must heal like any other"
        );
        assert_eq!(bcast_high_water(&engine, 2), Some(7));
    }

    /// The same restart against a high-water inside
    /// [`crate::BROADCAST_SEQNO_REORDER_TOLERANCE`]. ARP rides these, and a
    /// quiet node sends few: refused until the counter passes the old value, it
    /// could stay unresolvable for an hour.
    #[test]
    fn broadcast_dedup_resyncs_an_originator_that_rebooted_after_few_broadcasts() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        let secs = core::time::Duration::from_secs;

        rx_bcast(&mut engine, secs(0), 2, 2, TOLERANCE - 4);

        assert!(!flooded(rx_bcast(&mut engine, secs(10), 2, 2, 1)));
        assert!(!flooded(rx_bcast(&mut engine, secs(20), 2, 2, 2)));
        assert!(
            flooded(rx_bcast(&mut engine, secs(10) + PROTECTION, 2, 2, 3)),
            "a restart that stays inside the reorder tolerance must resynchronise too"
        );
        assert_eq!(bcast_high_water(&engine, 2), Some(3));
    }

    /// A genuine reboot, which is why refusing an implausible seqno cannot be
    /// unconditional: the broadcast counter restarts at zero and is never
    /// persisted, so a restarted originator's frames sit far below the
    /// high-water its neighbours hold.
    #[test]
    fn broadcast_dedup_resyncs_a_rebooted_originator() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        let secs = core::time::Duration::from_secs;

        rx_bcast(&mut engine, secs(0), 2, 2, 5_000);

        assert!(!flooded(rx_bcast(&mut engine, secs(10), 2, 2, 1)));
        assert_eq!(bcast_high_water(&engine, 2), Some(5_000));

        // One tick short of the deadline: still refused.
        let almost = secs(10) + PROTECTION - core::time::Duration::from_millis(1);
        assert!(!flooded(rx_bcast(&mut engine, almost, 2, 2, 2)));
        assert_eq!(bcast_high_water(&engine, 2), Some(5_000));

        // At the deadline: the entry snaps back to where the run started.
        let later = secs(10) + PROTECTION;
        assert!(
            flooded(rx_bcast(&mut engine, later, 2, 2, 3)),
            "a persistent restart must resynchronise the high-water"
        );
        assert_eq!(bcast_high_water(&engine, 2), Some(3));
        assert_eq!(
            engine
                .broadcast_seqno
                .get(&mac(2))
                .expect("entry")
                .last_updated,
            Millis::from_duration(later),
            "a resync writes the high-water, so it must restamp the eviction key \
             too — the one thing `SeqnoAdmission::high_water_written` is for, and \
             not something the verdict alone can tell a caller"
        );
    }

    /// The resync restores the seqno that *opened* the run, not whichever
    /// frame trips the deadline — otherwise an attacker waits out a run an
    /// honest, rebooting originator earned and substitutes its own number,
    /// reconstructing failure mode B from two frames thirty seconds apart.
    #[test]
    fn broadcast_dedup_resync_does_not_admit_a_third_party_seqno() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        let secs = core::time::Duration::from_secs;

        rx_bcast(&mut engine, secs(0), 2, 2, 5_000);
        // The victim reboots and opens the run with its own seqno.
        rx_bcast(&mut engine, secs(10), 2, 2, 1);

        // The attacker cashes it in at the deadline.
        let deadline = secs(10) + PROTECTION;
        assert!(!flooded(rx_bcast(&mut engine, deadline, 2, 9, 1 << 30)));
        assert_eq!(
            bcast_high_water(&engine, 2),
            Some(1),
            "the run must restore the seqno that opened it"
        );
        assert!(
            flooded(rx_bcast(&mut engine, deadline, 2, 2, 2)),
            "the victim keeps the run it earned"
        );
    }

    /// A run has to *persist*: later implausible frames must not push the
    /// deadline back, or an attacker could hold the correction off forever
    /// simply by continuing to send.
    #[test]
    fn broadcast_dedup_watch_is_not_refreshed_by_a_continuing_run() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        let secs = core::time::Duration::from_secs;

        rx_bcast(&mut engine, secs(0), 2, 2, 5_000);
        rx_bcast(&mut engine, secs(10), 2, 2, 1);
        for i in 1..30 {
            rx_bcast(&mut engine, secs(10 + i), 2, 2, 1 + i as u32);
        }
        let later = secs(10) + PROTECTION;
        assert!(
            flooded(rx_bcast(&mut engine, later, 2, 2, 40)),
            "a continuing run must still complete on its original deadline"
        );
    }

    /// An advance clears the watch, so a run only completes if it is genuinely
    /// uninterrupted — an attacker cannot arm one and return later to a live,
    /// advancing originator to collect it.
    #[test]
    fn broadcast_dedup_an_advance_clears_the_watch() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        let secs = core::time::Duration::from_secs;

        rx_bcast(&mut engine, secs(0), 2, 2, 5);
        rx_bcast(&mut engine, secs(1), 2, 9, 5 + WINDOW + 1); // implausible: opens a watch
        rx_bcast(&mut engine, secs(2), 2, 2, 6); // genuine advance: clears it
        assert!(
            engine
                .broadcast_seqno
                .get(&mac(2))
                .expect("entry")
                .resync_watch
                .is_none()
        );

        let later = secs(2) + PROTECTION;
        assert!(
            !flooded(rx_bcast(&mut engine, later, 2, 9, 6 + WINDOW + 1)),
            "a fresh run must start its own clock"
        );
        assert_eq!(bcast_high_water(&engine, 2), Some(6));
    }

    /// A clock that goes backwards must never complete a run early.
    #[test]
    fn broadcast_dedup_a_backwards_clock_never_resyncs_early() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        let secs = core::time::Duration::from_secs;

        rx_bcast(&mut engine, secs(100), 2, 2, 5_000);
        rx_bcast(&mut engine, secs(100), 2, 2, 1);
        assert!(!flooded(rx_bcast(&mut engine, secs(1), 2, 2, 2)));
        assert_eq!(bcast_high_water(&engine, 2), Some(5_000));
    }

    /// A TTL-exhausted broadcast is delivered locally without being re-flooded
    /// — and is still deduplicated, because Rule 2 runs before Rule 3.  A
    /// second copy of it must not be delivered twice.
    #[test]
    fn broadcast_ttl_exhausted_delivers_locally_and_still_dedups() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        let t = core::time::Duration::ZERO;

        assert!(matches!(
            rx_bcast_ttl(&mut engine, t, 2, 3, 7, 1),
            RoutingAction::DeliverLocal
        ));
        assert_eq!(bcast_high_water(&engine, 2), Some(7));
        assert!(matches!(
            rx_bcast_ttl(&mut engine, t, 2, 4, 7, 1),
            RoutingAction::Consumed
        ));
    }

    /// This node's own broadcast looping back is dropped before the dedup
    /// table is touched, so an echo cannot occupy a slot in it.
    #[test]
    fn broadcast_from_self_is_dropped_without_a_dedup_entry() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        let t = core::time::Duration::ZERO;

        assert!(matches!(
            rx_bcast(&mut engine, t, 1, 3, 9),
            RoutingAction::Consumed
        ));
        assert!(engine.broadcast_seqno.is_empty());
    }

    /// Re-anchoring auth drops the dedup table with the rest of the routing
    /// state, so a peer's broadcasts are re-learned from whatever it sends
    /// next rather than judged against a high-water from the old regime.
    #[test]
    fn reset_clears_the_broadcast_dedup_table() {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        let t = core::time::Duration::ZERO;

        rx_bcast(&mut engine, t, 2, 2, 5_000);
        engine.reset();
        assert!(engine.broadcast_seqno.is_empty());
        assert!(
            flooded(rx_bcast(&mut engine, t, 2, 2, 1)),
            "a lower seqno is admitted once the old high-water is gone"
        );
    }

    // ── certificate renewal over the mesh (design 24) ─────────────────────────

    /// A renewal request on the wire: routed toward `dest` like a unicast,
    /// with a body the engine never looks at.
    fn renew_req_frame(src: u8, link_dst: u8, dest: u8, ttl: u8) -> Vec<u8> {
        let pkt = crate::wire::BatmanRenewReqPacket {
            packet_type: BatmanPacketType::RenewReq.as_u8(),
            version: BATMAN_VERSION,
            ttl,
            dest: mac(dest),
        };
        let mut data = Vec::new();
        data.extend_from_slice(mac(link_dst).as_bytes());
        data.extend_from_slice(mac(src).as_bytes());
        data.extend_from_slice(&ETH_P_BATMAN.to_be_bytes());
        data.extend_from_slice(pkt.as_bytes());
        // A token body, standing in for the requester's cert + signature.
        data.extend_from_slice(&[0xcd; 16]);
        data
    }

    /// The reply half, addressed back toward the requester.
    fn renew_reply_frame(src: u8, link_dst: u8, dest: u8, ttl: u8) -> Vec<u8> {
        let pkt = crate::wire::BatmanRenewReplyPacket {
            packet_type: BatmanPacketType::RenewReply.as_u8(),
            version: BATMAN_VERSION,
            ttl,
            dest: mac(dest),
        };
        let mut data = Vec::new();
        data.extend_from_slice(mac(link_dst).as_bytes());
        data.extend_from_slice(mac(src).as_bytes());
        data.extend_from_slice(&ETH_P_BATMAN.to_be_bytes());
        data.extend_from_slice(pkt.as_bytes());
        data.extend_from_slice(&[0xef; 16]);
        data
    }

    /// An engine at `mac(1)` that has learned a route to `mac(2)` from that
    /// node's own one-hop OGM — the setup every relay assertion below needs,
    /// since a packet with no next hop is dropped before the TTL is touched.
    fn engine_with_route_to_two() -> BatmanEngine<4> {
        let mut engine = crate::two_way(BatmanEngine::<4>::new(mac(1)));
        let frame = ogm_frame(2, 1, 1);
        let parsed = LinkFrame::ref_from_prefix(&frame).unwrap().0;
        let mut tx = [0u8; 256];
        let mut reply: LinkFrameDataMut<'_> = (&mut tx[..]).into();
        engine.handle_rx(
            core::time::Duration::ZERO,
            parsed,
            None,
            &mut reply,
            &mut (),
        );
        engine
    }

    /// A `RenewReq` this node is only a waypoint for is forwarded toward the
    /// next live hop with its TTL decremented — the loop bound design 24 §5.1
    /// relies on, and the only thing that stops a renewal circulating on a mesh
    /// with a transient routing loop.
    #[test]
    fn a_renew_req_is_relayed_with_a_decremented_ttl() {
        let mut engine = engine_with_route_to_two();
        let frame = renew_req_frame(3, 1, 2, 5);
        let parsed = LinkFrame::ref_from_prefix(&frame).unwrap().0;
        let mut tx = [0u8; 256];
        let mut reply: LinkFrameDataMut<'_> = (&mut tx[..]).into();

        let action = engine.handle_rx(
            core::time::Duration::ZERO,
            parsed,
            None,
            &mut reply,
            &mut (),
        );

        assert!(
            matches!(action, RoutingAction::Consumed),
            "a relayed renewal is never delivered to the local node"
        );
        assert_eq!(reply.dst, mac(2), "relayed toward the next hop for dest");
        assert_eq!(reply.protocol, ETH_P_BATMAN);
        let (hdr, body) =
            crate::wire::BatmanRenewReqPacket::ref_from_prefix(reply.payload).unwrap();
        assert_eq!(hdr.ttl, 4, "the TTL must be decremented on relay");
        assert_eq!(hdr.dest, mac(2), "the destination is carried unchanged");
        assert_eq!(&body[..16], &[0xcd; 16], "the body is relayed verbatim");
    }

    /// The reply half relays identically. Written out rather than folded into
    /// the test above because each packet type is a separate *instantiation* of
    /// `handle_credential_control`, and this is what pins that the dispatch arm
    /// for the reply reaches it with the right header type. (This rationale
    /// used to say "separate arms... a copy-paste that forgot one decrement" —
    /// true when the test was written, and made false by the very commit that
    /// collapsed the four arms into one generic function.)
    #[test]
    fn a_renew_reply_is_relayed_with_a_decremented_ttl() {
        let mut engine = engine_with_route_to_two();
        let frame = renew_reply_frame(3, 1, 2, 9);
        let parsed = LinkFrame::ref_from_prefix(&frame).unwrap().0;
        let mut tx = [0u8; 256];
        let mut reply: LinkFrameDataMut<'_> = (&mut tx[..]).into();

        let action = engine.handle_rx(
            core::time::Duration::ZERO,
            parsed,
            None,
            &mut reply,
            &mut (),
        );

        assert!(matches!(action, RoutingAction::Consumed));
        assert_eq!(reply.dst, mac(2));
        let (hdr, _) = crate::wire::BatmanRenewReplyPacket::ref_from_prefix(reply.payload).unwrap();
        assert_eq!(hdr.ttl, 8);
    }

    /// A renewal addressed to this node terminates here: it is handed up for
    /// the router's auth state to verify, never relayed and never put on the
    /// host device.
    #[test]
    fn a_renew_req_addressed_to_us_is_delivered_locally() {
        let mut engine = engine_with_route_to_two();
        let frame = renew_req_frame(3, 1, 1, 5);
        let parsed = LinkFrame::ref_from_prefix(&frame).unwrap().0;
        let mut tx = [0u8; 256];
        let mut reply: LinkFrameDataMut<'_> = (&mut tx[..]).into();

        let action = engine.handle_rx(
            core::time::Duration::ZERO,
            parsed,
            None,
            &mut reply,
            &mut (),
        );

        assert!(matches!(action, RoutingAction::DeliverLocal));
        assert_eq!(reply.protocol, 0, "nothing is relayed on local delivery");
    }

    /// At `ttl <= 1` the packet has used its budget and is dropped rather than
    /// forwarded with a wrapped TTL.
    #[test]
    fn a_renew_req_at_ttl_one_is_dropped() {
        let mut engine = engine_with_route_to_two();
        let frame = renew_req_frame(3, 1, 2, 1);
        let parsed = LinkFrame::ref_from_prefix(&frame).unwrap().0;
        let mut tx = [0u8; 256];
        let mut reply: LinkFrameDataMut<'_> = (&mut tx[..]).into();

        let action = engine.handle_rx(
            core::time::Duration::ZERO,
            parsed,
            None,
            &mut reply,
            &mut (),
        );

        assert!(matches!(action, RoutingAction::Consumed));
        assert_eq!(reply.protocol, 0, "an expired renewal is not relayed");
    }

    /// A node that has left is no listener: naming it keeps frames going to
    /// its address, and holds a membership slot a new listener needs.
    #[test]
    fn a_departed_node_is_no_longer_a_multicast_listener() {
        let mut engine = purge_engine();
        let group = mcast_group(6);
        rx_at(&mut engine, 0, &ogm_frame_with_mcast(2, 1, 1, &[group]));
        assert_eq!(engine.mcast_listeners(group).count(), 1);

        engine.purge_stale(core::time::Duration::from_secs(3600));
        assert!(!engine.originator_table.contains_key(&mac(2)));
        assert_eq!(
            engine.mcast_listeners(group).count(),
            0,
            "the departed node is still a listener"
        );
    }

    /// A revoked node is no listener from the moment it is revoked, not from the
    /// next purge. Other listeners of the group stay.
    #[test]
    fn a_revoked_node_is_no_longer_a_multicast_listener() {
        let mut engine = purge_engine();
        let group = mcast_group(6);
        rx_at(&mut engine, 0, &ogm_frame_with_mcast(2, 1, 1, &[group]));
        rx_at(&mut engine, 0, &ogm_frame_with_mcast(3, 1, 1, &[group]));
        assert_eq!(engine.mcast_listeners(group).count(), 2);

        engine.revoke_originators(core::iter::once(mac(2)));

        assert!(
            engine.mcast_listeners(group).eq([mac(3)]),
            "only the node that was not revoked is still a listener"
        );
    }

    /// Keep-alives can be switched off at run time, so a neighbour whose OGMs
    /// keep arriving must not count as failing for the rest of the day.
    #[test]
    fn a_neighbor_that_switched_keepalives_off_is_not_failing_for_good() {
        let secs = core::time::Duration::from_secs;
        let mut engine = purge_engine();
        feed(&mut engine, 0, &ogm_frame(2, 1, 1));
        feed(&mut engine, 0, &keepalive_frame(2, 1));
        feed(&mut engine, 5, &keepalive_frame(2, 1));

        for n in 1..=360u32 {
            let now = u64::from(n) * 10;
            feed(&mut engine, now, &ogm_frame(2, 1, n + 1));
            engine.purge_stale(secs(now));
        }
        assert!(engine.originator_table.contains_key(&mac(2)));
        assert!(
            !engine.keepalive_missed(secs(3600), mac(2)),
            "an hour of OGMs later, the neighbour is still counted as failing"
        );
    }

    /// Forgetting switched-off keep-alives must not forgive a neighbour that
    /// went silent altogether: it counts as failing for as long as a path
    /// through it is left.
    #[test]
    fn a_dead_neighbor_is_failing_until_its_paths_are_gone() {
        let secs = core::time::Duration::from_secs;
        let mut engine = purge_engine();
        for n in 0..=60u32 {
            let now = u64::from(n) * 5;
            feed(&mut engine, now, &ogm_frame(2, 1, n + 1));
            feed(&mut engine, now, &keepalive_frame(2, 1));
        }

        let mut now = 300 + 60;
        loop {
            engine.purge_stale(secs(now));
            if !engine.originator_table.contains_key(&mac(2)) {
                break;
            }
            assert!(engine.keepalive_missed(secs(now), mac(2)), "at {now} s");
            now += 1;
            assert!(now < 3600, "its paths never aged out");
        }
    }

    /// Keep-alives far slower than the OGMs are slow, not switched off, and
    /// their cadence must still be learned.
    #[test]
    fn keepalives_slower_than_the_ogms_are_still_counted() {
        let secs = core::time::Duration::from_secs;
        let mut engine = purge_engine();
        for now in 0..=3600u32 {
            feed(&mut engine, now.into(), &ogm_frame(2, 1, now + 1));
            if now % 30 == 0 {
                feed(&mut engine, now.into(), &keepalive_frame(2, 1));
            }
            engine.purge_stale(secs(now.into()));
        }
        assert_eq!(
            engine
                .keepalive
                .get(&mac(2))
                .map(|k| k.interval_estimate_ms),
            Some(30_000)
        );
        assert!(!engine.keepalive_missed(secs(3600), mac(2)));
    }
}
