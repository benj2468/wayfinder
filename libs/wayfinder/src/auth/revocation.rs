//! Revocation: ingesting records, shunning their subjects, and the
//! self-revocation this node holds for the router to act on.

use super::*;

/// Emissions a restored record gets (design 03 §10.6). Not zero, or a node that
/// crash-looped through its flood window would hold a silent copy; not the full
/// [`REVOKE_FLOOD_BUDGET`], since the mesh has most likely heard it already.
const RESTORE_FLOOD_BUDGET: u8 = 2;

impl<
    const MAX_NEIGHBOR_KEYS: usize,
    const MAX_REVOKED: usize,
    const MAX_IN_FLIGHT_CERT_REQUESTS: usize,
    const MAX_PENDING_REPLIES: usize,
> OgmAuth<MAX_NEIGHBOR_KEYS, MAX_REVOKED, MAX_IN_FLIGHT_CERT_REQUESTS, MAX_PENDING_REPLIES>
{
    /// Take the latched revocation of *this* node, if one is in force.
    ///
    /// `None` — leaving the record latched for a later call — when:
    ///
    /// * no record naming this node has been ingested;
    /// * this node has **no clock** ([`Clocked::Unknown`]). It cannot judge the
    ///   record's window at all, and `verify_revocation`'s expiry test passes
    ///   everything at zero, so acting here would let a long-dead record no
    ///   live peer still holds brick a freshly booted board — with no way to
    ///   garbage-collect it, since that needs the clock it lacks;
    /// * the record has **already expired** (`not_after` is at or before the
    ///   clock). The clause above defers the judgement until a clock arrives;
    ///   this is the judgement. Without it that deferral merely postpones the
    ///   brick to the moment NTP lands, which is the long-dead-record case
    ///   verbatim. An expired record is dropped rather than held: no peer
    ///   enforces it any more, so it can never become live again;
    /// * the record's `not_before` has not arrived. Going inert early can
    ///   make this node a **black hole**: a peer still applying the instant
    ///   as a lower bound keeps advertising and using routes through a node
    ///   that has stopped forwarding, with no route withdrawal to correct it.
    ///   Peers on this code no longer do (issue #147: they enforce a held
    ///   record at once), but a peer on an older build does, so this gate
    ///   stays. Keeping it costs nothing in security: the peers that refuse
    ///   this node are what the revocation rests on, not this node's
    ///   cooperation.
    ///
    /// Drains on success, so the router acts exactly once.
    pub fn take_self_revoked(&mut self) -> Option<RevocationRecord> {
        let record = self.self_revocation?;
        if !self.wall.judges_windows() {
            return None;
        }
        let now = self.wall.unix_or_zero();
        if record.not_after.get() <= now {
            // Expired before this node could ever judge it. Drop it: holding it
            // would leave a record no peer enforces armed against a future
            // clock adjustment.
            tracing::debug!("auth: discarding a self-revocation that expired before it applied");
            self.self_revocation = None;
            return None;
        }
        if record.not_before.get() > now {
            return None;
        }
        self.self_revocation = None;
        Some(record)
    }

    /// Ingest a signed revocation record — from the management API (a local
    /// operator-initiated purge) or flooded in an OGM tail — verifying it
    /// against this node's trust anchor before acting on it.  On a *new*, valid
    /// record the named node's keys are evicted (so its directed frames stop
    /// verifying and we stop tagging frames to it) and the record is queued for
    /// re-advertisement on this node's OGMs, so the purge floods with normal
    /// control-plane traffic.  Returns `true` only when the record was newly
    /// recorded — `false` for an invalid record or one already known — so a
    /// caller can flood it exactly once and avoid amplification loops.
    pub fn ingest_revocation(&mut self, record: &RevocationRecord) -> bool {
        self.ingest(record, None)
    }

    /// A count that moves whenever the set of records
    /// [`revocations`](Self::revocations) yields changes: one added,
    /// superseded, evicted or pruned. A shell that persists the list compares
    /// it with the count it last saved.
    ///
    /// Compare for equality only: it wraps. A router never hands out the same
    /// value for two different lists across certificate installs, see
    /// [`CentralRouter::set_auth`](crate::CentralRouter::set_auth).
    pub fn revocations_generation(&self) -> u32 {
        self.revocations.generation()
    }

    /// Continue the count from `last`, the newest value any earlier state of
    /// this router held. Always a step past it, since the list this state
    /// holds need not be the one counted there.
    pub(crate) fn advance_revocations_generation_past(&mut self, last: u32) {
        self.revocations.advance_generation_past(last);
    }

    /// Take back a record this node stored before a restart. It is verified
    /// exactly as [`ingest_revocation`](Self::ingest_revocation) does, but it
    /// is not a new purge: a small flood budget, no Trickle reset and no
    /// announcement in the log. A neighbour that lacks it is still offered it
    /// past that budget.
    ///
    /// Reached through
    /// [`CentralRouter::restore_revocations`](crate::CentralRouter::restore_revocations),
    /// which also drops the routing state the record condemns.
    pub(crate) fn restore_revocation(&mut self, record: &RevocationRecord) -> bool {
        self.ingest_quietly(record, RESTORE_FLOOD_BUDGET)
    }

    /// Offer a held revocation of this node again, against the certificate
    /// now in force: kept only if it still cancels it, so a certificate issued
    /// after the record's instant sheds it.
    ///
    /// What [`adopt_revocations`](Self::adopt_revocations) does for a fresh
    /// state, for a certificate swapped into this one in place
    /// ([`adopt_renewed_credential`](Self::adopt_renewed_credential)).
    pub(crate) fn rejudge_self_revocation(&mut self) {
        if let Some(record) = self.self_revocation.take() {
            self.ingest_quietly(&record, 0);
        }
    }

    /// Ingest a record this node already held, leaving any pending Trickle
    /// reset as it was.
    fn ingest_quietly(&mut self, record: &RevocationRecord, floods_left: u8) -> bool {
        let reset_hint = self.trickle_reset_hint;
        let newly = self.ingest(record, Some(floods_left));
        self.trickle_reset_hint = reset_hint;
        newly
    }

    /// [`ingest_revocation`](Self::ingest_revocation), for a record that is
    /// either arriving or one this node already held.
    ///
    /// `held_floods_left` is `None` for an arrival, which is announced in the
    /// log and gets a full flood budget. `Some` is a record this node already
    /// held: it gets that budget and is not announced again.
    fn ingest(&mut self, record: &RevocationRecord, held_floods_left: Option<u8>) -> bool {
        let arrival = held_floods_left.is_none();
        let floods_left = held_floods_left.unwrap_or(REVOKE_FLOOD_BUDGET);
        // Verification takes the clock: an already-expired record is refused by
        // the anchor itself (`AuthError::Expired`), so this loop never has to
        // remember to check the half of validity that bounds the set's size. A
        // `now_unix` of zero — no clock at all — expires nothing, which is the
        // behaviour a freshly booted board needs and had before.
        let mac = match self
            .anchor
            .verify_revocation(record, self.wall.unix_or_zero())
        {
            Ok(m) => m,
            Err(e) => {
                tracing::trace!(error = ?e, "auth: dropping a revocation that failed verification");
                return false;
            }
        };
        // A revocation of *this* node never joins the enforcement set and is
        // never re-flooded — peers enforce it against us, and echoing our own
        // death warrant would only spend a flood slot. It latches instead, for
        // the router to act on by clearing this state entirely.
        if mac.0 == self.cert.node_mac {
            // Only if it cancels the certificate this node is *currently*
            // running under. A record naming this MAC but predating this
            // certificate describes a membership that has already been
            // superseded by a re-admission, and acting on it would hand
            // anyone a kill switch: the OGM tail is not covered by the OGM
            // signature, so any record ever seen on the wire can be spliced
            // into a captured frame and replayed.
            if !record.cancels_cert_for(
                &self.cert.node_mac,
                self.cert.not_before.get(),
                // The enforcement window is judged in `take_self_revoked`,
                // against a clock this node may not have yet, so this asks
                // only the issuance question by evaluating "now" at the
                // record's own effective instant.
                record.not_before.get(),
            ) {
                tracing::trace!(
                    "drop: revocation names this node but cancels only a superseded certificate"
                );
                return false;
            }
            // Logged on the *transition* only. While a record is held — no
            // clock yet, or its instant not reached — this node is not yet
            // locked, so every replayed OGM tail carrying it re-enters here.
            // An unconditional `error!` would then be a remote-triggerable log
            // flood on a hot path, against CLAUDE.md and into the same bounded
            // `GetLogs` ring a dongle has already OOM'd on. The arming
            // transition itself is logged once by `apply_self_revocation`.
            let known = self
                .self_revocation
                .is_some_and(|held| held.not_before.get() >= record.not_before.get());
            if !known {
                if arrival {
                    tracing::error!(
                        node_mac = ?Mac(record.node_mac),
                        not_before = record.not_before.get(),
                        "auth: this node's mesh membership has been revoked"
                    );
                }
                // A later instant supersedes a held record; an earlier one must
                // not pull the arming instant backwards, which would arm this
                // node early and black-hole the peers still routing through it.
                self.self_revocation = Some(*record);
            }
            return false;
        }
        // Deduplicate on `(node_mac, not_before)`, not on the MAC alone.  Under
        // v1 a MAC was revoked or it was not, so a second record for a known MAC
        // was always redundant.  Under v2 it carries an issuance cut-off, so a
        // later record is *new information*: it is what re-revokes a node the
        // authority had re-admitted, whose held record no longer cancels the
        // certificate it now presents.  Dropping it at MAC granularity would
        // leave that node unrevokable until the first record passively expired.
        //
        // The later instant wins because it cancels a superset: every
        // certificate the earlier record reached was issued no later than it,
        // and so was issued before this one too.
        let held = self.revocations.get(mac).map(|r| r.not_before.get());
        if held.is_some_and(|held| record.not_before.get() <= held) {
            // Genuinely redundant — the same record, or one already
            // superseded.  Do not re-arm the flood budget, or two nodes
            // could keep re-flooding each other's records forever.
            tracing::trace!("auth: dropping a revocation that is already known");
            return false;
        }
        // A strictly later instant supersedes the stored record in place,
        // re-arming the flood budget so the mesh learns of it.  That cannot
        // loop: `not_before` only ever increases here, so each re-flood is
        // driven by a record no peer has seen.
        if arrival {
            if held.is_some() {
                tracing::info!(
                    ?record,
                    "auth: superseding a revocation with a later instant"
                );
            } else {
                tracing::info!(?record, "auth: ingested new revocation");
            }
        }
        let links = self.hash_rows.links_in_use(self.now_secs());
        self.revocations
            .upsert(*record, floods_left, self.wall.unix_or_zero(), &links);
        self.evict_neighbor(mac);
        self.hash_rows.set_changed(self.now_secs(), mac);
        // A new purge: ask the router to accelerate OGM emission so it floods
        // promptly (set last, so only a genuinely new record triggers it).
        self.trickle_reset_hint = true;
        true
    }

    /// Take over the revocations `prev` held, so installing a certificate does
    /// not forget who was revoked.
    ///
    /// Every record goes back through the same checks as
    /// [`ingest_revocation`](Self::ingest_revocation), so it is verified against
    /// *this* state's trust anchor: a move to another mesh drops the old mesh's
    /// records. A pending self-revocation is offered the same way, and latches
    /// only if it cancels the certificate this state runs under, so a
    /// re-admission sheds it.
    ///
    /// A carried record is not a new purge. It keeps what was left of its flood
    /// budget, asks for no Trickle reset and is not announced in the log again.
    /// What the neighbours hold is not carried: their next OGMs say it again.
    pub(crate) fn adopt_revocations(&mut self, prev: &Self) {
        // A purge `prev` had not yet been drained of is still owed its reset.
        self.trickle_reset_hint |= prev.trickle_reset_hint;
        let links = prev.hash_rows.links_in_use(prev.now_secs());
        for (record, floods_left) in prev.revocations.entries(&links) {
            self.ingest_quietly(record, floods_left);
        }
        if let Some(record) = prev.self_revocation.as_ref() {
            // A self-revocation is never flooded, so it has no budget.
            self.ingest_quietly(record, 0);
        }
    }

    /// Whether `cert` is currently cancelled by a known revocation: a record
    /// naming the same MAC, which this node's clock does not prove has
    /// expired (`not_after`), **and** which was issued at or after the
    /// certificate was.
    ///
    /// `not_before` is not a lower bound on enforcement: a held record is in
    /// force from receipt under every clock posture, because no issuer dates
    /// one ahead, so a reader whose clock reads earlier than it is a reader
    /// whose clock is behind (#147, design 16 §13).
    ///
    /// The last clause is why this takes the certificate rather than a MAC. A
    /// revocation cancels the credentials that existed when the authority
    /// signed it, not the MAC forever: a certificate issued *after* the
    /// revocation instant is a deliberate re-admission and survives, which is
    /// what lets a re-approved node rejoin under its own MAC instead of
    /// waiting out `not_after`. The tie resolves toward revoked — see
    /// [`RevocationRecord::not_before`].
    ///
    /// Once the clock proves the record expired (by which time the cancelled
    /// cert has expired too), nothing is dropped on this basis.
    pub(super) fn is_revoked(&self, cert: &VerifiedCert) -> bool {
        // Through the posture, not a bare reading. A node with no clock has
        // `unix_or_zero() == 0`, and no valid record has `not_before <= 0`
        // (`verify_revocation` refuses a zero instant), so the old spelling
        // enforced *nothing* on such a node — it evicted the named neighbour
        // once on ingest, which looks like it worked, then re-admitted them on
        // their next OGM. Design 20 §5.1 promises the opposite.
        self.revocations
            .records()
            .any(|r| r.cancels_under(cert, self.wall))
    }

    /// The revocation records this node currently holds.
    ///
    /// The companion to [`revoked_macs`](Self::revoked_macs) for callers that
    /// must decide whether a *particular certificate* is cancelled — the
    /// management API's authorization path — rather than merely which MACs are
    /// named. A MAC alone can no longer answer that question, since a
    /// certificate issued after the revocation survives it.
    pub fn revocations(&self) -> impl Iterator<Item = &RevocationRecord> + '_ {
        self.revocations.records()
    }

    /// The MACs this node currently holds revocations for (for the security
    /// view / observability), regardless of whether their effective instant has
    /// been reached yet.
    ///
    /// **Observability only — this cannot answer whether a node is shunned.**
    /// Holding a record for a MAC no longer implies the node presenting that
    /// MAC is cancelled: one re-admitted with a certificate issued after the
    /// record's instant survives it. Use [`revocations`](Self::revocations)
    /// with [`RevocationRecord::cancels`] to decide enforcement, or
    /// [`macs_to_purge`](Self::macs_to_purge) to decide teardown.
    pub fn revoked_macs(&self) -> impl Iterator<Item = Mac> + '_ {
        self.revocations.records().map(|r| Mac(r.node_mac))
    }

    /// The MACs whose routing state a landing revocation should tear down.
    ///
    /// Narrower than [`revoked_macs`](Self::revoked_macs), and the difference
    /// is the point: holding a record no longer means the named node is being
    /// shunned. A node the authority re-admitted presents a certificate issued
    /// after the record's instant, so the record does not cancel it — tearing
    /// down its originator entry and next-hop proofs every time some
    /// *unrelated* revocation arrived would cost it a re-proof cycle for
    /// nothing, undoing the immediate re-admission this exists to allow.
    ///
    /// A node is spared exactly when the cached certificate it re-verified
    /// under survives the record. One that has been evicted and not yet come
    /// back has no cached certificate and is still purged, which is the
    /// freshly-revoked case.
    pub fn macs_to_purge(&self) -> impl Iterator<Item = Mac> + '_ {
        self.revocations
            .records()
            .map(|r| Mac(r.node_mac))
            .filter(|mac| self.is_shunned(*mac))
    }

    /// Whether the node at `mac` is currently shunned by a revocation this node
    /// holds — the question a security view is really asking, and the one
    /// [`revoked_macs`](Self::revoked_macs) can no longer answer.
    ///
    /// True when a held record cancels the certificate `mac` most recently
    /// verified under, or when no certificate is cached for it (the
    /// freshly-revoked case, whose cached entry ingestion evicted). False for a
    /// node re-admitted with a certificate issued after the record's instant:
    /// the record is still held and still listed, but it no longer bites.
    pub fn is_shunned(&self, mac: Mac) -> bool {
        self.revocations
            .records()
            .filter(|r| r.node_mac == mac.0)
            .any(|r| {
                self.neighbors
                    .iter()
                    .find(|n| n.cert.mac == mac)
                    .is_none_or(|n| r.cancels_under(&n.cert, self.wall))
            })
    }

    /// When the revocation this node holds for `mac` stops being enforced
    /// (unix seconds), or `None` if it holds none.
    ///
    /// The companion to [`revoked_macs`](Self::revoked_macs), and the only
    /// date a revoked node has: ingesting a revocation evicts the cached
    /// neighbor entry that carries the certificate, so the cert expiry a
    /// security view would otherwise show is gone. Past this instant
    /// [`set_time`](Self::set_time) drops the record, and the node stops being
    /// reported as revoked at all.
    pub fn revocation_not_after(&self, mac: Mac) -> Option<u64> {
        self.revocations.get(mac).map(|r| r.not_after.get())
    }

    /// Parse and ingest every [`TvlvType::Revoke`] record in an OGM `tail`.
    /// Each is independently verified by
    /// [`ingest_revocation`](Self::ingest_revocation) against the trust anchor,
    /// so a malformed or forged record is simply ignored.
    pub(super) fn ingest_revocations_from_tail(&mut self, tail: &[u8]) {
        // `tail` is part of the caller's payload, disjoint from `self`, so the
        // borrow held by the iterator coexists with ingesting into `self`.
        for value in iter_tvlv(tail, TvlvType::Revoke) {
            if let Ok((rec, _)) = RevocationRecord::ref_from_prefix(value) {
                self.ingest_revocation(rec);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    //! Tests for revocation ingest, enforcement and self-revocation.

    use super::*;

    use super::super::testutil::*;
    use wayfinder_auth::Authority;

    /// **A node with no clock admits a member whose certificate is valid, and
    /// keeps admitting them on the cached-certificate fast path.**
    ///
    /// The replacement for `an_unclocked_node_cannot_admit_a_member_certified_by_a_real_authority`,
    /// which characterised what design 20 §4.2 exists to change. Both nodes
    /// hold certificates shaped the way a real authority issues them — a
    /// `not_before` of a real Unix timestamp — and the receiver has no clock,
    /// which is the permanent condition of every board today.
    ///
    /// The *second* OGM is the half that is Bug A (§2.2). The first goes
    /// through `verify_cert`; the second takes `verify_ogm`'s cached-cert fast
    /// path, which re-checked the same window against the raw clock and so
    /// rejected every OGM from a neighbour it had already admitted. Two
    /// codepaths asking one question have to agree, and only an explicit
    /// posture makes them.
    #[test]
    fn an_unclocked_node_admits_a_member_and_keeps_admitting_them() {
        const ISSUED_AT: u64 = 1_700_000_000;
        const A_YEAR: u64 = 365 * 24 * 60 * 60;

        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = member_issued_at(
            &authority,
            2,
            mac(2),
            ISSUED_AT,
            ISSUED_AT + A_YEAR,
            Clocked::At(ISSUED_AT),
        );
        // The receiver: same mesh, same shape of certificate, no clock.
        let mut b = member_issued_at(
            &authority,
            3,
            mac(3),
            ISSUED_AT,
            ISSUED_AT + A_YEAR,
            Clocked::Unknown,
        );

        let (mut buf, len) = bare_ogm(mac(2), 7);
        let len = a.augment_ogm(0, &mut buf, len).expect("augment");
        assert_eq!(
            b.verify_ogm(&buf[..len]),
            OgmVerdict::Verified,
            "an unclocked node admits a member whose certificate is valid right now"
        );
        assert_eq!(b.neighbors().len(), 1, "and learns their keys");

        // The fast path: a fresh seqno from a neighbour whose certificate is
        // already cached, so the window is re-checked without re-verifying.
        let (mut buf, len) = bare_ogm(mac(2), 8);
        let len = a.augment_ogm(0, &mut buf, len).expect("augment");
        assert_eq!(
            b.verify_ogm(&buf[..len]),
            OgmVerdict::Verified,
            "the cached-certificate fast path must judge the window the same way"
        );
    }

    /// **A node with no clock still enforces an active revocation.**
    ///
    /// Design 20 §5.1 promises exactly this — "an all-board segment keeps
    /// active revocation and loses passive" — and §6.1 lists active revocation
    /// under *Unchanged*. It is the one guarantee the design says survives a
    /// node that cannot tell the time, and the whole argument for advisory
    /// windows being safe rests on it.
    ///
    /// It has to be asserted here because the path only became *reachable*
    /// when §4.2 opened it: before, an unclocked node refused every
    /// certificate at `verify_cert`, so a revoked peer was dropped for having
    /// no admissible certificate rather than for being revoked, and the
    /// revocation gate behind it was never consulted.
    #[test]
    fn an_unclocked_node_still_enforces_an_active_revocation() {
        const ISSUED_AT: u64 = 1_700_000_000;
        const A_YEAR: u64 = 365 * 24 * 60 * 60;

        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = member_issued_at(
            &authority,
            2,
            mac(2),
            ISSUED_AT,
            ISSUED_AT + A_YEAR,
            Clocked::At(ISSUED_AT),
        );
        let mut b = member_issued_at(
            &authority,
            3,
            mac(3),
            ISSUED_AT,
            ISSUED_AT + A_YEAR,
            Clocked::Unknown,
        );

        // The board holds a root-signed revocation naming a's certificate.
        let record = authority.revoke(mac(2), ISSUED_AT + 10, ISSUED_AT + A_YEAR);
        assert!(b.ingest_revocation(&record), "the record is admitted");

        // ...so a's OGM must be refused, and must stay refused: ingesting the
        // record evicts the neighbour once, which looks like it worked. The
        // next OGM is where a broken gate re-admits them.
        let (mut buf, len) = bare_ogm(mac(2), 7);
        let len = a.augment_ogm(0, &mut buf, len).expect("augment");
        assert_eq!(
            b.verify_ogm(&buf[..len]),
            OgmVerdict::Rejected,
            "an unclocked node must not route for a node it holds a revocation for"
        );
        assert!(
            b.neighbors().is_empty(),
            "and must not re-cache the revoked peer's keys"
        );
        assert!(b.is_shunned(mac(2)), "the security view must say so too");
    }

    /// The other side of the same rule: a certificate issued *after* the
    /// revocation instant is a deliberate re-admission and survives, on a node
    /// with no clock exactly as on one with a clock.
    ///
    /// This is what stops "treat a held record as in force" from becoming
    /// "this address is banned forever": the cancellation test compares two
    /// CA-signed instants, and needs no clock to do it.
    #[test]
    fn an_unclocked_node_admits_a_certificate_issued_after_the_revocation() {
        const ISSUED_AT: u64 = 1_700_000_000;
        const A_YEAR: u64 = 365 * 24 * 60 * 60;

        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut b = member_issued_at(
            &authority,
            3,
            mac(3),
            ISSUED_AT,
            ISSUED_AT + A_YEAR,
            Clocked::Unknown,
        );
        let record = authority.revoke(mac(2), ISSUED_AT + 10, ISSUED_AT + A_YEAR);
        assert!(b.ingest_revocation(&record));

        // Re-admitted: a fresh certificate whose `not_before` is past the
        // revocation instant.
        let mut a = member_issued_at(
            &authority,
            2,
            mac(2),
            ISSUED_AT + 20,
            ISSUED_AT + A_YEAR,
            Clocked::At(ISSUED_AT + 20),
        );
        let (mut buf, len) = bare_ogm(mac(2), 7);
        let len = a.augment_ogm(0, &mut buf, len).expect("augment");
        assert_eq!(
            b.verify_ogm(&buf[..len]),
            OgmVerdict::Verified,
            "a re-issued certificate is not cancelled, clock or no clock"
        );
    }

    /// A revoked originator is dropped even with a still-valid signature/cert.
    #[test]
    fn revoked_originator_rejected() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = member(&authority, 2, mac(2), 1000);
        let mut b = member(&authority, 3, mac(3), 1000);
        let record = authority.revoke(mac(2), 50, 1000);
        assert!(b.ingest_revocation(&record));
        let (mut buf, len) = bare_ogm(mac(2), 7);
        let len = a.augment_ogm(0, &mut buf, len).unwrap();
        assert_eq!(b.verify_ogm(&buf[..len]), OgmVerdict::Rejected);
    }

    /// Issue #147: a revocation whose instant (`not_before`) is ahead of this
    /// node's clock is enforced as soon as it is held.
    ///
    /// The authority stamps `not_before` from its own clock, so the instant is
    /// in the future here only because this clock is behind — a host that
    /// booted before NTP reached it. Waiting for the clock to catch up admitted
    /// the revoked member for exactly that long.
    #[test]
    fn a_revocation_ahead_of_this_clock_is_enforced_at_once() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = member(&authority, 2, mac(2), 1000);
        let mut b = member(&authority, 3, mac(3), 1000); // now_unix = 100
        let record = authority.revoke(mac(2), 500, 1000); // instant 500 > 100
        assert!(b.ingest_revocation(&record));
        let (mut buf, len) = bare_ogm(mac(2), 7);
        let len = a.augment_ogm(0, &mut buf, len).unwrap();
        assert_eq!(b.verify_ogm(&buf[..len]), OgmVerdict::Rejected);
    }

    /// A certificate issued *after* the revocation instant is not cancelled by
    /// it: the authority re-admitted the node, and a revocation only cancels
    /// what existed when it was signed.  This is what lets a re-approved node
    /// rejoin under its own MAC instead of waiting out `not_after` — which,
    /// since a node's MAC is the address its identity key derives, is the only
    /// way back that does not also rotate its identity.
    #[test]
    fn a_certificate_issued_after_the_revocation_is_not_cancelled() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        // a's certificate is issued at 600, after the revocation instant 500.
        let mut a = member_issued_at(&authority, 2, mac(2), 600, 100_000, Clocked::At(700));
        let mut b = member_issued_at(&authority, 3, mac(3), 0, 100_000, Clocked::At(700));

        let record = authority.revoke(mac(2), 500, 100_000);
        assert!(b.ingest_revocation(&record));

        let (mut buf, len) = bare_ogm(mac(2), 7);
        let len = a.augment_ogm(0, &mut buf, len).unwrap();
        assert_eq!(
            b.verify_ogm(&buf[..len]),
            OgmVerdict::Verified,
            "a certificate issued after the revocation instant survives it"
        );
    }

    /// The tie — a certificate whose `not_before` is exactly the revocation
    /// instant — resolves toward *revoked*.  A revocation is a security
    /// control, and re-admission is a deliberate act the authority can stamp a
    /// second later; the reverse reading would leave a same-second hole.
    #[test]
    fn a_certificate_issued_at_the_revocation_instant_is_cancelled() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = member_issued_at(&authority, 2, mac(2), 500, 100_000, Clocked::At(700));
        let mut b = member_issued_at(&authority, 3, mac(3), 0, 100_000, Clocked::At(700));

        let record = authority.revoke(mac(2), 500, 100_000);
        assert!(b.ingest_revocation(&record));

        let (mut buf, len) = bare_ogm(mac(2), 7);
        let len = a.augment_ogm(0, &mut buf, len).unwrap();
        assert_eq!(
            b.verify_ogm(&buf[..len]),
            OgmVerdict::Rejected,
            "the tie goes to revoked"
        );
    }

    /// The whole re-admission sequence, in the order it actually happens: a
    /// peer is trusted, revoked, and then re-approved under the *same MAC*
    /// with a fresh certificate — and is trusted again without waiting out
    /// `not_after`.
    ///
    /// Worth its own test because the three steps interact through the
    /// neighbour cache: ingesting the revocation evicts the cached
    /// certificate, so the re-issued one is verified fresh rather than being
    /// shadowed by the cancelled copy. A test that only ever ingests the
    /// revocation first would never exercise that.
    #[test]
    fn a_re_approved_node_is_trusted_again_under_the_same_mac() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut old = member_issued_at(&authority, 2, mac(2), 0, 100_000, Clocked::At(700));
        let mut b = member_issued_at(&authority, 3, mac(3), 0, 100_000, Clocked::At(700));

        // Trusted to begin with, which also caches its certificate on `b`.
        let (mut buf, len) = bare_ogm(mac(2), 7);
        let len = old.augment_ogm(0, &mut buf, len).unwrap();
        assert_eq!(b.verify_ogm(&buf[..len]), OgmVerdict::Verified);

        // Revoked at 500, which cancels the certificate issued at 0.
        let record = authority.revoke(mac(2), 500, 100_000);
        assert!(b.ingest_revocation(&record));
        let (mut buf, len) = bare_ogm(mac(2), 8);
        let len = old.augment_ogm(0, &mut buf, len).unwrap();
        assert_eq!(b.verify_ogm(&buf[..len]), OgmVerdict::Rejected);

        // Re-approved: the same key and the same MAC, a certificate issued
        // after the revocation instant.
        let mut readmitted =
            member_issued_at(&authority, 2, mac(2), 600, 100_000, Clocked::At(700));
        let (mut buf, len) = bare_ogm(mac(2), 9);
        let len = readmitted.augment_ogm(0, &mut buf, len).unwrap();
        assert_eq!(
            b.verify_ogm(&buf[..len]),
            OgmVerdict::Verified,
            "a re-approved node routes again immediately, without waiting out not_after"
        );
        // And the record is still held — it just no longer cancels anything
        // this node presents.
        assert!(b.revoked_macs().any(|m| m == mac(2)));
    }

    /// A node that was revoked, re-admitted, and then misbehaved again can be
    /// revoked a second time.
    ///
    /// The first record no longer cancels the re-admitted certificate — that is
    /// the whole point of the issuance cut-off — so the second record is the
    /// only thing standing between the mesh and the node. Dropping it as
    /// "already known" would leave the node permanently unrevokable until the
    /// *first* record passively expires.
    #[test]
    fn a_re_admitted_node_can_be_revoked_a_second_time() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut b = member_issued_at(&authority, 3, mac(3), 0, 100_000, Clocked::At(700));

        // Revoked at 500, cancelling the certificate issued at 0.
        let first = authority.revoke(mac(2), 500, 100_000);
        assert!(b.ingest_revocation(&first));

        // Re-admitted at 600, and routing again.
        let mut readmitted =
            member_issued_at(&authority, 2, mac(2), 600, 100_000, Clocked::At(700));
        let (mut buf, len) = bare_ogm(mac(2), 9);
        let len = readmitted.augment_ogm(0, &mut buf, len).unwrap();
        assert_eq!(b.verify_ogm(&buf[..len]), OgmVerdict::Verified);

        // Revoked again at 650, which does cancel the certificate issued at 600.
        let second = authority.revoke(mac(2), 650, 100_000);
        assert!(
            b.ingest_revocation(&second),
            "a revocation naming an already-revoked MAC at a later instant is new information"
        );

        let (mut buf, len) = bare_ogm(mac(2), 10);
        let len = readmitted.augment_ogm(0, &mut buf, len).unwrap();
        assert_eq!(
            b.verify_ogm(&buf[..len]),
            OgmVerdict::Rejected,
            "the second revocation must cancel the re-admitted certificate"
        );
    }

    /// A re-admitted node keeps its routing state when an *unrelated* revocation
    /// lands.
    ///
    /// `macs_to_purge` is what a landing revocation tears down. It must not
    /// name a node whose current certificate survives its held record, or every
    /// unrelated purge would cost that node a next-hop re-proof cycle — the
    /// opposite of the immediate re-admission this change exists to allow.
    #[test]
    fn a_re_admitted_node_is_not_purged_by_an_unrelated_revocation() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut b = member_issued_at(&authority, 3, mac(3), 0, 100_000, Clocked::At(700));

        // Node 2 revoked at 500, then re-admitted with a cert issued at 600 and
        // re-verified, so `b` caches the surviving certificate.
        assert!(b.ingest_revocation(&authority.revoke(mac(2), 500, 100_000)));
        let mut readmitted =
            member_issued_at(&authority, 2, mac(2), 600, 100_000, Clocked::At(700));
        let (mut buf, len) = bare_ogm(mac(2), 9);
        let len = readmitted.augment_ogm(0, &mut buf, len).unwrap();
        assert_eq!(b.verify_ogm(&buf[..len]), OgmVerdict::Verified);

        assert!(
            !b.macs_to_purge().any(|m| m == mac(2)),
            "a re-admitted node's routing state must survive an unrelated purge"
        );
        // The record is still held, so the MAC-only view still names it — which
        // is exactly why that view must not drive the teardown.
        assert!(b.revoked_macs().any(|m| m == mac(2)));

        // A genuinely revoked node is still purged.
        assert!(b.ingest_revocation(&authority.revoke(mac(4), 500, 100_000)));
        assert!(b.macs_to_purge().any(|m| m == mac(4)));
    }

    /// A certificate issued *before* the revocation instant is cancelled — the
    /// ordinary case, stated alongside its two boundary siblings so the three
    /// read as one specification.
    #[test]
    fn a_certificate_issued_before_the_revocation_is_cancelled() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = member_issued_at(&authority, 2, mac(2), 400, 100_000, Clocked::At(700));
        let mut b = member_issued_at(&authority, 3, mac(3), 0, 100_000, Clocked::At(700));

        let record = authority.revoke(mac(2), 500, 100_000);
        assert!(b.ingest_revocation(&record));

        let (mut buf, len) = bare_ogm(mac(2), 7);
        let len = a.augment_ogm(0, &mut buf, len).unwrap();
        assert_eq!(b.verify_ogm(&buf[..len]), OgmVerdict::Rejected);
    }

    /// An invalid (forged) revocation is ignored: `ingest_revocation` returns
    /// false and the targeted node keeps routing.
    #[test]
    fn forged_revocation_ignored() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let attacker = Authority::from_seed(&[7; 32], 0xABCD);
        let mut a = member(&authority, 2, mac(2), 1000);
        let mut b = member(&authority, 3, mac(3), 1000);
        let forged = attacker.revoke(mac(2), 50, 1000);
        assert!(!b.ingest_revocation(&forged));
        let (mut buf, len) = bare_ogm(mac(2), 7);
        let len = a.augment_ogm(0, &mut buf, len).unwrap();
        assert_eq!(b.verify_ogm(&buf[..len]), OgmVerdict::Verified);
    }

    /// Ingesting the same revocation twice records it once and reports the
    /// second as already-known, so a re-flood does not amplify.
    #[test]
    fn duplicate_revocation_recorded_once() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut b = member(&authority, 3, mac(3), 1000);
        let record = authority.revoke(mac(2), 50, 1000);
        assert!(b.ingest_revocation(&record));
        assert!(!b.ingest_revocation(&record));
        assert_eq!(b.revoked_macs().filter(|m| *m == mac(2)).count(), 1);
    }

    /// A revocation learned by one node floods to a peer through the OGM tail:
    /// `a` ingests a purge of node 9, attaches it to its OGM, and `b` records it
    /// just from verifying that OGM — no direct API call on `b`.
    #[test]
    fn revocation_floods_through_ogm_tail() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = member(&authority, 2, mac(2), 1000);
        let mut b = member(&authority, 3, mac(3), 1000);

        let record = authority.revoke(mac(9), 50, 1000);
        assert!(a.ingest_revocation(&record));
        hears_neighbor_without_revocations(&mut a, 3, 0);

        let (mut buf, len) = bare_ogm(mac(2), 7);
        let len = a.augment_ogm(0, &mut buf, len).unwrap();
        // The OGM now carries the revocation TVLV; verifying it on `b` ingests it.
        assert_eq!(b.verify_ogm(&buf[..len]), OgmVerdict::Verified);
        assert!(b.revoked_macs().any(|m| m == mac(9)));
    }

    /// The re-flood budget is finite: a neighbour that says it is full gets
    /// `REVOKE_FLOOD_BUDGET` sends and no repair, but the node stays revoked
    /// locally.
    #[test]
    fn revoke_flood_budget_is_finite() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = member(&authority, 2, mac(2), 1000);
        let record = authority.revoke(mac(9), 50, 1000);
        assert!(a.ingest_revocation(&record));

        let (mut full, len) = bare_ogm(mac(3), 1);
        full[REVOCATION_HASH_HI_OFF] = 0x80;
        a.note_neighbor_hash(mac(3), 0, Duration::from_secs(20), &full[..len]);

        // Drain the budget; each emission should carry the revoke TVLV.
        for seqno in 0..REVOKE_FLOOD_BUDGET as u32 {
            let (mut buf, len) = bare_ogm(mac(2), seqno);
            let len = a.augment_ogm(0, &mut buf, len).unwrap();
            assert!(
                find_tvlv(&buf[OGM_HDR..len], TvlvType::Revoke).is_some(),
                "emission {seqno} should still carry the revocation"
            );
        }
        // Budget spent: the next OGM no longer carries it.
        let (mut buf, len) = bare_ogm(mac(2), 99);
        let len = a.augment_ogm(0, &mut buf, len).unwrap();
        assert!(find_tvlv(&buf[OGM_HDR..len], TvlvType::Revoke).is_none());
        // But the node is still locally revoked.
        assert!(a.revoked_macs().any(|m| m == mac(9)));
    }

    /// Revoking a verified neighbor evicts its pairwise key, so directed frames
    /// to it can no longer be tagged (the data-plane half of the purge).
    #[test]
    fn revocation_evicts_neighbor_pairwise_key() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = member(&authority, 2, mac(2), 1000);
        let mut b = member(&authority, 3, mac(3), 1000);
        mutual_verify(&mut a, mac(2), &mut b, mac(3));

        // a can tag a frame for b before the revocation.
        let mut trailer = [0u8; DIRECTED_TRAILER_LEN];
        assert!(a.tag_directed(mac(3), b"f", &mut trailer).is_some());

        // Revoke b on a; a forgets b's key and can no longer tag to it.
        let record = authority.revoke(mac(3), 50, 1000);
        assert!(a.ingest_revocation(&record));
        assert!(a.tag_directed(mac(3), b"f", &mut trailer).is_none());
    }

    /// A revocation naming *this* node is never stored in the enforcement set
    /// and never re-flooded — peers enforce it against us, and carrying our own
    /// death warrant would only spend a flood slot. What it does instead is
    /// latch, for the router to act on.
    #[test]
    fn self_revocation_latches_instead_of_being_stored() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = member(&authority, 2, mac(2), 1000);
        let record = authority.revoke(mac(2), 50, 1000); // a's own MAC
        assert!(!a.ingest_revocation(&record));
        assert_eq!(a.revoked_macs().count(), 0, "not in the enforcement set");
        assert_eq!(
            a.take_self_revoked().map(|r| r.node_mac),
            Some(record.node_mac),
            "but latched for the router to act on"
        );
        assert_eq!(
            a.take_self_revoked().map(|r| r.node_mac),
            None,
            "and drained exactly once"
        );
    }

    /// A revocation naming this node but cancelling only a *superseded*
    /// certificate is ignored: it was issued before the certificate this node
    /// now runs under, so it says nothing about the current one.
    ///
    /// This is what makes a replayed record harmless after a re-admission —
    /// the OGM tail carrying it is not covered by the OGM signature, so an
    /// attacker can splice any record they have ever seen into a captured
    /// frame.
    #[test]
    fn a_revocation_of_a_superseded_certificate_does_not_latch() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        // This node's certificate was issued at 600, after the record's 500.
        let mut a = member_issued_at(&authority, 2, mac(2), 600, 100_000, Clocked::At(700));
        let stale = authority.revoke(mac(2), 500, 100_000);
        assert!(!a.ingest_revocation(&stale));
        assert_eq!(a.take_self_revoked().map(|r| r.node_mac), None);
    }

    /// A self-revocation whose effective instant has not arrived is held, not
    /// acted on: going inert early makes this node a black hole, because peers
    /// are still advertising routes through it until the same instant.
    #[test]
    fn self_revocation_waits_for_its_effective_instant() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = member_issued_at(&authority, 2, mac(2), 0, 100_000, Clocked::At(100));
        let record = authority.revoke(mac(2), 500, 100_000);
        assert!(!a.ingest_revocation(&record));
        assert_eq!(
            a.take_self_revoked().map(|r| r.node_mac),
            None,
            "not yet in force"
        );

        a.set_time(Duration::from_secs(500), Clocked::At(500));
        assert_eq!(
            a.take_self_revoked().map(|r| r.node_mac),
            Some(record.node_mac),
            "the clock reaching the instant arms it"
        );
    }

    /// A node whose clock has never been set does not self-revoke: it cannot
    /// judge the record's window at all, and `verify_revocation`'s expiry test
    /// passes everything at zero, so a long-dead record would otherwise brick
    /// a freshly booted board.
    #[test]
    fn self_revocation_waits_for_a_clock() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let kp = Keypair::from_seed(&[2; 32]);
        let cert = authority.issue_cert(mac(2), kp.ed_pubkey(), kp.x_pubkey(), 0, 100_000);
        let mut a = OgmAuth::new(kp, cert, authority.trust_anchor()); // no set_time
        let record = authority.revoke(mac(2), 500, 100_000);
        assert!(!a.ingest_revocation(&record));
        assert_eq!(
            a.take_self_revoked().map(|r| r.node_mac),
            None,
            "no clock, no judgement"
        );

        a.set_time(Duration::from_secs(600), Clocked::At(600));
        assert_eq!(
            a.take_self_revoked().map(|r| r.node_mac),
            Some(record.node_mac)
        );
    }

    /// A replayed *older* record must not pull the arming instant backwards.
    ///
    /// The OGM tail is not covered by the OGM signature, so any record ever
    /// seen on the wire can be spliced into a captured frame and replayed. If
    /// an older instant overwrote a held newer one, that replay would arm this
    /// node early — black-holing the peers still routing through it, which is
    /// exactly what the instant gate exists to prevent.
    #[test]
    fn an_older_replayed_self_revocation_does_not_pull_the_instant_backwards() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let kp = Keypair::from_seed(&[2; 32]);
        let cert = authority.issue_cert(mac(2), kp.ed_pubkey(), kp.x_pubkey(), 0, 100_000);
        let mut a = OgmAuth::new(kp, cert, authority.trust_anchor());
        a.set_time(Duration::from_secs(400), Clocked::At(400));

        // Held: its instant is still in the future.
        assert!(!a.ingest_revocation(&authority.revoke(mac(2), 1_000, 100_000)));
        assert_eq!(a.take_self_revoked().map(|r| r.node_mac), None);

        // An older record, replayed. It must not replace the held one.
        assert!(!a.ingest_revocation(&authority.revoke(mac(2), 500, 100_000)));

        a.set_time(Duration::from_secs(600), Clocked::At(600));
        assert_eq!(
            a.take_self_revoked().map(|r| r.node_mac),
            None,
            "a replayed older record must not arm this node ahead of the instant it was given"
        );

        // The originally-held instant still governs.
        a.set_time(Duration::from_secs(1_000), Clocked::At(1_000));
        assert!(a.take_self_revoked().is_some());
    }

    /// A record that has already expired by the time the clock arrives must not
    /// fire.
    ///
    /// The clockless gate defers the judgement; it must not skip it. Without an
    /// expiry check the gate merely postpones the brick to the moment NTP
    /// lands — which is precisely the "long-dead record no live peer still
    /// holds" case it exists to prevent.
    #[test]
    fn a_self_revocation_expired_before_the_clock_arrives_does_not_fire() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let kp = Keypair::from_seed(&[2; 32]);
        let cert = authority.issue_cert(mac(2), kp.ed_pubkey(), kp.x_pubkey(), 0, 100_000);
        let mut a = OgmAuth::new(kp, cert, authority.trust_anchor()); // no set_time
        // Verified at `now_unix == 0`, where nothing expires, so it latches.
        let record = authority.revoke(mac(2), 500, 700);
        assert!(!a.ingest_revocation(&record));

        // The clock arrives long after the record's window closed.
        a.set_time(Duration::from_secs(5_000), Clocked::At(5_000));
        assert_eq!(
            a.take_self_revoked().map(|r| r.node_mac),
            None,
            "a record that expired before this node could judge it must not brick it"
        );
    }

    /// **A node with no clock enforces a held revocation it cannot place in
    /// time, including one whose `not_before` is still ahead.**
    ///
    /// This inverts what the test here used to assert, and the inversion is
    /// deliberate (design 20 §5.1). The old rule read as "timing is honoured
    /// rather than failing open", but on a node with `now == 0` it was not
    /// honouring timing — `verify_revocation` refuses a zero `not_before`, so
    /// *no* record ever satisfied `not_before <= 0` and such a node enforced
    /// nothing at all, ever. That was invisible while an unclocked node also
    /// refused every certificate; §4.2 opened that door and made it live.
    ///
    /// Enforcing early is the right direction of error for a revocation, and
    /// the asymmetry is the opposite of a certificate's: admitting a
    /// certificate slightly early is benign, while *failing* to drop a revoked
    /// peer is the harm the mechanism exists to prevent. The cost is bounded —
    /// the record is root-signed, the authority has already decided, and
    /// `names_cert` means only the credential it was aimed at is affected.
    #[test]
    fn a_node_with_no_clock_enforces_a_revocation_it_cannot_place_in_time() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let kp = Keypair::from_seed(&[3; 32]);
        let cert = authority.issue_cert(mac(3), kp.ed_pubkey(), kp.x_pubkey(), 0, 1_000_000);
        // Note: no set_time, so the posture is `Unknown`.
        let mut b = OgmAuth::new(kp, cert, authority.trust_anchor());

        let record = authority.revoke(mac(2), 500, 1000); // effective at 500
        assert!(b.ingest_revocation(&record));
        assert!(
            b.is_revoked(&verified_cert(&authority, 2, mac(2), 0)),
            "a node that cannot place the window must enforce, not ignore"
        );

        // The control: a node that *can* place the window still lets the
        // record end at `not_after`. (Its start is not a bound under any
        // posture since #147 — see `RevocationRecord::cancels_under`.)
        let kp = Keypair::from_seed(&[4; 32]);
        let cert = authority.issue_cert(mac(4), kp.ed_pubkey(), kp.x_pubkey(), 0, 1_000_000);
        let mut clocked = OgmAuth::new(kp, cert, authority.trust_anchor());
        clocked.set_time(Duration::from_secs(100), Clocked::At(100));
        assert!(clocked.ingest_revocation(&record));
        assert!(clocked.is_revoked(&verified_cert(&authority, 2, mac(2), 0)));
        clocked.set_time(Duration::from_secs(1000), Clocked::At(1000));
        assert!(
            !clocked.is_revoked(&verified_cert(&authority, 2, mac(2), 0)),
            "at 1000 the record is spent and a clocked node knows it"
        );
    }

    /// A floor that has already passed a record's `not_after` proves it spent,
    /// so an `AtLeast` node stops enforcing it — the half of the window a floor
    /// genuinely can judge.
    #[test]
    fn a_floor_past_a_revocations_end_stops_enforcing_it() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let kp = Keypair::from_seed(&[3; 32]);
        let cert = authority.issue_cert(mac(3), kp.ed_pubkey(), kp.x_pubkey(), 0, 1_000_000);
        let mut b = OgmAuth::new(kp, cert, authority.trust_anchor());
        b.set_time(Duration::ZERO, Clocked::AtLeast(600));

        let record = authority.revoke(mac(2), 500, 1000);
        assert!(b.ingest_revocation(&record));
        assert!(
            b.is_revoked(&verified_cert(&authority, 2, mac(2), 0)),
            "a floor inside the window enforces"
        );

        // Past `not_after`: provably spent, so it stops applying — and
        // `prune_expired` will reclaim the slot on the next advance.
        b.set_time(Duration::ZERO, Clocked::AtLeast(1_000));
        assert!(
            !b.is_revoked(&verified_cert(&authority, 2, mac(2), 0)),
            "a floor at or past not_after proves the record spent"
        );
    }

    /// Once a revocation's `not_after` passes, `set_time` garbage-collects it,
    /// freeing the slot — the bound on how long a record is retained.
    #[test]
    fn expired_revocation_is_garbage_collected() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut b = member(&authority, 3, mac(3), 1_000_000); // now_unix = 100
        let record = authority.revoke(mac(2), 50, 1000);
        assert!(b.ingest_revocation(&record));
        assert_eq!(b.revoked_macs().count(), 1);
        // Advance past not_after: the record is pruned on the clock update.
        b.set_time(Duration::from_secs(1001), Clocked::At(1001));
        assert_eq!(b.revoked_macs().count(), 0);
    }

    /// The set reports *when* a held revocation stops being enforced, not only
    /// that one is held. That instant is what tells an operator how long a node
    /// will keep reading as revoked, and it is otherwise nowhere: the
    /// revocation evicts the neighbor entry that carries the cert expiry, so a
    /// revoked row has no other date on it.
    #[test]
    fn revocation_not_after_reports_the_enforcement_window() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut b = member(&authority, 3, mac(3), 1_000_000); // now_unix = 100
        assert_eq!(b.revocation_not_after(mac(2)), None, "none held yet");

        let record = authority.revoke(mac(2), 50, 1000);
        assert!(b.ingest_revocation(&record));
        assert_eq!(b.revocation_not_after(mac(2)), Some(1000));
        assert_eq!(
            b.revocation_not_after(mac(9)),
            None,
            "a MAC we never revoked"
        );

        // Pruned at expiry: the window goes with the record it described.
        b.set_time(Duration::from_secs(1001), Clocked::At(1001));
        assert_eq!(b.revocation_not_after(mac(2)), None);
    }

    /// A new revocation raises the Trickle-reset hint (so the router accelerates
    /// OGM emission); draining clears it, and a duplicate raises nothing.
    #[test]
    fn new_revocation_raises_trickle_reset_hint() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut b = member(&authority, 3, mac(3), 1_000_000);
        assert!(
            !b.take_trickle_reset_hint(),
            "no hint before any revocation"
        );

        let record = authority.revoke(mac(2), 50, 1000);
        assert!(b.ingest_revocation(&record));
        assert!(
            b.take_trickle_reset_hint(),
            "a new purge must request a reset"
        );
        assert!(
            !b.take_trickle_reset_hint(),
            "the hint is cleared once taken"
        );

        // A duplicate is not new, so it must not re-trigger a reset.
        assert!(!b.ingest_revocation(&record));
        assert!(!b.take_trickle_reset_hint());
    }

    /// An already-expired revocation is ignored on ingest rather than stored.
    #[test]
    fn already_expired_revocation_ignored() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut b = member(&authority, 3, mac(3), 1_000_000);
        b.set_time(Duration::from_secs(2000), Clocked::At(2000));
        let record = authority.revoke(mac(2), 50, 1000); // not_after 1000 < now 2000
        assert!(!b.ingest_revocation(&record));
        assert_eq!(b.revoked_macs().count(), 0);
    }
}

/// Installing a certificate must not forget who was revoked (issue #131).
///
/// Driven through [`CentralRouter::set_auth`](crate::CentralRouter::set_auth),
/// the call an operator's `SetAuth` and a host's own certificate renewal both
/// end in.
#[cfg(test)]
mod carried_across_set_auth {
    use super::super::testutil::*;
    use super::*;
    use crate::CentralRouter;
    use wayfinder_auth::Authority;

    /// `auth` hears a neighbour that lacks its records, and whose list is full,
    /// so it is sent new records and no repair.
    fn full_neighbor_differs(auth: &mut OgmAuth, seqno: u32) {
        let (mut ogm, len) = bare_ogm(mac(3), seqno + 1);
        ogm[REVOCATION_HASH_HI_OFF] = 0x80;
        auth.note_neighbor_hash(mac(3), 0, Duration::from_secs(20), &ogm[..len]);
    }

    /// Whether the router's next OGM still carries a revocation record.
    fn next_ogm_floods_a_revocation(router: &mut CentralRouter, seqno: u32) -> bool {
        let own = mac(2);
        let (mut buf, len) = bare_ogm(own, seqno);
        let auth = router.auth_mut().expect("auth is installed");
        full_neighbor_differs(auth, seqno);
        let len = auth.augment_ogm(0, &mut buf, len).expect("augment");
        find_tvlv(&buf[OGM_HDR..len], TvlvType::Revoke).is_some()
    }

    #[test]
    fn a_revoked_peer_stays_refused_after_a_certificate_install() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut router = CentralRouter::new(mac(2));
        router.set_auth(member(&authority, 2, mac(2), 1000));
        let record = authority.revoke(mac(3), 50, 1000);
        assert!(router.ingest_revocation(&record, Duration::from_secs(100)));

        // The renewed certificate, same mesh.
        router.set_auth(member_issued_at(
            &authority,
            2,
            mac(2),
            90,
            2000,
            Clocked::At(100),
        ));

        let auth = router.auth_mut().expect("auth is installed");
        assert_eq!(auth.revocations().count(), 1);
        let mut peer = member(&authority, 3, mac(3), 1000);
        let (mut buf, len) = bare_ogm(mac(3), 7);
        let len = peer.augment_ogm(0, &mut buf, len).expect("augment");
        assert_eq!(auth.verify_ogm(&buf[..len]), OgmVerdict::Rejected);
    }

    #[test]
    fn a_move_to_another_mesh_drops_the_old_meshs_records() {
        let old = Authority::from_seed(&[1; 32], 0xABCD);
        let new = Authority::from_seed(&[7; 32], 0x1234);
        let mut router = CentralRouter::new(mac(2));
        router.set_auth(member(&old, 2, mac(2), 1000));
        assert!(router.ingest_revocation(&old.revoke(mac(3), 50, 1000), Duration::from_secs(100)));

        router.set_auth(member(&new, 2, mac(2), 1000));

        let auth = router.auth().expect("auth is installed");
        assert_eq!(auth.revocations().count(), 0);
    }

    /// A renewal is not a new purge: the record keeps what is left of its
    /// flood budget, neither silenced nor re-armed.
    #[test]
    fn a_certificate_install_keeps_the_remaining_flood_budget() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut router = CentralRouter::new(mac(2));
        router.set_auth(member(&authority, 2, mac(2), 1000));
        let record = authority.revoke(mac(9), 50, 1000);
        assert!(router.ingest_revocation(&record, Duration::from_secs(100)));
        let spent = 2;
        for seqno in 0..spent {
            assert!(next_ogm_floods_a_revocation(&mut router, seqno));
        }

        router.set_auth(member(&authority, 2, mac(2), 1000));

        for seqno in spent..u32::from(REVOKE_FLOOD_BUDGET) {
            assert!(
                next_ogm_floods_a_revocation(&mut router, seqno),
                "emission {seqno} should still carry the revocation"
            );
        }
        assert!(!next_ogm_floods_a_revocation(&mut router, 99));
    }

    /// A revocation of *this* node that is latched but not yet in force must
    /// not be shed by installing a certificate it cancels.
    #[test]
    fn a_pending_self_revocation_survives_a_certificate_install() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let cert_issued_at_zero =
            || member_issued_at(&authority, 2, mac(2), 0, 100_000, Clocked::At(100));
        let mut router = CentralRouter::new(mac(2));
        router.set_auth(cert_issued_at_zero());
        let record = authority.revoke(mac(2), 500, 100_000);
        router.ingest_revocation(&record, Duration::from_secs(100));

        router.set_auth(cert_issued_at_zero());

        router.set_auth_time(Duration::from_secs(500), Clocked::At(500));
        let mut tx = [0u8; 1500];
        router.poll(Duration::from_secs(500), 0, &mut tx);
        assert!(router.take_self_revocation().is_some());
    }

    /// Carried records are not news. An operator reading the log after a
    /// routine renewal must see each purge, and this node's own revocation,
    /// announced once: when it arrived.
    #[test]
    #[tracing_test::traced_test]
    fn a_certificate_install_does_not_announce_carried_records_again() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let cert_issued_at_zero =
            || member_issued_at(&authority, 2, mac(2), 0, 100_000, Clocked::At(100));
        let mut router = CentralRouter::new(mac(2));
        router.set_auth(cert_issued_at_zero());
        let now = Duration::from_secs(100);
        assert!(router.ingest_revocation(&authority.revoke(mac(9), 50, 100_000), now));
        router.ingest_revocation(&authority.revoke(mac(2), 500, 100_000), now);

        router.set_auth(cert_issued_at_zero());

        logs_assert(|lines: &[&str]| {
            for message in [
                "ingested new revocation",
                "mesh membership has been revoked",
            ] {
                let count = lines.iter().filter(|l| l.contains(message)).count();
                if count != 1 {
                    return Err(format!("{message:?} logged {count} times, expected once"));
                }
            }
            Ok(())
        });
    }

    /// The control: a re-admission, a certificate issued after the record's
    /// instant, is not cancelled by the pending record.
    #[test]
    fn a_pending_self_revocation_does_not_follow_a_re_admission() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut router = CentralRouter::new(mac(2));
        router.set_auth(member_issued_at(
            &authority,
            2,
            mac(2),
            0,
            100_000,
            Clocked::At(100),
        ));
        let record = authority.revoke(mac(2), 500, 100_000);
        router.ingest_revocation(&record, Duration::from_secs(100));

        router.set_auth(member_issued_at(
            &authority,
            2,
            mac(2),
            600,
            100_000,
            Clocked::At(700),
        ));

        router.set_auth_time(Duration::from_secs(700), Clocked::At(700));
        let mut tx = [0u8; 1500];
        router.poll(Duration::from_secs(700), 0, &mut tx);
        assert!(router.take_self_revocation().is_none());
        assert!(router.auth().is_some());
    }
}

/// What a shell needs from the router to keep the revocation list across a
/// restart (design 03 §3.1.2): knowing when the list changed, giving stored
/// records back, and knowing when to do that again.
#[cfg(test)]
mod durability {
    use super::super::testutil::*;
    use super::*;
    use crate::CentralRouter;
    use crate::DEFAULT_BATMAN_ETHER_TYPE;
    use interfaces::frame::LinkFrame;
    use wayfinder_alarm::AlarmKind;
    use wayfinder_alarm::Severity;
    use wayfinder_auth::Authority;
    use zerocopy::FromBytes;

    const NOW: Duration = Duration::from_secs(100);

    fn authority() -> Authority {
        Authority::from_seed(&[1; 32], 0xABCD)
    }

    /// A router enrolled in `authority`'s mesh as node 2, its clock at 100.
    fn enrolled(authority: &Authority) -> CentralRouter {
        let mut router = CentralRouter::new(mac(2));
        router.set_auth(member(authority, 2, mac(2), 100_000));
        router
    }

    fn generation(router: &CentralRouter) -> u32 {
        router
            .auth()
            .expect("auth is installed")
            .revocations_generation()
    }

    /// An OGM originated and signed by node `n`.
    fn signed_ogm(authority: &Authority, n: u8) -> ([u8; 512], usize) {
        let mut peer = member(authority, n, mac(n), 100_000);
        let (mut buf, len) = bare_ogm(mac(n), 7);
        let len = peer.augment_ogm(0, &mut buf, len).expect("augment");
        (buf, len)
    }

    fn refuses(router: &mut CentralRouter, authority: &Authority, n: u8) -> bool {
        let (buf, len) = signed_ogm(authority, n);
        let auth = router.auth_mut().expect("auth is installed");
        auth.verify_ogm(&buf[..len]) == OgmVerdict::Rejected
    }

    /// How many of the next OGMs this router signs carry a new revocation, with
    /// a neighbour in range that lacks it and is too full for a repair.
    fn floods(router: &mut CentralRouter) -> u32 {
        let auth = router.auth_mut().expect("auth is installed");
        let (mut full, len) = bare_ogm(mac(5), 1);
        full[REVOCATION_HASH_HI_OFF] = 0x80;
        auth.note_neighbor_hash(mac(5), 0, Duration::from_secs(20), &full[..len]);
        let mut count = 0;
        for seqno in 0..u32::from(REVOKE_FLOOD_BUDGET) * 2 {
            let (mut buf, len) = bare_ogm(mac(2), seqno);
            let len = auth.augment_ogm(0, &mut buf, len).expect("augment");
            if find_tvlv(&buf[OGM_HDR..len], TvlvType::Revoke).is_some() {
                count += 1;
            }
        }
        count
    }

    #[test]
    fn a_new_and_a_superseding_record_each_change_the_generation() {
        let authority = authority();
        let mut router = enrolled(&authority);
        let before = generation(&router);

        assert!(router.ingest_revocation(&authority.revoke(mac(3), 50, 1000), NOW));
        let added = generation(&router);
        assert_ne!(added, before);

        assert!(router.ingest_revocation(&authority.revoke(mac(3), 60, 1000), NOW));
        assert_ne!(generation(&router), added);
    }

    /// A shell writes flash when the generation moves, so nothing that leaves
    /// the stored list alone may move it.
    #[test]
    fn what_leaves_the_list_alone_leaves_the_generation_alone() {
        let authority = authority();
        let other = Authority::from_seed(&[7; 32], 0x1234);
        let mut router = enrolled(&authority);
        let record = authority.revoke(mac(3), 50, 1000);
        assert!(router.ingest_revocation(&record, NOW));
        let held = generation(&router);

        // A replay, an older record, a forgery and one naming this node.
        router.ingest_revocation(&record, NOW);
        router.ingest_revocation(&authority.revoke(mac(3), 40, 1000), NOW);
        router.ingest_revocation(&other.revoke(mac(4), 50, 1000), NOW);
        router.ingest_revocation(&authority.revoke(mac(2), 500, 1000), NOW);
        // Spending the flood budget, and a clock tick that expires nothing.
        floods(&mut router);
        router.set_auth_time(NOW, Clocked::At(200));

        assert_eq!(generation(&router), held);
    }

    #[test]
    fn pruning_an_expired_record_changes_the_generation() {
        let authority = authority();
        let mut router = enrolled(&authority);
        assert!(router.ingest_revocation(&authority.revoke(mac(3), 50, 1000), NOW));
        let held = generation(&router);

        router.set_auth_time(NOW, Clocked::At(1000));

        assert_ne!(generation(&router), held);
    }

    #[test]
    fn evicting_from_a_full_set_changes_the_generation() {
        let authority = authority();
        let kp = Keypair::from_seed(&[2; 32]);
        let cert = authority.issue_cert(mac(2), kp.ed_pubkey(), kp.x_pubkey(), 0, 100_000);
        let mut auth = OgmAuth::<8, 1, 2, 2>::with_capacities(kp, cert, authority.trust_anchor());
        assert!(auth.ingest_revocation(&authority.revoke(mac(3), 50, 1000)));
        let full = auth.revocations_generation();

        let raised = crate::load::alarms(|| {
            assert!(auth.ingest_revocation(&authority.revoke(mac(4), 50, 1000)));
        });

        // The forgotten node can come back while its certificate is valid.
        assert_eq!(raised.len(), 1, "{raised:?}");
        assert_eq!(raised[0].kind, AlarmKind::RevocationForgotten);
        assert_eq!(raised[0].severity, Severity::Critical);
        assert_ne!(auth.revocations_generation(), full);
    }

    /// An expired record goes first and costs nothing, so it is no alarm.
    #[test]
    fn evicting_an_expired_revocation_raises_nothing() {
        let authority = authority();
        let mut list = RevocationList::<1>::new();
        let raised = crate::load::alarms(|| {
            let all = [true; crate::MAX_INTERFACES];
            list.upsert(authority.revoke(mac(3), 50, 1000), 0, 1000, &all);
            list.upsert(authority.revoke(mac(4), 50, 2000), 0, 1000, &all);
        });
        assert!(raised.is_empty(), "{raised:?}");
    }

    /// Anyone in range can fill the link-quality table with made-up source
    /// addresses. That must not hide a forgotten revocation, before or after.
    #[test]
    fn junk_from_an_outsider_does_not_hide_a_forgotten_revocation() {
        fn junk(router: &mut CentralRouter) {
            for n in 0..=crate::link_quality::LINK_QUALITY_CAPACITY as u8 {
                let mut raw = [0u8; 20];
                raw[..6].copy_from_slice(&[0xff; 6]);
                raw[6..12].copy_from_slice(&[2, 0, 0, 0, 1, n]);
                raw[12..14].copy_from_slice(&[0x12, 0x34]);
                let frame = LinkFrame::ref_from_bytes(&raw).expect("a frame");
                router.handle_frame(NOW, 0, frame, &mut [0; 1500], &mut ());
            }
        }

        let authority = authority();
        let mut router = enrolled(&authority);
        let raised = crate::load::alarms(|| {
            junk(&mut router);
            for n in 0..=MAX_REVOKED as u8 {
                router.ingest_revocation(&authority.revoke(mac(100 + n), 50, 1000), NOW);
            }
            junk(&mut router);
        });

        let find = |kind| raised.iter().find(|alarm| alarm.kind == kind);
        let table = find(AlarmKind::TableSaturation).expect("the junk filled a table");
        assert_eq!(table.severity, Severity::Info);
        let forgotten = find(AlarmKind::RevocationForgotten).expect("still on the board");
        assert_eq!(forgotten.severity, Severity::Critical);
        assert_eq!(forgotten.count, 1);
    }

    /// A count restarted by a new `OgmAuth` could equal the last one saved
    /// while the list differs, here after a move to another mesh.
    #[test]
    fn every_new_credential_install_advances_the_generation() {
        let authority = authority();
        let other = Authority::from_seed(&[7; 32], 0x1234);
        let mut router = enrolled(&authority);
        assert!(router.ingest_revocation(&authority.revoke(mac(3), 50, 1000), NOW));
        let saved = generation(&router);

        router.set_auth(member(&other, 2, mac(2), 100_000));
        let moved = generation(&router);
        assert_ne!(moved, saved);

        router.set_auth(member(&authority, 2, mac(2), 100_000));
        assert_ne!(generation(&router), moved);
    }

    /// A renewal of the same identity keeps its `OgmAuth` (wf-r3nw), so its
    /// count does not restart and the list is unchanged: nothing for the shell
    /// to save again.
    #[test]
    fn a_renewal_in_place_keeps_the_generation_and_the_list() {
        let authority = authority();
        let mut router = enrolled(&authority);
        assert!(router.ingest_revocation(&authority.revoke(mac(3), 50, 1000), NOW));
        let saved = generation(&router);

        router.set_auth(member(&authority, 2, mac(2), 200_000));

        assert_eq!(generation(&router), saved);
        assert_eq!(router.auth().unwrap().cert().not_after.get(), 200_000);
        assert!(router.auth().unwrap().revoked_macs().any(|m| m == mac(3)));
    }

    /// Going inert drops the `OgmAuth` and its count with it.
    #[test]
    fn the_generation_does_not_restart_after_a_re_admission() {
        let authority = authority();
        let mut router = enrolled(&authority);
        assert!(router.ingest_revocation(&authority.revoke(mac(3), 50, 1000), NOW));
        let saved = generation(&router);
        router.ingest_revocation(&authority.revoke(mac(2), 50, 1000), NOW);
        assert!(router.auth().is_none(), "setup: revoked, so inert");

        router.set_auth(member_issued_at(
            &authority,
            2,
            mac(2),
            60,
            100_000,
            Clocked::At(100),
        ));

        assert_ne!(generation(&router), saved);
    }

    #[test]
    fn a_restored_record_is_enforced() {
        let authority = authority();
        let mut router = enrolled(&authority);
        assert!(!refuses(&mut router, &authority, 3), "control");
        let before = generation(&router);
        let stored = [authority.revoke(mac(3), 50, 1000)];

        assert_eq!(router.restore_revocations(&stored, NOW), 1);

        assert!(refuses(&mut router, &authority, 3));
        assert_ne!(generation(&router), before);
    }

    /// Issue #147, as measured on the restore path: a router whose clock
    /// reads 40 restores a record stamped 50 and refuses the revoked node.
    #[test]
    fn a_restored_record_ahead_of_this_clock_is_enforced() {
        let authority = authority();
        let mut router = CentralRouter::new(mac(2));
        router.set_auth(member_issued_at(
            &authority,
            2,
            mac(2),
            0,
            100_000,
            Clocked::At(40),
        ));

        router.restore_revocations(&[authority.revoke(mac(3), 50, 1000)], NOW);

        assert!(refuses(&mut router, &authority, 3));
    }

    /// A route learned between the install and the restore goes with it.
    #[test]
    fn restoring_purges_what_was_learned_about_the_revoked_node() {
        let authority = authority();
        let mut router = enrolled(&authority);
        let (ogm, len) = signed_ogm(&authority, 3);
        let mut bytes = std::vec::Vec::new();
        bytes.extend_from_slice(Mac::BROADCAST.as_bytes());
        bytes.extend_from_slice(mac(3).as_bytes());
        bytes.extend_from_slice(&DEFAULT_BATMAN_ETHER_TYPE.to_be_bytes());
        bytes.extend_from_slice(&ogm[..len]);
        let frame = LinkFrame::ref_from_bytes(&bytes).expect("frame");
        let mut tx = [0u8; 1500];
        router.handle_frame(Duration::ZERO, 0, frame, &mut tx, &mut ());
        assert_eq!(router.originator_count(), 1, "setup: node 3 was learned");

        router.restore_revocations(&[authority.revoke(mac(3), 50, 1000)], NOW);

        assert_eq!(router.originator_count(), 0);
    }

    /// Design 03 §10.6: a few emissions, so a node that crash-looped through
    /// its flood window does not hold a silent copy, and no Trickle reset.
    #[test]
    #[tracing_test::traced_test]
    fn a_restored_record_is_not_a_new_purge() {
        let authority = authority();
        let mut router = enrolled(&authority);

        router.restore_revocations(&[authority.revoke(mac(3), 50, 1000)], NOW);

        let auth = router.auth_mut().expect("auth is installed");
        assert!(!auth.take_trickle_reset_hint());
        assert_eq!(floods(&mut router), 2);
        assert!(!logs_contain("ingested new revocation"));
    }

    #[test]
    fn restoring_verifies_as_ingest_does() {
        let authority = authority();
        let other = Authority::from_seed(&[7; 32], 0x1234);
        let mut router = enrolled(&authority);
        let stored = [
            other.revoke(mac(3), 50, 1000),
            // Expired at this router's clock of 100.
            authority.revoke(mac(4), 50, 90),
        ];

        assert_eq!(router.restore_revocations(&stored, NOW), 0);

        let auth = router.auth().expect("auth is installed");
        assert_eq!(auth.revocations().count(), 0);
    }

    /// Waiting for a clock would let a power cut switch enforcement off.
    #[test]
    fn a_node_with_no_clock_enforces_what_it_restores() {
        let authority = authority();
        let mut router = CentralRouter::new(mac(2));
        router.set_auth(member_issued_at(
            &authority,
            2,
            mac(2),
            0,
            100_000,
            Clocked::Unknown,
        ));

        router.restore_revocations(&[authority.revoke(mac(3), 50, 90)], NOW);

        assert!(refuses(&mut router, &authority, 3));
    }

    #[test]
    fn a_router_with_no_auth_state_restores_nothing() {
        let authority = authority();
        let mut router = CentralRouter::new(mac(2));

        let restored = router.restore_revocations(&[authority.revoke(mac(3), 50, 1000)], NOW);

        assert_eq!(restored, 0);
        assert!(router.auth().is_none());
    }

    /// A stored list never names this node, but the medium is not trusted to
    /// keep to that. Such a record takes the node inert, and the records
    /// offered with it are asked for again on re-admission.
    #[test]
    fn restoring_a_record_that_names_this_node_makes_it_inert() {
        let authority = authority();
        let mut router = enrolled(&authority);
        assert!(router.take_revocation_restore_needed(), "setup: installed");
        let stored = [
            authority.revoke(mac(2), 50, 1000),
            authority.revoke(mac(3), 50, 1000),
        ];

        // Neither is reported as taken: the state holding them is gone.
        assert_eq!(router.restore_revocations(&stored[..1], NOW), 0);
        assert!(router.auth().is_none());
        assert!(router.take_self_revocation().is_some());

        router.set_auth(member_issued_at(
            &authority,
            2,
            mac(2),
            60,
            100_000,
            Clocked::At(100),
        ));
        assert!(router.take_revocation_restore_needed());
        assert_eq!(router.restore_revocations(&stored, NOW), 1);
        assert!(refuses(&mut router, &authority, 3));
    }

    #[test]
    fn installing_auth_on_a_router_without_it_asks_for_a_restore() {
        let authority = authority();
        let mut router = CentralRouter::new(mac(2));
        assert!(!router.take_revocation_restore_needed());

        router.set_auth(member(&authority, 2, mac(2), 100_000));
        assert!(router.take_revocation_restore_needed());
        assert!(!router.take_revocation_restore_needed(), "taken once");

        // A renewal carries the list over, so there is nothing to restore.
        router.set_auth(member(&authority, 2, mac(2), 100_000));
        assert!(!router.take_revocation_restore_needed());

        router.ingest_revocation(&authority.revoke(mac(2), 50, 1000), NOW);
        assert!(router.auth().is_none(), "setup: revoked, so inert");
        router.set_auth(member_issued_at(
            &authority,
            2,
            mac(2),
            60,
            100_000,
            Clocked::At(100),
        ));
        assert!(router.take_revocation_restore_needed());
    }
}
