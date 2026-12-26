//! Next-hop proof (design 09): the challenge/response that shows a
//! candidate next hop holds the key its certificate names.
//!
//! Both frames are built here; the **scheduling** is not, and that split is
//! deliberate. Which neighbour is due a challenge, and the backoff that keeps a
//! failing candidate from starving the rest, live in the routing engine's
//! per-neighbour proof table — `BatmanEngine::challenge_candidates` /
//! `note_challenged` / `note_proven`. This module holds the keys and knows
//! nothing about who is a candidate; the engine holds the schedule and knows
//! nothing about keys. `CentralRouter::poll_challenge` is the one place the two
//! meet, and its whole routing content is two calls — pick a candidate, record
//! that it was asked — with the frame itself built here.
//!
//! Unlike every other exchange in this module these frames are **link-local**:
//! they take no [`Paths`](super::Paths) view at all, because a challenge goes
//! to the neighbour being challenged and its answer goes straight back out the
//! interface the challenge arrived on. Resolving either through routing state
//! would be the bug, not the feature.

use super::delivery::DeliveryReport;
use super::*;
use crate::BATMAN_VERSION;
use crate::ETH_P_BATMAN;
use crate::LinkFrameData;
use batman::wire::BatmanNextHopChallengePacket;
use batman::wire::BatmanNextHopResponsePacket;
use tracing::trace;

impl<
    const MAX_NEIGHBOR_KEYS: usize,
    const MAX_REVOKED: usize,
    const MAX_IN_FLIGHT_CERT_REQUESTS: usize,
    const MAX_PENDING_REPLIES: usize,
> OgmAuth<MAX_NEIGHBOR_KEYS, MAX_REVOKED, MAX_IN_FLIGHT_CERT_REQUESTS, MAX_PENDING_REPLIES>
{
    // --- next-hop proof: challenge/response ----------------------------
    //
    // An OGM's signature attests its *originator*; nothing in it attests the
    // *forwarder*, so a next hop would otherwise be installed on the strength
    // of possessing bytes anyone can copy off the air. These three calls are
    // how a candidate next hop proves it is really there: the challenger picks
    // a fresh nonce, and only a node holding the pairwise key for the MAC it
    // claims can answer. See `docs/design/implemented/09-mesh-auth-gaps.md` §4.

    /// The node's long-lived nonce key: its pairwise key *with itself*.
    ///
    /// A nonce must be unpredictable to everyone else. Diffie-Hellman against
    /// our own public key yields a value only the holder of our secret can
    /// compute. It is the same in every session, though, since the identity
    /// seed is persisted, so on its own it repeats nonces across restarts
    /// (wf-qnp6). The session key mixes this boot's entropy into it
    /// ([`SessionEntropy::session_key`](wayfinder_auth::SessionEntropy::session_key)),
    /// and this key is never used bare.
    fn nonce_prf_key(&self) -> [u8; 32] {
        #[expect(
            clippy::expect_used,
            reason = "our own public key is secret · B for the prime-order base point B, so an agreement with it is never the identity"
        )]
        self.keypair
            .pairwise_key(&self.keypair.x_pubkey())
            .expect("a key agreement with our own public key is always contributory")
    }

    /// Install the node's nonce session, deriving its key for this state's
    /// keypair (design 51 §4.3). Replaces any session already held, which is
    /// dropped: the router never calls this on a state that holds one.
    pub(crate) fn install_session(&mut self, session: NonceSession) {
        let key = session.entropy.session_key(&self.nonce_prf_key());
        self.nonces = Some(KeyedSession { session, key });
    }

    /// Seed a nonce session from this boot's `entropy`, unless one is already
    /// installed (a second seed is ignored, as
    /// [`CentralRouter::seed_session`](crate::CentralRouter::seed_session)
    /// ignores it).
    ///
    /// **A node is seeded through `CentralRouter::seed_session`, not here**,
    /// because the session is the node's and outlives any one credential. This
    /// is public for tests, benches and fuzz targets that drive an `OgmAuth`
    /// with no router around it.
    pub fn seed_session(&mut self, entropy: wayfinder_auth::SessionEntropy) {
        if !self.has_session() {
            self.install_session(NonceSession::new(entropy));
        }
    }

    /// Give the nonce session back, without its key, for the router to carry
    /// to the next auth state or hold while there is none.
    pub(crate) fn take_session(&mut self) -> Option<NonceSession> {
        self.nonces.take().map(|keyed| keyed.session)
    }

    /// Whether a nonce session is installed. Without one, this node proves no
    /// neighbour, answers no challenge and requests no renewal (design 51
    /// §4.2).
    pub fn has_session(&self) -> bool {
        self.nonces.is_some()
    }

    /// Challenges not issued, challenges not answered and renewal requests not
    /// built because no nonce session is installed (design 51 §4.2, §6).
    ///
    /// Anything but zero means this node's shell never called
    /// [`CentralRouter::seed_session`](crate::CentralRouter::seed_session).
    /// With `require_proof` off it is the only sign of that.
    pub fn challenges_refused_unseeded(&self) -> u64 {
        self.challenges_refused_unseeded
    }

    /// `None`, and counted, when no nonce session is installed: the guard each
    /// exchange that needs a nonce or an epoch starts with. Not part of
    /// [`next_nonce_input`](Self::next_nonce_input), because the delivery
    /// ledger draws from that on ordinary directed frames, which are not
    /// refused exchanges.
    pub(super) fn require_session(&mut self) -> Option<()> {
        if self.nonces.is_none() {
            self.challenges_refused_unseeded = self.challenges_refused_unseeded.saturating_add(1);
            trace!("drop: no nonce session seeded");
            return None;
        }
        Some(())
    }

    /// The installed session's key and last-spent counter, for tests to
    /// compare sessions without issuing through them.
    #[cfg(test)]
    pub(crate) fn session_state(&self) -> Option<([u8; 32], u64)> {
        self.nonces.as_ref().map(|k| (k.key, k.session.counter))
    }

    /// Spend the next nonce counter, returning the PRF key to derive the
    /// nonce under and the counter value. `None` without a session, since any
    /// other key would repeat its nonces across restarts (wf-qnp6), and once
    /// the counter is exhausted, which a `u64` incremented per challenge never
    /// reaches.
    ///
    /// Shared by the next-hop challenge and the renewal request (design 51
    /// §9.3): one key and one counter, separated by each caller's domain.
    pub(super) fn next_nonce_input(&mut self) -> Option<([u8; 32], u64)> {
        let keyed = self.nonces.as_mut()?;
        let seq = keyed.session.counter.checked_add(1)?;
        keyed.session.counter = seq;
        Some((keyed.key, seq))
    }

    /// Build the `context` a challenge response is tagged under: the domain
    /// followed by the *responder's* MAC.
    ///
    /// The MAC is bound in for the reason [`frame_tag`] documents — the
    /// pairwise key is symmetric across both directions, so without the
    /// sender's identity an `A→B` response would be interchangeable with a
    /// `B→A` one.
    fn resp_context(responder: &[u8; 6]) -> [u8; RESP_CONTEXT_LEN] {
        let mut ctx = [0u8; RESP_CONTEXT_LEN];
        ctx[..CHALLENGE_RESP_DOMAIN.len()].copy_from_slice(CHALLENGE_RESP_DOMAIN);
        ctx[CHALLENGE_RESP_DOMAIN.len()..].copy_from_slice(responder);
        ctx
    }

    /// The tag input of a challenge response: the nonce, then the report the
    /// response carries, so neither can be altered without the pairwise key.
    fn resp_message(
        nonce: &[u8; CHALLENGE_NONCE_LEN],
        report: &[u8; DELIVERY_REPORT_LEN],
    ) -> [u8; CHALLENGE_NONCE_LEN + DELIVERY_REPORT_LEN] {
        let mut msg = [0u8; CHALLENGE_NONCE_LEN + DELIVERY_REPORT_LEN];
        msg[..CHALLENGE_NONCE_LEN].copy_from_slice(nonce);
        msg[CHALLENGE_NONCE_LEN..].copy_from_slice(report);
        msg
    }

    /// Issue a next-hop proof challenge to `neighbor`, returning the nonce to
    /// put on the wire and recording it as outstanding.
    ///
    /// Returns `None` — fails closed — when `neighbor` is not a verified,
    /// unexpired member, since there would be no key to check an answer
    /// against, and when no nonce session is installed, since the nonce would
    /// repeat after a restart. `None` too when the delivery ledger is full of
    /// neighbours that failed their check (design 36 §4.1).
    ///
    /// A second challenge to a neighbor already outstanding replaces it: only
    /// the newest nonce is ever accepted, so a response in flight for the
    /// superseded one is correctly refused.
    pub fn issue_challenge(&mut self, neighbor: Mac) -> Option<[u8; CHALLENGE_NONCE_LEN]> {
        // Fail closed for an unverified or lapsed peer, on the same
        // `live_neighbor` rule every other pairwise lookup goes through.
        self.live_neighbor(neighbor)?;
        self.require_session()?;

        let high_at_issue = self.recv_high_water(neighbor);
        let (key, seq) = self.next_nonce_input()?;
        let nonce = frame_tag(&key, seq, NONCE_PRF_DOMAIN, &neighbor.0);
        // No row, no way to judge the answer, so do not ask.
        self.note_asked(neighbor)?;

        let entry = OutstandingChallenge {
            neighbor,
            nonce,
            issued_seq: seq,
            high_at_issue,
        };
        if let Some(existing) = self.in_progress.iter_mut().find(|c| c.neighbor == neighbor) {
            *existing = entry;
        } else if self.in_progress.push(entry).is_err() {
            // Table full. Evict the least-recently-issued rather than refusing:
            // a churn of candidate next hops must not be able to lock out proof
            // of a legitimate one.
            let oldest = self
                .in_progress
                .iter()
                .enumerate()
                .min_by_key(|(_, c)| c.issued_seq)
                .map(|(i, _)| i)?;
            self.in_progress[oldest] = OutstandingChallenge {
                neighbor,
                nonce,
                issued_seq: seq,
                high_at_issue,
            };
        }
        Some(nonce)
    }

    /// Answer a next-hop proof challenge from `challenger` over `nonce`,
    /// returning the response body to send back: this node's delivery report
    /// for `challenger` (its row's epoch, and how many of `challenger`'s
    /// directed frames it accepted), then the tag over the nonce and the
    /// report (design 36 §4.3). Creates the ledger row if there is none.
    ///
    /// Returns `None` when `nonce` is not exactly [`CHALLENGE_NONCE_LEN`]
    /// bytes (malformed rather than silently tagged as given — the same
    /// explicit check [`verify_challenge_response`](Self::verify_challenge_response)
    /// applies to its `body` argument) or when `challenger` is not a
    /// verified, unexpired member — there is no pairwise key to answer
    /// under, and answering an outsider would tell it nothing but cost this
    /// node work. `None` too when no nonce session is installed: the report's
    /// epoch would repeat after a restart (design 51 §6).
    pub fn answer_challenge(
        &mut self,
        challenger: Mac,
        nonce: &[u8],
    ) -> Option<[u8; CHALLENGE_RESPONSE_LEN]> {
        let Ok(nonce) = <&[u8; CHALLENGE_NONCE_LEN]>::try_from(nonce) else {
            tracing::trace!("auth: dropping challenge with a malformed nonce");
            return None;
        };
        let key = self.live_neighbor(challenger)?.pairwise_key;
        self.require_session()?;
        let row = self.live_row(challenger)?;
        let mut report = [0u8; DELIVERY_REPORT_LEN];
        report[..4].copy_from_slice(&row.epoch.to_le_bytes());
        report[4..].copy_from_slice(&row.accepted.to_le_bytes());
        let ctx = Self::resp_context(&self.cert.node_mac);
        // The nonce carries the freshness, so the counter argument is unused
        // here; the domain in `ctx` is what separates this from a directed tag.
        let tag = frame_tag(&key, 0, &ctx, &Self::resp_message(nonce, &report));
        let mut body = [0u8; CHALLENGE_RESPONSE_LEN];
        body[..DELIVERY_REPORT_LEN].copy_from_slice(&report);
        body[DELIVERY_REPORT_LEN..].copy_from_slice(&tag);
        Some(body)
    }

    /// Whether a challenge response claimed to come from `neighbor` proves it a
    /// next hop. `None` if the response is not genuine; otherwise whether the
    /// delivery it reports is good enough (design 36 §4.4).
    ///
    /// The first genuine response from a neighbour is `Some(false)`: there is
    /// nothing to compare its report with yet. The next one can pass.
    ///
    /// `sole_path` says that this node hears no other way to anywhere
    /// `neighbor` leads. A neighbour that is failing is then alarmed but still
    /// credited, since refusing it could only lose what it does deliver
    /// (design 36 §4.6).
    pub fn verify_challenge_response(
        &mut self,
        neighbor: Mac,
        body: &[u8],
        sole_path: bool,
    ) -> Option<bool> {
        let report = self.authenticate_challenge_response(neighbor, body)?;
        Some(self.judge_delivery(neighbor, report, sole_path))
    }

    /// Check that a challenge response really comes from `neighbor`, against
    /// the nonce this node actually issued to it, and return the delivery
    /// report it carries. Says nothing about whether the report is any good.
    ///
    /// Consumes the outstanding challenge on success, so one response proves
    /// liveness exactly once: accepting a replay would let an attacker that
    /// observed a single exchange keep a route alive without the neighbor ever
    /// participating again.
    ///
    /// `body` is the response past its header, exactly
    /// [`CHALLENGE_RESPONSE_LEN`] bytes.
    fn authenticate_challenge_response(
        &mut self,
        neighbor: Mac,
        body: &[u8],
    ) -> Option<DeliveryReport> {
        // Taken up front, before any early return, so a claim can never outlive
        // the frame that raised it. The alternative — taking it beside the
        // re-anchor below — leaves a stale `(mac, counter)` standing on every
        // failure path, to be redeemed later against a counter that is no
        // longer current.
        let claim = self.restart_candidate.take();
        let Ok(body) = <&[u8; CHALLENGE_RESPONSE_LEN]>::try_from(body) else {
            tracing::trace!("auth: dropping challenge response of the wrong length");
            return None;
        };
        let mut report = [0u8; DELIVERY_REPORT_LEN];
        let mut tag = [0u8; TAG_LEN];
        report.copy_from_slice(&body[..DELIVERY_REPORT_LEN]);
        tag.copy_from_slice(&body[DELIVERY_REPORT_LEN..]);
        let Some(idx) = self.in_progress.iter().position(|c| c.neighbor == neighbor) else {
            tracing::trace!("auth: dropping challenge response with nothing outstanding");
            return None;
        };
        let OutstandingChallenge {
            nonce,
            high_at_issue,
            ..
        } = self.in_progress[idx];
        let Some(key) = self.live_neighbor(neighbor).map(|n| n.pairwise_key) else {
            tracing::trace!("auth: dropping challenge response from an unverified neighbor");
            return None;
        };

        let ctx = Self::resp_context(&neighbor.0);
        if !verify_frame_tag(&key, 0, &ctx, &Self::resp_message(&nonce, &report), &tag) {
            tracing::trace!("auth: dropping challenge response with an invalid tag");
            return None;
        }
        self.in_progress.swap_remove(idx);
        self.hold_key(neighbor);
        // `neighbor` has just proved it is live *now* and holds the pairwise
        // key, against a nonce nobody could have predicted. That is the only
        // evidence this node ever gets that a peer restarted rather than that
        // its frames are being replayed, so it is where a stale replay
        // high-water may be re-anchored — to the counter the proving frame actually
        // carried, so the sequence resumes at the peer's real position rather
        // than being opened from zero.
        //
        // A claim naming anyone else belongs to a frame this exchange is not
        // about; it was consumed above and is discarded here.
        if let Some((mac, counter)) = claim
            && mac == neighbor
        {
            // A stale counter alone does not mean a restart: the response may
            // only have been overtaken. This session's response is tagged after
            // every counter accepted before the challenge went out, so only one
            // no newer than that mark can come from a counter that started
            // over. A restarted peer whose counter lands above it is left for
            // the next round, whose mark covers it (#155).
            //
            // The rewind and its failure are `warn!`, not `debug!`: rewinding a
            // replay guard is a security-relevant weakening of this node's own
            // defences (see `anchor_recv_counter`), and `debug!` is off in
            // normal operation. It clears CLAUDE.md's bar for the level — an
            // outsider cannot reach it (a valid pairwise tag *and* an
            // unpredictable nonce are needed) and it is paced by this node's
            // own challenge cadence, so it is neither remote-driven nor
            // hot-path. A peer that produces one every round is not a reboot,
            // and that is exactly what an operator should be able to see.
            if counter > high_at_issue {
                self.spend_late_counter(neighbor, counter);
                tracing::trace!(
                    ?neighbor,
                    counter,
                    "auth: proof response overtaken; replay high-water kept"
                );
            } else if self.anchor_recv_counter(neighbor, counter) {
                tracing::warn!(
                    ?neighbor,
                    counter,
                    "auth: replay high-water rewound for a peer that proved a restart"
                );
            } else {
                tracing::warn!(
                    ?neighbor,
                    counter,
                    "auth: no replay-counter slot to re-anchor a restarted peer; its directed traffic stays refused"
                );
            }
        }
        Some(DeliveryReport::from_bytes(&report))
    }

    /// Build the `NextHopChallenge` frame for `target` into `tx_buf`.
    ///
    /// `None` when there is no cached key for `target` — the ordinary state of
    /// an unproven relay, and exactly the attacker case this feature defends
    /// against — or when `tx_buf` cannot hold the header and nonce. A caller
    /// that has already marked the candidate challenged must treat both as
    /// "attempted"; see `CentralRouter::poll_challenge` for why.
    pub fn build_challenge_frame<'tx>(
        &mut self,
        target: Mac,
        tx_buf: &'tx mut [u8],
    ) -> Option<LinkFrameData<'tx>> {
        let nonce = self.issue_challenge(target)?;
        let hdr_len = core::mem::size_of::<BatmanNextHopChallengePacket>();
        let total = hdr_len + nonce.len();
        if tx_buf.len() < total {
            trace!("drop: tx buffer too small for challenge");
            return None;
        }
        let hdr = BatmanNextHopChallengePacket {
            packet_type: BatmanPacketType::NextHopChallenge.as_u8(),
            version: BATMAN_VERSION,
        };
        tx_buf[..hdr_len].copy_from_slice(hdr.as_bytes());
        tx_buf[hdr_len..total].copy_from_slice(&nonce);
        Some(LinkFrameData {
            dst: target,
            protocol: ETH_P_BATMAN,
            payload: &tx_buf[..total],
        })
    }

    /// Answer a `NextHopChallenge` from `src`, writing the `NextHopResponse`
    /// into `tx_buf`.
    ///
    /// `body` is the challenge's nonce (the payload past its header). `None`
    /// when the challenger is unverified — answering is refused inside
    /// [`answer_challenge`](Self::answer_challenge), since there is no pairwise
    /// key and a reply would cost work while telling the asker nothing — or
    /// when `tx_buf` cannot hold the response.
    ///
    /// The returned frame is addressed to `src` and must be pinned to the
    /// interface the challenge arrived on; see this module's header.
    pub fn answer_challenge_frame<'tx>(
        &mut self,
        src: Mac,
        body: &[u8],
        tx_buf: &'tx mut [u8],
    ) -> Option<LinkFrameData<'tx>> {
        let Some(response) = self.answer_challenge(src, body) else {
            trace!(?src, "drop: challenge from an unverified peer");
            return None;
        };
        let rsp_len = core::mem::size_of::<BatmanNextHopResponsePacket>();
        let total = rsp_len + response.len();
        if tx_buf.len() < total {
            trace!("drop: tx buffer too small for challenge response");
            return None;
        }
        let hdr = BatmanNextHopResponsePacket {
            packet_type: BatmanPacketType::NextHopResponse.as_u8(),
            version: BATMAN_VERSION,
        };
        tx_buf[..rsp_len].copy_from_slice(hdr.as_bytes());
        tx_buf[rsp_len..total].copy_from_slice(&response);
        Some(LinkFrameData {
            dst: src,
            protocol: ETH_P_BATMAN,
            payload: &tx_buf[..total],
        })
    }
}

#[cfg(test)]
mod tests {
    //! Tests for the next-hop proof challenge/response.

    use super::*;

    use super::super::testutil::*;
    use batman::wire::BatmanPacketType;
    use wayfinder_auth::Authority;

    // --- next-hop proof: challenge/response (gaps 1 + 2) -----------------
    //
    // See `docs/design/implemented/09-mesh-auth-gaps.md` §4. An OGM's signature
    // attests its *originator*; nothing attests the *forwarder*, so a next hop
    // is installed on the strength of possessing bytes anyone can copy. These
    // primitives are the proof that possession is not enough: the challenger
    // picks a fresh nonce, and only a node holding the pairwise key for the MAC
    // it claims can answer.

    impl OgmAuth {
        /// Whether `body` is a genuine answer from `neighbor`, leaving aside
        /// what it reports: the delivery check has its tests in `delivery.rs`.
        fn authentic(&mut self, neighbor: Mac, body: &[u8]) -> bool {
            self.authenticate_challenge_response(neighbor, body)
                .is_some()
        }
    }

    /// The round trip a proven next hop rests on: `b` challenges `a`, `a`
    /// answers with the pairwise key both derived from each other's certs,
    /// and `b` accepts.
    #[test]
    fn a_challenge_response_round_trip_succeeds() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = member(&authority, 2, mac(2), 1000);
        let mut b = member(&authority, 3, mac(3), 1000);
        admit_each_other(&mut a, mac(2), &mut b, mac(3));

        let nonce = b.issue_challenge(mac(2)).expect("a is a live neighbor");
        let response = a.answer_challenge(mac(3), &nonce).expect("b is live too");

        assert!(
            b.authentic(mac(2), &response),
            "the holder of a's key answered b's own nonce"
        );
    }

    /// Tag `frame` for `dst` as `sender` would put it on the wire, returning
    /// the directed trailer. Panics if `sender` cannot tag — every caller here
    /// has already admitted `dst`.
    fn directed_trailer(
        sender: &mut OgmAuth,
        dst: Mac,
        frame: &[u8],
    ) -> [u8; DIRECTED_TRAILER_LEN] {
        let mut trailer = [0u8; DIRECTED_TRAILER_LEN];
        let len = sender
            .tag_directed(dst, frame, &mut trailer)
            .expect("dst is an admitted neighbour");
        assert_eq!(len, DIRECTED_TRAILER_LEN);
        trailer
    }

    /// A next-hop proof response as it appears on the wire: the sub-type byte
    /// the classifier reads, then the tag answering the nonce. Built here
    /// rather than passing the bare tag, because the sub-type is what earns
    /// the frame its counter exemption — a test that omits it is not
    /// exercising the path the router takes.
    fn proof_response_frame(tag: &[u8]) -> Vec<u8> {
        let mut frame = vec![BatmanPacketType::NextHopResponse.as_u8()];
        frame.extend_from_slice(tag);
        frame
    }

    /// Run `sender`'s directed send counter up, accepting each frame at
    /// `receiver`, so the receiver's replay high-water is where a long-running
    /// peer's would be rather than where a freshly converged fixture leaves it.
    fn run_up_counter(sender: &mut OgmAuth, sender_mac: Mac, receiver: &mut OgmAuth, dst: Mac) {
        for _ in 0..64 {
            let trailer = directed_trailer(sender, dst, b"traffic");
            assert!(receiver.verify_directed(sender_mac, b"traffic", &trailer));
        }
    }

    /// A peer that reboots keeps its identity but not its send counter, so its
    /// whole directed data plane lands behind the high-water a peer that stayed
    /// up still holds for it. The next-hop proof is what gets it out — and the
    /// proof frames are directed frames themselves, so before this the guard
    /// refused the very exchange that would have cleared it, leaving a member
    /// visible in the routing table (OGMs carry no pairwise tag) and permanently
    /// unroutable.
    #[test]
    fn a_rebooted_peer_regains_its_directed_data_plane_by_proving_itself() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = member(&authority, 2, mac(2), 1000);
        let mut b = member(&authority, 3, mac(3), 1000);
        admit_each_other(&mut a, mac(2), &mut b, mac(3));
        run_up_counter(&mut a, mac(2), &mut b, mac(3));

        // `a` reboots: same seed, same certificate, a send counter back at zero.
        let mut a = member(&authority, 2, mac(2), 1000);
        admit_each_other(&mut a, mac(2), &mut b, mac(3));

        let trailer = directed_trailer(&mut a, mac(3), b"morning");
        assert!(
            !b.verify_directed(mac(2), b"morning", &trailer),
            "the guard cannot tell a restart from a replay, and refuses on purpose"
        );

        // The proof exchange is the way out: its freshness is b's own nonce.
        let nonce = b.issue_challenge(mac(2)).expect("a is a live neighbour");
        let response = a.answer_challenge(mac(3), &nonce).expect("b is live too");
        let frame = proof_response_frame(&response);
        let trailer = directed_trailer(&mut a, mac(3), &frame);
        assert!(
            b.verify_directed_nonce_fresh(mac(2), &frame, &trailer),
            "a proof response behind the high-water is held for its nonce, not dropped"
        );
        assert!(
            b.authentic(mac(2), &response),
            "the nonce b issued is answered under the pairwise key"
        );

        let trailer = directed_trailer(&mut a, mac(3), b"morning");
        assert!(
            b.verify_directed(mac(2), b"morning", &trailer),
            "proving liveness re-anchors the sequence, so ordinary traffic flows again"
        );
    }

    /// The exemption is scoped by the *sub-type*, and this method is `pub`, so
    /// it must refuse to apply that scope to anything else — whatever its
    /// caller believes. A `Unicast` handed to it takes the ordinary guard and
    /// its stale counter is refused, even with a challenge outstanding (which
    /// is the only other thing that gates the restart path).
    #[test]
    fn the_nonce_exemption_does_not_extend_to_a_non_proof_frame() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = member(&authority, 2, mac(2), 1000);
        let mut b = member(&authority, 3, mac(3), 1000);
        admit_each_other(&mut a, mac(2), &mut b, mac(3));

        let unicast = [BatmanPacketType::Unicast.as_u8(), 0xff];
        let captured = directed_trailer(&mut a, mac(3), &unicast);
        run_up_counter(&mut a, mac(2), &mut b, mac(3));
        // Outstanding, so the restart gate is open and the sub-type is the only
        // thing left standing between this frame and the exemption.
        let _ = b.issue_challenge(mac(2)).expect("live neighbour");

        assert!(
            !b.verify_directed_nonce_fresh(mac(2), &unicast, &captured),
            "only a next-hop proof response may skip the replay counter"
        );
    }

    /// A restart claim is evidence, and evidence has to be authenticated. A
    /// forged or corrupted tag must neither create a claim nor disturb one
    /// already standing — otherwise an attacker with no pairwise key could name
    /// the counter the guard is rewound to.
    #[test]
    fn a_forged_tag_neither_creates_nor_disturbs_a_restart_claim() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = member(&authority, 2, mac(2), 1000);
        let mut b = member(&authority, 3, mac(3), 1000);
        admit_each_other(&mut a, mac(2), &mut b, mac(3));
        run_up_counter(&mut a, mac(2), &mut b, mac(3));

        let mut a = member(&authority, 2, mac(2), 1000);
        admit_each_other(&mut a, mac(2), &mut b, mac(3));
        let nonce = b.issue_challenge(mac(2)).expect("live neighbour");
        let response = a.answer_challenge(mac(3), &nonce).expect("live neighbour");
        let frame = proof_response_frame(&response);

        let mut forged = directed_trailer(&mut a, mac(3), &frame);
        forged[DIRECTED_TRAILER_LEN - 1] ^= 0xFF;
        assert!(
            !b.verify_directed_nonce_fresh(mac(2), &frame, &forged),
            "a tag that does not verify proves nothing about a restart"
        );

        // The nonce answer inside is genuine, so the proof itself still
        // succeeds — `verify_challenge_response` judges the nonce, not the
        // frame that carried it. What must not follow is a re-anchor: the
        // forged frame raised no claim, so there is nothing to redeem.
        assert!(
            b.authentic(mac(2), &response),
            "the nonce was answered under the pairwise key"
        );

        let trailer = directed_trailer(&mut a, mac(3), b"\x03data");
        assert!(
            !b.verify_directed(mac(2), b"\x03data", &trailer),
            "no authenticated frame ever named a restart, so the guard is \
             exactly where it was and the peer must answer properly to recover"
        );
    }

    /// A re-anchored sequence starts from the proving frame: nothing at or below
    /// that counter is admitted, so the replay window does not reopen counters
    /// this node can no longer tell apart from the previous session's.
    #[test]
    fn nothing_below_a_re_anchored_counter_is_accepted() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = member(&authority, 2, mac(2), 1000);
        let mut b = member(&authority, 3, mac(3), 1000);
        admit_each_other(&mut a, mac(2), &mut b, mac(3));
        run_up_counter(&mut a, mac(2), &mut b, mac(3));
        run_up_counter(&mut a, mac(2), &mut b, mac(3));

        let mut a = member(&authority, 2, mac(2), 1000);
        admit_each_other(&mut a, mac(2), &mut b, mac(3));

        let before = directed_trailer(&mut a, mac(3), b"before");
        let nonce = b.issue_challenge(mac(2)).expect("live neighbour");
        let response = a.answer_challenge(mac(3), &nonce).expect("live neighbour");
        let frame = proof_response_frame(&response);
        let trailer = directed_trailer(&mut a, mac(3), &frame);
        assert!(b.verify_directed_nonce_fresh(mac(2), &frame, &trailer));
        assert!(b.authentic(mac(2), &response));

        assert!(!b.verify_directed(mac(2), b"before", &before));
        assert!(!b.verify_directed(mac(2), &frame, &trailer));
    }

    /// A restarted peer's response counter can land on a counter the previous
    /// session never delivered here, which the replay window would take as
    /// merely late. It must re-anchor all the same, or the high-water stays at
    /// the old session's value and refuses the new session's frames there.
    #[test]
    fn a_response_in_an_unspent_window_slot_still_re_anchors() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = member(&authority, 2, mac(2), 1000);
        let mut b = member(&authority, 3, mac(3), 1000);
        admit_each_other(&mut a, mac(2), &mut b, mac(3));

        // Old session: `b` sees the first counter and the tenth. The ones
        // between went elsewhere, leaving them unspent in its window.
        let trailer = directed_trailer(&mut a, mac(3), b"first");
        assert!(b.verify_directed(mac(2), b"first", &trailer));
        for _ in 0..8 {
            a.next_send_counter().expect("counter");
        }
        let trailer = directed_trailer(&mut a, mac(3), b"tenth");
        assert!(b.verify_directed(mac(2), b"tenth", &trailer));

        // `a` reboots, and its response takes the third counter.
        let mut a = member(&authority, 2, mac(2), 1000);
        admit_each_other(&mut a, mac(2), &mut b, mac(3));
        for _ in 0..2 {
            a.next_send_counter().expect("counter");
        }
        let nonce = b.issue_challenge(mac(2)).expect("live neighbour");
        let response = a.answer_challenge(mac(3), &nonce).expect("live neighbour");
        let frame = proof_response_frame(&response);
        let trailer = directed_trailer(&mut a, mac(3), &frame);
        assert!(b.verify_directed_nonce_fresh(mac(2), &frame, &trailer));
        assert!(b.authentic(mac(2), &response));

        // The new session reaches the old high-water's counter.
        for _ in 0..6 {
            a.next_send_counter().expect("counter");
        }
        let trailer = directed_trailer(&mut a, mac(3), b"reborn");
        assert_eq!(trailer[..8], 10u64.to_be_bytes());
        assert!(b.verify_directed(mac(2), b"reborn", &trailer));
    }

    /// A stale counter is only evidence of a restart while this node is
    /// actually mid-exchange with that peer. Outside one there is nothing the
    /// claim could ever be redeemed against, so recording it would just let any
    /// admitted member park a value in the single claim slot by replaying a
    /// captured response.
    #[test]
    fn a_stale_counter_response_with_no_challenge_outstanding_is_refused() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = member(&authority, 2, mac(2), 1000);
        let mut b = member(&authority, 3, mac(3), 1000);
        admit_each_other(&mut a, mac(2), &mut b, mac(3));

        let nonce = b.issue_challenge(mac(2)).expect("live neighbour");
        let response = a.answer_challenge(mac(3), &nonce).expect("live neighbour");
        let frame = proof_response_frame(&response);
        let captured = directed_trailer(&mut a, mac(3), &frame);
        // Consume the outstanding challenge, then outrun the captured frame.
        assert!(b.verify_directed_nonce_fresh(mac(2), &frame, &captured));
        assert!(b.authentic(mac(2), &response));
        run_up_counter(&mut a, mac(2), &mut b, mac(3));

        assert!(
            !b.verify_directed_nonce_fresh(mac(2), &frame, &captured),
            "nothing is outstanding, so a stale-counter response is just a replay"
        );
    }

    /// The recovery is deliberately **asymmetric** and it is easy to "tidy" the
    /// asymmetry away. `NextHopChallenge` stays behind the replay window and
    /// never re-anchors it, so a rebooted node reusing spent counters cannot
    /// challenge its way back in — the peer that stayed up
    /// has to challenge *it* first. This pins that direction: symmetrising the
    /// two sub-types would restore the replay-a-captured-challenge primitive
    /// and every other test here would stay green.
    #[test]
    fn a_rebooted_peer_cannot_challenge_its_way_out_only_answer() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = member(&authority, 2, mac(2), 1000);
        let mut b = member(&authority, 3, mac(3), 1000);
        admit_each_other(&mut a, mac(2), &mut b, mac(3));
        run_up_counter(&mut a, mac(2), &mut b, mac(3));

        let mut a = member(&authority, 2, mac(2), 1000);
        admit_each_other(&mut a, mac(2), &mut b, mac(3));

        let nonce = a.issue_challenge(mac(3)).expect("b is a live neighbour");
        let mut challenge = vec![BatmanPacketType::NextHopChallenge.as_u8()];
        challenge.extend_from_slice(&nonce);
        let trailer = directed_trailer(&mut a, mac(3), &challenge);
        assert!(
            !b.verify_directed(mac(2), &challenge, &trailer),
            "the reborn node's own challenge stays behind the replay guard"
        );

        // Recovery therefore has to start from `b`, and once it does the
        // reborn node's challenges get through on the re-anchored sequence.
        let nonce = b.issue_challenge(mac(2)).expect("live neighbour");
        let response = a.answer_challenge(mac(3), &nonce).expect("live neighbour");
        let frame = proof_response_frame(&response);
        let rsp_trailer = directed_trailer(&mut a, mac(3), &frame);
        assert!(b.verify_directed_nonce_fresh(mac(2), &frame, &rsp_trailer));
        assert!(b.authentic(mac(2), &response));

        let trailer = directed_trailer(&mut a, mac(3), &challenge);
        assert!(
            b.verify_directed(mac(2), &challenge, &trailer),
            "after the re-anchor the reborn node can challenge in its turn"
        );
    }

    /// A claim is consumed by the next `verify_challenge_response` whatever that
    /// call decides, so a response that fails its nonce cannot leave one
    /// standing to be redeemed by a *later*, unrelated round — which would
    /// rewind the guard to a counter an attacker chose, long after the frame
    /// that named it.
    #[test]
    fn a_failed_nonce_leaves_no_claim_for_a_later_round_to_redeem() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = member(&authority, 2, mac(2), 1000);
        let mut b = member(&authority, 3, mac(3), 1000);
        admit_each_other(&mut a, mac(2), &mut b, mac(3));
        run_up_counter(&mut a, mac(2), &mut b, mac(3));

        // A reboot, and a response to a challenge that is outstanding — but
        // answered under the wrong nonce, so the proof fails. Its frame spends
        // the reborn peer's counter 1, which is what a leaked claim would
        // later rewind the guard to.
        let mut a = member(&authority, 2, mac(2), 1000);
        admit_each_other(&mut a, mac(2), &mut b, mac(3));
        let _ = b.issue_challenge(mac(2)).expect("live neighbour");
        let wrong = a
            .answer_challenge(mac(3), &[0xAA; CHALLENGE_NONCE_LEN])
            .expect("live neighbour");
        let frame = proof_response_frame(&wrong);
        let trailer = directed_trailer(&mut a, mac(3), &frame);
        assert!(b.verify_directed_nonce_fresh(mac(2), &frame, &trailer));
        assert!(
            !b.authentic(mac(2), &wrong),
            "the nonce does not match the outstanding challenge"
        );

        // Counter 2, tagged after the failed round and before the genuine one.
        // It is the probe: it sits above the counter the failed round named and
        // below the counter the genuine one will anchor to.
        let between = directed_trailer(&mut a, mac(3), b"between");

        // A genuine round now completes, on counter 3. It must anchor on its
        // *own* counter, not on the claim the failed round raised.
        let nonce = b.issue_challenge(mac(2)).expect("live neighbour");
        let response = a.answer_challenge(mac(3), &nonce).expect("live neighbour");
        let frame = proof_response_frame(&response);
        let trailer = directed_trailer(&mut a, mac(3), &frame);
        assert!(b.verify_directed_nonce_fresh(mac(2), &frame, &trailer));
        assert!(b.authentic(mac(2), &response));

        assert!(
            !b.verify_directed(mac(2), b"between", &between),
            "the guard anchored to the proving frame's own counter; had the \
             failed round's claim been redeemed instead it would sit lower and \
             admit this"
        );
    }

    /// A response its own sender's later frames overtook is reordering, not a
    /// restart (#155). It was tagged after the challenge was issued, so its
    /// counter is above everything accepted before then; re-anchoring on it
    /// would reopen every counter accepted since.
    #[test]
    fn an_overtaken_proof_response_does_not_rewind_the_replay_guard() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = member(&authority, 2, mac(2), 1000);
        let mut b = member(&authority, 3, mac(3), 1000);
        admit_each_other(&mut a, mac(2), &mut b, mac(3));
        run_up_counter(&mut a, mac(2), &mut b, mac(3));

        let nonce = b.issue_challenge(mac(2)).expect("live neighbour");
        let response = a.answer_challenge(mac(3), &nonce).expect("live neighbour");
        let frame = proof_response_frame(&response);
        let rsp_trailer = directed_trailer(&mut a, mac(3), &frame);

        // Tagged after the response, delivered before it.
        let data = directed_trailer(&mut a, mac(3), b"\x03data");
        assert!(b.verify_directed(mac(2), b"\x03data", &data));

        assert!(b.verify_directed_nonce_fresh(mac(2), &frame, &rsp_trailer));
        assert!(
            b.authentic(mac(2), &response),
            "the late response still proves the neighbour"
        );

        assert!(
            !b.verify_directed(mac(2), b"\x03data", &data),
            "a frame accepted once must stay refused"
        );
        assert!(
            !b.verify_directed(mac(2), &frame, &rsp_trailer),
            "the late response's own counter is spent too"
        );
    }

    /// The same with no counter accepted from the neighbour when the challenge
    /// went out: there is nothing a restarted peer could be behind yet.
    #[test]
    fn an_overtaken_first_proof_response_does_not_rewind_the_replay_guard() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = member(&authority, 2, mac(2), 1000);
        let mut b = member(&authority, 3, mac(3), 1000);
        admit_each_other(&mut a, mac(2), &mut b, mac(3));

        let nonce = b.issue_challenge(mac(2)).expect("live neighbour");
        let response = a.answer_challenge(mac(3), &nonce).expect("live neighbour");
        let frame = proof_response_frame(&response);
        let rsp_trailer = directed_trailer(&mut a, mac(3), &frame);
        let data = directed_trailer(&mut a, mac(3), b"\x03data");
        assert!(b.verify_directed(mac(2), b"\x03data", &data));

        assert!(b.verify_directed_nonce_fresh(mac(2), &frame, &rsp_trailer));
        assert!(b.authentic(mac(2), &response));
        assert!(!b.verify_directed(mac(2), b"\x03data", &data));
    }

    /// The cost of that rule. A restarted peer's counter can land above the
    /// mark taken at issue, if old-session frames still arrive while the
    /// challenge is out. That round proves the peer but leaves the guard; the
    /// next round's mark covers it and re-anchors.
    #[test]
    fn a_restart_landing_above_the_mark_is_re_anchored_on_the_next_round() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut old = member(&authority, 2, mac(2), 1000);
        let mut b = member(&authority, 3, mac(3), 1000);
        admit_each_other(&mut old, mac(2), &mut b, mac(3));
        run_up_counter(&mut old, mac(2), &mut b, mac(3));

        // The mark is 64. Old-session frames then take the high-water to 128.
        let nonce = b.issue_challenge(mac(2)).expect("live neighbour");
        run_up_counter(&mut old, mac(2), &mut b, mac(3));

        // The reborn peer's counter is past the mark but behind the high-water.
        let mut a = member(&authority, 2, mac(2), 1000);
        admit_each_other(&mut a, mac(2), &mut b, mac(3));
        for _ in 0..70 {
            let _lost = directed_trailer(&mut a, mac(3), b"lost");
        }

        let response = a.answer_challenge(mac(3), &nonce).expect("live neighbour");
        let frame = proof_response_frame(&response);
        let trailer = directed_trailer(&mut a, mac(3), &frame);
        assert!(b.verify_directed_nonce_fresh(mac(2), &frame, &trailer));
        assert!(b.authentic(mac(2), &response));
        let early = directed_trailer(&mut a, mac(3), b"early");
        assert!(
            !b.verify_directed(mac(2), b"early", &early),
            "indistinguishable from reordering, so the guard stays"
        );

        let nonce = b.issue_challenge(mac(2)).expect("live neighbour");
        let response = a.answer_challenge(mac(3), &nonce).expect("live neighbour");
        let frame = proof_response_frame(&response);
        let trailer = directed_trailer(&mut a, mac(3), &frame);
        assert!(b.verify_directed_nonce_fresh(mac(2), &frame, &trailer));
        assert!(b.authentic(mac(2), &response));
        let late = directed_trailer(&mut a, mac(3), b"late");
        assert!(
            b.verify_directed(mac(2), b"late", &late),
            "the next round's mark covers the reborn counter"
        );
    }

    /// The re-anchor is not a periodic hole. A settled mesh re-proves every path
    /// neighbour about once per emission interval, so if a successful proof
    /// round reset the guard, every neighbour's replay window would reopen on a
    /// timer. An in-sequence proof response spends its counter like any other
    /// directed frame and leaves the high-water where it found it.
    #[test]
    fn a_steady_state_proof_round_does_not_reset_the_replay_guard() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = member(&authority, 2, mac(2), 1000);
        let mut b = member(&authority, 3, mac(3), 1000);
        admit_each_other(&mut a, mac(2), &mut b, mac(3));

        // A frame an attacker captures off the medium, then lets `a` outrun.
        let captured = directed_trailer(&mut a, mac(3), b"captured");
        run_up_counter(&mut a, mac(2), &mut b, mac(3));

        let nonce = b.issue_challenge(mac(2)).expect("live neighbour");
        let response = a.answer_challenge(mac(3), &nonce).expect("live neighbour");
        let frame = proof_response_frame(&response);
        let trailer = directed_trailer(&mut a, mac(3), &frame);
        assert!(b.verify_directed_nonce_fresh(mac(2), &frame, &trailer));
        assert!(b.authentic(mac(2), &response));

        assert!(
            !b.verify_directed(mac(2), b"captured", &captured),
            "an ordinary proof round must leave the replay high-water alone"
        );
    }

    /// The nonce is what authorises the re-anchor, so a response that fails it
    /// must not move the high-water — otherwise tolerating the stale counter at
    /// the tag layer would hand back exactly the reset it exists to gate.
    #[test]
    fn a_proof_response_that_fails_its_nonce_does_not_re_anchor() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = member(&authority, 2, mac(2), 1000);
        let mut b = member(&authority, 3, mac(3), 1000);
        admit_each_other(&mut a, mac(2), &mut b, mac(3));
        run_up_counter(&mut a, mac(2), &mut b, mac(3));

        // One genuine round, which consumes b's outstanding challenge.
        let nonce = b.issue_challenge(mac(2)).expect("live neighbour");
        let spent = a.answer_challenge(mac(3), &nonce).expect("live neighbour");
        let frame = proof_response_frame(&spent);
        let trailer = directed_trailer(&mut a, mac(3), &frame);
        assert!(b.verify_directed_nonce_fresh(mac(2), &frame, &trailer));
        assert!(b.authentic(mac(2), &spent));

        // `a` reboots, then answers the nonce that is already spent.
        let mut a = member(&authority, 2, mac(2), 1000);
        admit_each_other(&mut a, mac(2), &mut b, mac(3));
        let stale = a.answer_challenge(mac(3), &nonce).expect("live neighbour");
        let frame = proof_response_frame(&stale);
        let trailer = directed_trailer(&mut a, mac(3), &frame);
        // Refused at the tag layer now, not merely unredeemed: with the spent
        // nonce there is no challenge outstanding, so a stale-counter response
        // is indistinguishable from a replay and raises no claim at all.
        assert!(
            !b.verify_directed_nonce_fresh(mac(2), &frame, &trailer),
            "a stale-counter response with nothing outstanding is just a replay"
        );
        assert!(
            !b.authentic(mac(2), &stale),
            "nothing is outstanding: that nonce was already answered"
        );

        let trailer = directed_trailer(&mut a, mac(3), b"\x03data");
        assert!(
            !b.verify_directed(mac(2), b"\x03data", &trailer),
            "an unproven restart claim must leave the guard exactly where it was"
        );
    }

    /// The property the whole fix rests on. A captured response is worthless
    /// against the next challenge, because the nonce is fresh and the
    /// *challenger* chose it — unlike the OGM signature, which is a public
    /// authenticator over static content and so replays forever.
    #[test]
    fn a_captured_response_does_not_answer_a_fresh_challenge() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = member(&authority, 2, mac(2), 1000);
        let mut b = member(&authority, 3, mac(3), 1000);
        admit_each_other(&mut a, mac(2), &mut b, mac(3));

        let nonce = b.issue_challenge(mac(2)).expect("live neighbor");
        let captured = a.answer_challenge(mac(3), &nonce).expect("live neighbor");
        assert!(b.authentic(mac(2), &captured));

        // A later round: same parties, same keys, new nonce.
        let _ = b.issue_challenge(mac(2)).expect("live neighbor");
        assert!(
            !b.authentic(mac(2), &captured),
            "a replayed response must not satisfy a fresh challenge"
        );
    }

    /// A response is only meaningful once. Accepting the same one twice would
    /// let an attacker who observed one exchange keep a route alive without
    /// the neighbor participating again.
    #[test]
    fn a_response_is_consumed_and_cannot_be_reused() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = member(&authority, 2, mac(2), 1000);
        let mut b = member(&authority, 3, mac(3), 1000);
        admit_each_other(&mut a, mac(2), &mut b, mac(3));

        let nonce = b.issue_challenge(mac(2)).expect("live neighbor");
        let response = a.answer_challenge(mac(3), &nonce).expect("live neighbor");

        assert!(b.authentic(mac(2), &response));
        assert!(
            !b.authentic(mac(2), &response),
            "the outstanding challenge is consumed on the first acceptance"
        );
    }

    /// The pairwise key is what is actually being proven. A third member
    /// answering in `a`'s name holds a perfectly valid credential — and still
    /// cannot produce `a`'s tag, because the key is (a, b)-specific.
    #[test]
    fn another_member_cannot_answer_in_a_neighbors_name() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = member(&authority, 2, mac(2), 1000);
        let mut b = member(&authority, 3, mac(3), 1000);
        let mut c = member(&authority, 4, mac(4), 1000);
        admit_each_other(&mut a, mac(2), &mut b, mac(3));
        admit_each_other(&mut c, mac(4), &mut b, mac(3));

        let nonce = b.issue_challenge(mac(2)).expect("a is a live neighbor");
        let forged = c.answer_challenge(mac(3), &nonce).expect("c is live too");

        assert!(
            !b.authentic(mac(2), &forged),
            "c's tag must not pass as a's, however valid c's own credential"
        );
    }

    /// Answering a nonce the challenger never issued proves nothing.
    #[test]
    fn a_response_over_an_unissued_nonce_is_rejected() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = member(&authority, 2, mac(2), 1000);
        let mut b = member(&authority, 3, mac(3), 1000);
        admit_each_other(&mut a, mac(2), &mut b, mac(3));

        let _ = b.issue_challenge(mac(2)).expect("live neighbor");
        let response = a
            .answer_challenge(mac(3), &[0xAA; CHALLENGE_NONCE_LEN])
            .expect("live neighbor");

        assert!(
            !b.authentic(mac(2), &response),
            "the response must be over the challenger's own nonce"
        );
    }

    /// Nothing outstanding means nothing to accept — an unsolicited response
    /// must never promote a next hop.
    #[test]
    fn a_response_with_no_outstanding_challenge_is_rejected() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = member(&authority, 2, mac(2), 1000);
        let mut b = member(&authority, 3, mac(3), 1000);
        admit_each_other(&mut a, mac(2), &mut b, mac(3));

        let response = a
            .answer_challenge(mac(3), &[0x11; CHALLENGE_NONCE_LEN])
            .expect("live neighbor");

        assert!(
            !b.authentic(mac(2), &response),
            "b issued no challenge to a"
        );
    }

    /// A nonce must never repeat, or a response captured in an earlier round
    /// would answer a later one.
    #[test]
    fn successive_challenges_to_one_neighbor_never_repeat_a_nonce() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = member(&authority, 2, mac(2), 1000);
        let mut b = member(&authority, 3, mac(3), 1000);
        admit_each_other(&mut a, mac(2), &mut b, mac(3));

        let mut seen: heapless::Vec<[u8; CHALLENGE_NONCE_LEN], 16> = heapless::Vec::new();
        for _ in 0..16 {
            let nonce = b.issue_challenge(mac(2)).expect("live neighbor");
            assert!(!seen.contains(&nonce), "nonce repeated within one session");
            seen.push(nonce).expect("capacity");
        }
    }

    /// Design 51 §7, test 4: without a session this node issues no challenge,
    /// answers none and requests no renewal, and counts each refusal. Seeding
    /// it lifts all three.
    #[test]
    fn an_unseeded_node_refuses_every_exchange_and_counts_it() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = unseeded_member(&authority, 2, mac(2), 1000);
        let mut b = member(&authority, 3, mac(3), 1000);
        admit_each_other(&mut a, mac(2), &mut b, mac(3));
        a.set_renewal_authority(Some(&[0x0B; 32]));
        let nonce = b.issue_challenge(mac(2)).expect("b is seeded");
        let mut buf = [0u8; 512];

        assert_eq!(a.challenges_refused_unseeded(), 0);
        assert_eq!(a.issue_challenge(mac(3)), None);
        assert_eq!(a.challenges_refused_unseeded(), 1);
        assert_eq!(a.answer_challenge(mac(3), &nonce), None);
        assert_eq!(a.challenges_refused_unseeded(), 2);
        assert_eq!(a.build_renewal_request(&mut buf), None);
        assert_eq!(a.challenges_refused_unseeded(), 3);
        assert_eq!(a.renewal_requests_sent(), 0);

        with_session(&mut a, 0x11);
        assert!(a.issue_challenge(mac(3)).is_some());
        let answer = a.answer_challenge(mac(3), &nonce).expect("seeded");
        assert!(b.authentic(mac(2), &answer));
        assert!(a.build_renewal_request(&mut buf).is_some());
        assert_eq!(a.challenges_refused_unseeded(), 3);
    }

    /// Ordinary directed traffic is not a refused exchange: an unseeded node
    /// still exchanges tagged frames, keeps no delivery row for them, and
    /// leaves the count alone.
    #[test]
    fn directed_frames_on_an_unseeded_node_are_not_counted_as_refusals() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = member(&authority, 2, mac(2), 1000);
        let mut b = unseeded_member(&authority, 3, mac(3), 1000);
        admit_each_other(&mut a, mac(2), &mut b, mac(3));

        let frame = [BatmanPacketType::Unicast.as_u8(), 0, 1, 2];
        let mut trailer = [0u8; DIRECTED_TRAILER_LEN];
        a.tag_directed(mac(3), &frame, &mut trailer).expect("tag");
        assert!(b.verify_directed(mac(2), &frame, &trailer));
        b.note_directed_sent(mac(2), b"\x03data");

        assert_eq!(b.delivery_counts(mac(2)), None);
        assert_eq!(b.challenges_refused_unseeded(), 0);
    }

    // --- design 36 §4.3: the response reports what the responder accepted --

    /// The epoch and accepted count a response body carries ahead of its tag.
    fn report(body: &[u8]) -> (u32, u32) {
        let word = |at: usize| {
            let bytes = body.get(at..at + 4).expect("the body carries a report");
            u32::from_le_bytes(bytes.try_into().expect("four bytes"))
        };
        (word(0), word(4))
    }

    /// `a` (`mac(2)`) and `b` (`mac(3)`), each with a nonce session and the
    /// other's key.
    fn peered_with_sessions(authority: &Authority) -> (OgmAuth, OgmAuth) {
        let mut a = member(authority, 2, mac(2), 1000);
        let mut b = member(authority, 3, mac(3), 1000);
        with_session(&mut a, 0x11);
        with_session(&mut b, 0x22);
        admit_each_other(&mut a, mac(2), &mut b, mac(3));
        (a, b)
    }

    /// The response reports how many of the challenger's directed frames the
    /// responder accepted, which is what a relay that swallows data cannot
    /// make true.
    #[test]
    fn a_response_reports_how_many_of_the_challengers_frames_arrived() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let (mut a, mut b) = peered_with_sessions(&authority);

        let nonce = b.issue_challenge(mac(2)).expect("live neighbour");
        let first = a.answer_challenge(mac(3), &nonce).expect("live neighbour");
        assert_eq!(first.as_slice().len(), 8 + TAG_LEN, "epoch, count, tag");
        assert_eq!(report(&first).1, 0, "nothing sent yet");
        assert!(b.authentic(mac(2), &first));

        for delivered in [true, false, true, true] {
            let trailer = directed_trailer(&mut b, mac(2), b"\x03data");
            if delivered {
                assert!(a.verify_directed(mac(3), b"\x03data", &trailer));
            }
        }
        let nonce = b.issue_challenge(mac(2)).expect("live neighbour");
        let second = a.answer_challenge(mac(3), &nonce).expect("live neighbour");
        assert_eq!(report(&second).1, 3, "the swallowed frame is not counted");
        assert_eq!(report(&second).0, report(&first).0, "same row, same epoch");
        assert!(b.authentic(mac(2), &second));
    }

    /// Design 36 §5.4, test 4. The tag covers the epoch and the count as well
    /// as the nonce, so a relay with no key cannot report a better delivery
    /// than the responder saw.
    #[test]
    fn a_report_altered_on_the_way_fails_the_tag() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let (mut a, mut b) = peered_with_sessions(&authority);
        let nonce = b.issue_challenge(mac(2)).expect("live neighbour");
        let genuine = a.answer_challenge(mac(3), &nonce).expect("live neighbour");
        assert_eq!(genuine.as_slice().len(), 8 + TAG_LEN, "epoch, count, tag");

        for byte in 0..genuine.len() {
            let mut altered = genuine;
            altered[byte] ^= 1;
            assert!(
                !b.authentic(mac(2), &altered),
                "byte {byte} of the response is not authenticated"
            );
        }
        assert!(
            b.authentic(mac(2), &genuine),
            "a refused forgery does not spend the challenge"
        );
    }

    /// A response with no report, the format before design 36, is refused, and
    /// so is one with bytes left over.
    #[test]
    fn a_response_of_the_wrong_length_is_refused() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let (mut a, mut b) = peered_with_sessions(&authority);
        let nonce = b.issue_challenge(mac(2)).expect("live neighbour");
        let genuine = a.answer_challenge(mac(3), &nonce).expect("live neighbour");

        // What a node from before the change answers: the bare tag over the
        // nonce, correct under the pairwise key.
        let key = b.live_neighbor(mac(2)).expect("live").pairwise_key;
        let old = frame_tag(&key, 0, &DefaultAuth::resp_context(&mac(2).0), &nonce);
        assert!(!b.authentic(mac(2), &old), "no report");

        let mut long = genuine.to_vec();
        long.push(0);
        assert!(!b.authentic(mac(2), &long), "trailing byte");
        assert!(b.authentic(mac(2), &genuine));
    }

    /// A restarted responder counts from zero again, and must say so: without a
    /// new epoch its restarted count would read as frames lost on a working
    /// link (design 36 §4.3).
    #[test]
    fn a_restarted_responder_reports_a_new_epoch() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let (mut a, mut b) = peered_with_sessions(&authority);
        let nonce = b.issue_challenge(mac(2)).expect("live neighbour");
        let before = a.answer_challenge(mac(3), &nonce).expect("live neighbour");

        let mut a = member(&authority, 2, mac(2), 1000);
        with_session(&mut a, 0x33);
        admit_each_other(&mut a, mac(2), &mut b, mac(3));
        let after = a.answer_challenge(mac(3), &nonce).expect("live neighbour");
        assert_ne!(report(&before).0, report(&after).0);
    }

    /// A ledger row that is dropped and made again within one session also gets
    /// a new epoch, because its count starts over too.
    #[test]
    fn a_recreated_ledger_row_reports_a_new_epoch() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let (mut a, mut b) = peered_with_sessions(&authority);
        let nonce = b.issue_challenge(mac(2)).expect("live neighbour");
        let before = a.answer_challenge(mac(3), &nonce).expect("live neighbour");

        a.delivery.clear();
        let after = a.answer_challenge(mac(3), &nonce).expect("live neighbour");
        assert_ne!(report(&before).0, report(&after).0);
    }

    // --- design 51: a nonce never repeats across sessions (wf-qnp6) -------

    /// wf-qnp6. A restart rebuilds the challenger from its persisted seed, so
    /// without a per-boot session its `k`-th nonce to a neighbour is the same
    /// in every session, and an answer recorded in one session proves the
    /// neighbour again in the next.
    #[test]
    fn a_restarted_challenger_never_reissues_a_nonce_or_accepts_a_recorded_answer() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = member(&authority, 2, mac(2), 1000);
        let mut b = member(&authority, 3, mac(3), 1000);
        with_session(&mut b, 0x11);
        admit_each_other(&mut a, mac(2), &mut b, mac(3));

        let first = b.issue_challenge(mac(2)).expect("a is a live neighbor");
        let recorded = a.answer_challenge(mac(3), &first).expect("b is live");
        assert!(b.authentic(mac(2), &recorded));

        // The restart: the same identity seed, and the next boot's draw.
        let mut b = member(&authority, 3, mac(3), 1000);
        with_session(&mut b, 0x22);
        admit_each_other(&mut a, mac(2), &mut b, mac(3));

        let second = b.issue_challenge(mac(2)).expect("a is a live neighbor");
        assert_ne!(first, second, "the first nonce of a new session repeats");
        assert!(
            !b.authentic(mac(2), &recorded),
            "an answer recorded in an earlier session proves the neighbour again"
        );
    }

    /// The session's counter moves with it: a session taken from one auth
    /// state and installed into another for the same identity issues exactly
    /// the nonce the first would have issued next, so no counter value is
    /// ever spent twice under one key (design 51 §4.3, a reinstall).
    #[test]
    fn a_moved_session_carries_its_counter_on() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = member(&authority, 2, mac(2), 1000);

        let mut reference = member(&authority, 3, mac(3), 1000);
        with_session(&mut reference, 0x11);
        admit_each_other(&mut a, mac(2), &mut reference, mac(3));
        let mut expected = [[0u8; CHALLENGE_NONCE_LEN]; 4];
        for n in &mut expected {
            *n = reference.issue_challenge(mac(2)).expect("live neighbor");
        }

        let mut before = member(&authority, 3, mac(3), 1000);
        with_session(&mut before, 0x11);
        admit_each_other(&mut a, mac(2), &mut before, mac(3));
        for n in &expected[..3] {
            assert_eq!(before.issue_challenge(mac(2)).as_ref(), Some(n));
        }
        let session = before.take_session().expect("installed above");
        assert!(!before.has_session(), "taking a session leaves none behind");

        let mut after = member(&authority, 3, mac(3), 1000);
        after.install_session(session);
        admit_each_other(&mut a, mac(2), &mut after, mac(3));
        assert_eq!(after.issue_challenge(mac(2)), Some(expected[3]));
    }

    /// A seed rotation: the session moves to a different keypair, and the key
    /// is derived again from it, so the same counter gives a different nonce.
    #[test]
    fn a_session_moved_to_a_new_identity_derives_a_new_key() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = member(&authority, 2, mac(2), 1000);

        let mut old = member(&authority, 3, mac(3), 1000);
        with_session(&mut old, 0x11);
        let mut twin = member(&authority, 4, mac(4), 1000);
        with_session(&mut twin, 0x11);
        let session = twin.take_session().expect("installed above");

        let mut new = member(&authority, 4, mac(4), 1000);
        new.install_session(session);
        admit_each_other(&mut a, mac(2), &mut old, mac(3));
        admit_each_other(&mut a, mac(2), &mut new, mac(4));

        assert_ne!(
            old.issue_challenge(mac(2)),
            new.issue_challenge(mac(2)),
            "one session under two identities must not share a key"
        );
    }

    /// Two neighbors challenged in the same round get different nonces, so a
    /// response to one is not a response to the other.
    #[test]
    fn challenges_to_different_neighbors_differ() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = member(&authority, 2, mac(2), 1000);
        let mut b = member(&authority, 3, mac(3), 1000);
        let mut c = member(&authority, 4, mac(4), 1000);
        admit_each_other(&mut a, mac(2), &mut b, mac(3));
        admit_each_other(&mut c, mac(4), &mut b, mac(3));

        let to_a = b.issue_challenge(mac(2)).expect("live neighbor");
        let to_c = b.issue_challenge(mac(4)).expect("live neighbor");
        assert_ne!(to_a, to_c);
    }

    /// The nonce is a PRF keyed by the challenger's *own* secret, not a
    /// counter anyone can follow: two nodes at the same point in their
    /// challenge sequence, challenging the same neighbor, must not produce the
    /// same nonce. Without this an attacker could pre-fetch a response for a
    /// nonce it knows is coming.
    #[test]
    fn two_challengers_derive_different_nonces_for_the_same_neighbor() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = member(&authority, 2, mac(2), 1000);
        let mut b = member(&authority, 3, mac(3), 1000);
        let mut c = member(&authority, 4, mac(4), 1000);
        admit_each_other(&mut a, mac(2), &mut b, mac(3));
        admit_each_other(&mut a, mac(2), &mut c, mac(4));

        let from_b = b.issue_challenge(mac(2)).expect("live neighbor");
        let from_c = c.issue_challenge(mac(2)).expect("live neighbor");
        assert_ne!(
            from_b, from_c,
            "the nonce must depend on the challenger's own key material"
        );
    }

    /// Fails closed for a peer we hold no verified key for — there is nobody
    /// to challenge, and no key to check an answer against.
    #[test]
    fn a_challenge_to_an_unverified_peer_fails_closed() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut b = member(&authority, 3, mac(3), 1000);

        assert!(
            b.issue_challenge(mac(2)).is_none(),
            "no verified neighbor, no challenge"
        );
        assert!(
            b.answer_challenge(mac(2), &[0x22; CHALLENGE_NONCE_LEN])
                .is_none(),
            "nor can we answer one from an unverified peer"
        );
    }

    /// A malformed (wrong-length) nonce is rejected explicitly rather than
    /// silently tagged as-is: `verify_challenge_response` already validates
    /// its `tag` argument the same way, so a challenge whose nonce was
    /// truncated or padded in transit gets the same treatment as a malformed
    /// response, not a silent pass-through.
    #[test]
    fn a_challenge_with_a_malformed_nonce_is_rejected() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = member(&authority, 2, mac(2), 1000);
        let mut b = member(&authority, 3, mac(3), 1000);
        admit_each_other(&mut a, mac(2), &mut b, mac(3));

        assert!(
            a.answer_challenge(mac(3), &[0xAA; CHALLENGE_NONCE_LEN - 1])
                .is_none(),
            "a short nonce must be rejected, not answered anyway"
        );
        assert!(
            a.answer_challenge(mac(3), &[0xAA; CHALLENGE_NONCE_LEN + 1])
                .is_none(),
            "an over-long nonce must be rejected, not answered anyway"
        );
    }

    /// Expiry is passive revocation (gap 3): a lapsed neighbor is not a
    /// challengeable one, on the same `live_neighbor` rule every other
    /// pairwise lookup goes through.
    #[test]
    fn a_challenge_to_an_expired_neighbor_fails_closed() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = member(&authority, 2, mac(2), 1000);
        let mut b = member(&authority, 3, mac(3), 1000);
        admit_each_other(&mut a, mac(2), &mut b, mac(3));
        assert!(b.issue_challenge(mac(2)).is_some(), "live while valid");

        b.set_time(Duration::from_secs(2000), Clocked::At(2000));
        assert!(
            b.issue_challenge(mac(2)).is_none(),
            "an expired neighbor must not be challengeable"
        );
    }

    /// The in-progress table is bounded, and evicts the least-recently-issued
    /// rather than refusing new challenges: failing closed on a full table
    /// would let a churn of candidate next hops lock out proof of a
    /// legitimate one.
    ///
    /// Two details of the setup exist to keep this test honest at any
    /// [`MAX_IN_PROGRESS_PROOF`], including one raised to
    /// [`MAX_NEIGHBOR_KEYS`]. Both were silent breakages the last time the
    /// constant moved:
    ///
    /// - Each neighbor is challenged as soon as it is admitted, rather than
    ///   admitting all of them first. Once the two capacities are equal,
    ///   admitting one past the neighbor cache evicts the oldest cached
    ///   neighbor, and [`issue_challenge`](OgmAuth::issue_challenge) fails
    ///   closed on a neighbor it can no longer look up — so a challenge
    ///   deferred until after the last admission would never be issued at all.
    /// - Only the last peer is kept alive. An [`OgmAuth`] carries its whole
    ///   neighbor cache inline, so holding one per slot overflows a test
    ///   thread's stack well before the capacities meet.
    #[test]
    fn the_in_progress_table_evicts_least_recently_issued_when_full() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut b = member(&authority, 3, mac(3), 1000);

        // Fill the table, oldest first: one challenge per slot, each issued
        // while its neighbor is still cached.
        for i in 0..MAX_IN_PROGRESS_PROOF {
            let m = mac(10 + i as u8);
            let mut peer = member(&authority, 10 + i as u8, m, 1000);
            admit_each_other(&mut peer, m, &mut b, mac(3));
            assert!(b.issue_challenge(m).is_some());
        }

        // One more must be admitted, evicting the oldest outstanding challenge.
        let seed = 10 + MAX_IN_PROGRESS_PROOF as u8;
        let last = mac(seed);
        let mut last_peer = member(&authority, seed, last, 1000);
        admit_each_other(&mut last_peer, last, &mut b, mac(3));
        let nonce = b
            .issue_challenge(last)
            .expect("a new challenge must never be refused for want of room");

        let response = last_peer
            .answer_challenge(mac(3), &nonce)
            .expect("live neighbor");
        assert!(
            b.authentic(last, &response),
            "the newest challenge is the one that survives"
        );
    }
}
