//! The router's half of hop-by-hop encryption (design 70 §3.3): it owns the
//! keys, and a shell asks it to open what arrived and to seal what leaves.
//! Which frames get sealed is `wayfinder-driver-core`'s rule.
//!
//! Without the `encryption` feature the shells' calls still exist and do
//! nothing, so [`CentralRouter::encryption`] is always `None` and none of it is
//! linked.

pub use wayfinder_linksec::Mode;
pub use wayfinder_linksec::OVERHEAD;
pub use wayfinder_linksec::Opened;
pub use wayfinder_linksec::PROTOCOL;

#[cfg(feature = "encryption")]
pub(crate) use imp::HopCrypto;

#[cfg(feature = "encryption")]
mod imp {
    use core::time::Duration;

    use interfaces::frame::Mac;
    use tracing::trace;
    use wayfinder_linksec::LinkConfig;
    use wayfinder_linksec::LinkSec;
    use wayfinder_linksec::SeededEntropy;

    use super::Mode;
    use super::Opened;
    use crate::CentralRouter;
    use crate::link::LinkSpeed;

    /// Budget refill on a radio (design 70 §3.3).
    const RADIO_REFILL_MS: u64 = 5 * 60 * 1000;
    /// Budget refill on UDP and Ethernet.
    const WIRED_REFILL_MS: u64 = 1_000;

    /// An encrypting node's keys and settings.
    ///
    /// shortcut: sized by the certificate cache, one key for each of `N` neighbours,
    /// so a node that hears `N` members on two interfaces each refuses some; give it
    /// a capacity of its own if that is ever seen.
    pub(crate) struct HopCrypto<const N: usize, const I: usize> {
        sec: LinkSec<SeededEntropy, N, N, I>,
        /// `None` while encryption is off. The keys and counters are kept, so
        /// turning it back on cannot restart the key stream.
        mode: Option<Mode>,
        refused: u32,
        sent_plain: u32,
    }

    impl<const N: usize, const I: usize> HopCrypto<N, I> {
        /// Drop every key, on a change of credential.
        pub(crate) fn reset(&mut self) {
            self.sec.reset();
        }

        /// Forget each neighbour `keep` refuses.
        pub(crate) fn retain(&mut self, keep: impl FnMut(Mac) -> bool) {
            self.sec.retain(keep);
        }

        /// Change every sender key, after a revocation.
        pub(crate) fn rekey(&mut self, now: Duration) {
            self.sec.rekey(millis(now));
        }

        /// Enable `iface` on first use, with the budget its speed calls for.
        fn secure(&mut self, iface: u8, speed: LinkSpeed, max_frame: usize) {
            if self.sec.key_id(iface).is_none() {
                let refill_ms = match speed {
                    LinkSpeed::Slow | LinkSpeed::Medium => RADIO_REFILL_MS,
                    LinkSpeed::Fast => WIRED_REFILL_MS,
                };
                self.sec.enable(
                    iface,
                    LinkConfig {
                        refill_ms,
                        max_frame,
                    },
                );
            }
        }
    }

    fn millis(now: Duration) -> u64 {
        u64::try_from(now.as_millis()).unwrap_or(u64::MAX)
    }

    impl<
        const ORIGINATORS: usize,
        const INTERFACES: usize,
        const MCAST_MEMBERS: usize,
        const LOCAL_MCAST: usize,
        const IDENT_TABLE: usize,
        const IDENT_LIVE: usize,
        const LINK_QUALITY: usize,
        const NEIGHBOR_KEYS: usize,
        const REVOKED: usize,
        const IN_FLIGHT_CERT_REQUESTS: usize,
        const PENDING_REPLIES: usize,
        const TRACKED_DESTS: usize,
        const REPORTING_SOURCES: usize,
    >
        CentralRouter<
            ORIGINATORS,
            INTERFACES,
            MCAST_MEMBERS,
            LOCAL_MCAST,
            IDENT_TABLE,
            IDENT_LIVE,
            LINK_QUALITY,
            NEIGHBOR_KEYS,
            REVOKED,
            IN_FLIGHT_CERT_REQUESTS,
            PENDING_REPLIES,
            TRACKED_DESTS,
            REPORTING_SOURCES,
        >
    {
        /// Encrypt user data hop by hop from now on.
        ///
        /// [`seed_encryption`](Self::seed_encryption) and then
        /// [`set_encryption`](Self::set_encryption), for a caller that never
        /// turns it off. A second call is ignored.
        pub fn enable_encryption(&mut self, seed: [u8; 32], mode: Mode) {
            if self.linksec.is_none() {
                self.seed_encryption(seed);
                self.set_encryption(Some(mode));
            }
        }

        /// Give the router this boot's randomness for the sender keys, leaving
        /// encryption off until [`set_encryption`](Self::set_encryption).
        ///
        /// `seed` must be fresh randomness at every boot, never derived from the
        /// identity seed: a repeated seed repeats every key and nonce. A second
        /// call is ignored, so nothing can restart the key stream.
        pub fn seed_encryption(&mut self, seed: [u8; 32]) {
            if self.linksec.is_none() {
                let mac = self.self_ident();
                self.linksec = Some(HopCrypto {
                    sec: LinkSec::new(mac, SeededEntropy::new(seed)),
                    mode: None,
                    refused: 0,
                    sent_plain: 0,
                });
            }
        }

        /// Whether [`set_encryption`](Self::set_encryption) can turn it on: the
        /// router has been seeded.
        pub fn can_encrypt(&self) -> bool {
            self.linksec.is_some()
        }

        /// Turn encryption on in `mode`, or off with `None`. Ignored on a router
        /// that was never seeded. A node with no membership certificate can open
        /// nothing, so while on its user data stops.
        ///
        /// Off leaves the encrypted mesh: neighbours that encrypt refuse this
        /// node's plain user data and it drops their sealed frames, while its
        /// OGMs keep them routing through it (design 70 §7).
        pub fn set_encryption(&mut self, mode: Option<Mode>) {
            if let Some(l) = self.linksec.as_mut() {
                l.mode = mode;
            }
        }

        /// The encryption mode, or `None` when this node encrypts nothing.
        pub fn encryption(&self) -> Option<Mode> {
            self.linksec.as_ref()?.mode
        }

        /// The id of the key this node seals with on `iface`. It changes with the
        /// key, which is never exposed.
        pub fn encryption_key_id(&self, iface: usize) -> Option<u32> {
            let iface = u8::try_from(iface).ok()?;
            self.linksec.as_ref()?.sec.key_id(iface)
        }

        /// Neighbour keys held.
        pub fn encryption_keys_held(&self) -> usize {
            self.linksec.as_ref().map_or(0, |l| l.sec.keys_held())
        }

        /// Frames this node refused for how they were, or were not, encrypted.
        pub fn encryption_refused(&self) -> u32 {
            self.linksec.as_ref().map_or(0, |l| l.refused)
        }

        /// Count a frame refused above [`open_hop`](Self::open_hop).
        pub fn record_encryption_refusal(&mut self) {
            if let Some(l) = self.linksec.as_mut() {
                l.refused = l.refused.saturating_add(1);
            }
        }

        /// Whether plain user data from `src` may be accepted: always with
        /// encryption off, never under [`Mode::Strict`], and under [`Mode::Check`]
        /// until `src` has sent a sealed frame.
        pub fn accepts_plain(&self, src: Mac) -> bool {
            self.linksec.as_ref().is_none_or(|l| {
                l.mode
                    .is_none_or(|mode| l.sec.accept_plain(mode, src).is_ok())
            })
        }

        /// User-data frames sent plain under [`Mode::Check`].
        pub fn encryption_sent_plain(&self) -> u32 {
            self.linksec.as_ref().map_or(0, |l| l.sent_plain)
        }

        /// Whether user data for `dst` on `iface` must also go out plain, and count
        /// it if so (design 70 §7). Only under [`Mode::Check`]: for a unicast, when
        /// `dst` is not known to encrypt; for a broadcast or multicast, when any
        /// originator heard on `iface` is not. The sealed frame goes first, which
        /// is what starts the key exchange with a neighbour that does encrypt, and
        /// that neighbour then drops the plain one.
        pub fn plain_copy_due(&mut self, iface: usize, dst: Mac) -> bool {
            let Some(l) = self.linksec.as_mut() else {
                return false;
            };
            if l.mode != Some(Mode::Check) {
                return false;
            }
            let due = if dst.is_multicast() {
                self.link_quality.records().iter().any(|r| {
                    r.iface_idx == iface
                    // Originators only: a stranger in range must not be able
                    // to hold a node's broadcasts in the clear.
                    && self.batman.originator_table.contains_key(&r.neighbor)
                    && !l.sec.encrypts(r.neighbor)
                })
            } else {
                !l.sec.encrypts(dst)
            };
            if due {
                l.sent_plain = l.sent_plain.saturating_add(1);
            }
            due
        }

        /// Seal `payload` of `protocol` for `dst` on `iface` into `out`, returning
        /// the body's length. `max_frame` is the largest frame the link carries.
        /// `None` means the frame must not be sent: never plain instead.
        pub fn seal_hop(
            &mut self,
            iface: usize,
            max_frame: usize,
            dst: Mac,
            protocol: u16,
            payload: &[u8],
            out: &mut [u8],
        ) -> Option<usize> {
            let speed = self.link_speeds.get(iface).copied().unwrap_or_default();
            let iface = u8::try_from(iface).ok()?;
            let l = self.linksec.as_mut().filter(|l| l.mode.is_some())?;
            l.secure(iface, speed, max_frame);
            l.sec.seal(iface, dst, protocol, payload, out).ok()
        }

        /// Handle a received body of protocol [`PROTOCOL`] from `src`.
        ///
        /// `Some` is a sealed frame that opened into `scratch`. A key message is
        /// consumed, and `send(dst, body)` is called for each answer to transmit
        /// on `iface`, also when the frame is refused. With no certificate
        /// installed nothing opens.
        #[allow(clippy::too_many_arguments)]
        pub fn open_hop<'a>(
            &mut self,
            now: Duration,
            iface: usize,
            max_frame: usize,
            dst: Mac,
            src: Mac,
            body: &[u8],
            scratch: &'a mut [u8],
            send: &mut dyn FnMut(Mac, &[u8]),
        ) -> Option<Opened<'a>> {
            let speed = self.link_speeds.get(iface).copied().unwrap_or_default();
            let port = u8::try_from(iface).ok()?;
            let l = self.linksec.as_mut().filter(|l| l.mode.is_some())?;
            let auth = self.auth.as_mut()?;
            l.secure(port, speed, max_frame);
            match l
                .sec
                .receive(auth, port, dst, src, body, millis(now), scratch, send)
            {
                Ok(opened) => opened,
                Err(reason) => {
                    l.refused = l.refused.saturating_add(1);
                    trace!(?src, iface, ?reason, "drop: encrypted frame refused");
                    None
                }
            }
        }
    }
}

#[cfg(not(feature = "encryption"))]
mod off {
    use core::time::Duration;

    use interfaces::frame::Mac;

    use super::Mode;
    use super::Opened;
    use crate::CentralRouter;

    impl<
        const ORIGINATORS: usize,
        const INTERFACES: usize,
        const MCAST_MEMBERS: usize,
        const LOCAL_MCAST: usize,
        const IDENT_TABLE: usize,
        const IDENT_LIVE: usize,
        const LINK_QUALITY: usize,
        const NEIGHBOR_KEYS: usize,
        const REVOKED: usize,
        const IN_FLIGHT_CERT_REQUESTS: usize,
        const PENDING_REPLIES: usize,
        const TRACKED_DESTS: usize,
        const REPORTING_SOURCES: usize,
    >
        CentralRouter<
            ORIGINATORS,
            INTERFACES,
            MCAST_MEMBERS,
            LOCAL_MCAST,
            IDENT_TABLE,
            IDENT_LIVE,
            LINK_QUALITY,
            NEIGHBOR_KEYS,
            REVOKED,
            IN_FLIGHT_CERT_REQUESTS,
            PENDING_REPLIES,
            TRACKED_DESTS,
            REPORTING_SOURCES,
        >
    {
        /// Does nothing: built without the `encryption` feature.
        pub fn seed_encryption(&mut self, _seed: [u8; 32]) {}

        /// Always `false`.
        pub fn can_encrypt(&self) -> bool {
            false
        }

        /// Does nothing: there is nothing to turn on.
        pub fn set_encryption(&mut self, _mode: Option<Mode>) {}

        /// Always `None`: built without the `encryption` feature.
        pub fn encryption(&self) -> Option<Mode> {
            None
        }

        /// Nothing is counted: nothing is refused.
        pub fn record_encryption_refusal(&mut self) {}

        /// Always `true`.
        pub fn accepts_plain(&self, _src: Mac) -> bool {
            true
        }

        /// Never, since there is no sealed frame for it to follow.
        pub fn plain_copy_due(&mut self, _iface: usize, _dst: Mac) -> bool {
            false
        }

        /// Seals nothing.
        pub fn seal_hop(
            &mut self,
            _iface: usize,
            _max_frame: usize,
            _dst: Mac,
            _protocol: u16,
            _payload: &[u8],
            _out: &mut [u8],
        ) -> Option<usize> {
            None
        }

        /// Opens nothing.
        #[allow(clippy::too_many_arguments)]
        pub fn open_hop<'a>(
            &mut self,
            _now: Duration,
            _iface: usize,
            _max_frame: usize,
            _dst: Mac,
            _src: Mac,
            _body: &[u8],
            _scratch: &'a mut [u8],
            _send: &mut dyn FnMut(Mac, &[u8]),
        ) -> Option<Opened<'a>> {
            None
        }
    }
}

#[cfg(all(test, feature = "encryption"))]
mod tests {
    use interfaces::frame::Mac;

    use super::Mode;
    use crate::CentralRouter;

    /// Turned off again, a router behaves as one never seeded: it accepts plain
    /// user data and seals nothing.
    #[test]
    fn turning_encryption_off_restores_plain_traffic() {
        let (me, peer) = (Mac([2, 0, 0, 0, 0, 1]), Mac([2, 0, 0, 0, 0, 2]));
        let mut router = CentralRouter::new(me);
        router.set_encryption(Some(Mode::Strict));
        assert_eq!(router.encryption(), None, "no seed, nothing to turn on");

        router.seed_encryption([9; 32]);
        router.set_encryption(Some(Mode::Strict));
        assert!(!router.accepts_plain(peer));

        router.set_encryption(None);

        assert!(router.accepts_plain(peer));
        let mut out = [0u8; 128];
        assert_eq!(router.seal_hop(0, 512, peer, 0x88B5, b"x", &mut out), None);
    }
}
