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

/// Hop-by-hop encryption's counts for one interface.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LinkCounters {
    /// Neighbour keys held.
    pub keys_held: u32,
    /// Frames refused for how they were, or were not, encrypted.
    pub frames_refused: u32,
    /// Frames also sent plain, under [`Mode::Check`].
    pub plain_frames_sent: u32,
    /// Plain user-data frames let in, under [`Mode::Check`].
    pub plain_frames_accepted: u32,
}

#[cfg(feature = "encryption")]
pub(crate) use imp::HopCrypto;

#[cfg(feature = "encryption")]
mod imp {
    use core::time::Duration;

    use interfaces::frame::Mac;
    use tracing::trace;
    use wayfinder_linksec::LinkConfig;
    use wayfinder_linksec::LinkSec;
    use wayfinder_linksec::MAX_INTERFACES;
    use wayfinder_linksec::SeededEntropy;

    use super::LinkCounters;
    use super::Mode;
    use super::Opened;
    use crate::CentralRouter;
    use crate::link::LinkSpeed;

    /// Budget refill on a radio (design 70 §3.3).
    const RADIO_REFILL_MS: u64 = 5 * 60 * 1000;
    /// Budget refill on UDP and Ethernet.
    const WIRED_REFILL_MS: u64 = 1_000;

    /// One interface's counts.
    #[derive(Clone, Copy, Default)]
    struct Counts {
        refused: u32,
        sent_plain: u32,
        accepted_plain: u32,
    }

    /// An encrypting node's keys and settings.
    ///
    /// shortcut: sized by the certificate cache, one key for each of `N` neighbours,
    /// so a node that hears `N` members on two interfaces each refuses some; give it
    /// a capacity of its own if that is ever seen.
    pub(crate) struct HopCrypto<const N: usize> {
        sec: LinkSec<SeededEntropy, N, N>,
        mode: Mode,
        refused: u32,
        sent_plain: u32,
        /// Counts by interface. Only those that can be secured have a slot.
        by_link: [Counts; MAX_INTERFACES],
    }

    impl<const N: usize> HopCrypto<N> {
        fn refuse(&mut self, iface: usize) {
            self.refused = self.refused.saturating_add(1);
            if let Some(link) = self.by_link.get_mut(iface) {
                link.refused = link.refused.saturating_add(1);
            }
        }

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
        /// `seed` must be fresh randomness at every boot, never derived from the
        /// identity seed: a repeated seed repeats every key and nonce. A node with
        /// no membership certificate can open nothing, so its user data stops.
        /// A second call is ignored, so nothing can restart the key stream.
        pub fn enable_encryption(&mut self, seed: [u8; 32], mode: Mode) {
            if self.linksec.is_none() {
                let mac = self.self_ident();
                self.linksec = Some(HopCrypto {
                    sec: LinkSec::new(mac, SeededEntropy::new(seed)),
                    mode,
                    refused: 0,
                    sent_plain: 0,
                    by_link: [Counts::default(); MAX_INTERFACES],
                });
            }
        }

        /// The encryption mode, or `None` when this node encrypts nothing.
        pub fn encryption(&self) -> Option<Mode> {
            self.linksec.as_ref().map(|l| l.mode)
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

        /// Count a frame refused on `iface` above [`open_hop`](Self::open_hop).
        pub fn record_encryption_refusal(&mut self, iface: usize) {
            if let Some(l) = self.linksec.as_mut() {
                l.refuse(iface);
            }
        }

        /// Count a plain user-data frame let in on `iface`. Under
        /// [`Mode::Strict`] none is, so the caller counts only what
        /// [`accepts_plain`](Self::accepts_plain) passed.
        pub fn record_plain_accepted(&mut self, iface: usize) {
            if let Some(link) = self.linksec.as_mut().and_then(|l| l.by_link.get_mut(iface)) {
                link.accepted_plain = link.accepted_plain.saturating_add(1);
            }
        }

        /// The counts for one interface.
        pub fn encryption_link(&self, iface: usize) -> LinkCounters {
            let Some(l) = self.linksec.as_ref() else {
                return LinkCounters::default();
            };
            let keys = u8::try_from(iface).map_or(0, |i| l.sec.keys_held_on(i));
            let counts = l.by_link.get(iface).copied().unwrap_or_default();
            LinkCounters {
                keys_held: u32::try_from(keys).unwrap_or(u32::MAX),
                frames_refused: counts.refused,
                plain_frames_sent: counts.sent_plain,
                plain_frames_accepted: counts.accepted_plain,
            }
        }

        /// Whether plain user data from `src` may be accepted: always with
        /// encryption off, never under [`Mode::Strict`], and under [`Mode::Check`]
        /// until `src` has sent a sealed frame.
        pub fn accepts_plain(&self, src: Mac) -> bool {
            self.linksec
                .as_ref()
                .is_none_or(|l| l.sec.accept_plain(l.mode, src).is_ok())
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
            if l.mode != Mode::Check {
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
                if let Some(link) = l.by_link.get_mut(iface) {
                    link.sent_plain = link.sent_plain.saturating_add(1);
                }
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
            let l = self.linksec.as_mut()?;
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
            let l = self.linksec.as_mut()?;
            let auth = self.auth.as_mut()?;
            l.secure(port, speed, max_frame);
            match l
                .sec
                .receive(auth, port, dst, src, body, millis(now), scratch, send)
            {
                Ok(opened) => opened,
                Err(reason) => {
                    l.refuse(iface);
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

    use super::LinkCounters;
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
        /// Always `None`: built without the `encryption` feature.
        pub fn encryption(&self) -> Option<Mode> {
            None
        }

        /// Nothing is counted: nothing is refused.
        pub fn record_encryption_refusal(&mut self, _iface: usize) {}

        /// Nothing is counted: plain is all there is.
        pub fn record_plain_accepted(&mut self, _iface: usize) {}

        /// All zero.
        pub fn encryption_link(&self, _iface: usize) -> LinkCounters {
            LinkCounters::default()
        }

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
