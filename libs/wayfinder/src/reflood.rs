//! This node's answers to other nodes' OGMs, waiting out a random delay before
//! they go on the air (design 61).
//!
//! Every neighbour of a node receives its OGM at the same instant. If each
//! answered at once, with a re-flood or an `OgmEcho`, neighbours that cannot
//! hear each other would collide at the very node whose OGM it was, on every
//! round, and that node would never learn that they hear it. A random wait per
//! node breaks the lockstep.

use batman::wire::BatmanOgmEchoPacket;
use batman::wire::BatmanOgmPacket;
use core::time::Duration;
use heapless::Vec as HVec;
use zerocopy::FromBytes;

/// How many re-floods can wait at once. One more goes out immediately, as every
/// re-flood did before there was a wait, and is counted in
/// [`refloods_unheld`](crate::CentralRouter::refloods_unheld).
pub const HELD_REFLOODS: usize = 4;

/// The longest OGM that can wait, in bytes. Room for a certificate, a signature
/// and the relay's stamp; an OGM that also carries revocations or many
/// multicast groups goes out immediately.
pub const HELD_OGM_LEN: usize = 288;

/// How many `OgmEcho`s can wait at once. One more goes out immediately, like a
/// re-flood over [`HELD_REFLOODS`].
pub const HELD_ECHOES: usize = 8;

/// When one answer leaves on each interface.
struct Wait<const INTERFACES: usize> {
    from: Duration,
    /// Microseconds after `from`, per interface.
    after_us: [u32; INTERFACES],
    /// Interfaces it has still to leave on, one bit each.
    pending: u16,
    /// Whether it has already left on some interface.
    started: bool,
}

/// One re-flood.
struct HeldReflood<const INTERFACES: usize> {
    /// The OGM as the engine first wrote it. Its next hop and TQ are written
    /// again when it leaves.
    ogm: HVec<u8, HELD_OGM_LEN>,
    wait: Wait<INTERFACES>,
}

/// One echo.
struct HeldEcho<const INTERFACES: usize> {
    echo: BatmanOgmEchoPacket,
    wait: Wait<INTERFACES>,
}

/// One answer that is due, by slot, and the interface it leaves on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Due {
    /// A re-flood.
    Reflood(usize, usize),
    /// An echo.
    Echo(usize, usize),
}

/// The re-floods and echoes waiting to go out.
pub(crate) struct RefloodQueue<const INTERFACES: usize> {
    /// Whether answers wait at all. Off until a driver says it services them:
    /// one that did not would never send them.
    pub(crate) enabled: bool,
    held: HVec<HeldReflood<INTERFACES>, HELD_REFLOODS>,
    echoes: HVec<HeldEcho<INTERFACES>, HELD_ECHOES>,
    /// xorshift32 state, never zero.
    rng: u32,
    unheld: u32,
}

impl<const INTERFACES: usize> RefloodQueue<INTERFACES> {
    /// An empty queue drawing its waits from `seed`, which must differ between
    /// neighbours.
    pub(crate) fn new(seed: u32) -> Self {
        Self {
            enabled: false,
            held: HVec::new(),
            echoes: HVec::new(),
            rng: batman::trickle::seed_rng(seed),
            unheld: 0,
        }
    }

    /// Hold the re-flood `ogm` for up to `windows[idx]` on each of the first
    /// `interfaces` interfaces, drawn separately for each. `false` if it has to
    /// go out now instead, for want of room.
    pub(crate) fn hold(
        &mut self,
        now: Duration,
        ogm: &[u8],
        interfaces: usize,
        windows: &[Duration; INTERFACES],
    ) -> bool {
        let wait = Wait::draw(now, interfaces, windows, &mut self.rng);
        let held = HVec::from_slice(ogm)
            .is_ok_and(|ogm| self.held.push(HeldReflood { ogm, wait }).is_ok());
        self.count(held)
    }

    /// Hold `echo` in the same way. One already waiting for the same neighbour,
    /// and not yet started, takes the newer sequence number instead.
    pub(crate) fn hold_echo(
        &mut self,
        now: Duration,
        echo: BatmanOgmEchoPacket,
        interfaces: usize,
        windows: &[Duration; INTERFACES],
    ) -> bool {
        if let Some(held) = self
            .echoes
            .iter_mut()
            .find(|h| !h.wait.started && h.echo.orig == echo.orig)
        {
            held.echo = echo;
            return true;
        }
        let wait = Wait::draw(now, interfaces, windows, &mut self.rng);
        let held = self.echoes.push(HeldEcho { echo, wait }).is_ok();
        self.count(held)
    }

    /// Count an answer there was no room for.
    fn count(&mut self, held: bool) -> bool {
        self.unheld = self.unheld.saturating_add(u32::from(!held));
        held
    }

    /// Fold a direct copy of an OGM into its held re-flood. `true` if one is
    /// waiting and has not started to leave, so that it will answer this copy
    /// too: the originator reads a re-flood one hop from it as proof that this
    /// node hears it, and this gives the re-flood that hop count.
    pub(crate) fn absorb(&mut self, copy: &BatmanOgmPacket) -> bool {
        for held in self.held.iter_mut().filter(|h| !h.wait.started) {
            let Ok((ogm, _)) = BatmanOgmPacket::mut_from_prefix(&mut held.ogm) else {
                continue;
            };
            if ogm.orig == copy.orig && ogm.seqno == copy.seqno {
                ogm.ttl = ogm.ttl.max(copy.ttl.saturating_sub(1));
                return true;
            }
        }
        false
    }

    /// What leaves next, and when.
    fn soonest(&self) -> Option<(Due, Duration)> {
        let refloods = self.held.iter().enumerate().filter_map(|(slot, h)| {
            let (idx, at) = h.wait.soonest()?;
            Some((Due::Reflood(slot, idx), at))
        });
        let echoes = self.echoes.iter().enumerate().filter_map(|(slot, h)| {
            let (idx, at) = h.wait.soonest()?;
            Some((Due::Echo(slot, idx), at))
        });
        refloods.chain(echoes).min_by_key(|(_, at)| *at)
    }

    /// When the soonest one waiting leaves.
    pub(crate) fn next_due(&self) -> Option<Duration> {
        self.soonest().map(|(_, at)| at)
    }

    /// The soonest one due by `now`.
    pub(crate) fn due(&self, now: Duration) -> Option<Due> {
        self.soonest()
            .filter(|(_, at)| *at <= now)
            .map(|(due, _)| due)
    }

    /// The OGM held in `slot`.
    pub(crate) fn ogm(&self, slot: usize) -> &[u8] {
        self.held.get(slot).map_or(&[], |h| &h.ogm)
    }

    /// The echo held in `slot`.
    pub(crate) fn echo(&self, slot: usize) -> Option<BatmanOgmEchoPacket> {
        self.echoes.get(slot).map(|h| h.echo)
    }

    /// `due` has left. Its slot is freed after its last interface.
    pub(crate) fn sent(&mut self, due: Due) {
        match due {
            Due::Reflood(slot, idx) => {
                if self.held.get_mut(slot).is_some_and(|h| h.wait.left(idx)) {
                    self.held.swap_remove(slot);
                }
            }
            Due::Echo(slot, idx) => {
                if self.echoes.get_mut(slot).is_some_and(|h| h.wait.left(idx)) {
                    self.echoes.swap_remove(slot);
                }
            }
        }
    }

    /// Give up on the re-flood in `slot`.
    pub(crate) fn forget(&mut self, slot: usize) {
        if slot < self.held.len() {
            self.held.swap_remove(slot);
        }
    }

    /// Give up on everything held.
    pub(crate) fn clear(&mut self) {
        self.held.clear();
        self.echoes.clear();
    }

    /// How many answers went out without a wait, for want of room.
    pub(crate) fn unheld(&self) -> u32 {
        self.unheld
    }
}

impl<const INTERFACES: usize> Wait<INTERFACES> {
    /// One bit per interface has to fit the mask.
    const FITS: () = assert!(INTERFACES <= u16::BITS as usize);

    /// A wait from `now` on each of the first `interfaces` interfaces, each
    /// drawn from its own window.
    fn draw(
        now: Duration,
        interfaces: usize,
        windows: &[Duration; INTERFACES],
        rng: &mut u32,
    ) -> Self {
        let () = Self::FITS;
        let mut wait = Self {
            from: now,
            after_us: [0; INTERFACES],
            pending: 0,
            started: false,
        };
        let slots = wait.after_us.iter_mut().zip(windows).enumerate();
        for (idx, (after_us, window)) in slots.take(interfaces) {
            let after = batman::trickle::uniform(rng, *window);
            *after_us = u32::try_from(after.as_micros()).unwrap_or(u32::MAX);
            wait.pending |= 1 << idx;
        }
        wait
    }

    /// The interface this leaves on next, and when.
    fn soonest(&self) -> Option<(usize, Duration)> {
        self.after_us
            .iter()
            .enumerate()
            .filter(|(idx, _)| self.pending & (1 << idx) != 0)
            .min_by_key(|(_, after_us)| **after_us)
            .map(|(idx, after_us)| (idx, self.from + Duration::from_micros((*after_us).into())))
    }

    /// Note that it has left on interface `idx`. Returns whether that was the
    /// last one.
    fn left(&mut self, idx: usize) -> bool {
        self.started = true;
        self.pending &= !(1 << idx);
        self.pending == 0
    }
}
