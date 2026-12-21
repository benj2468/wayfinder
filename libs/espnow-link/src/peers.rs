//! Which unicast addresses are registered with the radio, and whether each is
//! still answering.

use heapless::Vec;
use interfaces::frame::Mac;

/// How many unicast peers stay registered with the radio at once.
///
/// ESP-NOW holds 20 in total and broadcast takes one. Only next hops this node
/// sends unicast to take a slot, never a neighbor it merely hears.
pub const PEERS: usize = 16;

/// One registered peer.
struct Peer {
    mac: Mac,
    /// Unicasts in a row that this peer did not acknowledge.
    no_acks: u8,
}

/// The registered peers, least recently sent-to first.
#[derive(Default)]
pub(crate) struct PeerTable {
    peers: Vec<Peer, PEERS>,
}

impl PeerTable {
    /// Mark `mac` as just used, returning its run of unacknowledged unicasts,
    /// or `None` if it is not registered.
    pub(crate) fn touch(&mut self, _mac: Mac) -> Option<u8> {
        todo!()
    }

    /// Make room for one more peer, returning the least recently used one if
    /// it had to go. The caller unregisters it from the radio.
    pub(crate) fn evict_if_full(&mut self) -> Option<Mac> {
        todo!()
    }

    /// Record `mac` as registered and just used. Call after
    /// [`Self::evict_if_full`], for a `mac` that [`Self::touch`] did not find.
    pub(crate) fn insert(&mut self, _mac: Mac) {
        todo!()
    }

    /// Count one more unacknowledged unicast to `mac`, returning the new run.
    pub(crate) fn no_ack(&mut self, _mac: Mac) -> u8 {
        todo!()
    }

    /// `mac` was heard from, or acknowledged: its run starts over.
    pub(crate) fn alive(&mut self, _mac: Mac) {
        todo!()
    }

    /// No duplicates: two entries for one peer would unregister it from the
    /// radio while the other still believed it was there.
    #[cfg(test)]
    pub(crate) fn assert_invariants(&self) {
        for (i, a) in self.peers.iter().enumerate() {
            for b in &self.peers[i + 1..] {
                assert_ne!(a.mac, b.mac, "one peer, two entries");
            }
        }
    }

    /// The registered peers, least recently used first.
    #[cfg(test)]
    pub(crate) fn macs(&self) -> std::vec::Vec<Mac> {
        self.peers.iter().map(|p| p.mac).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mac(n: u8) -> Mac {
        Mac([0, 0, 0, 0, 0, n])
    }

    fn full() -> PeerTable {
        let mut table = PeerTable::default();
        for n in 0..PEERS as u8 {
            assert_eq!(table.touch(mac(n)), None);
            assert_eq!(table.evict_if_full(), None);
            table.insert(mac(n));
            table.assert_invariants();
        }
        table
    }

    #[test]
    fn a_full_table_evicts_the_least_recently_used() {
        let mut table = full();
        assert_eq!(table.touch(mac(0)), Some(0));
        table.assert_invariants();

        assert_eq!(table.evict_if_full(), Some(mac(1)));
        table.insert(mac(99));
        table.assert_invariants();
        assert_eq!(table.touch(mac(1)), None);
        assert_eq!(table.touch(mac(0)), Some(0));
        assert_eq!(table.touch(mac(99)), Some(0));
        assert_eq!(table.macs().len(), PEERS);
    }

    #[test]
    fn a_run_of_no_acks_counts_up_and_restarts() {
        let mut table = full();
        assert_eq!(table.no_ack(mac(3)), 1);
        assert_eq!(table.no_ack(mac(3)), 2);
        assert_eq!(table.touch(mac(3)), Some(2));
        assert_eq!(table.touch(mac(4)), Some(0));
        table.alive(mac(3));
        assert_eq!(table.touch(mac(3)), Some(0));
        // A stranger is not registered by being heard from.
        table.alive(mac(200));
        assert_eq!(table.touch(mac(200)), None);
        table.assert_invariants();
    }

    /// A peer demoted for hours must not wrap around to looking healthy.
    #[test]
    fn a_run_of_no_acks_saturates() {
        let mut table = full();
        for _ in 0..300 {
            table.no_ack(mac(3));
        }
        assert_eq!(table.touch(mac(3)), Some(u8::MAX));
    }
}
