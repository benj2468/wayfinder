//! Hosts fronted by other nodes: the mesh's switch forwarding table.
//!
//! A node can carry machines that are not mesh nodes at all: a laptop on a
//! `RawL2Egress` NIC, or anything on a Linux bridge the TAP is a port of. Those
//! MACs are never originators, so BATMAN has no route to them. Like an Ethernet
//! switch, the router learns where each one lives from the source MAC of the
//! traffic it sends: a flooded broadcast names its originator, so a delivered
//! broadcast whose inner source is `M` says "`M` is behind that originator".
//! A unicast header names no source node, so only broadcasts teach — ARP, DHCP
//! and neighbour discovery all broadcast first, which is what a switch relies
//! on too.
//!
//! Only the ends hold this: relays route on the BATMAN destination, which is
//! always a node.

use core::time::Duration;

use heapless::LinearMap;
use interfaces::frame::Mac;
use interfaces::time::Millis;

/// How many fronted hosts a node remembers, across every node fronting them.
///
/// shortcut: one fixed size for every board and host, not a capacity-profile
/// parameter; make it one when a deployment fronts more hosts than this.
pub const HOST_CAPACITY: usize = 32;

/// How long a learned host is believed without being heard again: a switch's
/// customary 300 s ageing time.
pub const HOST_AGEING: Duration = Duration::from_secs(300);

/// Fronted host MAC → the node fronting it, and when it was last heard.
#[derive(Debug, Default)]
pub struct HostTable {
    entries: LinearMap<Mac, (Mac, Millis), HOST_CAPACITY>,
}

impl HostTable {
    /// Record that `host` was heard behind originator `node` at `now`.
    ///
    /// Ignores a group or all-zero `host`, and a `host` that is `node` itself.
    /// Whether `host` is some *other* node's MAC is the caller's check, since
    /// only the caller holds the originator table. A host heard behind a new
    /// node moves there, as a switch port move does. When full, the entry
    /// heard longest ago makes room.
    pub fn learn(&mut self, now: Duration, host: Mac, node: Mac) {
        if host.is_multicast() || host == Mac([0; 6]) || host == node {
            return;
        }
        let seen = Millis::from_duration(now);
        if !self.entries.contains_key(&host)
            && self.entries.len() == HOST_CAPACITY
            && let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, (_, at))| at.raw())
                .map(|(mac, _)| *mac)
        {
            self.entries.remove(&oldest);
        }
        // Cannot fail: the key exists, or room was made above.
        let _ = self.entries.insert(host, (node, seen));
    }

    /// The node fronting `host`, if it was heard within [`HOST_AGEING`] of
    /// `now`.
    pub fn lookup(&self, now: Duration, host: Mac) -> Option<Mac> {
        let (node, seen) = self.entries.get(&host)?;
        (now.saturating_sub(seen.to_duration()) <= HOST_AGEING).then_some(*node)
    }

    /// The node `host` was last heard behind, however long ago.
    pub fn last_known(&self, host: Mac) -> Option<Mac> {
        self.entries.get(&host).map(|(node, _)| *node)
    }

    /// How many hosts are held, aged or not.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether no host is held.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mac(n: u8) -> Mac {
        Mac([0, 0, 0, 0, 0, n])
    }

    fn at(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    #[test]
    fn empty_table_knows_nothing() {
        let table = HostTable::default();
        assert!(table.is_empty());
        assert_eq!(table.lookup(at(0), mac(9)), None);
    }

    #[test]
    fn a_learned_host_is_found_until_it_ages_out() {
        let mut table = HostTable::default();
        table.learn(at(10), mac(9), mac(1));
        assert_eq!(table.lookup(at(10), mac(9)), Some(mac(1)));
        assert_eq!(table.lookup(at(310), mac(9)), Some(mac(1)));
        assert_eq!(table.lookup(at(311), mac(9)), None);
        assert_eq!(table.last_known(mac(9)), Some(mac(1)));
    }

    #[test]
    fn hearing_a_host_again_refreshes_it_and_a_move_follows_it() {
        let mut table = HostTable::default();
        table.learn(at(0), mac(9), mac(1));
        table.learn(at(200), mac(9), mac(2));
        assert_eq!(table.lookup(at(400), mac(9)), Some(mac(2)));
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn group_zero_and_self_sources_are_never_learned() {
        let mut table = HostTable::default();
        table.learn(at(0), Mac::BROADCAST, mac(1));
        table.learn(at(0), Mac([0x01, 0, 0x5e, 0, 0, 1]), mac(1));
        table.learn(at(0), Mac([0; 6]), mac(1));
        table.learn(at(0), mac(1), mac(1));
        assert!(table.is_empty());
    }

    #[test]
    fn a_full_table_evicts_the_host_heard_longest_ago() {
        let mut table = HostTable::default();
        for i in 0..HOST_CAPACITY as u8 {
            table.learn(at(u64::from(i) + 1), mac(100 + i), mac(1));
        }
        // Refresh the first, so the second is now the oldest.
        table.learn(at(50), mac(100), mac(1));
        table.learn(at(60), mac(7), mac(2));
        assert_eq!(table.len(), HOST_CAPACITY);
        assert_eq!(table.last_known(mac(101)), None);
        assert_eq!(table.last_known(mac(100)), Some(mac(1)));
        assert_eq!(table.last_known(mac(7)), Some(mac(2)));
    }
}
