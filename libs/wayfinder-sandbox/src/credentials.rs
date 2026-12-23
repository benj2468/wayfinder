//! A signed run's identities: one mesh root, and every node enrolled under it.

use wayfinder::auth::OgmAuth;
use wayfinder::interfaces::frame::Mac;
use wayfinder_auth::Authority;
use wayfinder_auth::Keypair;
use wayfinder_auth::SessionEntropy;
use wayfinder_auth::frame_tag;
use wayfinder_tick_driver::Driver;

/// The mesh id, "WAYF" in ASCII (`security.py`'s `DEFAULT_MESH_ID`).
const MESH_ID: u32 = 0x5741_5946;
/// The unix second a run's time zero is (`security.py`'s `DEFAULT_EPOCH_UNIX`).
const EPOCH_UNIX: u64 = 1_700_000_000;
/// How long a certificate lasts, in seconds: far past the longest run
/// (`security.py`'s `DEFAULT_CERT_LIFETIME_S`).
const LIFETIME_S: u64 = 86_400;

/// One label per use of the secret, so no derived key serves two purposes.
const ROOT: &[u8] = b"wf-sandbox-root-v1";
const NODE: &[u8] = b"wf-sandbox-node-v1";
const SESSION: &[u8] = b"wf-sandbox-session-v1";

/// The root of trust a signed run's nodes share, and where their keys come
/// from.
pub(crate) struct Credentials {
    secret: [u8; 32],
    authority: Authority,
    /// Every `(node, boot)` [`install`](Self::install) has seeded, in order.
    #[cfg(test)]
    installed: std::cell::RefCell<Vec<(usize, u32)>>,
}

impl Credentials {
    pub(crate) fn new(secret: &[u8; 32]) -> Self {
        Self {
            secret: *secret,
            authority: Authority::from_seed(&derive(secret, ROOT, &[]), MESH_ID),
            #[cfg(test)]
            installed: std::cell::RefCell::default(),
        }
    }

    /// The address node `n`'s key derives.
    pub(crate) fn mac(&self, n: usize) -> Mac {
        self.keypair(n).derived_mac()
    }

    /// Enrol node `n`'s fresh router, on its boot number `boot`.
    pub(crate) fn install(&self, driver: &mut Driver, n: usize, boot: u32) {
        let keypair = self.keypair(n);
        let cert = self.authority.issue_cert(
            keypair.derived_mac(),
            keypair.ed_pubkey(),
            keypair.x_pubkey(),
            EPOCH_UNIX,
            EPOCH_UNIX + LIFETIME_S,
        );
        // Before the certificate, whose validity is judged against it.
        driver.set_epoch_unix(EPOCH_UNIX);
        let router = driver.router_mut();
        // A reboot must not repeat its last life's challenge nonces.
        router.seed_session(SessionEntropy::from_random_bytes(session_entropy(
            &self.secret,
            n,
            boot,
        )));
        #[cfg(test)]
        self.installed.borrow_mut().push((n, boot));
        router.set_require_auth(true);
        router.set_auth(OgmAuth::new(keypair, cert, self.authority.trust_anchor()));
    }

    /// Every `(node, boot)` this has installed, in order.
    #[cfg(test)]
    pub(crate) fn installed(&self) -> Vec<(usize, u32)> {
        self.installed.borrow().clone()
    }

    fn keypair(&self, n: usize) -> Keypair {
        Keypair::from_seed(&derive(&self.secret, NODE, &(n as u64).to_be_bytes()))
    }
}

/// Node `n`'s session entropy in its boot `boot`: distinct for every
/// `(n, boot)`, so no two lives of a node share challenge nonces.
fn session_entropy(secret: &[u8; 32], n: usize, boot: u32) -> [u8; 32] {
    let mut of = [0u8; 12];
    of[..8].copy_from_slice(&(n as u64).to_be_bytes());
    of[8..].copy_from_slice(&boot.to_be_bytes());
    derive(secret, SESSION, &of)
}

/// 32 bytes from `secret` for one use: two keyed-BLAKE2s tags, as
/// [`SessionEntropy::session_key`] makes its key.
fn derive(secret: &[u8; 32], label: &[u8], of: &[u8]) -> [u8; 32] {
    let mut key = [0u8; 32];
    let (lo, hi) = key.split_at_mut(16);
    lo.copy_from_slice(&frame_tag(secret, 0, label, of));
    hi.copy_from_slice(&frame_tag(secret, 1, label, of));
    key
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_two_uses_of_the_secret_give_one_key() {
        let secret = [7; 32];
        let keys = [
            derive(&secret, ROOT, &[]),
            derive(&secret, NODE, &0u64.to_be_bytes()),
            derive(&secret, NODE, &1u64.to_be_bytes()),
            session_entropy(&secret, 0, 0),
            session_entropy(&secret, 0, 1),
            session_entropy(&secret, 1, 0),
        ];
        let distinct: std::collections::BTreeSet<_> = keys.iter().collect();
        assert_eq!(distinct.len(), keys.len());
    }

    #[test]
    fn install_records_each_boot_it_seeds() {
        let credentials = Credentials::new(&[7; 32]);
        let mut driver = Driver::new(credentials.mac(0), &[], &[], &["radio"]);
        credentials.install(&mut driver, 0, 3);
        assert_eq!(credentials.installed(), vec![(0, 3)]);
    }
}
