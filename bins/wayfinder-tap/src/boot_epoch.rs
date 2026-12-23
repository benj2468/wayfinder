//! This node's boot epoch: a counter that goes up at every start (design 46
//! §3.1).
//!
//! It numbers the data this node tracks, together with a sequence number that
//! starts over at each boot. If an epoch were ever used twice under one
//! identity, a recorded frame or report from the first time would be believed
//! the second. So it is stored before it is used, with the identity it belongs
//! to, and a record that cannot be read gives no epoch at all.

use std::path::Path;

use anyhow::Context;
use anyhow::bail;
use wayfinder::interfaces::frame::Mac;
use wayfinder::wayfinder_auth::Keypair;
use wayfinder_alarm::AlarmKind;
use wayfinder_alarm::NodeId;
use wayfinder_alarm::Severity;
use wayfinder_alarm::Subject;
use wayfinder_storage::DurableStore;
use wayfinder_storage::FileStore;

/// The identity's public key, then the epoch, big-endian.
const RECORD_LEN: usize = 32 + size_of::<u32>();

/// Random starts are below this, which leaves at least as many boots above.
const RANDOM_START_END: u32 = 1 << 31;

/// Take this boot's epoch from the record at `path`, for the node `mac` whose
/// identity is `key`. `minted` says that `key` was generated in this same boot.
///
/// `None` if there is no safe epoch to use, which raises
/// [`AlarmKind::DeliveryEpochLost`]. The node then runs as usual and does not
/// track its own traffic.
pub fn next(path: &Path, key: &[u8; 32], minted: bool, mac: Mac) -> Option<u32> {
    let random = || {
        let [a, b, c, d, ..] = Keypair::generate_seed();
        u32::from_le_bytes([a, b, c, d])
    };
    let epoch = advance(&mut FileStore::new(path), key, minted, random)
        .and_then(|epoch| sync_dir_of(path).map(|()| epoch));
    match epoch {
        Ok(epoch) => Some(epoch),
        Err(e) => {
            tracing::error!(
                path = %path.display(),
                error = %format_args!("{e:#}"),
                "no boot epoch, so this node will not track the delivery of its own \
                 traffic. If the file is damaged, delete it and restart"
            );
            wayfinder_alarm::alarm!(
                Severity::Warning,
                AlarmKind::DeliveryEpochLost,
                Subject::Node(NodeId::new(&mac.0)),
                "{e}"
            );
            None
        }
    }
}

/// Flush the directory holding `path`. [`FileStore`] replaces the file with a
/// rename and does not flush that, so a power cut soon after could bring back
/// the old record, and with it an epoch that was already used.
fn sync_dir_of(path: &Path) -> anyhow::Result<()> {
    let dir = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    std::fs::File::open(dir)
        .and_then(|dir| dir.sync_all())
        .context("boot epoch not flushed to disk")
}

/// The epoch after the one in `store`, once it is stored.
fn advance<S: DurableStore<Error = std::io::Error>>(
    store: &mut S,
    key: &[u8; 32],
    minted: bool,
    random: impl FnOnce() -> u32,
) -> anyhow::Result<u32> {
    let random = || (random() % RANDOM_START_END).max(1);
    let epoch = match load(store)? {
        Some((_, u32::MAX)) => bail!("boot epochs used up"),
        Some((owner, last)) if owner == *key => last + 1,
        // Another identity was installed. This one may have a past on another
        // disk, as below, and the old one may come back.
        Some((_, last)) => random().max(last + 1),
        None if minted => 1,
        // Either the first start with this version, or the file was lost while
        // the identity was not. Nothing tells them apart, and a random start is
        // very unlikely to repeat an epoch in the second case.
        None => {
            tracing::info!("no boot epoch recorded for this identity; starting at random");
            random()
        }
    };
    let mut record = [0; RECORD_LEN];
    record[..32].copy_from_slice(key);
    record[32..].copy_from_slice(&epoch.to_be_bytes());
    store.save(&record).context("boot epoch not stored")?;
    Ok(epoch)
}

/// The recorded identity and epoch, or `None` if nothing was ever recorded.
fn load<S: DurableStore<Error = std::io::Error>>(
    store: &mut S,
) -> anyhow::Result<Option<([u8; 32], u32)>> {
    let mut record = [0; RECORD_LEN];
    let Some(len) = store.load(&mut record).context("boot epoch unreadable")? else {
        return Ok(None);
    };
    let mut key = [0; 32];
    key.copy_from_slice(&record[..32]);
    let mut epoch = [0; 4];
    epoch.copy_from_slice(&record[32..]);
    match u32::from_be_bytes(epoch) {
        epoch if len == RECORD_LEN && epoch != 0 => Ok(Some((key, epoch))),
        _ => bail!("boot epoch record damaged"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [7; 32];
    const OTHER_KEY: [u8; 32] = [8; 32];

    /// A store in memory, which can refuse to write.
    #[derive(Default)]
    struct MemStore {
        blob: Option<Vec<u8>>,
        broken: bool,
    }

    impl DurableStore for MemStore {
        type Error = std::io::Error;

        fn load(&mut self, out: &mut [u8]) -> std::io::Result<Option<usize>> {
            let Some(blob) = &self.blob else {
                return Ok(None);
            };
            let Some(out) = out.get_mut(..blob.len()) else {
                return Err(std::io::Error::other("too long"));
            };
            out.copy_from_slice(blob);
            Ok(Some(blob.len()))
        }

        fn save(&mut self, data: &[u8]) -> std::io::Result<()> {
            if self.broken {
                return Err(std::io::Error::other("read-only"));
            }
            self.blob = Some(data.to_vec());
            Ok(())
        }

        fn erase(&mut self) -> std::io::Result<()> {
            self.blob = None;
            Ok(())
        }
    }

    fn holding(key: [u8; 32], epoch: u32) -> MemStore {
        MemStore {
            blob: Some([key.as_slice(), &epoch.to_be_bytes()].concat()),
            broken: false,
        }
    }

    fn no_rng() -> u32 {
        panic!("this start must not be random")
    }

    #[test]
    fn each_boot_gets_a_higher_epoch() {
        let mut store = MemStore::default();
        for expected in 1..=3 {
            let epoch = advance(&mut store, &KEY, expected == 1, no_rng).expect("epoch");
            assert_eq!(epoch, expected);
            assert_eq!(store.blob, holding(KEY, expected).blob, "already stored");
        }
    }

    /// Its file may have been lost, and an old epoch must not come round again.
    #[test]
    fn a_provisioned_identity_with_no_record_starts_at_random() {
        for (random, expected) in [(0, 1), (1 << 31, 1), (u32::MAX, (1 << 31) - 1), (99, 99)] {
            let mut store = MemStore::default();
            let epoch = advance(&mut store, &KEY, false, || random).expect("epoch");
            assert_eq!(epoch, expected, "from {random}");
            assert_eq!(store.blob, holding(KEY, expected).blob);
        }
    }

    /// The operator installed another identity. Nothing this store ever handed
    /// out may come round again, in case the old one comes back.
    #[test]
    fn a_new_identity_carries_on_above_the_old_ones_epochs() {
        for (random, expected) in [(5, 101), (5_000, 5_000)] {
            let mut store = holding(KEY, 100);
            let epoch = advance(&mut store, &OTHER_KEY, false, || random).expect("epoch");
            assert_eq!(epoch, expected);
            assert_eq!(store.blob, holding(OTHER_KEY, expected).blob);
        }
    }

    #[test]
    fn a_record_it_cannot_read_gives_no_epoch_and_is_left_alone() {
        for blob in [
            vec![],
            vec![0; 35],
            vec![0; 37],
            holding(KEY, 0).blob.unwrap(),
        ] {
            let mut store = MemStore {
                blob: Some(blob.clone()),
                broken: false,
            };
            assert!(advance(&mut store, &KEY, true, no_rng).is_err());
            assert_eq!(store.blob, Some(blob));
        }
    }

    #[test]
    fn an_epoch_that_was_not_stored_is_not_used() {
        for mut store in [MemStore::default(), holding(KEY, 4)] {
            store.broken = true;
            assert!(advance(&mut store, &KEY, true, no_rng).is_err());
        }
    }

    #[test]
    fn the_last_epoch_is_never_passed() {
        let mut store = holding(KEY, u32::MAX);
        assert!(advance(&mut store, &KEY, false, no_rng).is_err());
        assert_eq!(store.blob, holding(KEY, u32::MAX).blob);
    }

    #[test]
    fn the_epoch_survives_on_disk() {
        let path = std::env::temp_dir().join(format!("wayfinder-epoch-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        for expected in [1, 2] {
            let mut store = FileStore::new(&path);
            let epoch = advance(&mut store, &KEY, expected == 1, no_rng).expect("epoch");
            assert_eq!(epoch, expected);
        }
        std::fs::remove_file(&path).expect("written");
    }

    /// `runtime_state_path` may be a bare file name.
    #[test]
    fn the_directory_of_any_path_can_be_flushed() {
        sync_dir_of(Path::new("node.json.boot-epoch")).expect("current directory");
        sync_dir_of(&std::env::temp_dir().join("x")).expect("absolute");
        assert!(sync_dir_of(Path::new("/no/such/directory/x")).is_err());
    }

    #[test]
    fn a_lost_record_raises_the_alarm() {
        let board = std::sync::Arc::new(wayfinder_alarm::SharedBoard::new());
        let path = std::env::temp_dir().join(format!("wayfinder-lost-{}", std::process::id()));
        std::fs::write(&path, b"not a record").expect("write");
        let mac = Mac([2, 0, 0, 0, 0, 1]);
        let epoch = wayfinder_alarm::with_board(&board, || next(&path, &KEY, false, mac));
        std::fs::remove_file(&path).expect("left alone");
        assert_eq!(epoch, None);
        let alarms = board.snapshot().alarms;
        assert_eq!(alarms.len(), 1);
        assert_eq!(alarms[0].kind, AlarmKind::DeliveryEpochLost);
    }
}
