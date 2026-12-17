//! Firmware updates over the management port, on design 31's OTA layout
//! (§3.1, §3.6, §9): the OTA slot an image is staged into, the handshake with
//! ESP-IDF's second-stage bootloader through `otadata`, and probation.
//!
//! [`install`] is what `main` calls. It reads the partition table the
//! bootloader used, works out which slot it booted, says in the log what the
//! bootloader did on this reset, and returns the [`FirmwareService`] the
//! driver hands the firmware requests to (`Driver::set_firmware`). The
//! `otadata` logic itself is `wayfinder-fwupdate`'s `EspOtaHandshake`,
//! host-tested against `esp-bootloader-esp-idf`'s own code; this module only
//! finds its partitions.
//!
//! **Probation here is the same minimum the nRF DK ships**
//! (`libs/wayfinder-nrf/src/fwslot.rs`): a new image confirms itself after
//! [`PROBATION`] of running. While it is on trial, [`PROBATION_LATCH`] is set,
//! so a panic or a bring-up halt resets instead of halting and the bootloader
//! gets to revert it (design 31 §3.7 step 5, `main.rs`'s `fatal`). The rest
//! of §3.7 (the health predicate, the RTC watchdog) is not here yet.
//!
//! **A revert also needs a rollback-enabled bootloader**, which is not yet in
//! the tree (design 31 §9, option A). With the bootloader `espflash` bundles,
//! an update stages, activates and confirms exactly as here, but an image that
//! never confirms is booted again on every reset rather than reverted, because
//! that bootloader ignores an entry's trial state.

use embassy_executor::Spawner;
use embassy_time::Duration;
use embassy_time::Timer;
use esp_bootloader_esp_idf::partitions::DataPartitionSubType;
use esp_bootloader_esp_idf::partitions::PartitionTable;
use esp_bootloader_esp_idf::partitions::PartitionType;
use esp_bootloader_esp_idf::partitions::read_partition_table;
use static_cell::StaticCell;
use tracing::error;
use tracing::info;
use tracing::warn;
use wayfinder_fwupdate::FlashSlot;
use wayfinder_fwupdate::Handshake;
use wayfinder_fwupdate::ProbationLatch;
use wayfinder_fwupdate::RunningImage;
use wayfinder_fwupdate::Updater;
use wayfinder_fwupdate::esp_ota::BootOutcome;
use wayfinder_fwupdate::esp_ota::EspOtaHandshake;
use wayfinder_fwupdate::esp_ota::OtaSlot;
use wayfinder_fwupdate::proto::FirmwareService;
use wayfinder_fwupdate::proto::ManagedUpdater;
use wayfinder_protos::wayfinder::v1alpha::FirmwareAttemptOutcome;

use wayfinder_esp::flash::BoardFlash;

/// How long a newly activated image runs before it confirms itself.
pub const PROBATION: Duration = Duration::from_secs(60);

/// Set while this image is on probation, so `main.rs`'s `fatal` resets
/// rather than halts: a halt would leave the board on an image the
/// bootloader would otherwise revert. Set by [`install`] once it has read
/// that the bootloader is running this image on trial, cleared once the
/// confirm reaches flash.
pub static PROBATION_LATCH: ProbationLatch = ProbationLatch::new();

/// How many 32-byte table rows are read: the partitions, then the MD5 row
/// that `esp-bootloader-esp-idf` validates the table against. `partitions.csv`
/// declares seven, so sixteen leaves room for the table to grow without this
/// growing with it. A table longer than this fails to read, which turns
/// updates off with the reason logged; it does not write anywhere.
///
/// Not the library's 3 KiB maximum: this buffer lives for the node's life
/// (the handshake borrows its `otadata` row from it), in the DRAM that
/// statics and the stack share.
const TABLE_ROWS: usize = 16;

type BoardSlot = FlashSlot<BoardFlash, EspOtaHandshake<'static>>;

/// Reset into the image `otadata` now selects.
fn restart() -> ! {
    esp_hal::system::software_reset()
}

/// Bring up this board's update path.
///
/// `signing_key` is the firmware signing key's public half and `running` the
/// board id and anti-rollback floor this image runs at (design 31 §3.2,
/// §3.5). Logs what the bootloader did on this reset, starts probation if
/// this image is on trial, and returns the service for
/// `Driver::set_firmware`. `None`, with the reason logged, if the table is
/// not design 31's OTA layout or the probation task cannot run.
///
/// `#[inline(never)]` for the reason `identity::resolve` gives: a bring-up
/// frame inlined into `main` sits in the main task's poll frame for the
/// node's life.
#[inline(never)]
pub fn install(
    mut flash: BoardFlash,
    signing_key: [u8; 32],
    running: RunningImage,
    spawner: Spawner,
) -> Option<&'static mut dyn FirmwareService> {
    static TABLE: StaticCell<[u8; TABLE_ROWS * 32]> = StaticCell::new();
    let table = match read_partition_table(&mut flash, TABLE.init([0; TABLE_ROWS * 32])) {
        Ok(table) => table,
        Err(e) => {
            error!(
                ?e,
                "cannot read the partition table; firmware updates are off"
            );
            return None;
        }
    };
    let (handshake, staging) = layout(&table)?;

    // What the bootloader decided on this reset (design 31 §3.7 step 6). On
    // this board the only way to learn it is this line in `GetLogs`.
    let last_attempt = match handshake.boot_outcome(&mut flash) {
        Ok(BootOutcome::Probation) => {
            info!(
                probation_secs = PROBATION.as_secs(),
                "boot: the bootloader activated a new image; running it on probation"
            );
            // Before anything else can fail: from here a fatal error resets.
            PROBATION_LATCH.enter();
            match probation(flash, handshake) {
                Ok(task) => spawner.spawn(task),
                Err(e) => {
                    // Without probation this image never confirms: a rollback
                    // bootloader reverts it on the next reset, and `Begin` is
                    // refused while it is on trial.
                    error!(?e, "cannot start probation; firmware updates are off");
                    return None;
                }
            }
            FirmwareAttemptOutcome::Unspecified
        }
        Ok(BootOutcome::Reverted) => {
            warn!(
                "boot: the bootloader reverted an image that never confirmed itself; \
                 running the previous one"
            );
            FirmwareAttemptOutcome::Reverted
        }
        Ok(BootOutcome::Confirmed) => {
            info!("boot: no update pending; running the confirmed image");
            FirmwareAttemptOutcome::Unspecified
        }
        Err(e) => {
            error!(?e, "cannot read otadata; firmware updates are off");
            return None;
        }
    };

    // An image may fill the slot it is staged into: the two are the same
    // size (`partitions.csv`), so it fits the one it runs from next time.
    let (base, capacity) = (staging.offset(), staging.len());
    let slot: BoardSlot = match FlashSlot::new(flash, handshake, base, capacity) {
        Ok(slot) => slot,
        Err(e) => {
            error!(
                ?e,
                base, capacity, "the staging slot is unusable; firmware updates are off"
            );
            return None;
        }
    };
    let updater = Updater::new(slot, signing_key, running);
    static SERVICE: StaticCell<ManagedUpdater<BoardSlot>> = StaticCell::new();
    let service = SERVICE.init(ManagedUpdater::new(
        updater,
        wayfinder_protos::service::build_info(),
        last_attempt,
        restart,
    ));
    info!(
        board = running.board.get(),
        security_version = running.security_version,
        booted = ?handshake.staging().other(),
        staging = ?handshake.staging(),
        capacity,
        "firmware updates enabled"
    );
    Some(service)
}

/// The handshake for the slot this image booted from, and the staging slot's
/// row. `None`, with the reason logged, for a table that is not design 31's.
fn layout(
    table: &PartitionTable<'static>,
) -> Option<(
    EspOtaHandshake<'static>,
    esp_bootloader_esp_idf::partitions::PartitionEntry<'static>,
)> {
    // The MMU's mapping, not `otadata`: after a revert, or on a blank
    // `otadata`, the two disagree, and the slot to stage into is the one not
    // running (design 31 §9).
    let booted = match table.booted_partition() {
        Ok(Some(entry)) => entry,
        Ok(None) => {
            error!("no partition holds the running image; firmware updates are off");
            return None;
        }
        Err(e) => {
            error!(
                ?e,
                "cannot tell which partition is running; firmware updates are off"
            );
            return None;
        }
    };
    let Some(booted) = OtaSlot::of(&booted) else {
        // A `factory` image: this part still has the pre-OTA table, which only
        // a reflash with `partitions.csv` replaces (no update can).
        error!(
            partition = booted.label_as_str(),
            "running from a partition that is not an OTA slot; reflash with \
             `partitions.csv` to take updates"
        );
        return None;
    };
    let otadata = match table.find_partition(PartitionType::Data(DataPartitionSubType::Ota)) {
        Ok(Some(entry)) => entry,
        _ => {
            error!("the partition table has no otadata; firmware updates are off");
            return None;
        }
    };
    let handshake = EspOtaHandshake::new(otadata, booted);
    match handshake.staging().find(table) {
        Ok(Some(staging)) => Some((handshake, staging)),
        _ => {
            error!(
                staging = ?handshake.staging(),
                "the partition table has no staging slot; firmware updates are off"
            );
            None
        }
    }
}

/// Confirm this image once it has run [`PROBATION`] without resetting.
///
/// Its own copy of the handshake, which holds no state of its own (the
/// `otadata` row and the booted slot), over the shared flash.
#[embassy_executor::task]
async fn probation(mut flash: BoardFlash, mut handshake: EspOtaHandshake<'static>) {
    Timer::after(PROBATION).await;
    match handshake.confirm(&mut flash) {
        Ok(()) => {
            PROBATION_LATCH.confirmed();
            info!("probation passed; this image is confirmed");
        }
        // A rollback bootloader reverts it on the next reset, the safe failure.
        Err(e) => error!(
            ?e,
            "could not confirm this image; the next reset reverts it"
        ),
    }
}
