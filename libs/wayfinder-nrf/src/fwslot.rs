//! Firmware updates over the management port, on a board with design 31's A/B
//! layout (§3.1, §3.7): the DFU slot an image is staged into, the handshake
//! with `embassy-boot` through its STATE page, and probation.
//!
//! [`install`] is what a board calls. It reads what the bootloader did on this
//! reset, says so in the log, and returns the [`FirmwareService`] the driver
//! hands the firmware requests to (`Driver::set_firmware`).
//!
//! **Probation here is the minimum that makes an update survivable on a
//! bench**: a new image confirms itself after [`PROBATION`] of running. The
//! rest of design 31 §3.7 (the health predicate, the watchdog, a fault
//! handler that resets rather than halts while on probation) is not here yet,
//! so an image that hangs without resetting is never reverted. That is why
//! the bootloader is still bench-only (design 31 §3.6).

use embassy_boot::AlignedBuffer;
use embassy_boot::BlockingFirmwareState;
use embassy_boot::FirmwareUpdaterConfig;
use embassy_boot::FirmwareUpdaterError;
use embassy_boot::State;
use embassy_executor::Spawner;
use embassy_time::Duration;
use embassy_time::Timer;
use static_cell::StaticCell;
use tracing::error;
use tracing::info;
use tracing::warn;
use wayfinder_fwupdate::BoardId;
use wayfinder_fwupdate::FlashSlot;
use wayfinder_fwupdate::Handshake;
use wayfinder_fwupdate::RunningImage;
use wayfinder_fwupdate::RunningState;
use wayfinder_fwupdate::Updater;
use wayfinder_fwupdate::proto::FirmwareService;
use wayfinder_fwupdate::proto::ManagedUpdater;
use wayfinder_protos::wayfinder::v1alpha::FirmwareAttemptOutcome;

use crate::flash::FlashPart;

/// Re-exported so a board binary builds its partitions and names its id
/// without depending on `embassy-boot` and `wayfinder-fwupdate` itself.
pub use embassy_boot::FirmwareUpdaterConfig as Partitions;
pub use wayfinder_fwupdate::BoardId as Board;

/// How long a newly activated image runs before it confirms itself.
pub const PROBATION: Duration = Duration::from_secs(60);

/// The nRF52840's erase page. The DFU slot is one page larger than ACTIVE
/// (embassy-boot's swap scratch), so an image may fill DFU less this.
const PAGE: u32 = 4096;

/// What a board decides about its updates: whose signature it accepts, which
/// board it is, and the anti-rollback floor it runs at (design 31 §3.2, §3.5).
#[derive(Debug, Clone, Copy)]
pub struct FirmwareConfig {
    /// The Ed25519 public key a manifest must be signed by. The firmware
    /// signing key's, never the mesh root's.
    pub signing_key: [u8; 32],
    /// This board's id, as the signing tool stamps it into a manifest.
    pub board: BoardId,
    /// The `security_version` this image runs at; a manifest below it is
    /// refused.
    pub security_version: u32,
}

/// Parse a firmware public key from 64 hex digits, as a board takes it from
/// its build environment. `None` for anything else.
pub fn signing_key_from_hex(hex: &str) -> Option<[u8; 32]> {
    let hex = hex.as_bytes();
    if hex.len() != 64 {
        return None;
    }
    let mut key = [0u8; 32];
    for (byte, pair) in key.iter_mut().zip(hex.chunks(2)) {
        let digit = |c: u8| (c as char).to_digit(16);
        *byte = (digit(pair[0])? * 16 + digit(pair[1])?) as u8;
    }
    Some(key)
}

/// The handshake with `embassy-boot`, through its STATE page: arming writes
/// the swap magic, confirming the boot magic, and a STATE left at "swap" after
/// the swap is the bootloader saying this image is on trial.
struct BootHandshake {
    state: BlockingFirmwareState<'static, FlashPart>,
}

impl Handshake<FlashPart> for BootHandshake {
    type Error = FirmwareUpdaterError;

    fn arm(&mut self, _dfu: &mut FlashPart) -> Result<(), Self::Error> {
        self.state.mark_updated()
    }

    fn confirm(&mut self, _dfu: &mut FlashPart) -> Result<(), Self::Error> {
        self.state.mark_booted()
    }

    fn running_state(&mut self, _dfu: &mut FlashPart) -> Result<RunningState, Self::Error> {
        Ok(match self.state.get_state()? {
            State::Swap => RunningState::Probation,
            _ => RunningState::Confirmed,
        })
    }
}

/// A STATE handle over `state`, writing through `buf`: embassy-boot needs a
/// word-aligned buffer of the STATE page's write size, for the life of the
/// handle.
fn boot_state(
    state: FlashPart,
    buf: &'static mut AlignedBuffer<4>,
) -> BlockingFirmwareState<'static, FlashPart> {
    BlockingFirmwareState::new(state, &mut buf.0)
}

type BoardSlot = FlashSlot<FlashPart, BootHandshake>;

fn restart() -> ! {
    cortex_m::peripheral::SCB::sys_reset()
}

/// Bring up this board's update path.
///
/// `partitions` is the DFU slot and STATE page, from
/// `FirmwareUpdaterConfig::from_linkerfile_blocking` in the board binary (the
/// one place that knows its `memory.x` declares them). Logs what the
/// bootloader did on this reset, starts probation if this image is on trial,
/// and returns the service for `Driver::set_firmware`. `None`, with the reason
/// logged, if the slot's layout is unusable or the probation task cannot run.
pub fn install(
    partitions: FirmwareUpdaterConfig<FlashPart, FlashPart>,
    config: FirmwareConfig,
    spawner: Spawner,
) -> Option<&'static mut dyn FirmwareService> {
    let FirmwareUpdaterConfig { dfu, state } = partitions;
    static HANDSHAKE_BUF: StaticCell<AlignedBuffer<4>> = StaticCell::new();
    let mut handshake = BootHandshake {
        state: boot_state(state.clone(), HANDSHAKE_BUF.init(AlignedBuffer([0; 4]))),
    };

    // What the bootloader decided on this reset (design 31 §3.7 step 6): the
    // first thing worth knowing after an update, and on a dongle the only way
    // to learn it is this line in `GetLogs`.
    let last_attempt = match handshake.state.get_state() {
        Ok(State::Swap) => {
            info!(
                probation_secs = PROBATION.as_secs(),
                "boot: the bootloader activated a new image; running it on probation"
            );
            match probation(state) {
                Ok(task) => spawner.spawn(task),
                Err(e) => {
                    // Without probation this image never confirms and the next
                    // reset reverts it, so updates would be pointless.
                    error!(?e, "cannot start probation; firmware updates are off");
                    return None;
                }
            }
            FirmwareAttemptOutcome::Unspecified
        }
        Ok(State::Revert) => {
            warn!(
                "boot: the bootloader reverted an image that never confirmed itself; \
                 running the previous one"
            );
            FirmwareAttemptOutcome::Reverted
        }
        Ok(_) => {
            info!("boot: no update pending; running the confirmed image");
            FirmwareAttemptOutcome::Unspecified
        }
        Err(e) => {
            error!(
                ?e,
                "cannot read the bootloader's state; firmware updates are off"
            );
            return None;
        }
    };

    // An image may fill ACTIVE, which is DFU less embassy-boot's scratch page.
    let capacity = dfu.size() - PAGE;
    let slot: BoardSlot = match FlashSlot::new(dfu, handshake, 0, capacity) {
        Ok(slot) => slot,
        Err(e) => {
            error!(?e, "the DFU slot is unusable; firmware updates are off");
            return None;
        }
    };
    let updater = Updater::new(
        slot,
        config.signing_key,
        RunningImage {
            board: config.board,
            security_version: config.security_version,
        },
    );
    static SERVICE: StaticCell<ManagedUpdater<BoardSlot>> = StaticCell::new();
    let service = SERVICE.init(ManagedUpdater::new(
        updater,
        wayfinder_protos::service::build_info(),
        last_attempt,
        restart,
    ));
    info!(
        board = config.board.get(),
        security_version = config.security_version,
        capacity,
        "firmware updates enabled"
    );
    Some(service)
}

/// Confirm this image once it has run [`PROBATION`] without resetting.
#[embassy_executor::task]
async fn probation(state: FlashPart) {
    static PROBATION_BUF: StaticCell<AlignedBuffer<4>> = StaticCell::new();
    Timer::after(PROBATION).await;
    match boot_state(state, PROBATION_BUF.init(AlignedBuffer([0; 4]))).mark_booted() {
        Ok(()) => info!("probation passed; this image is confirmed"),
        // The next reset reverts it, which is the safe failure.
        Err(e) => error!(
            ?e,
            "could not confirm this image; the next reset reverts it"
        ),
    }
}
