//! ESP32-S3 (Xtensa LX7) firmware: the wayfinder mesh router on the second
//! Espressif part, and the first with an on-die USB device.
//!
//! The same node as `bins/wayfinder-esp32` — the same [`Driver`], identity,
//! link enum and serve loop, all from `libs/wayfinder-esp` — differing in what
//! the silicon changes:
//!
//! - **The management API rides the on-die USB-Serial-JTAG**, not UART0. It
//!   enumerates as a CDC-ACM port with no bridge chip. `espflash` flashes
//!   through that same port (resetting the part into its ROM download mode),
//!   and the controller's JTAG half is what `probe-rs` attaches through. So one
//!   cable flashes, debugs and manages the node, and UART0 no longer has to
//!   carry framing and boot noise at once.
//! - **Still Xtensa, so still the fork.** See `.cargo/config.toml`.
//!
//! **Its mesh medium is ESP-NOW** (design 38), as on every ESP board. If the
//! radio does not come up, the interface is [`MeshLink::Absent`] and the node
//! still serves the management API, which is where the reason is logged.
//!
//! [`MeshLink::Absent`]: wayfinder_esp::link::MeshLink::Absent

#![no_std]
#![no_main]

use embassy_executor::Spawner;
use embassy_futures::join::join;
// The panic handler, linked for its side effect.
use esp_backtrace as _;
use esp_hal::clock::CpuClock;
use esp_hal::timer::timg::TimerGroup;
use esp_hal::usb::usb_serial_jtag::UsbSerialJtag;
use tracing::debug;
use tracing::info;
use tracing::warn;
use wayfinder_embedded_driver::Driver;
use wayfinder_embedded_driver::Restored;
use wayfinder_embedded_driver::TrickleParams;
use wayfinder_esp::EspClock;
use wayfinder_esp::espnow;
use wayfinder_esp::flash;
use wayfinder_esp::identity;
use wayfinder_esp::identity::Identity;
use wayfinder_esp::link::MeshLink;
use wayfinder_esp::mgmt;
use wayfinder_esp::revocations;
use wayfinder_server::EmbeddedQueryChannel;

// The descriptor the ESP-IDF second-stage bootloader reads out of the image
// before starting it; see this crate's `Cargo.toml`.
esp_bootloader_esp_idf::esp_app_desc!();

/// Bytes reserved for `alloc`, shared by the management API and the Wi-Fi
/// driver.
///
/// 32 KiB is the management API's: one session pins 8 KiB in framing buffers
/// alone (`wayfinder_server::framing`'s 4 KiB limit, one buffer per
/// direction), on top of a response's own `Vec`s and `tracing-core`'s
/// dispatcher bookkeeping. The rest is Wi-Fi's buffer pools, which
/// `wayfinder_esp::espnow` bounds and design 38 §4.5 adds up. Exceeding it
/// is a `handle_alloc_error` panic, which on a board is a reset.
const HEAP_SIZE_BYTES: usize = 96 * 1024;

wayfinder::define_profile! {
    /// The capacity profile this board is built at.
    ///
    /// **The ESP32's numbers, deliberately**, though this part has more than
    /// twice its DRAM: two Espressif boards at one profile are two nodes whose
    /// management answers can be compared line for line. Raise `originators`
    /// first, once a mesh needs it; `just stack-budget-esp32s3` says how much
    /// room there is.
    ///
    /// `max_frame_len: 512` is a RAM choice, not the medium's: each mesh frame
    /// goes in one ESP-NOW v2 frame, which would carry 1470 bytes.
    /// `originators` and `ident_table` must stay powers of two.
    pub esp32s3 {
        originators: 32,
        interfaces: 1,
        mcast_members: 16,
        local_mcast: 4,
        ident_table: 32,
        ident_live: 24,
        link_quality: 32,
        neighbor_keys: 16,
        revoked: 8,
        in_flight_cert_requests: 4,
        pending_replies: 4,
        max_frame_len: 512,
    }
}

/// The link carries exactly the frames this board's router builds: below that
/// it would refuse legal ones.
const _: () = assert!(espnow::MAX_FRAME_LEN == esp32s3::MAX_FRAME_LEN);

/// The stored revocation list is sized for this profile's.
const _: () = assert!(revocations::MAX_REVOKED == esp32s3::REVOKED);

/// This board's driver, at the [`esp32s3`] capacities: one link driven
/// by the `embassy-time` clock.
type BoardDriver = wayfinder_embedded_driver::driver_for!(MeshLink, EspClock, 1, esp32s3);

/// Per-link Trickle schedule: the ESP32's, for the medium both will share.
/// ESP-NOW rides the Wi-Fi PHY at megabits, so the 802.15.4 link's numbers
/// rather than LoRa's. Retune once there is hardware to measure.
const TRICKLE: [TrickleParams; 1] = [TrickleParams {
    i_min: core::time::Duration::from_secs(1),
    i_max: core::time::Duration::from_secs(20),
}];

#[esp_rtos::main]
async fn main(_spawner: Spawner) {
    let peripherals = esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::max()));

    // Before the scheduler: `esp-rtos` allocates, and so does the `tracing`
    // dispatcher installed below.
    esp_alloc::heap_allocator!(size: HEAP_SIZE_BYTES);

    // The scheduler, and with it the `embassy-time` driver. TIMG0 rather than
    // this part's SYSTIMER, which would also do: TIMG0 exists on every
    // Espressif part including the original ESP32 and the C3, so every ESP
    // board starts its scheduler the same way. `esp-rtos` rather than
    // `esp-hal-embassy` for the reason `bins/wayfinder-esp32` gives.
    esp_rtos::start(
        TimerGroup::new(peripherals.TIMG0).timer0,
        peripherals.FROM_CPU_INTR0,
    );
    // After the allocator and before the first event.
    wayfinder_log::init();

    // Which firmware is running: on a part reached only over a serial port,
    // the record that distinguishes "this image booted" from "an older image is
    // still on the part".
    info!(
        version = wayfinder_version::VERSION,
        commit = wayfinder_version::COMMIT,
        dirty = wayfinder_version::DIRTY,
        source = ?wayfinder_version::SOURCE,
        "build",
    );

    // The management port: the on-die USB-Serial-JTAG's CDC-ACM half. No pins
    // to name and no baud rate — it is USB, and the host's chosen baud is
    // ignored — and no configuration step that can fail, unlike the ESP32's
    // UART.
    //
    // **A write blocks until the host reads.** esp-hal's async write waits for
    // the IN endpoint to drain, so a client that disappears mid-response
    // leaves this future parked until the next one opens the port and reads
    // the rest of the stale reply first. `join` keeps the router running
    // meanwhile, and `wayfinder-client`'s `connect_serial` drains before its
    // first frame, which absorbs the leftover the same way it absorbs the ROM
    // bootloader's banner.
    let mut usb = UsbSerialJtag::new(peripherals.USB_DEVICE).into_async();

    // The seed this node routes under, loaded from flash or minted on a part
    // that has never held one. Before the driver, because the mesh address is
    // derived from it.
    // Behind the shared handle, as on the ESP32, though this board has only
    // the one writer until it takes firmware updates.
    let flash = flash::share(peripherals.FLASH);
    let mut identity: Identity = identity::resolve(flash, peripherals.RNG, peripherals.ADC1);
    let revocations = revocations::load(flash);
    let node_mac = identity.mac();
    // The mesh radio. After the identity, since it transmits under the mesh
    // address.
    let link = espnow::bring_up(peripherals.WIFI, node_mac).await;
    let espnow = link.is_present();
    let names = [link.name()];
    // Built into `slot`, which this task's coroutine owns, rather than
    // returned by value: see `Driver::init_with_capacities`.
    let mut slot: Option<BoardDriver> = None;
    let driver =
        Driver::init_with_capacities(&mut slot, node_mac, [link], EspClock, &TRICKLE, &[], &names);

    // Come back from what the last run wrote down, before anything is emitted,
    // so this node's first OGM already carries its authentication.
    if let Some(record) = identity.record() {
        match driver.restore(record) {
            Restored::Authenticated => info!("restored membership credential from flash"),
            Restored::Unauthenticated => debug!("no stored credential; routing unauthenticated"),
            Restored::Refused(reason) => {
                warn!(
                    ?reason,
                    "stored credential refused; routing unauthenticated"
                );
            }
        }
    }

    // The stored revocation list. The driver offers it to the router on the
    // first pass of its loop, before any frame is handled, so a node revoked
    // before the reset is refused from the first frame after it.
    if let Some(revocations) = revocations {
        driver.set_revocation_store(revocations);
    }

    // Which links came up, not just that the node did: a node routing over
    // nothing is otherwise indistinguishable from a healthy one.
    info!(
        mac = ?node_mac,
        espnow,
        durable = identity.record().is_some(),
        "wayfinder started"
    );

    // The router loop and the management port, concurrently on one task —
    // `run_with_mgmt`'s shape, as on every board: a management read is
    // answered by the driver's own loop between frames.
    let query_channel = EmbeddedQueryChannel::new();
    let (query_tx, query_rx) = query_channel.split();

    let (never, _) = join(
        driver.run_with_mgmt(&query_rx, identity.store_mut()),
        mgmt::serve_forever(&mut usb, &query_tx),
    )
    .await;
    never
}
