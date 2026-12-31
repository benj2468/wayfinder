//! NUCLEO-F411RE (STM32F411RE) firmware: the wayfinder mesh router on bare
//! metal over a RYLR998 LoRa link on USART1.
//!
//! The second-family proof: a non-Nordic Cortex-M running the *same*
//! [`wayfinder_embedded_driver::Driver`] the nRF boards use, differing only in
//! the HAL supplying the UART link and the [`Clock`]. Milestone 1 is a radio
//! relay — one LoRa interface, no host device — so unlike the nRF boards there
//! is no management port and no second link.
//!
//! [`Clock`]: wayfinder_embedded_driver::Clock

#![no_std]
#![no_main]

use embassy_executor::Spawner;
use embassy_stm32::bind_interrupts;
use embassy_stm32::gpio::Level;
use embassy_stm32::gpio::Output;
use embassy_stm32::gpio::Speed;
use embassy_stm32::peripherals;
use embassy_stm32::usart;
use embassy_stm32::usart::BufferedUart;
use embassy_stm32::usart::Config as UartConfig;
use embassy_time::Duration as EmbassyDuration;
use embassy_time::Instant;
use embassy_time::Timer;
use embassy_time::with_timeout;
use embedded_alloc::LlffHeap as Heap;
use panic_halt as _;
use rylr998::Bandwidth;
use rylr998::CodingRate;
use rylr998::LoraError;
use rylr998::REPLY_ALLOWANCE;
use rylr998::RylrClient;
use rylr998::SpreadingFactory;
use rylr998::send_limit;
use tracing::error;
use tracing::info;
use wayfinder::interfaces::frame::Mac;
use wayfinder_embedded_driver::Clock;
use wayfinder_embedded_driver::Driver;
use wayfinder_embedded_driver::SendTimeout;
use wayfinder_embedded_driver::TrickleParams;

#[global_allocator]
static HEAP: Heap = Heap::empty();

/// Bytes reserved for `alloc` — `tracing-core`'s bookkeeping is the only user
/// today; grow it if an allocation panics.
const HEAP_SIZE_BYTES: usize = 1024;

wayfinder::define_profile! {
    /// The capacity profile this board is built at, sizing the routing core's
    /// const-generic tables to a LoRa-only relay rather than to a gateway.
    ///
    /// **Not optional on this part.** `Driver::new` builds at the default
    /// `default` capacities — 128 originators, 8 interfaces, 2048-byte frames —
    /// which is sized for a host with RAM to spare and overflows this part's 128 KB of
    /// SRAM outright: `.bss` does not fit, by ~9 KB. That went unnoticed
    /// because `memory.x` claimed the nRF52840's 256 KB, so the link
    /// succeeded against RAM the STM32F411RE does not have.
    ///
    /// `interfaces: 1` is the hardware: one RYLR998 on USART1, no host device
    /// and no second radio (unlike the nRF boards, which carry three).
    ///
    /// `max_frame_len` is the LoRa link's own ceiling. `rylr998`'s reassembler
    /// refuses to send or reassemble past 512 bytes, so a larger value buys
    /// nothing but RAM and a smaller one would silently drop frames the radio
    /// is willing to carry. The constant is `pub(crate)` over there, so this
    /// cannot be a static assertion the way `wayfinder-nrf` pins itself to
    /// `ieee802154::MAX_REASSEMBLED_LEN` -- keep the two in step by hand.
    ///
    /// The rest carry headroom for the handful-of-nodes mesh a ~5 kbps link
    /// can actually serve; `originators` and `ident_table` must stay powers of
    /// two.
    pub stm32f411 {
        originators: 16,
        interfaces: 1,
        mcast_members: 8,
        local_mcast: 4,
        ident_table: 16,
        ident_live: 12,
        link_quality: 16,
        neighbor_keys: 8,
        revoked: 4,
        in_flight_cert_requests: 2,
        pending_replies: 2,
        max_frame_len: 512,
    }
}

/// This board's driver, at the [`stm32f411`] capacities: one RYLR998 LoRa link
/// driven by the `embassy-time` clock.
type BoardDriver = wayfinder_embedded_driver::driver_for!(
    SendTimeout<RylrClient<BufferedUart<'static>>, EmbassyClock>,
    EmbassyClock,
    1,
    stm32f411
);

/// This node's mesh identity. Must be distinct per physical node: it drives a
/// distinct RYLR `AT+ADDRESS`, and the reassembler keys on that address.
const NODE_MAC: Mac = Mac([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);

/// LoRa network id shared by every node in this mesh (RYLR `AT+NETWORKID`).
const LORA_NETWORK_ID: u8 = 18;

/// The LoRa settings every node in this mesh must agree on
/// (RYLR `AT+PARAMETER`).
const SPREADING_FACTOR: SpreadingFactory = SpreadingFactory::Sf7;
/// See [`SPREADING_FACTOR`].
const BANDWIDTH: Bandwidth = Bandwidth::Khz125;
/// See [`SPREADING_FACTOR`].
const CODING_RATE: CodingRate = CodingRate::Cr48;
/// See [`SPREADING_FACTOR`].
const PREAMBLE_SYMBOLS: u8 = 15;

bind_interrupts!(struct Irqs {
    USART1 => usart::BufferedInterruptHandler<peripherals::USART1>;
});

/// An `embassy-time`-backed [`Clock`] for the embedded driver.
struct EmbassyClock;

impl Clock for EmbassyClock {
    fn now(&self) -> core::time::Duration {
        core::time::Duration::from_micros(Instant::now().as_micros())
    }

    async fn sleep(&self, duration: core::time::Duration) {
        Timer::after(EmbassyDuration::from_micros(duration.as_micros() as u64)).await;
    }
}

/// Stop the node, leaving LD2 dark. For bring-up failures that leave nothing
/// useful to run — a misconfigured relay looks healthy but is silently deaf on
/// the mesh, or cross-contaminates another node's fragment reassembly.
fn halt() -> ! {
    loop {
        cortex_m::asm::wfe();
    }
}

#[embassy_executor::main]
async fn main(_spawner: Spawner) {
    // SAFETY: called once, before any other code can allocate, over a
    // `static mut` region sized by `HEAP_SIZE_BYTES` that nothing else
    // references.
    unsafe {
        static mut HEAP_MEM: [core::mem::MaybeUninit<u8>; HEAP_SIZE_BYTES] =
            [core::mem::MaybeUninit::uninit(); HEAP_SIZE_BYTES];
        #[allow(static_mut_refs)]
        HEAP.init(HEAP_MEM.as_ptr() as usize, HEAP_SIZE_BYTES);
    }

    // After the allocator (the dispatcher allocates) and before any event.
    wayfinder_log::init();

    // The first record this board emits: which firmware is running. There is no
    // other way to ask a LoRa-only relay that — it has no management port.
    info!(
        version = wayfinder_version::VERSION,
        commit = wayfinder_version::COMMIT,
        dirty = wayfinder_version::DIRTY,
        source = ?wayfinder_version::SOURCE,
        "build",
    );

    let p = embassy_stm32::init(Default::default());

    // The buffered UART needs `'static` scratch buffers, taken exactly once.
    let rx_buffer: &'static mut [u8] = {
        static mut RX: [u8; 256] = [0; 256];
        // SAFETY: `main` runs once, so this is the only `&mut` ever taken.
        unsafe { &mut *core::ptr::addr_of_mut!(RX) }
    };
    let tx_buffer: &'static mut [u8] = {
        static mut TX: [u8; 256] = [0; 256];
        // SAFETY: `main` runs once, so this is the only `&mut` ever taken.
        unsafe { &mut *core::ptr::addr_of_mut!(TX) }
    };

    let mut uart_config = UartConfig::default();
    uart_config.baudrate = 115200; // RYLR998 factory default

    // RYLR998 wiring on USART1: PA9 = MCU TX → module RX, PA10 = MCU RX ←
    // module TX, plus the board's 3V3 and GND to the module.
    let Ok(uart) = BufferedUart::new(
        p.USART1,
        p.PA10, // RX (module TX)
        p.PA9,  // TX (module RX)
        tx_buffer,
        rx_buffer,
        Irqs,
        uart_config,
    ) else {
        halt();
    };

    // LD2 (PA5) lit = firmware booted and reached the run loop.
    let mut led = Output::new(p.PA5, Level::Low, Speed::Low);

    let Ok(client) = RylrClient::new(uart) else {
        halt();
    };
    // A module that stops answering costs the sends it swallows, not the node.
    let limit = send_limit(
        SPREADING_FACTOR,
        BANDWIDTH,
        CODING_RATE,
        PREAMBLE_SYMBOLS,
        rylr998::MAX_REASSEMBLED_LEN,
    );
    let mut link = SendTimeout::new(client, EmbassyClock, limit);

    // The shared LoRa settings every node in this mesh must agree on.
    let lora_address = u16::from_be_bytes([NODE_MAC.0[4], NODE_MAC.0[5]]);
    let configured = with_timeout(
        EmbassyDuration::from_secs(REPLY_ALLOWANCE.as_secs()),
        async {
            let client = link.link_mut();
            client.set_address(lora_address).await?;
            client.set_network_id(LORA_NETWORK_ID).await?;
            client
                .set_parameters(SPREADING_FACTOR, BANDWIDTH, CODING_RATE, PREAMBLE_SYMBOLS)
                .await?;
            Ok::<(), LoraError>(())
        },
    )
    .await
    .unwrap_or(Err(LoraError::Timeout));
    if let Err(e) = configured {
        error!(?e, "radio configuration failed; halting");
        halt();
    }

    led.set_high();

    let trickle = [TrickleParams {
        i_min: core::time::Duration::from_secs(5),
        i_max: core::time::Duration::from_secs(128),
    }];

    // This board's one interface, named so the management API reports `lora`
    // rather than a bare `0`.
    // Built into `slot`, which this task's coroutine owns, rather than
    // returned by value: see `Driver::init_with_capacities`.
    let mut slot: Option<BoardDriver> = None;
    let driver = Driver::init_with_capacities(
        &mut slot,
        NODE_MAC,
        [link],
        EmbassyClock,
        &trickle,
        &[],
        &["lora"],
    );
    driver.run().await
}
