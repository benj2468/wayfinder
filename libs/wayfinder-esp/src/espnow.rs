//! ESP-NOW bring-up, and [`EspNowRadio`] over `esp-radio`.
//!
//! The glue half of design 38: everything that parses a received byte or
//! decides how to send one is in `libs/espnow-link`, under host tests. What is
//! left here is what only a board can run.

use embassy_time::Duration;
use embassy_time::with_timeout;
use esp_hal::efuse;
use esp_hal::efuse::InterfaceMacAddress;
use esp_hal::efuse::MacAddress;
use esp_hal::peripherals::WIFI;
use esp_radio::esp_now::EspNowError;
use esp_radio::esp_now::EspNowManager;
use esp_radio::esp_now::EspNowReceiver;
use esp_radio::esp_now::EspNowSender;
use esp_radio::esp_now::EspNowWifiInterface;
use esp_radio::esp_now::PeerInfo;
use esp_radio::wifi::ControllerConfig;
use esp_radio::wifi::WifiController;
use espnow_link::EspNowLink;
use espnow_link::EspNowRadio;
use espnow_link::HeapUse;
pub use espnow_link::MAX_FRAME_LEN;
use espnow_link::MAX_PACKET_LEN;
use espnow_link::PeerError;
use espnow_link::RadioRx;
use espnow_link::RadioTxError;
use tracing::error;
use tracing::info;
use tracing::warn;
use wayfinder::interfaces::frame::Mac;

use crate::link::MeshLink;

/// The Wi-Fi channel every node of a mesh shares. A constant until links can
/// be configured at runtime (wf-14).
const CHANNEL: u8 = 1;

/// The ESP-NOW version this link needs: v1 caps a payload at 250 bytes, and
/// the link puts a whole mesh frame in one.
const ESP_NOW_VERSION: u32 = 2;

/// How long a send may take before the radio is given up on.
///
/// Ten times the worst case design 38 §4.4 works out for a unicast nobody
/// acknowledges, because this is for a completion callback that never comes,
/// and expiry is final: `esp-radio` keeps one global "send finished" flag, so
/// a late callback would be read as the next send's.
const SEND_TIMEOUT: Duration = Duration::from_secs(1);

/// The ESP-NOW driver, as [`EspNowRadio`].
///
/// Holding these three is what keeps Wi-Fi up; there is no controller to keep.
pub struct BoardRadio {
    manager: EspNowManager,
    sender: EspNowSender,
    receiver: EspNowReceiver,
}

impl EspNowRadio for BoardRadio {
    async fn send(&mut self, dst: [u8; 6], bytes: &[u8]) -> Result<(), RadioTxError> {
        match with_timeout(SEND_TIMEOUT, self.sender.send_async(&dst, bytes)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(EspNowError::SendFailed)) => Err(RadioTxError::NoAck),
            Ok(Err(_)) => Err(RadioTxError::Other),
            Err(_timeout) => Err(RadioTxError::Wedged),
        }
    }

    async fn recv(&mut self, buf: &mut [u8; MAX_PACKET_LEN]) -> RadioRx {
        // Cancel-safe: the future takes a payload off the queue only in the
        // poll that returns it.
        let received = self.receiver.receive_async().await;
        let data = received.data();
        let n = data.len().min(buf.len());
        buf[..n].copy_from_slice(&data[..n]);
        RadioRx {
            src: received.info.src_address,
            len: data.len(),
            rssi_dbm: received.info.rx_control.rssi,
        }
    }

    fn add_peer(&mut self, mac: [u8; 6]) -> Result<(), PeerError> {
        self.manager
            .add_peer(PeerInfo {
                interface: EspNowWifiInterface::Station,
                peer_address: mac,
                lmk: None,
                // Whichever the radio is on.
                channel: None,
                encrypt: false,
            })
            .map_err(|_| PeerError)
    }

    fn remove_peer(&mut self, mac: [u8; 6]) {
        // The only failure is a peer that was not there, which is the state
        // asked for.
        let _ = self.manager.remove_peer(&mac);
    }

    fn heap(&self) -> Option<HeapUse> {
        Some(heap_use())
    }
}

/// The state of the heap the Wi-Fi driver shares with everything else.
fn heap_use() -> HeapUse {
    let stats = esp_alloc::HEAP.stats();
    HeapUse {
        free: stats.size.saturating_sub(stats.current_usage),
        max_used: stats.max_usage,
    }
}

/// Bring up Wi-Fi and ESP-NOW as `node_mac`, on the mesh's channel.
///
/// Call once, after `esp_rtos::start` and `identity::resolve`. Every failure
/// is an `error!` and [`MeshLink::Absent`] rather than a halt, so that the
/// board still serves the management API the record is read over. (One is a
/// panic: `esp-radio` itself panics if `esp_now_init` fails.)
pub async fn bring_up(wifi: WIFI<'static>, node_mac: Mac) -> MeshLink {
    let Some(radio) = start(wifi, node_mac) else {
        return MeshLink::Absent;
    };
    let mut link = EspNowLink::new(radio);
    // Not fatal: the probe is only evidence for a reader at the other end.
    if let Err(e) = link.send_probe().await {
        warn!(?e, "espnow: bring-up probe not sent");
    }
    MeshLink::EspNow(link)
}

/// The synchronous part of [`bring_up`]. Out of line for the main task's
/// stack, like `identity::resolve`.
#[inline(never)]
fn start(wifi: WIFI<'static>, node_mac: Mac) -> Option<BoardRadio> {
    // ESP-NOW addresses a unicast by the receiver's radio address, and the
    // router names a next hop by its mesh address, so the two are made the
    // same. **Before the controller**, which reads the address when it starts.
    // Without this every unicast here would fail with nothing logged, so
    // the factory address is no fallback.
    if let Err(e) = efuse::override_mac_address(MacAddress::new_eui48(node_mac.0)) {
        error!(?e, "espnow: could not set the station address");
        return None;
    }
    let station = efuse::interface_mac_address(InterfaceMacAddress::Station);
    if station.as_bytes() != node_mac.0 {
        error!(
            ?station,
            ?node_mac,
            "espnow: the station address is not the mesh address"
        );
        return None;
    }

    // Every pool bounded, because a remote sender fills them and a failed
    // allocation resets the board. Design 38 §4.5 adds them up.
    let config = ControllerConfig::default()
        .with_static_rx_buf_num(6)
        .with_dynamic_rx_buf_num(8)
        .with_dynamic_tx_buf_num(4)
        // This station is never connected, and a radio asleep hears no mesh.
        .with_sta_disconnected_pm(false);
    let esp_now = match WifiController::new(wifi, config) {
        // The controller itself can go: Wi-Fi stays up while `esp_now` lives.
        Ok(controller) => controller.esp_now(),
        Err(e) => {
            error!(?e, "espnow: Wi-Fi did not start");
            return None;
        }
    };
    if let Err(e) = esp_now.set_channel(CHANNEL) {
        error!(?e, channel = CHANNEL, "espnow: could not set the channel");
        return None;
    }
    match esp_now.version() {
        Ok(ESP_NOW_VERSION) => {}
        version => {
            error!(?version, "espnow: the radio does not speak ESP-NOW v2");
            return None;
        }
    }

    let HeapUse { free, max_used } = heap_use();
    info!(
        channel = CHANNEL,
        version = ESP_NOW_VERSION,
        heap_free = free,
        heap_max_used = max_used,
        "espnow up"
    );
    let (manager, sender, receiver) = esp_now.split();
    Some(BoardRadio {
        manager,
        sender,
        receiver,
    })
}
