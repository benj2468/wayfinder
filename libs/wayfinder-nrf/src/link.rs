//! The board's mesh interfaces, behind one concrete [`LinkT`].

use wayfinder::interfaces::frame::LinkFrameData;
use wayfinder::interfaces::frame::Mac;
use wayfinder::interfaces::link::LinkError;
use wayfinder::link::LinkT;
use wayfinder::link::Received;

pub use nrf_ieee802154::Ieee802154Link;

pub use crate::usb_link::UsbNcmLink;

/// Dispatches [`LinkT`] across this board's mesh interfaces.
/// `wayfinder_embedded_driver::Driver` takes a fixed `[L; N]` of one concrete
/// link type; this is the "board-defined `enum` dispatching across mixed media"
/// its docs anticipate.
///
/// The radio arm is about three times the USB one, so the USB slot of the
/// board's `[MeshLink; 2]` carries ~2 KiB it never uses. Boxing the radio would
/// move that state onto the heap the management API's framing buffers share,
/// for a saving this part's 256 KiB of RAM does not need; the links are built
/// once at bring-up and never moved on the packet path.
#[expect(
    clippy::large_enum_variant,
    reason = "built once, never moved; boxing would spend the shared heap"
)]
pub enum MeshLink {
    /// IEEE 802.15.4 over the chip's built-in radio.
    Dot15d4(Ieee802154Link),
    /// The USB host, reached as Ethernet over a CDC-NCM function. Point-to-point
    /// and wired, so unlike the radio it is neither lossy nor rate-limited
    /// — see [`crate::usb_link`].
    Usb(UsbNcmLink),
    /// This slot's medium is not attached. Today that is only the USB link on a
    /// board whose device stack failed to come up, which is a degraded node
    /// rather than a dead one (it still routes over the radio).
    ///
    /// [`LinkError::NotPresent`] rather than an error or an `Ok(0)`: the driver
    /// logs it at `trace!` and keeps it out of the transmit-rate estimator, so a
    /// board with no host attached neither `warn!`s once per OGM nor publishes a
    /// non-zero `tx_fps` for hardware that isn't there. `recv` never resolves,
    /// since nothing will arrive on a medium with nothing attached.
    Absent,
}

impl LinkT for MeshLink {
    /// Forwarded, never defaulted: an enum over links that swallowed this
    /// would hide a broadcast radio's declaration from the driver.
    fn fan_out(&self) -> Option<wayfinder::link::FanOut> {
        match self {
            MeshLink::Dot15d4(link) => link.fan_out(),
            MeshLink::Usb(link) => link.fan_out(),
            MeshLink::Absent => None,
        }
    }

    /// Forwarded like [`fan_out`](LinkT::fan_out). An absent medium is slow, so
    /// a board with no USB host does not spend its first next-hop challenge on
    /// a link with nothing attached.
    fn speed(&self) -> wayfinder::link::LinkSpeed {
        match self {
            MeshLink::Dot15d4(link) => link.speed(),
            MeshLink::Usb(link) => link.speed(),
            MeshLink::Absent => wayfinder::link::LinkSpeed::Slow,
        }
    }

    async fn send(&mut self, origin: Mac, data: &LinkFrameData<'_>) -> Result<usize, LinkError> {
        match self {
            MeshLink::Dot15d4(link) => link.send(origin, data).await,
            MeshLink::Usb(link) => link.send(origin, data).await,
            MeshLink::Absent => Err(LinkError::NotPresent),
        }
    }

    async fn recv<'a>(&'a mut self) -> Result<Received<'a>, LinkError> {
        match self {
            MeshLink::Dot15d4(link) => link.recv().await,
            MeshLink::Usb(link) => link.recv().await,
            MeshLink::Absent => core::future::pending().await,
        }
    }
}
