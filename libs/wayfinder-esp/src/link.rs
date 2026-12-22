//! This board's mesh interfaces, behind one concrete [`LinkT`].
//!
//! The same shape `libs/wayfinder-nrf`'s `link.rs` has, and for the same
//! reason: [`Driver`](wayfinder_embedded_driver::Driver) takes a fixed
//! `[L; N]` of one concrete link type, so a board carrying mixed media
//! dispatches across them with an `enum`.
//!
//! Shared rather than per board because ESP-NOW is the same protocol on every
//! part `esp-radio` supports, the Xtensa and the RISC-V ones alike.

use espnow_link::EspNowLink;
use wayfinder::interfaces::frame::LinkFrameData;
use wayfinder::interfaces::frame::Mac;
use wayfinder::interfaces::link::LinkError;
use wayfinder::link::FanOut;
use wayfinder::link::LinkSpeed;
use wayfinder::link::LinkT;
use wayfinder::link::Received;

use crate::espnow::BoardRadio;

/// Dispatches [`LinkT`] across this board's mesh interfaces.
///
/// The arms differ in size by the link's one packet buffer. Boxing it would
/// take it from the heap the Wi-Fi driver is budgeted against, and one of
/// these exists.
#[expect(
    clippy::large_enum_variant,
    reason = "typed instead of boxed; one exists"
)]
pub enum MeshLink {
    /// The Wi-Fi radio, over ESP-NOW. See
    /// [`espnow::bring_up`](crate::espnow::bring_up).
    EspNow(EspNowLink<BoardRadio>),
    /// The radio did not come up, and the node routes over nothing.
    ///
    /// [`LinkError::NotPresent`] rather than an error or an `Ok(0)`: the driver
    /// logs it at `trace!` and keeps it out of the transmit-rate estimator, so
    /// a board with no radio neither `warn!`s once per OGM nor publishes a
    /// non-zero `tx_fps` for hardware that isn't there. `recv` never resolves,
    /// since nothing will arrive on a medium with nothing attached.
    Absent,
}

impl MeshLink {
    /// The interface's display name over the management API.
    ///
    /// An absent radio says so in its name: an interface called `espnow` with
    /// zero neighbors is exactly what two working boards out of range look
    /// like.
    pub fn name(&self) -> &'static str {
        match self {
            MeshLink::EspNow(_) => "espnow",
            MeshLink::Absent => "espnow(absent)",
        }
    }

    /// Whether there is a radio behind this link.
    pub fn is_present(&self) -> bool {
        !matches!(self, MeshLink::Absent)
    }
}

impl LinkT for MeshLink {
    fn fan_out(&self) -> Option<FanOut> {
        match self {
            MeshLink::EspNow(link) => link.fan_out(),
            MeshLink::Absent => None,
        }
    }

    /// Forwarded, never defaulted. An absent radio is slow, so a working link
    /// is always preferred to it.
    fn speed(&self) -> LinkSpeed {
        match self {
            MeshLink::EspNow(link) => link.speed(),
            MeshLink::Absent => LinkSpeed::Slow,
        }
    }

    async fn send(&mut self, origin: Mac, data: &LinkFrameData<'_>) -> Result<usize, LinkError> {
        match self {
            MeshLink::EspNow(link) => link.send(origin, data).await,
            MeshLink::Absent => Err(LinkError::NotPresent),
        }
    }

    async fn recv<'a>(&'a mut self) -> Result<Received<'a>, LinkError> {
        match self {
            MeshLink::EspNow(link) => link.recv().await,
            MeshLink::Absent => core::future::pending().await,
        }
    }
}
