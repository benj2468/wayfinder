//! An ESP-NOW mesh link, minus the radio: the on-air format, the peer table,
//! and [`EspNowLink`], a [`LinkT`](wayfinder::link::LinkT) over the small
//! [`EspNowRadio`] trait a board implements on Espressif's driver.
//!
//! `no_std`, and it does not depend on `esp-radio`: everything that parses a
//! received byte or decides how to send one runs under host tests here. The
//! trait's real implementation is `wayfinder_esp::espnow`.
//!
//! See `docs/design/38-esp-now-mesh-link.md`.
//!
//! # On-air format
//!
//! One ESP-NOW **v2** frame carries one mesh frame, unfragmented:
//!
//! ```text
//! byte 0      0x57  magic ('W')
//! byte 1      0x01  format version
//! byte 2..16  [dst:6][src:6][protocol:2]
//! byte 16..   payload
//! ```
//!
//! ESP-NOW is a popular hobby protocol, so the two tag bytes are what keep a
//! stranger's payload on the same channel from being parsed as a mesh frame.
//! They are a filter, not a security boundary: membership is
//! `wayfinder-auth`'s, verified above the link.

#![cfg_attr(not(test), no_std)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod link;
mod packet;
mod peers;

pub use link::Counters;
pub use link::DEMOTE_AFTER;
pub use link::EspNowLink;
pub use link::EspNowRadio;
pub use link::HeapUse;
pub use link::PeerError;
pub use link::RadioRx;
pub use link::RadioTxError;
pub use packet::DropReason;
pub use packet::MAX_FRAME_LEN;
pub use packet::MAX_PACKET_LEN;
pub use packet::decode_packet;
pub use peers::PEERS;
