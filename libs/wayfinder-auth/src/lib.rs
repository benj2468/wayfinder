#![cfg_attr(not(feature = "std"), no_std)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

//! Cryptographic identity and mesh membership for Wayfinder.
//!
//! Wayfinder meshes are optionally segregated by a per-mesh trust anchor: a
//! node belongs to a mesh only if it holds a [`MembershipCert`] signed by that
//! mesh's root key (the trust anchor).  This crate provides the primitives that
//! make that work, with a `no_std` core (verification + key agreement, used by
//! the router even on embedded nodes) and a `std`-gated [`Authority`] (the
//! certificate authority run by the enrollment portal).
//!
//! Identity is **key-bound to a MAC**: a cert attests `Ed25519 pubkey ↔ node
//! MAC ↔ mesh`, so the existing device-derived [`Mac`](interfaces::frame::Mac)
//! addressing is preserved and authentication is purely additive.
//!
//! Two authentication mechanisms ride on top:
//! - **Control plane (OGMs, one-to-many):** the originator signs the immutable
//!   header ([`Keypair::sign`] / [`verify_signature`]) and embeds its cert, so
//!   every member can verify it against the trust anchor.  This is what rejects
//!   spurious or forged OGMs.
//! - **Directed data plane (unicast/mcast, hop-by-hop):** a cheap pairwise
//!   symmetric tag ([`pairwise_tag`]) keyed by an X25519 shared secret derived
//!   from the neighbor's cert pubkey ([`Keypair::pairwise_key`]).
//!
//! Payloads are never encrypted by either mechanism — they provide
//! authenticity and segregation only. The [`aead`] module (feature `aead`) is
//! the primitive design 27's link-layer encryption will seal frames with; it
//! is not yet wired to any link.

mod addr;
mod cert;
mod clock;
mod error;
mod key;
mod mac;
mod pairwise;
mod revocation_log;
mod revoke;
mod session;
mod wg;
mod wg_swap;

#[cfg(feature = "std")]
mod authority;

#[cfg(feature = "aead")]
pub mod aead;

pub use addr::COMPUTED_IPV4_BITS;
pub use addr::address_hash;
pub use addr::computed_ipv4_host;
pub use cert::CERT_FLAG_ADMIN;
pub use cert::CERT_FLAG_MEMBER;
pub use cert::CERT_FLAG_USER;
pub use cert::CERT_FLAG_VIEWER;
pub use cert::CERT_VERSION;
pub use cert::MembershipCert;
pub use cert::TrustAnchor;
pub use cert::VerifiedCert;
pub use clock::Clocked;
pub use clock::MIN_PLAUSIBLE_UNIX;
pub use clock::WallClock;
pub use error::AuthError;
pub use key::KEY_BINDING_LABEL;
pub use key::Keypair;
pub use key::validate_x25519_pubkey;
pub use key::verify_key_binding;
pub use key::verify_signature;
pub use mac::derive_mac;
pub use mac::force_locally_administered_unicast;
pub use pairwise::TAG_LEN;
pub use pairwise::fanout_digest;
pub use pairwise::frame_tag;
pub use pairwise::verify_frame_tag;
pub use pairwise::verify_frame_tag_prefix;
pub use revocation_log::REVOCATION_LOG_VERSION;
pub use revocation_log::decode_revocation_log;
pub use revocation_log::encode_revocation_log;
pub use revocation_log::revocation_log_len;
pub use revoke::REVOKE_VERSION;
pub use revoke::RevocationRecord;
pub use revoke::revocation_set_hash;
pub use session::SESSION_ENTROPY_LEN;
pub use session::SessionEntropy;
pub use wg::SignedWgKey;
pub use wg::WG_KEY_SIG_DOMAIN;
pub use wg::WgKeyMsg;
pub use wg_swap::Due;
pub use wg_swap::Handshake;
pub use wg_swap::KeySwap;
pub use wg_swap::MEMBER_QUEUE;
pub use wg_swap::Message;
pub use wg_swap::Mode;
pub use wg_swap::Outgoing;
pub use wg_swap::OwnWgKey;
pub use wg_swap::Received;
pub use wg_swap::SwapStats;
pub use wg_swap::Waiting;

#[cfg(feature = "std")]
pub use authority::Authority;
