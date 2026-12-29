//! The browser sandbox's simulation engine (design 42, phase 1).
//!
//! Every node is a real [`wayfinder_tick_driver::Driver`] — the same routing
//! code the boards run. Only the *world* around them is modelled here, as a
//! port of the Python simulator's (`sim/src/wayfinder_sim/`):
//!
//! - **Clock.** A binary-heap event queue on a virtual clock. Each node ticks
//!   every `i_min / 4` ms, clamped to `[10, 1000]`, on a phase of its own
//!   (`scenario.py`'s `_TICK_INTERVAL_DIVISOR` and `_tick_proc`).
//! - **Channel.** Free-space path loss with Gaussian fading, a logistic
//!   delivery waterfall and a hard range cut-off
//!   (`channel.py`'s `FreeSpacePathLoss.evaluate`).
//! - **Medium.** Fixed-rate airtime, one frame at a time per radio with a
//!   bounded queue, collisions with capture and half-duplex
//!   (`medium.py`'s `Medium`/`FixedRate`, `scenario.py`'s `_reception_proc`).
//! - **Listen before talk, with retries**, if the scenario's `radio.csma` asks
//!   for it (`medium.py`'s `Csma`, design 56).
//! - **Jammers.** Continuous noise sources in a time window, summed into the
//!   same capture test (`interference.py`'s `Jammer`).
//! - **Streams.** Constant-rate, sequence-numbered packets, with the payload
//!   `traffic.py`'s `encode_payload` sends, so delivery is counted from
//!   packets that arrived.
//! - **Events.** Kill a node, or revive it with a fresh router
//!   (`scenario.py`'s `fail_node`).
//!
//! Two things a scenario file does not carry, because the caller supplies them:
//!
//! - **Signed runs** ([`Engine::signed`]). Every node holds a certificate from
//!   one mesh root and refuses frames from anyone else.
//! - **Attackers** ([`Engine::add_attacker`]). Radios with no router behind
//!   them, which hear what reaches them, jam, move, and send any bytes. The
//!   attack game (`benj2468/wayfinder-game`) plays bots through them.
//!
//! Every random draw comes from one seeded, portable generator and every
//! transcendental from `libm`, so a seed reproduces bit-for-bit on any
//! machine. [`Engine::new`] validates its scenario; nothing after it panics.
//!
//! [`trace`] runs a scenario file on the host and prints its state over time
//! (the `sandbox-trace` binary), to compare with the Python simulator (design 42
//! §5). [`web`] is the handle the browser page drives
//! it through, exported to JS by `wasm-bindgen` on `wasm32` (§3.4).

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod credentials;
pub mod csma;
mod engine;
mod radio;
mod rng;
pub mod scenario;
pub mod trace;
pub mod web;

pub use engine::Engine;
pub use engine::Heard;
pub use engine::LinkView;
pub use engine::NodeView;
pub use engine::Snapshot;
pub use engine::StreamView;
pub use scenario::Scenario;
pub use scenario::ScenarioError;
