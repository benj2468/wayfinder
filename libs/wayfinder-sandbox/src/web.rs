//! The page's handle on the engine (design 42 §3.4): [`Sandbox`] is the one
//! type `wasm-bindgen` exports to the browser.
//!
//! Everything crosses the JS boundary as a string or a JS number (`f64`), so
//! the page needs no generated TypeScript types and no serde bridge: a
//! scenario goes in as the same JSON file `sandbox-trace` reads, and a
//! snapshot comes out as the same JSON it prints. A `u64` would arrive in JS
//! as a `BigInt`, which the page's arithmetic cannot mix with its numbers,
//! hence the `f64` clock; every time it carries is at most 600 000 ms, far
//! inside an `f64`'s exact integers.
//!
//! The binding attributes apply only on `wasm32`, so on the host this is a
//! plain Rust type the tests drive directly, and the host build carries no
//! `wasm-bindgen`.

#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::wasm_bindgen;

use crate::Engine;
use crate::Scenario;
use crate::ScenarioError;

/// A running sandbox, as the page's worker holds it.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub struct Sandbox {
    engine: Engine,
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
impl Sandbox {
    /// Build a sandbox from a scenario document (schema 1). `seed`, if given,
    /// replaces the file's, exactly as editing the file would: the page's seed
    /// box reruns one preset without rewriting it. A `u32` because a JS number
    /// holds one exactly, where a `u64` seed would not.
    ///
    /// Fails with the engine's reason (which names the offending field),
    /// thrown in JS as a string the page shows as-is.
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen(constructor))]
    pub fn new(json: &str, seed: Option<u32>) -> Result<Sandbox, String> {
        let mut scenario: Scenario = serde_json::from_str(json)
            .map_err(|e| ScenarioError(format!("not a valid scenario: {e}")).0)?;
        if let Some(seed) = seed {
            scenario.seed = u64::from(seed);
        }
        let engine = Engine::new(&scenario).map_err(|e| e.0)?;
        Ok(Self { engine })
    }

    /// Build a sandbox whose nodes sign what they send and refuse outsiders
    /// ([`Engine::signed`]). `secret` is 64 hexadecimal digits.
    pub fn signed(json: &str, secret: &str) -> Result<Sandbox, String> {
        let scenario = Scenario::from_json(json).map_err(|e| e.0)?;
        let secret = secret_from_hex(secret).ok_or("the secret is not 64 hexadecimal digits")?;
        let engine = Engine::signed(&scenario, &secret).map_err(|e| e.0)?;
        Ok(Self { engine })
    }

    /// Advance the virtual clock to `t_ms`, truncated to a whole millisecond
    /// and capped at the run's end. Any JS number is safe: `NaN`, a negative
    /// or `-Infinity` is a target in the past and does nothing, and
    /// `Infinity` runs to the end. (Rust's float-to-int cast saturates, so
    /// none of them can wrap.)
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen(js_name = runUntil))]
    pub fn run_until(&mut self, t_ms: f64) {
        self.engine.run_until(t_ms as u64);
    }

    /// Add an attacker's radio and return its number
    /// ([`Engine::add_attacker`]).
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen(js_name = addAttacker))]
    pub fn add_attacker(&mut self, x: f64, y: f64, power_dbm: f64) -> Result<usize, String> {
        self.engine.add_attacker(x, y, power_dbm).map_err(|e| e.0)
    }

    /// Move an attacker, at once ([`Engine::move_attacker`]).
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen(js_name = moveAttacker))]
    pub fn move_attacker(&mut self, attacker: usize, x: f64, y: f64) -> Result<(), String> {
        self.engine.move_attacker(attacker, x, y).map_err(|e| e.0)
    }

    /// Have an attacker send `frame` now, and return its time on the air in
    /// microseconds, or 0 if it was not sent ([`Engine::attacker_send`]).
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen(js_name = attackerSend))]
    pub fn attacker_send(&mut self, attacker: usize, frame: &[u8]) -> f64 {
        self.engine.attacker_send(attacker, frame).unwrap_or(0) as f64
    }

    /// Have an attacker make noise for `duration_ms` from now, and return
    /// whether it did ([`Engine::attacker_jam`]).
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen(js_name = attackerJam))]
    pub fn attacker_jam(&mut self, attacker: usize, duration_ms: f64) -> bool {
        self.engine
            .attacker_jam(attacker, (duration_ms * 1000.0) as u64)
    }

    /// The frames an attacker has received since this was last asked, oldest
    /// first, as JSON: `[[at_us, rssi_dbm, "frame in hexadecimal"], …]`.
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen(js_name = takeHeard))]
    pub fn take_heard(&mut self, attacker: usize) -> String {
        let heard: Vec<_> = self
            .engine
            .take_heard(attacker)
            .into_iter()
            .map(|h| (h.at_us, h.rssi_dbm, to_hex(&h.frame)))
            .collect();
        // Integers and strings only, as in `snapshot`.
        serde_json::to_string(&heard).unwrap_or_else(|_| "[]".into())
    }

    /// The virtual clock, in milliseconds.
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen(js_name = nowMs))]
    pub fn now_ms(&self) -> f64 {
        self.engine.now_ms() as f64
    }

    /// When the run ends (the scenario's `duration_s`), in milliseconds.
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen(js_name = endMs))]
    pub fn end_ms(&self) -> f64 {
        self.engine.end_ms() as f64
    }

    /// Whether the clock has reached the end, so the page stops its loop.
    pub fn finished(&self) -> bool {
        self.engine.now_ms() >= self.engine.end_ms()
    }

    /// The engine's [`Snapshot`](crate::Snapshot) now, as JSON: the same
    /// object `sandbox-trace` prints one of per line.
    pub fn snapshot(&self) -> String {
        // A `Snapshot` is strings, integers, options and vectors, with no
        // map keys and no floats, so serialising it cannot fail; "null"
        // would be a page that draws nothing rather than a trapped worker.
        serde_json::to_string(&self.engine.snapshot()).unwrap_or_else(|_| "null".into())
    }
}

fn to_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .flat_map(|b| [b >> 4, b & 15])
        .filter_map(|digit| char::from_digit(u32::from(digit), 16))
        .collect()
}

fn secret_from_hex(hex: &str) -> Option<[u8; 32]> {
    let digits = hex.as_bytes();
    let mut secret = [0u8; 32];
    if digits.len() != 2 * secret.len() {
        return None;
    }
    let (pairs, _) = digits.as_chunks::<2>();
    for (byte, &[hi, lo]) in secret.iter_mut().zip(pairs) {
        let digit = |c: u8| char::from(c).to_digit(16);
        // Two digits of at most 15 each fit a byte.
        *byte = (digit(hi)? * 16 + digit(lo)?) as u8;
    }
    Some(secret)
}
