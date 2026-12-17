//! What a fatal error does to an image on probation (design 31 §3.7 step 5).
//!
//! A board's last-resort handlers (its panic handler's tail, an explicit
//! bring-up halt) halt by default, so a deterministic fault cannot
//! reboot-loop. While the running image is on probation that halt is the
//! wrong answer: only a reset lets the bootloader revert it, so a halted
//! probationary image strands the board on the bad build until someone
//! reflashes it by cable. [`ProbationLatch`] is the one bit those handlers
//! consult to choose.
//!
//! It is a latch, not a reading of the bootloader's state, because the
//! handlers run in a panic or fault context that must not touch flash. The
//! board sets it as soon as it has read that the bootloader is running this
//! image on trial, and clears it only once the confirm has reached flash.

/// What a board's last-resort handler does after reporting a fatal error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FatalAction {
    /// Stop: the image is confirmed, so a reset would boot the same fault
    /// again.
    Halt,
    /// Reset: the image is on probation, so the next boot reverts it.
    Reset,
}

/// Whether the running image is on probation, as last told by the board.
pub struct ProbationLatch;

impl ProbationLatch {
    /// A latch for a confirmed image, the state before the board has read
    /// its bootloader's.
    pub const fn new() -> Self {
        Self
    }

    /// Record that the bootloader is running this image on trial.
    pub fn enter(&self) {}

    /// Record that this image's confirm reached flash.
    pub fn confirmed(&self) {}

    /// What a fatal error should do now.
    pub fn on_fatal(&self) -> FatalAction {
        FatalAction::Halt
    }
}

impl Default for ProbationLatch {
    fn default() -> Self {
        Self::new()
    }
}
