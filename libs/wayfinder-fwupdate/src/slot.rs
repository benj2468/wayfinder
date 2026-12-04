//! The contract a board implements over its bootloader.

/// Whether the image now running has been confirmed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunningState {
    /// The bootloader will keep booting this image.
    Confirmed,
    /// This image was just activated and has not been confirmed. A reset
    /// before [`FirmwareSlot::confirm`] reverts to the previous image.
    Probation,
}

/// One board's staging slot and bootloader handshake.
///
/// Offsets are relative to the start of the staging slot, not absolute flash
/// addresses. The [`Updater`](crate::Updater) never writes to a range it has
/// not erased first and never reaches past [`capacity`](Self::capacity), so
/// an implementation may treat either as a caller bug. It erases each page
/// once per staging session, except that a page a failed write touched is
/// erased again when the transfer resumes.
///
/// Design 31 §3.4's sketch had no `erase`. It is here because the same
/// section gives the `Updater` the lazy erase and its high-water mark, and
/// the updater cannot erase through a trait that has no verb for it.
pub trait FirmwareSlot {
    /// What a failed flash or bootloader operation reports.
    type Error;

    /// Bytes the slot can hold. A manifest whose `image_len` is above this
    /// is refused at `Begin`, before anything is erased.
    fn capacity(&self) -> u32;

    /// The slot's erase granularity in bytes. Non-zero.
    fn erase_size(&self) -> u32;

    /// Erase `len` bytes from `offset`. Both are multiples of
    /// [`erase_size`](Self::erase_size), except that the last erase may end
    /// at [`capacity`](Self::capacity) instead.
    fn erase(&mut self, offset: u32, len: u32) -> Result<(), Self::Error>;

    /// Write `bytes` at `offset`, into a range already erased.
    fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Self::Error>;

    /// Read `buf.len()` bytes from `offset`.
    fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), Self::Error>;

    /// Arm the bootloader to try the staged image on the next reset.
    fn arm(&mut self) -> Result<(), Self::Error>;

    /// Confirm the running image, ending probation.
    fn confirm(&mut self) -> Result<(), Self::Error>;

    /// Whether the running image is confirmed or on probation.
    fn running_state(&mut self) -> Result<RunningState, Self::Error>;
}
