//! The sliding replay window for one neighbour key.

/// How far behind the highest counter a frame may arrive.
const WIDTH: u32 = 64;

/// Which counters under one key have been seen.
#[derive(Clone, Copy, Default)]
pub(crate) struct Window {
    /// Counters below this were sent before the key was pulled.
    floor: u32,
    high: u32,
    /// Bit `n` is `high - n`; zero until the first frame.
    seen: u64,
}

impl Window {
    /// Whether `counter` is new. Read-only: a forgery must move nothing.
    pub(crate) fn accepts(&self, counter: u32) -> bool {
        if counter < self.floor {
            return false;
        }
        if self.seen == 0 || counter > self.high {
            return true;
        }
        let behind = self.high - counter;
        behind < WIDTH && self.seen & (1 << behind) == 0
    }

    /// Record an authenticated `counter` that [`accepts`](Self::accepts) took.
    pub(crate) fn mark(&mut self, counter: u32) {
        if self.seen == 0 || counter > self.high {
            let ahead = counter - self.high;
            self.seen = self.seen.checked_shl(ahead).unwrap_or(0) | 1;
            self.high = counter;
        } else if self.high - counter < WIDTH {
            self.seen |= 1 << (self.high - counter);
        }
    }

    /// Refuse everything below `floor`. Never lowers it.
    pub(crate) fn raise_floor(&mut self, floor: u32) {
        self.floor = self.floor.max(floor);
    }
}
