//! [`SendTimeout`]: a mesh link that gives up on a send that never ends.

use core::time::Duration;

use embassy_futures::select::Either;
use embassy_futures::select::select;
use interfaces::frame::LinkFrameData;
use interfaces::frame::Mac;
use interfaces::link::LinkError;
use wayfinder::link::FanOut;
use wayfinder::link::LinkSpeed;
use wayfinder::link::LinkT;
use wayfinder::link::Received;

use crate::Clock;

/// `link`, with every send abandoned after `limit`.
///
/// The driver awaits each send on its own loop, so one that never finishes
/// stops the whole node until it is reset. A radio that is itself a computer, a
/// LoRa module behind a UART for one, can stop answering and do that.
///
/// An abandoned send is dropped where it stands and reported as
/// [`LinkError::Io`]; the next one starts afresh.
pub struct SendTimeout<L, C> {
    link: L,
    clock: C,
    limit: Duration,
}

impl<L: LinkT, C: Clock> SendTimeout<L, C> {
    /// Wrap `link`. `limit` must cover its slowest healthy send: every fragment
    /// of the largest frame.
    pub fn new(link: L, clock: C, limit: Duration) -> Self {
        Self { link, clock, limit }
    }

    /// The wrapped link, for setting it up. A board wraps the link first and
    /// configures it in place, since moving one again costs its size in stack.
    pub fn link_mut(&mut self) -> &mut L {
        &mut self.link
    }
}

impl<L: LinkT, C: Clock + Send> LinkT for SendTimeout<L, C> {
    async fn send(&mut self, origin: Mac, data: &LinkFrameData<'_>) -> Result<usize, LinkError> {
        match select(self.link.send(origin, data), self.clock.sleep(self.limit)).await {
            Either::First(result) => result,
            Either::Second(()) => Err(LinkError::Io),
        }
    }

    fn fan_out(&self) -> Option<FanOut> {
        self.link.fan_out()
    }

    fn speed(&self) -> LinkSpeed {
        self.link.speed()
    }

    async fn recv<'a>(&'a mut self) -> Result<Received<'a>, LinkError> {
        self.link.recv().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::ImmediateClock;
    use crate::tests::RecvClock;

    const FAN_OUT: FanOut = FanOut::broadcast(99);

    /// A radio whose sends finish only if `answers`.
    struct Module {
        answers: bool,
    }

    impl LinkT for Module {
        async fn send(&mut self, _: Mac, data: &LinkFrameData<'_>) -> Result<usize, LinkError> {
            if !self.answers {
                core::future::pending::<()>().await;
            }
            Ok(data.payload.len())
        }

        fn fan_out(&self) -> Option<FanOut> {
            Some(FAN_OUT)
        }

        fn speed(&self) -> LinkSpeed {
            LinkSpeed::Slow
        }

        async fn recv(&mut self) -> Result<Received<'_>, LinkError> {
            Err(LinkError::MalformedFrame)
        }
    }

    const NOW: Duration = Duration::ZERO;
    const LIMIT: Duration = Duration::from_secs(1);

    fn send(link: &mut impl LinkT) -> Result<usize, LinkError> {
        let data = LinkFrameData {
            dst: Mac::BROADCAST,
            protocol: 0x4305,
            payload: &[1, 2, 3],
        };
        embassy_futures::block_on(link.send(Mac([0, 0, 0, 0, 0, 1]), &data))
    }

    #[test]
    fn a_send_that_never_ends_is_an_error() {
        let clock = ImmediateClock { now: NOW };
        let mut link = SendTimeout::new(Module { answers: false }, clock, LIMIT);
        assert!(matches!(send(&mut link), Err(LinkError::Io)));
        // And the link still works once the module does.
        link.link_mut().answers = true;
        assert_eq!(send(&mut link).unwrap(), 3);
    }

    /// What the driver reads of the radio is the radio's own.
    #[test]
    fn everything_else_passes_through() {
        let mut link = SendTimeout::new(Module { answers: true }, RecvClock { now: NOW }, LIMIT);
        assert_eq!(send(&mut link).unwrap(), 3);
        assert_eq!(link.fan_out(), Some(FAN_OUT));
        assert_eq!(link.speed(), LinkSpeed::Slow);
        assert!(matches!(
            embassy_futures::block_on(link.recv()),
            Err(LinkError::MalformedFrame)
        ));
    }
}
