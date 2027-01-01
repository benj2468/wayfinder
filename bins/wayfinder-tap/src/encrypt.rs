//! End-to-end encryption on the TAP (design 70): [`wayfinder_encrypt`] between
//! the host and the router, and the part that keeps it in step with the mesh.

use std::collections::HashSet;
use std::collections::VecDeque;
use std::convert::Infallible;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::MutexGuard;
use std::sync::PoisonError;
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::Notify;
use tokio::time::Instant;
use tokio::time::MissedTickBehavior;
use wayfinder::interfaces::frame::Mac;
use wayfinder::wayfinder_auth::Keypair;
use wayfinder_driver::FrameIo;
use wayfinder_encrypt::Encryptor;
use wayfinder_encrypt::MeshView;
use wayfinder_encrypt::OwnIdentity;
use wayfinder_encrypt::ToMesh;

/// How often the engine's timers run.
const TICK_EVERY: Duration = Duration::from_millis(250);

/// How many ticks pass between looks at the members: a second, the longest a
/// revoked node's session outlives the revocation's arrival here.
const TICKS_PER_SYNC: u32 = 4;

/// The most frames of the engine's own waiting for the driver.
const QUEUE: usize = 1024;

struct State {
    engine: Encryptor,
    /// Frames for the router that the host did not just send: handshakes,
    /// answers, and frames that waited for a session.
    to_mesh: VecDeque<ToMesh>,
}

/// The engine, shared by the TAP wrapper and [`run`].
pub struct Shared {
    state: Mutex<State>,
    wake: Notify,
    start: Instant,
}

impl Shared {
    /// Wrap `engine`.
    pub fn new(engine: Encryptor) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State {
                engine,
                to_mesh: VecDeque::new(),
            }),
            wake: Notify::new(),
            start: Instant::now(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn queue(&self, state: &mut State, frames: Vec<ToMesh>) {
        if frames.is_empty() {
            return;
        }
        state.to_mesh.extend(frames);
        let over = state.to_mesh.len().saturating_sub(QUEUE);
        state.to_mesh.drain(..over);
        self.wake.notify_one();
    }
}

/// The host device, with its unicast sealed on the way to the mesh and opened
/// on the way back.
pub struct Encrypted<F> {
    /// The host device.
    pub inner: F,
    /// The engine.
    pub shared: Arc<Shared>,
}

#[async_trait]
impl<F: FrameIo> FrameIo for Encrypted<F> {
    /// Not offered: a sealed frame cannot be returned without the node it is
    /// for.
    async fn recv(&self, _: &mut [u8]) -> std::io::Result<usize> {
        Err(std::io::ErrorKind::Unsupported.into())
    }

    async fn recv_to(&self, buf: &mut [u8]) -> std::io::Result<(usize, Option<Mac>)> {
        loop {
            let queued = self.shared.lock().to_mesh.pop_front();
            if let Some(ToMesh { to, bytes: frame }) = queued {
                match buf.get_mut(..frame.len()) {
                    Some(slot) => {
                        slot.copy_from_slice(&frame);
                        return Ok((frame.len(), to));
                    }
                    None => {
                        tracing::debug!(len = frame.len(), "drop: frame larger than the buffer");
                        continue;
                    }
                }
            }
            tokio::select! {
                n = self.inner.recv(buf) => {
                    let n = n?;
                    let host = {
                        let mut state = self.shared.lock();
                        let now = self.shared.start.elapsed();
                        let out = state.engine.from_host(now, &buf[..n]);
                        self.shared.queue(&mut state, out.mesh);
                        out.host
                    };
                    for frame in host {
                        self.inner.send(&frame).await?;
                    }
                }
                () = self.shared.wake.notified() => {}
            }
        }
    }

    async fn send(&self, frame: &[u8]) -> std::io::Result<usize> {
        let host = {
            let mut state = self.shared.lock();
            let now = self.shared.start.elapsed();
            let out = state.engine.from_mesh(now, frame);
            self.shared.queue(&mut state, out.mesh);
            out.host
        };
        for f in host {
            self.inner.send(&f).await?;
        }
        Ok(frame.len())
    }
}

/// Follow the mesh and run the engine's timers for as long as the node runs.
/// `read` copies what the engine needs out of the router.
pub async fn run<F: Future<Output = MeshView>>(
    shared: Arc<Shared>,
    mut read: impl FnMut() -> F,
) -> Infallible {
    let mut ticks = tokio::time::interval(TICK_EVERY);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut n = 0u32;
    loop {
        ticks.tick().await;
        let view = match n.is_multiple_of(TICKS_PER_SYNC) {
            true => Some(read().await),
            false => None,
        };
        n = n.wrapping_add(1);
        let mut state = shared.lock();
        if let Some(view) = view {
            state.engine.sync(&view);
        }
        let out = state.engine.tick(shared.start.elapsed());
        shared.queue(&mut state, out.mesh);
    }
}

/// What the engine is told, from what was copied out of the router: members it has verified an advert from
/// and still has a route record for, which ends when their adverts time out.
pub fn view(
    own_mac: Mac,
    seed: Option<[u8; 32]>,
    mesh: Option<(
        wayfinder::wayfinder_auth::TrustAnchor,
        [u8; 32],
        Vec<wayfinder::wayfinder_auth::VerifiedCert>,
    )>,
    originators: HashSet<Mac>,
) -> MeshView {
    let Some((anchor, own_ed_pubkey, members)) = mesh else {
        return MeshView::default();
    };
    MeshView {
        own: seed
            .filter(|s| {
                let k = Keypair::from_seed(s);
                k.derived_mac() == own_mac && k.ed_pubkey() == own_ed_pubkey
            })
            .map(|seed| OwnIdentity { seed, mesh: anchor }),
        members: members
            .into_iter()
            .filter(|c| originators.contains(&c.mac))
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wayfinder::wayfinder_auth::Authority;
    use wayfinder::wayfinder_auth::Clocked;

    /// A member whose route record is gone has timed out. A seed the node's
    /// certificate is not for is no identity.
    #[test]
    fn timed_out_members_and_a_wrong_seed_are_left_out() {
        let authority = Authority::from_seed(&[1; 32], 7);
        let cert = |seed: u8| {
            let k = Keypair::from_seed(&[seed; 32]);
            let c = authority.issue_cert(k.derived_mac(), k.ed_pubkey(), k.x_pubkey(), 0, 1000);
            authority
                .trust_anchor()
                .verify_cert(&c, Clocked::At(1))
                .unwrap()
        };
        let own = cert(2);
        let mesh = (
            authority.trust_anchor(),
            own.ed_pubkey,
            vec![cert(3), cert(4)],
        );
        let heard = HashSet::from([cert(3).mac]);
        let got = view(own.mac, Some([2; 32]), Some(mesh.clone()), heard.clone());
        assert!(got.own.is_some());
        assert_eq!(got.members, [cert(3)]);
        assert!(
            view(own.mac, Some([3; 32]), Some(mesh), heard)
                .own
                .is_none()
        );
    }
}
