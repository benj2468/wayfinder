//! `PyDriver` — a thin PyO3 shim over `wayfinder_tick_driver::Driver`.

use core::time::Duration;
use std::sync::Arc;

use interfaces::frame::LinkFrame;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use wayfinder::EgressInterface;
use wayfinder::auth::OgmAuth;
use wayfinder::config::TrickleConfig;
use wayfinder::link::LinkSpeed;
use wayfinder_alarm::SharedBoard;
use wayfinder_alarm::with_board;
use wayfinder_server::PolledServer;
use wayfinder_tick_driver::Driver;
use zerocopy::FromBytes;

use crate::auth::PyKeypair;
use crate::auth::PyMembershipCert;
use crate::auth::PyRevocationRecord;
use crate::auth::PyTrustAnchor;
use crate::errors::MalformedFrameError;
use crate::state::PyLinkQualityRecord;
use crate::state::PyOriginatorRecord;
use crate::types::PyEgressInterface;
use crate::types::PyLinkFeatures;
use crate::types::PyLinkMetrics;
use crate::types::PyMac;

/// A tick-based, queue-backed wayfinder router. Push received frames onto
/// whichever interface index carried them
/// ([`push_rx`](PyDriver::push_rx)), optionally queue host-originated data
/// ([`queue_local_send`](PyDriver::queue_local_send)), call
/// [`tick`](PyDriver::tick) once per simulation step, then drain whatever
/// landed in each interface's egress queue
/// ([`poll_egress`](PyDriver::poll_egress)) or the local-delivery queue
/// ([`poll_local`](PyDriver::poll_local)).
#[pyclass(module = "wayfinder_py")]
pub struct PyDriver {
    inner: Driver,
    /// The most recent `now` passed to [`tick`](PyDriver::tick), reused by
    /// read-only introspection methods (e.g.
    /// [`get_egress_interface`](PyDriver::get_egress_interface)) that need a
    /// current time but aren't themselves driven by the simulation step.
    last_now: Duration,
    /// The alarms this node has raised. A real node has its process's board;
    /// here many nodes share a process, and one board would report every
    /// node's alarms as each one's own.
    alarms: Arc<SharedBoard>,
}

impl PyDriver {
    /// Answer what is waiting on `server` as this node, as of `now`, and
    /// return how many answers that was.
    pub(crate) fn serve_management(&mut self, server: &mut PolledServer, now: Duration) -> usize {
        let epoch_unix = self.inner.epoch_unix();
        with_board(&self.alarms, || {
            server.serve(self.inner.router_mut(), now, epoch_unix)
        })
    }
}

#[pymethods]
impl PyDriver {
    /// Build a driver for `mac` with `len(trickle)` interfaces. `trickle[idx]`
    /// is that interface's `(i_min_ms, i_max_ms)` adaptive OGM schedule;
    /// `features[idx]` its participation gates, defaulting to full
    /// participation for any interface `features` doesn't cover; `names[idx]`
    /// its display name for the management API, left unnamed when absent.
    #[new]
    #[pyo3(signature = (mac, trickle, features=None, names=None))]
    fn new(
        mac: PyMac,
        trickle: Vec<(u64, u64)>,
        features: Option<Vec<PyLinkFeatures>>,
        names: Option<Vec<String>>,
    ) -> Self {
        let trickle: Vec<TrickleConfig> = trickle
            .into_iter()
            .map(|(i_min_ms, i_max_ms)| TrickleConfig { i_min_ms, i_max_ms })
            .collect();
        let features: Vec<wayfinder::features::LinkFeatures> = features
            .unwrap_or_default()
            .into_iter()
            .map(Into::into)
            .collect();
        let names = names.unwrap_or_default();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        Self {
            inner: Driver::new(mac.0, &trickle, &features, &names),
            last_now: Duration::ZERO,
            alarms: Arc::new(SharedBoard::new()),
        }
    }

    /// The number of mesh interfaces this driver was constructed with.
    fn num_interfaces(&self) -> usize {
        self.inner.num_interfaces()
    }

    /// Enqueue a frame received on interface `idx` (with its carrier's
    /// physical-layer `metrics`, defaulting to all-`None`), processed on the
    /// next [`tick`](Self::tick). Raises `MalformedFrameError` if `frame`
    /// doesn't parse as a well-formed on-wire link frame.
    #[pyo3(signature = (idx, frame, metrics=None))]
    fn push_rx(
        &mut self,
        idx: usize,
        frame: &[u8],
        metrics: Option<PyLinkMetrics>,
    ) -> PyResult<()> {
        let metrics = metrics.unwrap_or_default().into();
        self.inner.push_rx(idx, metrics, frame).map_err(|_| {
            MalformedFrameError::new_err("frame does not parse as a well-formed on-wire link frame")
        })
    }

    /// Enqueue host-originated data destined for `dest` (or
    /// `PyMac.BROADCAST` to flood), processed on the next
    /// [`tick`](Self::tick).
    fn queue_local_send(&mut self, dest: PyMac, payload: &[u8]) {
        self.inner.queue_local_send(dest.0, payload);
    }

    /// Tell each interface how fast it is (`"slow"`, `"medium"` or `"fast"`)
    /// and make this node wait a random time before it re-floods another
    /// node's OGM, as every real node does (design 61). Off until called.
    ///
    /// From then on, also [`tick`](Self::tick) when
    /// [`next_reflood_ms`](Self::next_reflood_ms) comes due. Raises
    /// `ValueError` for any other speed.
    fn pace_refloods(&mut self, speeds: Vec<String>) -> PyResult<()> {
        let speeds = speeds
            .iter()
            .map(|speed| match speed.as_str() {
                "slow" => Ok(LinkSpeed::Slow),
                "medium" => Ok(LinkSpeed::Medium),
                "fast" => Ok(LinkSpeed::Fast),
                other => Err(PyValueError::new_err(format!(
                    "speed {other:?} is not one of \"slow\", \"medium\", \"fast\""
                ))),
            })
            .collect::<PyResult<Vec<_>>>()?;
        self.inner.pace_refloods(&speeds);
        Ok(())
    }

    /// Milliseconds from the last tick until the next waiting re-flood is due,
    /// or `None` when none waits.
    fn next_reflood_ms(&self) -> Option<f64> {
        self.inner
            .next_reflood_after(self.last_now)
            .map(|after| after.as_secs_f64() * 1000.0)
    }

    /// Non-blocking: drain every currently queued received frame and local
    /// send, run whatever per-interface OGM maintenance is due as of
    /// `now_ms`, and stage the results for `poll_egress`/`poll_local`. Call
    /// once per simulation step. `now_ms` may be fractional; raises
    /// `ValueError` if it is negative or not finite.
    fn tick(&mut self, now_ms: f64) -> PyResult<()> {
        self.last_now = Duration::try_from_secs_f64(now_ms / 1000.0)
            .map_err(|e| PyValueError::new_err(format!("now_ms {now_ms}: {e}")))?;
        with_board(&self.alarms, || self.inner.tick(self.last_now));
        Ok(())
    }

    /// Take back `frame`, one [`poll_egress`](Self::poll_egress) returned that
    /// will not be sent, so this node does not count it as lost by the
    /// neighbour it was for. Raises `MalformedFrameError` if `frame` doesn't
    /// parse as an on-wire link frame.
    fn void_sent(&mut self, frame: &[u8]) -> PyResult<()> {
        let frame = LinkFrame::ref_from_bytes(frame).map_err(|_| {
            MalformedFrameError::new_err("frame does not parse as a well-formed on-wire link frame")
        })?;
        if let Some(auth) = self.inner.router_mut().auth_mut() {
            auth.void_directed_sent(frame.dst, &frame.payload);
        }
        Ok(())
    }

    /// Pop the next frame staged for transmission on interface `idx`, if any
    /// (on-wire bytes, ready to hand to whatever carries that interface).
    fn poll_egress<'py>(&mut self, py: Python<'py>, idx: usize) -> Option<Bound<'py, PyBytes>> {
        self.inner
            .poll_egress(idx)
            .map(|bytes| PyBytes::new(py, &bytes))
    }

    /// Pop the next payload delivered to the local host, if any.
    fn poll_local<'py>(&mut self, py: Python<'py>) -> Option<Bound<'py, PyBytes>> {
        self.inner
            .poll_local()
            .map(|bytes| PyBytes::new(py, &bytes))
    }

    /// Every known destination and its candidate paths, in no particular
    /// order (the table is keyed by MAC for O(1) lookup).
    ///
    /// Read-only: building a snapshot must not perturb the run it describes,
    /// since feature extraction happens alongside a live simulation.
    fn originator_table(&self) -> Vec<PyOriginatorRecord> {
        self.inner
            .router()
            .originator_table()
            .map(|r| PyOriginatorRecord::project(r, self.last_now))
            .collect()
    }

    /// Per-`(neighbor, interface)` local link-quality estimates.
    ///
    /// Populated for every neighbor/interface pair a frame has been received
    /// on, whether or not that frame carried `LinkMetrics` — a caller that
    /// never passes `metrics` to [`push_rx`](Self::push_rx) still gets one
    /// entry per pair, with `ewma_quality` set to `None` rather than the row
    /// being absent. `None` means the link was never measurable, which is
    /// distinct from a radio reporting a genuine `Some(0)`.
    fn link_quality_records(&self) -> Vec<PyLinkQualityRecord> {
        self.inner
            .router()
            .link_quality_records()
            .iter()
            .map(PyLinkQualityRecord::from)
            .collect()
    }

    /// Give this boot its epoch, which starts delivery tracking on every
    /// interface with `track_data` on (design 46). Use a higher one at every
    /// reboot of the same node: a destination refuses an older one. Raises
    /// `ValueError` on a second call.
    fn set_boot_epoch(&mut self, epoch: u32) -> PyResult<()> {
        self.inner
            .router_mut()
            .set_boot_epoch(epoch)
            .map_err(|_| PyValueError::new_err("the boot epoch is already set"))
    }

    /// What this node knows about whether its own traffic arrives, as
    /// `(dest, neighbour, ratio, judged)` for each destination and the
    /// neighbour its frames were handed to. `ratio` is the share of recent
    /// frames confirmed, `None` until enough have been judged.
    fn delivery_ratios(&self) -> Vec<(PyMac, PyMac, Option<f64>, u16)> {
        self.inner
            .router()
            .delivery_by_first_hop(self.last_now)
            .map(|hop| {
                let ratio = hop.ratio.map(|r| f64::from(r) / f64::from(u8::MAX));
                (PyMac(hop.dest), PyMac(hop.first_hop), ratio, hop.judged)
            })
            .collect()
    }

    /// How many originators are reachable directly (best next hop is the
    /// destination itself), as opposed to through a relay.
    fn neighbor_count(&self) -> usize {
        self.inner.router().neighbor_count()
    }

    /// `(used, capacity)` of the originator table. At capacity the
    /// originator that has gone longest without carrying traffic is evicted to
    /// admit a new one, so a saturated table changes what the candidate set means.
    fn originator_occupancy(&self) -> (usize, usize) {
        self.inner.router().originator_occupancy()
    }

    // --- mesh authentication --------------------------------------------

    /// Enable mesh authentication with this node's `keypair`, the
    /// `cert` attesting its membership, and the mesh `anchor` every peer's
    /// credentials are verified against.
    ///
    /// From here the router signs the OGMs it emits and rejects incoming ones
    /// that do not verify — an unsigned OGM, or one signed under a foreign
    /// anchor, never becomes a route. Installing auth deliberately resets
    /// learned routing state: it was learned under a different (or no) trust
    /// regime.
    ///
    /// Pair this with [`set_epoch_unix`](Self::set_epoch_unix). Certificate
    /// validity is judged in unix seconds while `tick` counts monotonic
    /// milliseconds from zero, so without an epoch the auth clock never leaves
    /// 0 and every validity window is judged against the wrong time. Pair it
    /// with [`seed_session`](Self::seed_session) too, or it proves no next hop.
    fn set_auth(&mut self, keypair: &PyKeypair, cert: &PyMembershipCert, anchor: &PyTrustAnchor) {
        self.inner
            .router_mut()
            .set_auth(OgmAuth::new(keypair.to_keypair(), cert.0, anchor.0));
    }

    /// Seed this node's next-hop nonce session with 32 bytes of this boot's
    /// entropy (design 51 §4.4), as a real node does from its RNG at every
    /// boot. A second call is ignored.
    ///
    /// Without it, a node with auth on proves no neighbour and so routes to
    /// nobody, because its nonces would repeat across a reboot (wf-qnp6). The
    /// simulator derives the bytes from its run seed, the node and its boot
    /// count, so a run stays reproducible.
    ///
    /// Raises `ValueError` unless `entropy` is exactly 32 bytes.
    fn seed_session(&mut self, entropy: &[u8]) -> PyResult<()> {
        let bytes: [u8; wayfinder_auth::SESSION_ENTROPY_LEN] =
            entropy.try_into().map_err(|_| {
                PyValueError::new_err(format!(
                    "session entropy must be {} bytes, got {}",
                    wayfinder_auth::SESSION_ENTROPY_LEN,
                    entropy.len()
                ))
            })?;
        self.inner
            .router_mut()
            .seed_session(wayfinder_auth::SessionEntropy::from_random_bytes(bytes));
        Ok(())
    }

    /// Encrypt user data hop by hop from now on (design 70 §3.3), as a node
    /// with `encryption:` set does. `seed` is 32 bytes of this boot's entropy;
    /// `check` still accepts plain data from a neighbour that has never sent a
    /// sealed frame.
    ///
    /// Raises `ValueError` unless `seed` is exactly 32 bytes.
    #[pyo3(signature = (seed, check=false))]
    fn enable_encryption(&mut self, seed: &[u8], check: bool) -> PyResult<()> {
        let seed: [u8; 32] = seed
            .try_into()
            .map_err(|_| PyValueError::new_err("the encryption seed must be 32 bytes"))?;
        let mode = if check {
            wayfinder::linksec::Mode::Check
        } else {
            wayfinder::linksec::Mode::Strict
        };
        self.inner.router_mut().enable_encryption(seed, mode);
        Ok(())
    }

    /// Whether this node holds a nonce session (see
    /// [`seed_session`](Self::seed_session)).
    #[getter]
    fn nonce_session_seeded(&self) -> bool {
        self.inner.router().nonce_session_seeded()
    }

    /// Pin the wall-clock unix time that `tick(0)` corresponds to, so
    /// certificate validity is judged against a real clock while the caller
    /// keeps driving a monotonic `now` from zero. Each `tick` then advances
    /// the auth clock to `epoch_unix + now`.
    fn set_epoch_unix(&mut self, epoch_unix: u64) {
        self.inner.set_epoch_unix(epoch_unix);
    }

    /// Set the fail-closed policy: with `require` true and no certificate
    /// installed, the node goes `auth_locked` — completely inert on the mesh —
    /// rather than falling back to open, unauthenticated operation.
    fn set_require_auth(&mut self, require: bool) {
        self.inner.router_mut().set_require_auth(require);
    }

    /// Whether mesh authentication is installed on this node.
    #[getter]
    fn auth_enabled(&self) -> bool {
        self.inner.router().auth().is_some()
    }

    /// Whether this node is required to authenticate but holds no certificate
    /// — inert on the mesh until one is installed.
    #[getter]
    fn auth_locked(&self) -> bool {
        self.inner.router().auth_locked()
    }

    /// This node's own membership certificate, if auth is enabled.
    fn own_cert(&self) -> Option<PyMembershipCert> {
        self.inner
            .router()
            .auth()
            .map(|auth| PyMembershipCert(*auth.own_cert()))
    }

    /// Ingest a root-signed revocation, returning whether it was newly
    /// recorded. From here the named node's frames are dropped and its routes
    /// purged, and this node re-floods the record on its own OGMs until its
    /// budget is spent. A no-op returning `False` when auth is disabled.
    fn ingest_revocation(&mut self, record: &PyRevocationRecord) -> bool {
        with_board(&self.alarms, || {
            self.inner
                .router_mut()
                .ingest_revocation(&record.0, self.last_now)
        })
    }

    /// Every MAC this node currently enforces a revocation against.
    fn revoked_macs(&self) -> Vec<PyMac> {
        self.inner
            .router()
            .auth()
            .map(|auth| auth.revoked_macs().map(PyMac).collect())
            .unwrap_or_default()
    }

    /// Every neighbor whose membership certificate this node has verified and
    /// cached — the peers it has actually admitted to the mesh, as distinct
    /// from the ones it merely has a route to.
    fn neighbor_macs(&self) -> Vec<PyMac> {
        self.inner
            .router()
            .auth()
            .map(|auth| auth.neighbors().iter().map(|n| PyMac(n.cert.mac)).collect())
            .unwrap_or_default()
    }

    /// The conditions this node has raised and not cleared, each as its kind
    /// and what it is about (a node as colon-separated hex), both as the node
    /// logs them.
    fn alarms(&self) -> Vec<(&'static str, String)> {
        self.alarms
            .snapshot()
            .alarms
            .iter()
            .map(|a| (a.kind.as_str(), a.subject.to_string()))
            .collect()
    }

    /// Whether `mac` currently holds a valid next-hop proof — it answered a
    /// challenge with the pairwise key for the address it claims, recently
    /// enough that the proof has not lapsed.
    ///
    /// Only a proven neighbor can be selected as a next hop, so this is how a
    /// probe tells "still being challenged" apart from "unreachable" when
    /// `best_next_hop` is `None` but `paths` is not empty. Always `True` on an
    /// unauthenticated mesh, which has no pairwise keys to prove with.
    ///
    /// Evaluated at the driver's last-ticked clock, the same instant the
    /// routing tables were last recomputed at.
    fn proof_current(&self, mac: PyMac) -> bool {
        self.inner.router().proof_current(self.last_now, mac.0)
    }

    /// The verified certificate this node holds for neighbor `mac`, if it has
    /// admitted it at all.
    fn neighbor_cert(&self, mac: PyMac) -> Option<PyMembershipCert> {
        self.inner
            .router()
            .auth()?
            .neighbor_cert(mac.0)
            .map(|(cert, _fp)| PyMembershipCert(cert))
    }

    /// The interface(s) this node's traffic *for* originator `dest` leaves
    /// on, if routable — read-only introspection; `tick` already resolves
    /// this internally on the send path.
    ///
    /// Answered by `CentralRouter::resolve_route`, not by
    /// `CentralRouter::get_egress_interface`: the latter takes the mac a frame
    /// is *addressed* to, so for a `dest` that is also a direct neighbour it
    /// names `dest`'s own link even while the route runs through another
    /// neighbour on another interface (#190).
    fn get_egress_interface(&self, dest: PyMac) -> Option<PyEgressInterface> {
        match self.inner.router().resolve_route(self.last_now, dest.0).1 {
            Some(EgressInterface::All) => Some(PyEgressInterface {
                all: true,
                interface: None,
            }),
            Some(EgressInterface::Interface(idx)) => Some(PyEgressInterface {
                all: false,
                interface: Some(idx),
            }),
            None => None,
        }
    }
}
