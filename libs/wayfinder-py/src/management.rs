//! `PyManagementServer`: a thin PyO3 shim over
//! [`wayfinder_server::PolledServer`].

use core::time::Duration;
use std::net::SocketAddr;
use std::os::fd::AsFd;
use std::os::fd::AsRawFd;

use pyo3::exceptions::PyOSError;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use wayfinder_server::PolledServer;

use crate::auth::PyKeypair;
use crate::driver::PyDriver;

/// One node's management API on a TCP port, for `wayfinderctl` and the
/// dashboards.
///
/// Connections are accepted, encrypted and authorized in the background.
/// Their requests wait until the simulation calls
/// [`serve`](PyManagementServer::serve), so a router is only ever touched by
/// the thread that drives it.
#[pyclass(module = "wayfinder_py")]
pub struct PyManagementServer {
    /// `None` once closed.
    inner: Option<PolledServer>,
}

impl PyManagementServer {
    fn open(&self) -> PyResult<&PolledServer> {
        self.inner.as_ref().ok_or_else(closed)
    }
}

fn closed() -> PyErr {
    PyValueError::new_err("the management server is closed")
}

#[pymethods]
impl PyManagementServer {
    /// Listen on `address` (`"127.0.0.1:7700"`; port 0 picks a free one) as
    /// the node whose identity is `keypair`, whose holder may make any
    /// request. Raises `ValueError` for an address that is not `IP:PORT` and
    /// `OSError` for one that cannot be listened on.
    #[new]
    fn new(py: Python<'_>, keypair: &PyKeypair, address: &str) -> PyResult<Self> {
        let address: SocketAddr = address
            .parse()
            .map_err(|e| PyValueError::new_err(format!("{address:?} is not IP:PORT: {e}")))?;
        let seed = keypair.seed_bytes();
        let server = py
            .detach(|| PolledServer::bind(address, seed))
            .map_err(|e| PyOSError::new_err(format!("{e:#}")))?;
        Ok(Self {
            inner: Some(server),
        })
    }

    /// The `IP:PORT` it listens on.
    #[getter]
    fn address(&self) -> PyResult<String> {
        Ok(self.open()?.local_addr().to_string())
    }

    /// A descriptor that is readable while a request is waiting.
    fn fileno(&self) -> PyResult<i32> {
        Ok(self.open()?.as_fd().as_raw_fd())
    }

    /// Answer every waiting request from `driver`'s router, as of `now_ms` on
    /// the clock its ticks use, and return how many there were. Never blocks.
    fn serve(&mut self, driver: &mut PyDriver, now_ms: u64) -> PyResult<usize> {
        let server = self.inner.as_mut().ok_or_else(closed)?;
        Ok(driver.serve_management(server, Duration::from_millis(now_ms)))
    }

    /// Drop the connections with a request waiting, as a node that is powered
    /// off does, and return how many there were. Never blocks.
    fn refuse(&mut self) -> PyResult<usize> {
        Ok(self.inner.as_mut().ok_or_else(closed)?.refuse())
    }

    /// Stop listening and drop every connection. Closing twice is harmless.
    fn close(&mut self, py: Python<'_>) {
        let server = self.inner.take();
        py.detach(|| drop(server));
    }
}
