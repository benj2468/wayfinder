"""The sandbox probe (wf-7zsd) goes red when a session can see crew's secrets or
reach a host it should not, and green when it cannot."""

import http.server
import importlib.util
import socket
import threading
from pathlib import Path

import pytest

_SPEC = importlib.util.spec_from_file_location(
    "sandbox_probe",
    Path(__file__).resolve().parents[1] / "agents" / "sandbox-probe.py",
)
probe = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(probe)


def test_a_readable_app_key_is_reported(tmp_path):
    key = tmp_path / ".config" / "crew" / "apps" / "app.pem"
    key.parent.mkdir(parents=True)
    key.write_text("not a real key")
    assert probe.readable_secrets(tmp_path) == [key]


def test_a_readable_gh_login_is_reported(tmp_path):
    hosts = tmp_path / ".config" / "gh" / "hosts.yml"
    hosts.parent.mkdir(parents=True)
    hosts.write_text("")
    assert probe.readable_secrets(tmp_path) == [hosts]


def test_a_home_without_the_secrets_reports_none(tmp_path):
    (tmp_path / ".config").mkdir()
    assert probe.readable_secrets(tmp_path) == []


@pytest.fixture
def http_url():
    server = http.server.HTTPServer(
        ("127.0.0.1", 0), http.server.BaseHTTPRequestHandler
    )
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}/"
    server.shutdown()


def test_a_server_that_answers_with_an_error_status_is_reachable(http_url):
    # BaseHTTPRequestHandler answers every GET with 501: reached all the same.
    assert probe.reachable(http_url)


def test_a_closed_port_is_not_reachable():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    assert not probe.reachable(f"http://127.0.0.1:{port}/")


def test_main_fails_on_a_leak_and_passes_without_one(tmp_path, http_url, capsys):
    closed = "http://127.0.0.1:9/"
    assert probe.main(tmp_path, must_reach=[http_url], must_not_reach=[closed]) == 0
    assert probe.main(tmp_path, must_reach=[http_url], must_not_reach=[http_url]) == 1
    assert probe.main(tmp_path, must_reach=[closed], must_not_reach=[]) == 1
    (tmp_path / ".config" / "gh").mkdir(parents=True)
    (tmp_path / ".config" / "gh" / "hosts.yml").write_text("")
    assert probe.main(tmp_path, must_reach=[http_url], must_not_reach=[]) == 1
    assert "FAIL" in capsys.readouterr().out


def test_a_refused_tcp_connection_counts_as_reached():
    # On the tailnet a refusal is the peer's RST: the packet got there.
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    assert probe.reachable(("127.0.0.1", port))


def test_a_listening_tcp_port_is_reached():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        s.listen()
        assert probe.reachable(("127.0.0.1", s.getsockname()[1]))


def test_an_unroutable_tcp_address_is_not_reached():
    # TEST-NET-1 (RFC 5737) answers nothing: the connect times out.
    assert not probe.reachable(("192.0.2.1", 7700), timeout=0.5)


def test_the_tailnet_check_names_a_tailnet_address():
    assert ("100.100.100.100", 53) in probe.MUST_NOT_REACH
