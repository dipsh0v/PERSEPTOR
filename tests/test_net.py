"""Outbound requests only reach public hosts, on every hop, at the address that was checked."""

import socket

import pytest

from modules import net
from modules.net import BlockedURL, check_url, fetch


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/",
        "http://169.254.169.254/latest/meta-data/",  # cloud metadata
        "http://10.0.0.5/",
        "http://100.64.0.1/",  # carrier-grade NAT
        "http://[::1]/",
        "http://[::ffff:127.0.0.1]/",  # IPv4-mapped loopback
        "http://[fd00::1]/",
        "http://localhost/",
        "http://224.0.0.1/",
        "file:///etc/passwd",
        "gopher://example.com/",
    ],
)
def test_blocked(url):
    with pytest.raises(BlockedURL):
        check_url(url)


def test_public_ip_allowed():
    assert check_url("http://8.8.8.8/") == "8.8.8.8"


class _Resp:
    def __init__(self, status, headers=None, body=b""):
        self.status = status
        self.headers = headers or {}
        self._body = body

    def stream(self, n):
        yield self._body

    def release_conn(self):
        pass


def _serve(monkeypatch, answer):
    """Replace the network: `answer(url, ip)` returns a _Resp. Returns the list of (url, ip) requested."""
    calls = []

    def fake(method, url, host, ip, headers, timeout):
        calls.append((url, ip))
        return answer(url, ip)

    monkeypatch.setattr(net, "_request", fake)
    return calls


def test_redirect_to_internal_address_is_blocked(monkeypatch):
    calls = _serve(monkeypatch, lambda url, ip: _Resp(302, {"Location": "http://169.254.169.254/latest/meta-data/"}))
    with pytest.raises(BlockedURL):
        fetch("http://8.8.8.8/report")
    assert [u for u, _ in calls] == ["http://8.8.8.8/report"]  # the internal hop was never requested


def test_connection_goes_to_the_checked_address(monkeypatch):
    """DNS rebinding: a second lookup would say 127.0.0.1, but no second lookup is made."""
    answers = iter([[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]])

    def lookup(host, port, **kw):
        try:
            return next(answers)
        except StopIteration:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))]

    monkeypatch.setattr(socket, "getaddrinfo", lookup)
    calls = _serve(monkeypatch, lambda url, ip: _Resp(200, {"Content-Type": "text/html"}, b"<p>ok</p>"))
    page = fetch("https://reports.example/a")
    assert calls == [("https://reports.example/a", "93.184.216.34")]
    assert page.content == b"<p>ok</p>" and page.content_type == "text/html"


def test_redirects_are_recorded(monkeypatch):
    hops = {"http://8.8.8.8/a": _Resp(301, {"Location": "/b"}), "http://8.8.8.8/b": _Resp(200, {}, b"done")}
    _serve(monkeypatch, lambda url, ip: hops[url])
    page = fetch("http://8.8.8.8/a")
    assert page.url == "http://8.8.8.8/b" and page.redirects == ["http://8.8.8.8/a"]


def test_oversized_response_is_cut(monkeypatch):
    _serve(monkeypatch, lambda url, ip: _Resp(200, {}, b"x" * 2048))
    with pytest.raises(BlockedURL):
        fetch("http://8.8.8.8/big", max_bytes=1024)


def test_declared_size_is_checked_before_reading(monkeypatch):
    _serve(monkeypatch, lambda url, ip: _Resp(200, {"Content-Length": str(50 * 1024 * 1024)}))
    with pytest.raises(BlockedURL):
        fetch("http://8.8.8.8/big", max_bytes=1024)


def test_redirect_loop_stops(monkeypatch):
    _serve(monkeypatch, lambda url, ip: _Resp(302, {"Location": "http://8.8.8.8/again"}))
    with pytest.raises(BlockedURL):
        fetch("http://8.8.8.8/start")
    assert net.MAX_REDIRECTS == 5
