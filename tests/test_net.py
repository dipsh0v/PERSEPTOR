"""Outbound requests only reach public hosts, on every hop."""

import pytest
import requests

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
        self.status_code = status
        self.headers = requests.structures.CaseInsensitiveDict(headers or {})
        self._body = body

    @property
    def is_redirect(self):
        return self.status_code in (301, 302, 303, 307, 308)

    def iter_content(self, n):
        yield self._body

    def close(self):
        pass


def test_redirect_to_internal_address_is_blocked(monkeypatch):
    calls = []

    def fake_request(self, method, url, **kw):
        calls.append(url)
        return _Resp(302, {"Location": "http://169.254.169.254/latest/meta-data/"})

    monkeypatch.setattr(requests.Session, "request", fake_request)
    with pytest.raises(BlockedURL):
        fetch("http://8.8.8.8/report")
    assert calls == ["http://8.8.8.8/report"]  # the internal hop was never requested


def test_oversized_response_is_cut(monkeypatch):
    monkeypatch.setattr(requests.Session, "request", lambda self, m, u, **kw: _Resp(200, {}, b"x" * 2048))
    with pytest.raises(BlockedURL):
        fetch("http://8.8.8.8/big", max_bytes=1024)


def test_redirect_loop_stops(monkeypatch):
    monkeypatch.setattr(requests.Session, "request", lambda self, m, u, **kw: _Resp(302, {"Location": "http://8.8.8.8/again"}))
    with pytest.raises(BlockedURL):
        fetch("http://8.8.8.8/start")
    assert net.MAX_REDIRECTS == 5
