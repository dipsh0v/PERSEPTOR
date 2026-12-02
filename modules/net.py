"""
Outbound HTTP for content the user did not write: report pages, their images, references.

Every hop is checked, redirects included: the host must resolve only to public addresses
(`ip.is_global`, which rules out private, loopback, link-local, carrier-grade NAT, multicast,
documentation and IPv4-mapped ranges). Responses are capped in size.

Known gap: the address is checked, then `requests` resolves the name again to connect, so a
DNS server that answers differently the second time (rebinding) is not stopped here. Pinning
the connection to the checked address comes with the httpx-based fetcher.
"""

import ipaddress
import socket
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urljoin, urlparse

import requests

from modules.logging_config import get_logger

logger = get_logger("net")

MAX_REDIRECTS = 5
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


class BlockedURL(ValueError):
    """The URL is not allowed: bad scheme, unresolvable, or points at a non-public address."""


def is_public_ip(ip: ipaddress._BaseAddress) -> bool:
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        ip = mapped
    return ip.is_global and not ip.is_multicast


def check_url(url: str) -> str:
    """Raise BlockedURL unless `url` is http(s) and its host resolves only to public addresses. Returns the host."""
    parsed = urlparse(url)
    if parsed.scheme.lower() not in ("http", "https"):
        raise BlockedURL(f"URL scheme '{parsed.scheme}' is not allowed. Use http or https")
    host = parsed.hostname
    if not host:
        raise BlockedURL("URL must include a hostname")
    try:
        addresses = {ipaddress.ip_address(host)}
    except ValueError:
        try:
            addresses = {ipaddress.ip_address(info[4][0].split("%")[0]) for info in socket.getaddrinfo(host, None)}
        except (socket.gaierror, UnicodeError):
            raise BlockedURL(f"Cannot resolve hostname: {host}")
    blocked = [str(a) for a in addresses if not is_public_ip(a)]
    if blocked:
        logger.warning(f"Blocked request to {host}: resolves to non-public {', '.join(blocked)}")
        raise BlockedURL("URL points to a restricted network address")
    return host


def host_is_public(host: str) -> bool:
    try:
        check_url(f"http://{host}/")
        return True
    except BlockedURL:
        return False


@dataclass
class Fetched:
    url: str  # after redirects
    status: int
    headers: requests.structures.CaseInsensitiveDict
    content: bytes

    @property
    def content_type(self) -> str:
        return self.headers.get("Content-Type", "").split(";")[0].strip().lower()


def fetch(
    url: str,
    *,
    method: str = "GET",
    max_bytes: int = 15 * 1024 * 1024,
    timeout: float = 30,
    headers: Optional[dict] = None,
) -> Fetched:
    """Request `url`, following redirects only to public hosts, reading at most `max_bytes`."""
    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT, **(headers or {})})
    current = url
    for _ in range(MAX_REDIRECTS + 1):
        check_url(current)
        resp = session.request(method, current, allow_redirects=False, stream=True, timeout=timeout)
        if resp.is_redirect and resp.headers.get("Location"):
            current = urljoin(current, resp.headers["Location"])
            resp.close()
            continue
        declared = resp.headers.get("Content-Length")
        if declared and declared.isdigit() and int(declared) > max_bytes:
            resp.close()
            raise BlockedURL(f"Response is {int(declared) // 1024} KB, over the {max_bytes // 1024} KB limit")
        body = b""
        if method != "HEAD":
            for chunk in resp.iter_content(64 * 1024):
                body += chunk
                if len(body) > max_bytes:
                    resp.close()
                    raise BlockedURL(f"Response is over the {max_bytes // 1024} KB limit")
        resp.close()
        return Fetched(url=current, status=resp.status_code, headers=resp.headers, content=body)
    raise BlockedURL(f"Too many redirects (more than {MAX_REDIRECTS})")
