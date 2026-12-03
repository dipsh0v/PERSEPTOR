"""
Outbound HTTP for content the user did not write: report pages, their images, references.

Every hop is checked, redirects included: the host must resolve only to public addresses
(`ip.is_global`, which rules out private, loopback, link-local, carrier-grade NAT, multicast,
documentation and IPv4-mapped ranges). The connection then goes to the address that was checked,
not to a second lookup of the name, so a DNS server that answers differently the second time
(rebinding) cannot steer it inside. TLS still verifies the certificate against the hostname.
Responses are capped in size.

Proxies from the environment are not used: a proxy would make the connection, so the address
check would no longer cover it.
"""

import ipaddress
import socket
from dataclasses import dataclass, field
from typing import List, Optional, Tuple
from urllib.parse import urljoin, urlparse, urlunparse

import certifi
import urllib3

from modules.logging_config import get_logger

logger = get_logger("net")

MAX_REDIRECTS = 5
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
DEFAULT_HEADERS = {
    "User-Agent": USER_AGENT,
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,application/pdf;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Accept-Encoding": "gzip, deflate",
}
_REDIRECTS = (301, 302, 303, 307, 308)


class BlockedURL(ValueError):
    """The URL is not allowed: bad scheme, unresolvable, or points at a non-public address."""


def is_public_ip(ip: ipaddress._BaseAddress) -> bool:
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        ip = mapped
    return ip.is_global and not ip.is_multicast


def resolve(url: str) -> Tuple[str, List[str]]:
    """(host, addresses) for an http(s) URL whose host resolves only to public addresses; else BlockedURL."""
    parsed = urlparse(url)
    if parsed.scheme.lower() not in ("http", "https"):
        raise BlockedURL(f"URL scheme '{parsed.scheme}' is not allowed. Use http or https")
    host = parsed.hostname
    if not host:
        raise BlockedURL("URL must include a hostname")
    try:
        addresses = [ipaddress.ip_address(host)]
    except ValueError:
        try:
            found = socket.getaddrinfo(host, parsed.port or None, proto=socket.IPPROTO_TCP)
        except (socket.gaierror, UnicodeError):
            raise BlockedURL(f"Cannot resolve hostname: {host}")
        addresses = list(dict.fromkeys(ipaddress.ip_address(info[4][0].split("%")[0]) for info in found))
    blocked = [str(a) for a in addresses if not is_public_ip(a)]
    if blocked:
        logger.warning(f"Blocked request to {host}: resolves to non-public {', '.join(blocked)}")
        raise BlockedURL("URL points to a restricted network address")
    # IPv4 first: more hosts serve it reliably.
    return host, [str(a) for a in sorted(addresses, key=lambda a: a.version)]


def check_url(url: str) -> str:
    """Raise BlockedURL unless `url` is http(s) on a public host. Returns the host."""
    return resolve(url)[0]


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
    headers: dict = field(default_factory=dict)  # lower-case names
    content: bytes = b""
    redirects: List[str] = field(default_factory=list)  # every URL before `url`, in order

    @property
    def content_type(self) -> str:
        return self.headers.get("content-type", "").split(";")[0].strip().lower()


def _request(method: str, url: str, host: str, ip: str, headers: dict, timeout: float):
    """One request to `url`, connected to `ip`. Returns an unread urllib3 response (streamed)."""
    parsed = urlparse(url)
    https = parsed.scheme.lower() == "https"
    port = parsed.port or (443 if https else 80)
    common = dict(port=port, timeout=urllib3.Timeout(connect=10, read=timeout), retries=False, maxsize=1)
    if https:
        pool = urllib3.HTTPSConnectionPool(
            ip, server_hostname=host, assert_hostname=host, cert_reqs="CERT_REQUIRED", ca_certs=certifi.where(), **common
        )
    else:
        pool = urllib3.HTTPConnectionPool(ip, **common)
    path = urlunparse(("", "", parsed.path or "/", parsed.params, parsed.query, ""))
    host_header = host if parsed.port in (None, 80 if not https else 443) else f"{host}:{port}"
    return pool.urlopen(
        method, path, headers={**headers, "Host": host_header}, redirect=False,
        preload_content=False, decode_content=True, retries=False,
    )


def fetch(
    url: str,
    *,
    method: str = "GET",
    max_bytes: int = 15 * 1024 * 1024,
    timeout: float = 30,
    headers: Optional[dict] = None,
) -> Fetched:
    """Request `url`, following redirects only to public hosts, reading at most `max_bytes`."""
    send = {**DEFAULT_HEADERS, **(headers or {})}
    current, seen = url, []
    for _ in range(MAX_REDIRECTS + 1):
        host, addresses = resolve(current)
        resp, error = None, None
        for ip in addresses:
            try:
                resp = _request(method, current, host, ip, send, timeout)
                break
            except (urllib3.exceptions.NewConnectionError, urllib3.exceptions.ConnectTimeoutError) as e:
                error = e  # try the host's next address
        if resp is None:
            raise ConnectionError(f"Could not connect to {host}: {error}")
        try:
            location = resp.headers.get("Location")
            if resp.status in _REDIRECTS and location:
                seen.append(current)
                current = urljoin(current, location)
                continue
            declared = resp.headers.get("Content-Length", "")
            if declared.isdigit() and int(declared) > max_bytes:
                raise BlockedURL(f"Response is {int(declared) // 1024} KB, over the {max_bytes // 1024} KB limit")
            body = bytearray()
            if method != "HEAD":
                for chunk in resp.stream(64 * 1024):
                    body += chunk
                    if len(body) > max_bytes:
                        raise BlockedURL(f"Response is over the {max_bytes // 1024} KB limit")
            return Fetched(
                url=current, status=resp.status, headers={k.lower(): v for k, v in resp.headers.items()},
                content=bytes(body), redirects=seen,
            )
        finally:
            resp.release_conn()
    raise BlockedURL(f"Too many redirects (more than {MAX_REDIRECTS})")
