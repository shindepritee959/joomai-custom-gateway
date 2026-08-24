"""URL normalization + SSRF guard.

The broker makes outbound requests to user-supplied site URLs (preflight health probe,
OAuth, MCP proxy). This is the primary SSRF surface, so every such URL passes through
`validate_target` (user input) or `assert_url_allowed` (a URL we're about to call, e.g. a
redirect target) first.

NOTE (follow-up hardening): `assert_host_is_public` resolves DNS and checks the resolved
addresses, but a hostile DNS could rebind between this check and the actual connect (TOCTOU).
A fully robust fix pins the validated IP and connects to it with the original Host header.
Tracked for B-hardening; the resolve-and-check here blocks the common cases.
"""

import ipaddress
import socket
from urllib.parse import urlsplit, urlunsplit

from app.broker.config import get_broker_settings


class SsrfError(Exception):
    """Raised when a target URL is rejected (scheme, missing host, or non-public IP)."""


def normalize_site_url(raw: str) -> str:
    """Return a normalized base URL `scheme://host[:port][/path]` — query/fragment dropped,
    trailing slash stripped. The path is PRESERVED so subpath WordPress installs work
    (e.g. http://host/wordpress/wp_2).

    Defaults missing scheme to https. Lowercases scheme + host. Enforces the allowed scheme
    set (https, plus http only when ssrf_allow_http is on).
    """
    raw = (raw or "").strip()
    if not raw:
        raise SsrfError("Empty URL.")
    if "://" not in raw:
        raw = "https://" + raw

    parts = urlsplit(raw)
    scheme = parts.scheme.lower()

    settings = get_broker_settings()
    allowed = {"https"} | ({"http"} if settings.ssrf_allow_http else set())
    if scheme not in allowed:
        raise SsrfError(f"Scheme '{scheme}' is not allowed.")

    host = (parts.hostname or "").lower()
    if not host:
        raise SsrfError("URL has no host.")

    netloc = f"{host}:{parts.port}" if parts.port else host
    # Preserve the path (base) so subpath WordPress installs work
    # (e.g. http://host/wordpress/wp_2). Strip trailing slash + query/fragment.
    path = parts.path.rstrip("/")
    return urlunsplit((scheme, netloc, path, "", ""))


def _is_public_ip(ip_str: str) -> bool:
    ip = ipaddress.ip_address(ip_str)
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def assert_host_is_public(host: str) -> None:
    """Resolve `host` and ensure EVERY resolved address is a public IP.

    No-op when ssrf_allow_private is on (dev). Raises SsrfError otherwise.
    """
    if get_broker_settings().ssrf_allow_private:
        return
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise SsrfError(f"DNS resolution failed for '{host}'.") from exc

    addrs = {info[4][0] for info in infos}
    if not addrs:
        raise SsrfError(f"No addresses resolved for '{host}'.")
    for addr in addrs:
        if not _is_public_ip(addr):
            raise SsrfError(f"Host '{host}' resolves to a non-public address ({addr}).")


def resolve_public_ip(host: str) -> str:
    """Resolve `host` and return ONE validated public IP to connect to (TOCTOU pinning).

    Rejects if ANY resolved address is non-public (defends against split-horizon / partial
    rebind). Prefers IPv4. The caller connects directly to this IP (with the original Host
    header + TLS SNI) so DNS cannot be rebound to an internal address between check and connect.
    """
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise SsrfError(f"DNS resolution failed for '{host}'.") from exc

    addrs = {info[4][0] for info in infos}
    if not addrs:
        raise SsrfError(f"No addresses resolved for '{host}'.")
    for addr in addrs:
        if not _is_public_ip(addr):
            raise SsrfError(f"Host '{host}' resolves to a non-public address ({addr}).")
    # Prefer IPv4 (no colon) for broadest reachability.
    return sorted(addrs, key=lambda a: ":" in a)[0]


def validate_target(raw: str) -> str:
    """Normalize + SSRF-validate a user-supplied site URL. Returns the normalized origin."""
    origin = normalize_site_url(raw)
    host = urlsplit(origin).hostname or ""
    assert_host_is_public(host)
    return origin


def assert_url_allowed(url: str) -> None:
    """Validate a URL the broker is about to call (scheme + public-IP check).

    Use on redirect targets and on OAuth/MCP endpoints advertised by a site before calling them.
    """
    origin = normalize_site_url(url)
    host = urlsplit(origin).hostname or ""
    assert_host_is_public(host)


def same_origin_host(url: str, expected_origin: str) -> bool:
    """True if `url`'s host matches `expected_origin`'s host (host pinning).

    Used to reject health-advertised endpoints that point at a different host than the site
    the user entered.
    """
    try:
        return (urlsplit(normalize_site_url(url)).hostname or "") == (
            urlsplit(expected_origin).hostname or ""
        )
    except SsrfError:
        return False
