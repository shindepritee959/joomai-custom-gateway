"""SSRF guard — security-critical. Covers normalization, scheme allow-list, and IP validation."""

import socket

import pytest

from app.broker import ssrf
from app.broker.ssrf import SsrfError


def _fake_getaddrinfo(ips):
    def _f(host, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0)) for ip in ips]

    return _f


# ── normalization ──

def test_normalize_adds_https_and_strips_trailing_slash():
    assert ssrf.normalize_site_url("example.com/") == "https://example.com"


def test_normalize_preserves_subpath():
    # Subpath WordPress installs must keep their base path.
    assert ssrf.normalize_site_url("example.com/wordpress/wp_2/") == "https://example.com/wordpress/wp_2"


def test_normalize_lowercases_scheme_and_host():
    assert ssrf.normalize_site_url("HTTPS://Example.COM") == "https://example.com"


def test_normalize_keeps_nondefault_port_and_path():
    assert ssrf.normalize_site_url("https://example.com:8443/x") == "https://example.com:8443/x"


def test_normalize_rejects_http_by_default():
    with pytest.raises(SsrfError):
        ssrf.normalize_site_url("http://example.com")


def test_normalize_rejects_empty():
    with pytest.raises(SsrfError):
        ssrf.normalize_site_url("")


# ── target validation / IP resolution ──

def test_validate_target_public(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo(["8.8.8.8"]))
    assert ssrf.validate_target("example.com") == "https://example.com"


@pytest.mark.parametrize("ip", ["10.0.0.5", "127.0.0.1", "169.254.169.254", "192.168.1.1"])
def test_validate_target_blocks_private(monkeypatch, ip):
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo([ip]))
    with pytest.raises(SsrfError):
        ssrf.validate_target("internal.example.com")


def test_resolve_public_ip_rejects_mixed_public_private(monkeypatch):
    # Split-horizon: one public + one private answer must be rejected entirely.
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo(["8.8.8.8", "127.0.0.1"]))
    with pytest.raises(SsrfError):
        ssrf.resolve_public_ip("split.example.com")


def test_resolve_public_ip_returns_public(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo(["8.8.8.8"]))
    assert ssrf.resolve_public_ip("example.com") == "8.8.8.8"


def test_resolve_public_ip_dns_failure(monkeypatch):
    def _boom(*a, **k):
        raise socket.gaierror("no such host")

    monkeypatch.setattr(socket, "getaddrinfo", _boom)
    with pytest.raises(SsrfError):
        ssrf.resolve_public_ip("nope.invalid")


# ── host pinning ──

def test_same_origin_host_match():
    assert ssrf.same_origin_host("https://example.com/wp-json/mcp", "https://example.com")


def test_same_origin_host_mismatch():
    assert not ssrf.same_origin_host("https://evil.com/mcp", "https://example.com")
