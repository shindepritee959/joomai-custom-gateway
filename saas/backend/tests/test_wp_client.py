"""Health probe — must tolerate both pretty and plain (rewrite-independent) permalinks.

probe_site() tries the pretty-permalink URL first, then falls back to the ?rest_route= form,
so a WordPress site resolves regardless of its permalink configuration. Everything downstream
uses the endpoints advertised in the health document, so only the probe is permalink-sensitive.
"""

import httpx

from app.broker import wp_client


def _health_doc(base):
    """A valid mosmcp health document whose advertised endpoints share `base`'s host."""
    return {
        "service": "mosmcp",
        "version": "1.1.0",
        "mcp_endpoint": f"{base}/mcp",
        "oauth": {
            "issuer": base,
            "authorization_endpoint": f"{base}/auth",
            "token_endpoint": f"{base}/token",
            "registration_endpoint": f"{base}/register",
        },
    }


def _patch_request(monkeypatch, handler):
    """Replace wp_client._request with an async handler(url) -> httpx.Response (or raises)."""

    async def fake_request(method, url, **kwargs):
        return handler(url)

    monkeypatch.setattr(wp_client, "_request", fake_request)


# ── URL construction ──

def test_health_urls_both_forms_and_strips_trailing_slash():
    assert wp_client._health_urls("https://site.example/") == [
        "https://site.example/wp-json/mosmcp/v1/health",
        "https://site.example/?rest_route=/mosmcp/v1/health",
    ]


def test_health_urls_preserve_subpath_install():
    assert wp_client._health_urls("https://site.example/wp") == [
        "https://site.example/wp/wp-json/mosmcp/v1/health",
        "https://site.example/wp/?rest_route=/mosmcp/v1/health",
    ]


# ── probe behaviour ──

async def test_pretty_permalinks_ready_uses_one_request(monkeypatch):
    calls = []

    def handler(url):
        calls.append(url)
        return httpx.Response(200, json=_health_doc("https://site.example"))

    _patch_request(monkeypatch, handler)
    out = await wp_client.probe_site("https://site.example")

    assert out["status"] == "ready"
    # Pretty form succeeded, so the plain form is never tried.
    assert calls == ["https://site.example/wp-json/mosmcp/v1/health"]


async def test_plain_permalinks_fall_back_to_rest_route(monkeypatch):
    def handler(url):
        if "/wp-json/" in url:
            return httpx.Response(404)  # plain site: no /wp-json/ rewrite exists
        assert "?rest_route=/mosmcp/v1/health" in url
        return httpx.Response(200, json=_health_doc("https://site.example"))

    _patch_request(monkeypatch, handler)
    out = await wp_client.probe_site("https://site.example")

    assert out["status"] == "ready"
    assert out["data"]["service"] == "mosmcp"


async def test_pretty_redirect_recovers_via_plain_form(monkeypatch):
    # A site that 301-redirects pretty REST URLs (e.g. a trailing-slash rule) still resolves.
    def handler(url):
        if "/wp-json/" in url:
            return httpx.Response(301, headers={"location": url + "/"})
        return httpx.Response(200, json=_health_doc("https://site.example"))

    _patch_request(monkeypatch, handler)
    out = await wp_client.probe_site("https://site.example")

    assert out["status"] == "ready"


async def test_plugin_missing_when_route_absent_in_both_forms(monkeypatch):
    _patch_request(monkeypatch, lambda url: httpx.Response(404))
    out = await wp_client.probe_site("https://site.example")
    assert out["status"] == "plugin_missing"


async def test_host_mismatch_is_blocked(monkeypatch):
    # Valid health doc, but endpoints advertise a different host (e.g. localhost). Host-pin must reject.
    _patch_request(monkeypatch, lambda url: httpx.Response(200, json=_health_doc("http://localhost")))
    out = await wp_client.probe_site("https://site.example")
    assert out["status"] == "blocked"


async def test_connection_error_is_unreachable(monkeypatch):
    def handler(url):
        raise httpx.ConnectError("boom")

    _patch_request(monkeypatch, handler)
    out = await wp_client.probe_site("https://site.example")
    assert out["status"] == "unreachable"


async def test_plugin_missing_outranks_unreachable_across_forms(monkeypatch):
    # Pretty form unreachable (redirect), plain form a clean REST 404 -> report the actionable one.
    def handler(url):
        if "/wp-json/" in url:
            return httpx.Response(301, headers={"location": url + "/"})
        return httpx.Response(404)

    _patch_request(monkeypatch, handler)
    out = await wp_client.probe_site("https://site.example")
    assert out["status"] == "plugin_missing"


async def test_client_requests_uncompressed_responses():
    # CDN-fronted sites (e.g. Cloudflare) can return compressed bodies that fail to decode
    # in the streaming client; we request identity encoding to avoid that.
    c = wp_client._client()
    try:
        assert c.headers["accept-encoding"] == "identity"
    finally:
        await c.aclose()
