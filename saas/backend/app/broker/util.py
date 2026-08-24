"""Small shared helpers: token generation, hashing, PKCE (RFC 7636 S256), redirect-URI checks."""

import base64
import hashlib
import hmac
import secrets
from urllib.parse import urlsplit

# Hosts for which an http:// redirect URI is acceptable (loopback only).
_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}


def gen_token(nbytes: int = 32) -> str:
    """URL-safe random token for codes/access/refresh tokens."""
    return secrets.token_urlsafe(nbytes)


def hash_token(raw: str) -> str:
    """SHA-256 hex of an opaque secret, for use as a datastore key.

    Opaque tokens (access/refresh/authorization codes) are keyed by this hash in Redis so a
    datastore disclosure never yields usable bearer credentials.
    """
    return hashlib.sha256(raw.encode()).hexdigest()


def is_valid_redirect_uri(uri: str) -> bool:
    """True for a registrable OAuth redirect URI: absolute https, or http for loopback only."""
    if not isinstance(uri, str) or not uri:
        return False
    parts = urlsplit(uri)
    if parts.scheme == "https":
        return bool(parts.hostname)
    if parts.scheme == "http":
        return (parts.hostname or "").lower() in _LOOPBACK_HOSTS
    return False


def s256_challenge(verifier: str) -> str:
    """Compute the S256 code_challenge for a PKCE verifier (base64url, no padding)."""
    digest = hashlib.sha256(verifier.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def verify_pkce(verifier: str, challenge: str) -> bool:
    """Constant-time check that `verifier` matches an S256 `challenge`."""
    return hmac.compare_digest(s256_challenge(verifier), challenge)
