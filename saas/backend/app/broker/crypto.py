"""Symmetric encryption for WP tokens at rest (Fernet / AES-128-CBC + HMAC).

The key is loaded lazily so the app can boot for early development without it; the first
encrypt/decrypt without a key raises a clear error.
"""

from functools import lru_cache

from cryptography.fernet import Fernet

from app.broker.config import get_broker_settings


@lru_cache
def _fernet() -> Fernet:
    key = get_broker_settings().broker_token_encryption_key
    if not key:
        raise RuntimeError(
            "broker_token_encryption_key is not set. Generate one with: "
            'python -c "from cryptography.fernet import Fernet; '
            'print(Fernet.generate_key().decode())"'
        )
    return Fernet(key.encode())


def encrypt(plaintext: str) -> str:
    """Encrypt a token for storage. Returns urlsafe-base64 ciphertext."""
    return _fernet().encrypt(plaintext.encode()).decode()


def decrypt(ciphertext: str) -> str:
    """Decrypt a stored token."""
    return _fernet().decrypt(ciphertext.encode()).decode()
