"""Token-at-rest encryption — security-critical."""

import pytest
from cryptography.fernet import InvalidToken

from app.broker import crypto


def test_round_trip():
    ciphertext = crypto.encrypt("wp_access_token_value")
    assert ciphertext != "wp_access_token_value"
    assert crypto.decrypt(ciphertext) == "wp_access_token_value"


def test_ciphertext_is_nondeterministic():
    # Fernet embeds a random IV, so encrypting the same plaintext twice differs.
    assert crypto.encrypt("x") != crypto.encrypt("x")


def test_decrypt_tampered_raises():
    ciphertext = crypto.encrypt("x")
    # Flip one character in the MIDDLE of the token. (Appending after the base64 padding would
    # be ignored by the decoder and leave the authenticated bytes intact.) Any change inside the
    # token must fail Fernet's HMAC.
    i = len(ciphertext) // 2
    tampered = ciphertext[:i] + ("B" if ciphertext[i] == "A" else "A") + ciphertext[i + 1:]
    with pytest.raises(InvalidToken):
        crypto.decrypt(tampered)
