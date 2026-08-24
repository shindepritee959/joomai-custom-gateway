"""PKCE (S256) + token generation — security-critical."""

from app.broker import util

# RFC 7636 Appendix B test vector.
RFC_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
RFC_CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"


def test_s256_matches_rfc_vector():
    assert util.s256_challenge(RFC_VERIFIER) == RFC_CHALLENGE


def test_challenge_has_no_padding():
    assert "=" not in util.s256_challenge("some-verifier-value")


def test_verify_pkce_accepts_correct_verifier():
    assert util.verify_pkce(RFC_VERIFIER, RFC_CHALLENGE) is True


def test_verify_pkce_rejects_wrong_verifier():
    assert util.verify_pkce("not-the-verifier", RFC_CHALLENGE) is False


def test_gen_token_is_unique_and_nonempty():
    a, b = util.gen_token(), util.gen_token()
    assert a and b and a != b
