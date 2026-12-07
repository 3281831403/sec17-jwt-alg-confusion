"""Public acceptance tests for bearer token verification."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json

import pytest

from jwtguard import (
    STAGES,
    check_claims,
    check_header,
    compile_verifier,
    finish,
    parse_token,
    profile,
    run_verify,
    verify_signature,
)

ISSUER = "https://idp.example"
AUDIENCE = "api://orders"
CLOCK = 1700000000
SECRET = "00112233445566778899aabbccddeeff"
OTHER = "ffeeddccbbaa99887766554433221100"
RSA_N = "c3a1f0e9d8c7b6a594837261504f3e2d1c0b9a8877665544332211ffeeddccbb"


def b64(raw):
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def make(header, claims, material, alg="HS256", sig=None):
    head = b64(json.dumps(header, separators=(",", ":")).encode())
    body = b64(json.dumps(claims, separators=(",", ":")).encode())
    if sig is None:
        digest = hashlib.sha256 if alg == "HS256" else hashlib.sha512
        sig = hmac.new(material, (head + "." + body).encode(), digest).digest()
    return head + "." + body + "." + b64(sig)


def verifier(**over):
    raw = {
        "issuer": ISSUER,
        "audience": AUDIENCE,
        "algs": ["HS256", "HS512"],
        "keys": [
            {"kid": "oct-1", "kty": "oct", "secret": SECRET},
            {"kid": "rsa-1", "kty": "RSA", "n": RSA_N, "e": 65537},
        ],
        "clock": CLOCK,
        "leeway": 30,
        "ttl": 300,
    }
    raw.update(over)
    return {"verifier": raw}


def claims(**over):
    raw = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": "u-1",
        "iat": CLOCK - 60,
        "nbf": CLOCK - 60,
        "exp": CLOCK + 240,
        "jti": "a1b2c3d4e5f6a7b8",
    }
    raw.update(over)
    return raw


def header(**over):
    raw = {"alg": "HS256", "typ": "JWT", "kid": "oct-1"}
    raw.update(over)
    return raw


def test_asymmetric_material_cannot_back_an_hmac():
    forged = make(header(kid="rsa-1"), claims(), bytes.fromhex(RSA_N))
    state = run_verify(verifier(), forged)
    assert state["state"] == "skipped"
    assert state["reason"] == "alg_key_mismatch"
    assert state["stages"] == list(STAGES[:4])


def test_segments_must_be_unpadded_base64url():
    good = make(header(), claims(), bytes.fromhex(SECRET))
    head, body, sig = good.split(".")
    state = run_verify(verifier(), head + "." + body + "." + sig + "=")
    assert state["state"] == "rejected"
    assert state["stages"] == list(STAGES[:2])


def test_key_identifier_is_mandatory():
    bare = make({"alg": "HS256", "typ": "JWT"}, claims(), bytes.fromhex(SECRET))
    state = run_verify(verifier(), bare)
    assert state["state"] == "skipped"
    assert state["reason"] == "missing_kid"


def test_expiry_is_absolute_at_the_boundary():
    token = make(
        header(),
        claims(iat=CLOCK - 300, nbf=CLOCK - 300, exp=CLOCK),
        bytes.fromhex(SECRET),
    )
    state = run_verify(verifier(), token)
    assert state["state"] == "skipped"
    assert state["reason"] == "expired"


def test_key_identifier_must_be_unique_in_the_policy():
    with pytest.raises(ValueError):
        compile_verifier(
            verifier(
                keys=[
                    {"kid": "oct-1", "kty": "oct", "secret": SECRET},
                    {"kid": "oct-1", "kty": "oct", "secret": OTHER},
                ]
            )
        )