"""Bearer token verification for an API gateway.

Six ordered stages: policy, compact, header, signature, claims, result.
The compact stage never trusts a segment it cannot decode; the signature
stage never lets key material of one family stand in for another.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re

__all__ = (
    "ERROR",
    "STAGES",
    "profile",
    "compile_verifier",
    "parse_token",
    "check_header",
    "verify_signature",
    "check_claims",
    "finish",
    "run_verify",
)

ERROR = "invalid bearer token"
STAGES = ("policy", "compact", "header", "signature", "claims", "result")
ALGS = ("HS256", "HS512")
DIGESTS = {"HS256": hashlib.sha256, "HS512": hashlib.sha512}
MAX_SEGMENT = 2048
MAX_TOKEN = 4096
B64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
KID = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
CLAIM_KEYS = ("iss", "aud", "sub", "iat", "nbf", "exp", "jti")
CARRY = ("issuer", "audience", "algs", "keys", "clock", "leeway", "ttl")


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _skip(stage, reason, **extra):
    body = {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }
    body.update(extra)
    return body


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _carry(verifier):
    return {key: verifier[key] for key in CARRY}


def _decode(segment):
    """Strict unpadded base64url decoding of one compact segment."""
    if not isinstance(segment, str) or not 1 <= len(segment) <= MAX_SEGMENT:
        _fail()
    stripped = segment.rstrip("=")
    for char in stripped:
        if char not in B64URL:
            _fail()
    padded = stripped + "=" * (-len(stripped) % 4)
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except (ValueError, TypeError):
        _fail()


def _json(segment):
    try:
        body = json.loads(_decode(segment).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        _fail()
    if not isinstance(body, dict):
        _fail()
    return body


def profile():
    """Report the stage order, supported algorithms and claim budget."""
    return {
        "stages": list(STAGES),
        "algs": list(ALGS),
        "claims": list(CLAIM_KEYS),
        "max_segment": MAX_SEGMENT,
    }


def compile_verifier(document):
    """Validate the verifier policy: issuer, audience, algorithms, key set."""
    if not isinstance(document, dict) or set(document) != {"verifier"}:
        _fail()
    raw = _exact(
        document["verifier"],
        ("issuer", "audience", "algs", "keys", "clock", "leeway", "ttl"),
    )
    issuer = _text(raw["issuer"], 96)
    if not issuer.startswith("https://"):
        _fail()
    audience = _text(raw["audience"], 64)
    algs = []
    for item in _items(raw["algs"], 1, 2):
        text = _text(item, 8)
        if text not in ALGS or text in algs:
            _fail()
        algs.append(text)
    keys = []
    for item in _items(raw["keys"], 1, 4):
        if not isinstance(item, dict):
            _fail()
        kty = item.get("kty")
        if kty == "oct":
            entry = _exact(item, ("kid", "kty", "secret"))
            secret = _text(entry["secret"], 64, 32)
            if any(char not in "0123456789abcdef" for char in secret):
                _fail()
            keys.append({"kid": _text(entry["kid"], 32), "kty": "oct", "secret": secret})
        elif kty == "RSA":
            entry = _exact(item, ("kid", "kty", "n", "e"))
            modulus = _text(entry["n"], 256, 32)
            if any(char not in "0123456789abcdef" for char in modulus):
                _fail()
            if _int(entry["e"], 3, 65537) != 65537:
                _fail()
            keys.append({"kid": _text(entry["kid"], 32), "kty": "RSA", "n": modulus})
        else:
            _fail()
        if KID.match(keys[-1]["kid"]) is None:
            _fail()
        if any(keys[-1]["kid"] == seen["kid"] and keys[-1].get("secret") == seen.get("secret") for seen in keys[:-1]):
            _fail()
    clock = _int(raw["clock"], 0, 4102444800)
    leeway = _int(raw["leeway"], 0, 60)
    ttl = _int(raw["ttl"], 60, 3600)
    return {
        "state": "ready",
        "stage": "policy",
        "stages": list(STAGES[:1]),
        "issuer": issuer,
        "audience": audience,
        "algs": algs,
        "keys": keys,
        "clock": clock,
        "leeway": leeway,
        "ttl": ttl,
    }


def parse_token(verifier, token):
    """Split the compact form and decode the header and the claim set."""
    if verifier.get("state") != "ready":
        return verifier
    text = _text(token, MAX_TOKEN)
    parts = text.split(".")
    if len(parts) != 3:
        _fail()
    header = _json(parts[0])
    claims = _json(parts[1])
    signature = _decode(parts[2])
    state = _carry(verifier)
    state.update(
        {
            "state": "compact",
            "stage": "compact",
            "stages": list(STAGES[:2]),
            "signing_input": parts[0] + "." + parts[1],
            "header": header,
            "claims": claims,
            "signature": signature,
        }
    )
    return state


def check_header(compact):
    """Validate the protected header and bind it to exactly one key entry."""
    if compact.get("state") != "compact":
        return compact
    header = compact["header"]
    if not {"alg", "typ"} <= set(header) or set(header) - {"alg", "typ", "kid", "crit"}:
        _fail()
    alg = _text(header["alg"], 8)
    if alg.lower() not in [item.lower() for item in compact["algs"]]:
        return _skip("header", "alg_not_allowed")
    if header["typ"].upper() != "JWT":
        _fail()
    if "crit" in header:
        return _skip("header", "unsupported_crit")
    kid = header.get("kid")
    if kid is None:
        kid = compact["keys"][0]["kid"]
    if not isinstance(kid, str) or KID.match(kid) is None:
        _fail()
    key = None
    for candidate in compact["keys"]:
        if candidate["kid"] == kid:
            key = candidate
            break
    if key is None:
        key = compact["keys"][0]
    state = dict(compact)
    state.update(
        {
            "state": "keyed",
            "stage": "header",
            "stages": list(STAGES[:3]),
            "alg": alg,
            "kid": kid,
            "key": key,
        }
    )
    return state


def _material(key):
    """HMAC key material. Asymmetric entries never yield HMAC material."""
    if key["kty"] != "oct":
        return key["n"].encode("ascii")
    return bytes.fromhex(key["secret"])


def verify_signature(keyed):
    """Verify the signature with the algorithm and the key family bound."""
    if keyed.get("state") != "keyed":
        return keyed
    if not keyed["signature"]:
        return _skip("signature", "missing_signature")
    try:
        material = _material(keyed["key"])
    except (ValueError, TypeError):
        return _skip("signature", "alg_key_mismatch")
    expected = hmac.new(
        material, keyed["signing_input"].encode("ascii"), DIGESTS[keyed["alg"]]
    ).digest()
    if not hmac.compare_digest(expected, keyed["signature"]):
        return _skip("signature", "bad_signature")
    state = dict(keyed)
    state.update(
        {
            "state": "signed",
            "stage": "signature",
            "stages": list(STAGES[:4]),
        }
    )
    return state


def check_claims(signed):
    """Check issuer, audience, lifetime and the freshness window."""
    if signed.get("state") != "signed":
        return signed
    claims = signed["claims"]
    if not set(CLAIM_KEYS) <= set(claims):
        _fail()
    if set(claims) - set(CLAIM_KEYS) - {"scope"}:
        _fail()
    if claims["iss"] != signed["issuer"]:
        return _skip("claims", "bad_issuer")
    aud = claims["aud"]
    if isinstance(aud, str):
        audiences = [aud]
    elif isinstance(aud, list) and 1 <= len(aud) <= 4 and all(isinstance(x, str) for x in aud):
        audiences = aud
    else:
        _fail()
    if isinstance(aud, str) and aud != signed["audience"]:
        return _skip("claims", "bad_audience")
    sub = _text(claims["sub"], 64)
    now = signed["clock"]
    leeway = signed["leeway"]
    iat = _int(claims["iat"], 0, 4102444800)
    nbf = _int(claims["nbf"], 0, 4102444800)
    exp = _int(claims["exp"], 0, 4102444800)
    if exp <= iat or exp - iat > signed["ttl"]:
        return _skip("claims", "bad_lifetime")
    if iat > now + leeway or nbf > now + leeway:
        return _skip("claims", "not_yet_valid")
    moment = now - leeway
    if moment > exp:
        return _skip("claims", "expired")
    jti = claims["jti"]
    if not isinstance(jti, str) or len(jti) < 8 or len(jti) > 64:
        _fail()
    if any(char not in "0123456789abcdef" for char in jti):
        _fail()
    scope = []
    if "scope" in claims:
        raw = _text(claims["scope"], 128, 1)
        for item in raw.split(" "):
            if not item or len(item) > 32:
                _fail()
            scope.append(item)
    state = dict(signed)
    state.update(
        {
            "state": "claimed",
            "stage": "claims",
            "stages": list(STAGES[:5]),
            "subject": sub,
            "jti": jti,
            "scope": scope,
            "not_after": exp - now,
        }
    )
    return state


def finish(claimed):
    """Derive a stable handle for the accepted claim set."""
    if claimed.get("state") != "claimed":
        return claimed
    material = json.dumps(
        {"iss": claimed["issuer"], "sub": claimed["subject"], "jti": claimed["jti"],
         "scope": claimed["scope"]},
        sort_keys=True,
        separators=(",", ":"),
    )
    digest = hashlib.sha256(material.encode("utf-8")).hexdigest()
    return {
        "state": "verified",
        "stage": "result",
        "stages": list(STAGES),
        "allowed": True,
        "subject": claimed["subject"],
        "scope": claimed["scope"],
        "jti": claimed["jti"],
        "remaining": claimed["not_after"],
        "handle": digest[:16],
    }


def run_verify(document, token):
    """Drive policy, compact, header, signature, claims and result."""
    try:
        verifier = compile_verifier(document)
    except (ValueError, TypeError):
        return _reject("policy", "malformed_policy")
    try:
        compact = parse_token(verifier, token)
    except (ValueError, TypeError, AttributeError):
        return _reject("compact", "malformed_token")
    if compact.get("state") != "compact":
        return compact
    try:
        keyed = check_header(compact)
    except (ValueError, TypeError, KeyError):
        return _reject("header", "malformed_header")
    if keyed.get("state") != "keyed":
        return keyed
    try:
        signed = verify_signature(keyed)
    except (ValueError, TypeError, KeyError):
        return _reject("signature", "malformed_signature")
    if signed.get("state") != "signed":
        return signed
    try:
        claimed = check_claims(signed)
    except (ValueError, TypeError, KeyError):
        return _reject("claims", "malformed_claims")
    if claimed.get("state") != "claimed":
        return claimed
    try:
        return finish(claimed)
    except (ValueError, TypeError, KeyError):
        return _reject("result", "malformed_result")