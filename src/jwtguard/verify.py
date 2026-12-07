"""Bearer token verification for an API gateway.

Six ordered stages: policy, compact, header, signature, claims, result.

The contract enforced here:

* The policy is fully explicit and validated up front: an https issuer, a
  non-empty audience, an algorithm set drawn only from HS256/HS512 with no
  duplicates, and 1..4 key entries whose ``kid`` values are unique.  Oct
  entries carry 32..64 lowercase hex characters; RSA entries carry only
  ``n`` (lowercase hex) and ``e`` fixed at 65537.
* A compact token is exactly three unpadded base64url segments, each
  1..2048 characters over the base64url alphabet.  Padding or any other
  character fails at the compact stage.
* The header must carry ``alg`` and ``typ``; ``typ`` is exactly ``JWT``
  (case-sensitive), ``alg`` is a case-sensitive member of the policy set,
  and any ``crit`` extension is refused.  ``kid`` is mandatory and must
  exactly match one unique policy entry: absence yields ``missing_kid``,
  a present but unmatched identifier yields ``unknown_kid``.  There is
  never a fallback to the first key.
* Signature verification binds algorithm family to key family: only HS*
  algorithms may consume oct material.  The modulus of an RSA entry is
  never used as HMAC key material; a family mismatch terminates before any
  digest comparison.
* The claim set contains iss, aud, sub, iat, nbf, exp and jti.  ``iss``
  matches exactly; ``aud`` is a string or a 1..4 string array and the
  policy audience must be a member; ``exp - iat`` is positive and within
  the policy ttl.  iat/nbf tolerate the configured leeway on the future
  side; exp has no leeway and ``now >= exp`` is expired (equality counts).
* Every failure stops at the stage that produced it and its result carries
  no subject, scope or handle.  Successful results are deterministic and
  the handle is derived solely from issuer, subject, jti and scope.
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
    "ALGS",
    "DIGESTS",
    "MAX_SEGMENT",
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
MAX_TOKEN = 3 * MAX_SEGMENT + 2
B64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
HEX_LOWER = "0123456789abcdef"
KID_PATTERN = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
CLAIM_KEYS = ("iss", "aud", "sub", "iat", "nbf", "exp", "jti")
HEADER_KEYS = frozenset(("alg", "typ", "kid", "crit"))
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


def _hex_secret(value, low, high):
    """Validate a lowercase hexadecimal key/modulus string."""
    text = _text(value, high, low)
    if len(text) % 2 != 0 or any(char not in HEX_LOWER for char in text):
        _fail()
    return text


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
    """Strict decoding of one unpadded base64url compact segment.

    Padding characters and any character outside the base64url alphabet
    are rejected, as is an impossible unpadded length (mod 4 == 1).
    """
    if not isinstance(segment, str) or not 1 <= len(segment) <= MAX_SEGMENT:
        _fail()
    for char in segment:
        if char not in B64URL:
            _fail()
    if len(segment) % 4 == 1:
        _fail()
    padded = segment + "=" * (-len(segment) % 4)
    try:
        return base64.b64decode(
            padded.encode("ascii"), altchars=b"-_", validate=True
        )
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
    """Validate the verifier policy: issuer, audience, algorithms, key set.

    Any contract violation raises ValueError; ``run_verify`` maps that to
    a policy-stage rejection.  Kid values are unique across the whole
    policy: a repeated kid rejects the entire policy.
    """
    if not isinstance(document, dict) or set(document) != {"verifier"}:
        _fail()
    raw = _exact(
        document["verifier"],
        ("issuer", "audience", "algs", "keys", "clock", "leeway", "ttl"),
    )

    issuer = _text(raw["issuer"], 96)
    if not issuer.startswith("https://") or not issuer[len("https://"):].strip():
        _fail()

    audience = _text(raw["audience"], 64)

    algs = []
    for item in _items(raw["algs"], 1, len(ALGS)):
        text = _text(item, 8)
        # Case-sensitive whitelist with no duplicates.
        if text not in ALGS or text in algs:
            _fail()
        algs.append(text)

    keys = []
    seen_kids = set()
    for item in _items(raw["keys"], 1, 4):
        if not isinstance(item, dict):
            _fail()
        kty = item.get("kty")
        if kty == "oct":
            entry = _exact(item, ("kid", "kty", "secret"))
            secret = _hex_secret(entry["secret"], 32, 64)
            kid = _text(entry["kid"], 32)
            if KID_PATTERN.match(kid) is None:
                _fail()
            keys.append({"kid": kid, "kty": "oct", "secret": secret})
        elif kty == "RSA":
            entry = _exact(item, ("kid", "kty", "n", "e"))
            modulus = _hex_secret(entry["n"], 32, 256)
            if _int(entry["e"], 3, 65537) != 65537:
                _fail()
            kid = _text(entry["kid"], 32)
            if KID_PATTERN.match(kid) is None:
                _fail()
            # e is fixed; it is retained for policy fidelity but the only
            # permitted algorithms are HMAC, so no asymmetric operation ever
            # runs with this entry.
            keys.append({"kid": kid, "kty": "RSA", "n": modulus, "e": 65537})
        else:
            _fail()

        # Kid uniqueness is a policy-wide invariant, independent of key
        # family or material.  A duplicate rejects the whole policy.
        if kid in seen_kids:
            _fail()
        seen_kids.add(kid)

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
    if not isinstance(token, str) or not 1 <= len(token) <= MAX_TOKEN:
        _fail()
    parts = token.split(".")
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

    # Structural shape: alg and typ are mandatory and no header fields
    # beyond alg/typ/kid/crit are tolerated.
    if not isinstance(header, dict):
        _fail()
    if not {"alg", "typ"} <= set(header) or set(header) - HEADER_KEYS:
        _fail()

    alg = _text(header["alg"], 8)
    # Case-sensitive policy membership: "hs256" is not "HS256".
    if alg not in compact["algs"]:
        return _skip("header", "alg_not_allowed")

    # typ must be the exact two-case string "JWT", character for character.
    if not isinstance(header["typ"], str) or header["typ"] != "JWT":
        _fail()

    # Any critical extension we do not understand refuses the token.
    if "crit" in header:
        return _skip("header", "unsupported_crit")

    # kid is mandatory; a missing or null kid is a distinct failure from a
    # kid that simply does not identify a policy entry.
    if "kid" not in header or header["kid"] is None:
        return _skip("header", "missing_kid")
    kid = header["kid"]

    # Exact match against the unique policy kids.  There is deliberately no
    # fallback to the first key: an unmatched kid is rejected.
    key = None
    for candidate in compact["keys"]:
        if candidate["kid"] == kid:
            key = candidate
            break
    if key is None:
        return _skip("header", "unknown_kid")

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


def verify_signature(keyed):
    """Verify the signature with algorithm family bound to key family."""
    if keyed.get("state") != "keyed":
        return keyed
    if not keyed.get("signature"):
        return _skip("signature", "missing_signature")

    alg = keyed["alg"]
    key = keyed["key"]

    # Family binding, enforced before any digest work: the only permitted
    # algorithms are HS*, which are HMAC and therefore require oct key
    # material.  An RSA entry (or any non-oct entry) can never back an
    # HMAC, and its modulus bytes are never used as the HMAC key.  This
    # terminates here, prior to any signature comparison.
    if key.get("kty") != "oct" or alg not in DIGESTS:
        return _skip("signature", "alg_key_mismatch")

    material = bytes.fromhex(key["secret"])
    expected = hmac.new(
        material, keyed["signing_input"].encode("ascii"), DIGESTS[alg]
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

    if not isinstance(claims, dict) or not set(CLAIM_KEYS) <= set(claims):
        _fail()
    if set(claims) - set(CLAIM_KEYS) - {"scope"}:
        _fail()

    # Issuer must be exactly the policy issuer.
    if claims["iss"] != signed["issuer"]:
        return _skip("claims", "bad_issuer")

    # Audience is either one exact string or an array of 1..4 strings; in
    # both cases the policy audience must be a member (array membership is
    # actually evaluated, unlike the vulnerable implementation).
    aud = claims["aud"]
    if isinstance(aud, str):
        if aud != signed["audience"]:
            return _skip("claims", "bad_audience")
    elif (
        isinstance(aud, list)
        and 1 <= len(aud) <= 4
        and all(isinstance(item, str) for item in aud)
    ):
        if signed["audience"] not in aud:
            return _skip("claims", "bad_audience")
    else:
        _fail()

    sub = _text(claims["sub"], 64)

    now = signed["clock"]
    leeway = signed["leeway"]
    ttl = signed["ttl"]
    iat = _int(claims["iat"], 0, 4102444800)
    nbf = _int(claims["nbf"], 0, 4102444800)
    exp = _int(claims["exp"], 0, 4102444800)

    # Lifetime must be positive and within the policy ttl; equality with
    # ttl is allowed ("不得超过").
    lifetime = exp - iat
    if lifetime <= 0 or lifetime > ttl:
        return _skip("claims", "bad_lifetime")

    # iat/nbf tolerate leeway clock skew only on the future side.
    if iat > now + leeway or nbf > now + leeway:
        return _skip("claims", "not_yet_valid")

    # exp receives no leeway at all: at now == exp the token is already
    # expired, and anything greater is expired as well.
    if now >= exp:
        return _skip("claims", "expired")

    jti = claims["jti"]
    if not isinstance(jti, str) or len(jti) < 8 or len(jti) > 64:
        _fail()
    if any(char not in HEX_LOWER for char in jti):
        _fail()

    scope = []
    if "scope" in claims:
        raw_scope = _text(claims["scope"], 128, 1)
        for item in raw_scope.split(" "):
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
    """Derive a stable handle for the accepted claim set.

    The handle depends only on issuer, subject, jti and scope; any change
    to scope changes the handle, and repeated verification of the same
    token yields the identical result.
    """
    if claimed.get("state") != "claimed":
        return claimed
    material = json.dumps(
        {
            "iss": claimed["issuer"],
            "sub": claimed["subject"],
            "jti": claimed["jti"],
            "scope": claimed["scope"],
        },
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
