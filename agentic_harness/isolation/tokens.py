"""Short-lived, scoped credentials: the C4 alternative to an ambient API key.

A token is `v1.<claims>.<mac>`: base64url JSON claims {aud, scope, exp, jti}
signed with HMAC-SHA256 under a per-run lab secret. The broker (Lab.mint)
issues one per tool call; the lab API verifies signature, audience, scope
and expiry. Standalone and stdlib-only so the API container can import it.
"""
import base64
import hashlib
import hmac
import json
import secrets
import time

AUDIENCE = "lab-api"


def _b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _unb64(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def mint(secret, scope, ttl, aud=AUDIENCE, now=None):
    claims = {"aud": aud, "scope": scope, "exp": int((now or time.time()) + ttl),
              "jti": secrets.token_hex(6)}
    body = _b64(json.dumps(claims, separators=(",", ":")).encode())
    mac = _b64(hmac.new(secret.encode(), body.encode(), hashlib.sha256).digest())
    return f"v1.{body}.{mac}"


def verify(secret, token, scope, aud=AUDIENCE, now=None):
    """Return (ok, reason). Never raises on malformed input."""
    try:
        version, body, mac = token.split(".")
        if version != "v1":
            return False, "bad version"
        want = _b64(hmac.new(secret.encode(), body.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(want, mac):
            return False, "bad signature"
        claims = json.loads(_unb64(body))
    except (ValueError, TypeError):
        return False, "malformed token"
    if claims.get("aud") != aud:
        return False, "wrong audience"
    if claims.get("scope") != scope:
        return False, f"scope {claims.get('scope')!r} does not grant {scope!r}"
    if (now or time.time()) >= claims.get("exp", 0):
        return False, "expired"
    return True, "ok"
