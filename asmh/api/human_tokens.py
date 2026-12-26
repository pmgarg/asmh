"""Who the K4 API's human callers are (FR-POL-10, FR-IN-03; 08-security-architecture B1: "OIDC with MFA, short sessions"; SEC-08).

`OidcHumanTokens` is the `human_tokens` port of ControlPlane.api: a bearer token -> HumanToken, or None. It accepts one token
form: an ID or access token (JWT) signed by the organisation's identity provider with a key of the provider's published key set,
issued for this API (`aud`), in force, no older than `max_age_s`, whose sign-in used a second factor (`amr`).

The provider says who somebody is, never what they may do: ids and roles come from the owner's principals file, by the token's
`sub`. A subject that is not in it is nobody.

Trust: the provider's key set, read over HTTPS from the configured address or from the deployment's file; the principals file, which only
the owner writes (outside the checkout, not writable by others; asmh.api.deployment checks it)."""
from __future__ import annotations

import base64
import json
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any, Callable, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from asmh.policy.api import HumanToken

MAX_TOKEN = 16 * 1024
MAX_KEYS_BYTES = 1024 * 1024
LEEWAY_S = 60.0
ASK_AGAIN_S = 60.0


def _b64(s: str) -> bytes:
    if not isinstance(s, str) or not s.isascii() or "=" in s:
        raise ValueError("not base64url")
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _int(s: str) -> int:
    return int.from_bytes(_b64(s), "big")


def _verify(jwk: Mapping[str, Any], alg: Any, signed: bytes, sig: bytes) -> None:
    """InvalidSignature / ValueError unless `sig` is `jwk`'s signature. The key decides the algorithm, the header only has to agree:
    `none`, a symmetric algorithm, or RSA material used as a secret are no choices here."""
    if jwk.get("use", "sig") != "sig" or jwk.get("alg", alg) != alg:
        raise ValueError("the key is not for this algorithm")
    kind = (jwk.get("kty"), jwk.get("crv"), alg)
    if kind == ("RSA", None, "RS256"):
        key = rsa.RSAPublicNumbers(_int(jwk["e"]), _int(jwk["n"])).public_key()
        if key.key_size < 2048:
            raise ValueError("RSA key below 2048 bits")
        key.verify(sig, signed, padding.PKCS1v15(), hashes.SHA256())
    elif kind == ("EC", "P-256", "ES256"):
        if len(sig) != 64:
            raise InvalidSignature
        ec.EllipticCurvePublicNumbers(_int(jwk["x"]), _int(jwk["y"]), ec.SECP256R1()).public_key().verify(
            encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")), signed,
            ec.ECDSA(hashes.SHA256()))
    elif kind == ("OKP", "Ed25519", "EdDSA"):
        ed25519.Ed25519PublicKey.from_public_bytes(_b64(jwk["x"])).verify(sig, signed)
    else:
        raise ValueError(f"no verification for {kind}")


class KeySet:
    """The provider's public keys: from a file (read at every use) or an https address (kept for `keep_s`; asked again at most once a
    minute, whether it answered or not, so a key rotation needs no restart and a flood of unknown ids no traffic). One caller
    asks at a time; meanwhile the others are answered from the keys that are still in force and wait for nobody."""

    def __init__(self, *, file: str | None = None, url: str | None = None, keep_s: float = 3600.0,
                 monotonic: Callable[[], float] = time.monotonic, fetch: Callable[[str], bytes] | None = None):
        if (file is None) == (url is None):
            raise ValueError("the key set is one of a file and an https address")
        if url is not None and not url.startswith("https://"):
            raise ValueError("the identity provider's key set is read over https only")
        self.file, self.url, self.keep_s, self.monotonic = file, url, keep_s, monotonic
        self.fetch = fetch or self._https
        self._fetching, self._keys, self._at, self._asked = threading.Lock(), {}, None, None

    @staticmethod
    def _https(url: str) -> bytes:
        with urllib.request.urlopen(url, timeout=10) as r:
            if not r.geturl().startswith("https://"):
                raise ValueError("redirected off https")
            return r.read(MAX_KEYS_BYTES)

    def _load(self, raw: bytes) -> dict[str, dict[str, Any]]:
        return {k["kid"]: k for k in json.loads(raw)["keys"] if isinstance(k, dict) and isinstance(k.get("kid"), str)}

    def key(self, kid: str) -> dict[str, Any] | None:
        if self.file is not None:
            return self._load(Path(self.file).read_bytes()).get(kid)
        found = self._in_force(kid)
        if found is not None:
            return found
        # the first callers wait for the first answer; later an unknown id waits only for a fetch it starts itself
        if self._fetching.acquire(blocking=self._at is None):
            try:
                found, now = self._in_force(kid), self.monotonic()
                if found is None and (self._asked is None or now - self._asked > ASK_AGAIN_S):
                    self._asked = now
                    keys = self._load(self.fetch(self.url))
                    self._keys, self._at = keys, now
            finally:
                self._fetching.release()
        return self._in_force(kid)

    def _in_force(self, kid: str) -> dict[str, Any] | None:
        at, keys = self._at, self._keys
        return keys.get(kid) if at is not None and self.monotonic() - at <= self.keep_s else None


class OidcHumanTokens:
    def __init__(self, *, issuer: str, audience: str, keys: KeySet, principals: Callable[[], Mapping[str, Mapping[str, Any]]],
                 max_age_s: float = 3600.0, clock: Callable[[], float] = time.time):
        """`principals()`: id -> {subject, org_roles, project_roles}, read anew for each request (a removed person is out)."""
        self.issuer, self.audience, self.keys, self.principals = issuer, audience, keys, principals
        self.max_age_s, self.clock = float(max_age_s), clock

    def claims(self, bearer: str) -> dict[str, Any]:
        """The verified claims; ValueError or InvalidSignature says why the token is refused."""
        if not isinstance(bearer, str) or len(bearer) > MAX_TOKEN or bearer.count(".") != 2:
            raise ValueError("not a signed token")
        head, body, sig = bearer.split(".")
        h = json.loads(_b64(head))
        if not isinstance(h, dict) or h.get("crit") is not None or not isinstance(h.get("kid"), str):
            raise ValueError("the token names no key, or demands an extension")
        jwk = self.keys.key(h["kid"])
        if jwk is None:
            raise ValueError("signed with a key the identity provider does not publish")
        _verify(jwk, h.get("alg"), f"{head}.{body}".encode(), _b64(sig))
        c = json.loads(_b64(body))
        now = self.clock()
        aud = c.get("aud")
        if c.get("iss") != self.issuer or self.audience not in (aud if isinstance(aud, list) else [aud]):
            raise ValueError("issued by another provider or for another audience")
        if any(type(c.get(k)) not in (int, float) for k in ("iat", "exp")):
            raise ValueError("no time of issue or end")
        if not c["iat"] - LEEWAY_S <= now < c["exp"] or c.get("nbf", 0) > now + LEEWAY_S or now - c["iat"] > self.max_age_s:
            raise ValueError("not in force, or the session is too old")
        if not isinstance(c.get("amr"), list) or "mfa" not in c["amr"]:
            raise ValueError("the sign-in used no second factor")
        if not isinstance(c.get("sub"), str) or not c["sub"]:
            raise ValueError("no subject")
        return c

    def __call__(self, bearer: str) -> HumanToken | None:
        try:
            sub = self.claims(bearer)["sub"]
            who = [(pid, p) for pid, p in self.principals().items() if p["subject"] == sub]
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError, InvalidSignature, OSError):
            return None                       # also when the key set or the principals file cannot be read: nobody is let in
        if len(who) != 1:
            return None
        pid, p = who[0]
        return HumanToken(pid, org_roles=frozenset(p.get("org_roles", ())),
                          project_roles={k: frozenset(v) for k, v in (p.get("project_roles") or {}).items()})


__all__ = ["KeySet", "OidcHumanTokens"]
