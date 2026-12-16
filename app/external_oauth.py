"""External OIDC access-token verification with bounded, local JWKS caching."""
from __future__ import annotations

import asyncio
import hashlib
import json
import time
from collections.abc import Collection
from typing import Any
from urllib.parse import urlsplit

import httpx
import jwt
from mcp.server.auth.provider import AccessToken

FRESH_SECONDS = 300
MAX_STALE_SECONDS = 3600
RETRY_SECONDS = 30
FETCH_SECONDS = 5
MAX_DOCUMENT_BYTES = 256 * 1024
MAX_KEYS = 32
MAX_TOKEN_BYTES = 32 * 1024
CLOCK_SKEW = 30
MAX_TOKEN_LIFETIME = 1860
ALGORITHM = "RS256"


def https_origin(url: str) -> tuple[str, int]:
    """Validate an explicitly configured HTTPS endpoint and return its origin."""
    if (not isinstance(url, str) or not 1 <= len(url) <= 2048
            or any(not 33 <= ord(c) <= 126 or c == "\\" for c in url)):
        raise ValueError("Invalid HTTPS endpoint")
    parts = urlsplit(url)
    if (parts.scheme != "https" or not parts.hostname or parts.username is not None
            or parts.password is not None or "?" in url or "#" in url
            or parts.port == 0):
        raise ValueError("Invalid HTTPS endpoint")
    return parts.hostname, parts.port or 443


def _identity_digest(*values: str) -> str:
    # Structured encoding prevents separator ambiguity and mode collisions.
    return hashlib.sha256(json.dumps(["external", *values], ensure_ascii=True,
                                     separators=(",", ":")).encode()).hexdigest()


def external_actor(issuer: str, subject: str, client_id: str, operator: str) -> str:
    return f"{operator}@{_identity_digest(issuer, subject, client_id)}"


async def _get_document(client: httpx.AsyncClient, url: str) -> dict[str, Any]:
    headers = {"Accept": "application/json", "Accept-Encoding": "identity"}
    async with client.stream("GET", url, headers=headers) as response:
        response.raise_for_status()
        if response.headers.get("Content-Encoding", "identity").strip().lower() != "identity":
            raise ValueError("Encoded issuer document")
        data = bytearray()
        async for chunk in response.aiter_raw():
            if len(data) + len(chunk) > MAX_DOCUMENT_BYTES:
                raise ValueError("Oversized issuer document")
            data.extend(chunk)
    result = json.loads(data)
    if not isinstance(result, dict):
        raise ValueError("Invalid issuer document")
    return result


def _parse_keys(document: dict[str, Any]) -> dict[str, Any]:
    entries = document.get("keys")
    if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_KEYS:
        raise ValueError("Invalid JWKS key count")
    keys: dict[str, Any] = {}
    seen: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("Invalid JWK")
        if entry.get("use") not in (None, "sig") or entry.get("alg") not in (None, ALGORITHM):
            continue
        if entry.get("kty") != "RSA":
            continue
        kid = entry.get("kid")
        if not isinstance(kid, str) or not 1 <= len(kid) <= 256 or kid in seen:
            raise ValueError("Invalid or duplicate signing key identifier")
        seen.add(kid)
        if "d" in entry or ("key_ops" in entry and entry["key_ops"] != ["verify"]):
            raise ValueError("Invalid RSA public key")
        key = jwt.PyJWK.from_dict(entry, algorithm=ALGORITHM).key
        if key.key_size < 2048:
            raise ValueError("RSA signing key too small")
        keys[kid] = key
    if not keys:
        raise ValueError("No trusted signing keys")
    return keys


class ExternalTokenVerifier:
    """Issuer-scoped local verifier; never follows a token-supplied key URL."""

    def __init__(self, *, issuer: str, resource: str, subjects: Collection[str],
                 clients: Collection[str], scopes: Collection[str], operator: str) -> None:
        self.issuer = issuer
        self.resource = resource
        self._origin = https_origin(issuer)
        https_origin(resource)
        if issuer.endswith("/") or not subjects or not clients or not scopes:
            raise ValueError("Incomplete external OAuth configuration")
        self._subjects = frozenset(subjects)
        self._clients = frozenset(clients)
        self._scopes = frozenset(scopes)
        self._operator = operator
        self._keys: dict[str, Any] = {}
        self._updated: float | None = None
        self._attempted: float | None = None
        self._lock = asyncio.Lock()

    async def _fetch_keys(self) -> dict[str, Any]:
        # Discovery is pinned to the configured issuer, and key retrieval must
        # remain on its HTTPS origin. No redirects, proxies or token URLs.
        async with asyncio.timeout(FETCH_SECONDS):
            async with httpx.AsyncClient(timeout=FETCH_SECONDS, trust_env=False,
                                         follow_redirects=False) as client:
                discovery = await _get_document(
                    client, self.issuer + "/.well-known/openid-configuration")
                uri = discovery.get("jwks_uri")
                if (discovery.get("issuer") != self.issuer or not isinstance(uri, str)
                        or https_origin(uri) != self._origin):
                    raise ValueError("Untrusted issuer discovery")
                return _parse_keys(await _get_document(client, uri))

    async def _key(self, kid: str) -> Any | None:
        async with self._lock:
            now = time.monotonic()
            age = float("inf") if self._updated is None else now - self._updated
            needs_refresh = age >= FRESH_SECONDS or kid not in self._keys
            allowed = self._attempted is None or now - self._attempted >= RETRY_SECONDS
            if needs_refresh and allowed:
                self._attempted = now
                try:
                    keys = await self._fetch_keys()
                except (httpx.HTTPError, TimeoutError, ValueError, TypeError, jwt.PyJWTError):
                    pass  # Do not disclose issuer response bodies or token material.
                else:
                    self._keys = keys
                    self._updated = time.monotonic()
            if self._updated is None or time.monotonic() - self._updated >= MAX_STALE_SECONDS:
                return None
            return self._keys.get(kid)

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            if not isinstance(token, str) or len(token) > MAX_TOKEN_BYTES:
                return None
            header = jwt.get_unverified_header(token)
            kid = header.get("kid")
            if (header.get("alg") != ALGORITHM or header.get("typ") not in ("JWT", "at+jwt")
                    or not isinstance(kid, str) or not 1 <= len(kid) <= 256 or "crit" in header):
                return None
            key = await self._key(kid)
            if key is None:
                return None
            claims = jwt.decode(
                token, key, algorithms=[ALGORITHM], issuer=self.issuer,
                audience=self.resource, leeway=CLOCK_SKEW,
                options={"require": ["iss", "aud", "exp", "iat", "sub", "azp", "scope"]},
            )
            if claims["aud"] != self.resource and claims["aud"] != [self.resource]:
                return None
            # RFC 9068 explicit access-token header or Keycloak Bearer claim.
            # Reject conflicting token-class claims even for an at+jwt header.
            if (claims.get("typ") not in (None, "Bearer")
                    or (header.get("typ") != "at+jwt" and claims.get("typ") != "Bearer")):
                return None
            subject, client_id = claims["sub"], claims["azp"]
            if (not isinstance(subject, str) or subject not in self._subjects
                    or not isinstance(client_id, str) or client_id not in self._clients):
                return None
            for name in ("exp", "iat", "nbf"):
                if name in claims and type(claims[name]) is not int:
                    return None
            if not 0 < claims["exp"] - claims["iat"] <= MAX_TOKEN_LIFETIME:
                return None
            if not isinstance(claims["scope"], str):
                return None
            scopes = claims["scope"].split()
            if not self._scopes.issubset(scopes):
                return None
            sid = claims.get("sid")
            if sid is not None and (not isinstance(sid, str) or not 1 <= len(sid) <= 256
                                    or any(not 33 <= ord(c) <= 126 for c in sid)):
                return None
            verified = {"iss": self.issuer, "external_subject": subject,
                        "actor": external_actor(self.issuer, subject, client_id, self._operator)}
            if sid is not None:
                verified["sid"] = _identity_digest(self.issuer, subject, client_id, sid)
            return AccessToken(token=token, client_id=client_id, scopes=scopes,
                               expires_at=claims["exp"], resource=self.resource,
                               subject=self._operator, claims=verified)
        except (jwt.PyJWTError, KeyError, TypeError, ValueError, OverflowError):
            return None
