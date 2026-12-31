"""Keys and passes for the tests, signed the way the issuer signs them."""

import base64
import json
from typing import Any

from joserfc import jwt
from joserfc.jwk import ECKey

ISSUER = "https://auth.example.org/"
RECEIVER = "https://matrix.example.org/_synapse/client/io.inblock/directory"
JWKS_URL = "https://auth.example.org/jwk"
ACCOUNT = "@alice:test"
APP = "app-1"
NOW = 1_800_000_000

# As an override: leave this claim or header field out.
ABSENT = object()


def make_key(kid: str) -> ECKey:
    return ECKey.generate_key("P-256", parameters={"kid": kid}, private=True)


def published(*keys: ECKey) -> dict:
    return {"keys": [key.as_dict(private=False) for key in keys]}


def _with(base: dict, overrides: dict) -> dict:
    merged = {**base, **overrides}
    return {name: value for name, value in merged.items() if value is not ABSENT}


def claims(**overrides: Any) -> dict:
    base = {
        "iss": ISSUER,
        "aud": RECEIVER,
        "scope": "directory:search",
        "iat": NOW,
        "exp": NOW + 300,
        "sub": "did:pkh:eip155:1:0x0000000000000000000000000000000000000001",
        "matrix_account": ACCOUNT,
        "client_id": APP,
    }
    return _with(base, overrides)


def head(kid: str, /, **overrides: Any) -> dict:
    return _with({"alg": "ES256", "typ": "at+jwt", "kid": kid}, overrides)


def sign(key: ECKey, payload: dict | None = None, header: dict | None = None) -> str:
    return jwt.encode(
        header if header is not None else head(key.kid),
        payload if payload is not None else claims(),
        key,
        algorithms=["ES256"],
    )


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def raw_token(header: Any, payload: Any, signature: bytes = b"\x01" * 64) -> str:
    """A token put together by hand; `header` and `payload` as values or raw bytes."""
    parts = [
        part if isinstance(part, bytes) else json.dumps(part).encode("utf-8")
        for part in (header, payload)
    ]
    return ".".join(b64(part) for part in (*parts, signature))


def bearer(token: str) -> list[bytes]:
    return [b"Bearer " + token.encode("ascii")]
