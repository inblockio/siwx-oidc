"""Check of a person's pass: a signed access token made for the directory search.

`PassChecker.check` takes the Authorization header values of a request and returns who asks
(`Asker`), or raises. It accepts only an ES256 access token (`at+jwt`) signed with one of the
issuer's published keys, with our issuer, our receiver, our scope word, valid times and an
account of this server. It asks no database.

Synapse internals used here (they can change in any release, the tests cover them):
`synapse.logging.context`, `synapse.util.async_helpers` (`ObservableDeferred`,
`timeout_deferred`) and `synapse.types.UserID`.
"""

import base64
import json
import logging
import re
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

from joserfc import jwt
from joserfc.jwk import ECKey
from twisted.internet import defer

from synapse.logging.context import make_deferred_yieldable, run_in_background
from synapse.types import UserID
from synapse.util.async_helpers import ObservableDeferred, timeout_deferred
from synapse.util.clock import Clock

logger = logging.getLogger(__name__)

SCOPE = "directory:search"

MAX_HEADER_BYTES = 4096
MAX_ID_LENGTH = 255
# How far ahead of our clock a token may say that it starts.
START_TOLERANCE_SECONDS = 5

LOOK_TIMEOUT_SECONDS = 10.0
# No new look at the published keys for this long after the end of the last one.
PAUSE_AFTER_SUCCESS_SECONDS = 30.0
PAUSE_AFTER_FAILURE_SECONDS = 5.0

_BEARER = re.compile(rb"Bearer ([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)")


@dataclass(frozen=True)
class PassConfig:
    issuer: str
    receiver: str
    jwks_url: str


@dataclass(frozen=True)
class Asker:
    # Not in the repr, so that an `Asker` in a log line or a traceback names nobody.
    account: str = field(repr=False)
    app: str


class PassRefused(Exception):
    """The pass is not accepted. The text is a fixed word for our log, never part of the
    request."""


class KeysNeverRead(Exception):
    """The pass looks like ours, but no published key could ever be read to check it."""


def bearer_token(headers: list[bytes]) -> str:
    """The token of the one `Authorization: Bearer` header."""
    if len(headers) != 1:
        raise PassRefused("header count")
    if len(headers[0]) > MAX_HEADER_BYTES:
        raise PassRefused("header length")
    match = _BEARER.fullmatch(headers[0])
    if match is None:
        raise PassRefused("header form")
    return match.group(1).decode("ascii")


def _decode_part(part: str) -> dict:
    raw = base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
    value = json.loads(raw.decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError("not an object")
    return value


def _check_header(header: dict) -> None:
    if header.get("typ") != "at+jwt":
        raise PassRefused("type")
    if header.get("alg") != "ES256":
        raise PassRefused("algorithm")
    kid = header.get("kid")
    if not isinstance(kid, str) or not kid:
        raise PassRefused("key id")


def unverified(token: str) -> tuple[dict, dict]:
    """Header and claims as the token states them. NOTHING here is proven yet."""
    try:
        first, second, _ = token.split(".")
        header, claims = _decode_part(first), _decode_part(second)
    except Exception:
        # Whatever a stranger can put in here (bad base64, bad JSON, deep nesting).
        raise PassRefused("token form") from None
    _check_header(header)
    return header, claims


def _is_time(value: Any) -> bool:
    # `bool` is an `int` to Python, not to us.
    return type(value) is int


def _is_account(value: Any, is_mine: Callable[[str], bool]) -> bool:
    if not isinstance(value, str) or len(value.encode("utf-8")) > MAX_ID_LENGTH:
        return False
    if not UserID.is_valid(value) or not UserID.from_string(value).localpart:
        return False
    return is_mine(value)


def check_claims(
    claims: dict, config: PassConfig, is_mine: Callable[[str], bool], now: float
) -> Asker:
    """Who asks, if the claims are the ones of a pass for us. Says nothing about the
    signature."""
    if claims.get("iss") != config.issuer:
        raise PassRefused("issuer")
    # One exact string: a list of receivers that holds ours is not accepted.
    if claims.get("aud") != config.receiver:
        raise PassRefused("receiver")
    scope = claims.get("scope")
    if not isinstance(scope, str) or SCOPE not in scope.split(" "):
        raise PassRefused("scope")
    start, end = claims.get("iat"), claims.get("exp")
    if not _is_time(start) or start > now + START_TOLERANCE_SECONDS:
        raise PassRefused("start")
    if not _is_time(end) or end <= now:
        raise PassRefused("end")
    if "nbf" in claims:
        not_before = claims["nbf"]
        if not _is_time(not_before) or not_before > now + START_TOLERANCE_SECONDS:
            raise PassRefused("not before")
    account = claims.get("matrix_account")
    try:
        is_account = _is_account(account, is_mine)
    except Exception:
        # For example text that is no valid Unicode.
        is_account = False
    if not is_account:
        raise PassRefused("account")
    app = claims.get("client_id")
    if not isinstance(app, str) or not 0 < len(app) <= MAX_ID_LENGTH:
        raise PassRefused("app")
    return Asker(account=account, app=app)


def _usable_keys(published: Any) -> dict[str, ECKey]:
    """The P-256 keys with a key id of a published key set. Raises if it is no key set."""
    entries = published["keys"]
    if not isinstance(entries, list):
        raise ValueError("no list of keys")
    keys = {}
    for entry in entries:
        try:
            if entry["kty"] == "EC" and entry["crv"] == "P-256":
                if isinstance(entry["kid"], str):
                    keys[entry["kid"]] = ECKey.import_key(entry)
        except Exception:
            # One entry that cannot be read does not take the others with it.
            continue
    return keys


class KeyCache:
    """The issuer's published keys, kept in memory.

    Only one look runs at a time and everybody who needs it waits for that one. Between two
    looks there is a pause, after a failed one too, so requests cannot drive them. The kept
    set is replaced only by a look that succeeded.
    """

    def __init__(
        self,
        fetch: Callable[[], Awaitable[dict]],
        clock: Clock,
        run_bg: Callable[..., "defer.Deferred"],
    ):
        self._fetch = fetch
        self._clock = clock
        self._run_bg = run_bg
        self._keys: dict[str, ECKey] = {}
        self._running: "ObservableDeferred[None] | None" = None
        self._pause_until = 0.0
        self.ever_read = False

    async def look(self) -> None:
        """Waits for the running look, or makes one unless the pause holds."""
        running = self._running
        if running is None or running.has_called():
            if self._clock.time() < self._pause_until:
                return
            running = ObservableDeferred(
                self._run_bg("inblock_directory_keys", self._read), consumeErrors=True
            )
            self._running = running
        # A waiter that is cancelled cancels its observer only, not the look.
        await make_deferred_yieldable(running.observe())

    async def key_for(self, kid: str) -> ECKey | None:
        if kid not in self._keys:
            await self.look()
        return self._keys.get(kid)

    async def _read(self) -> None:
        pause = PAUSE_AFTER_FAILURE_SECONDS
        try:
            # The HTTP client has no time limit on reading the answer.
            published = await make_deferred_yieldable(
                timeout_deferred(
                    deferred=run_in_background(self._fetch),
                    timeout=LOOK_TIMEOUT_SECONDS,
                    cancel_on_shutdown=True,
                    clock=self._clock,
                )
            )
            self._keys = _usable_keys(published)
            self.ever_read = True
            pause = PAUSE_AFTER_SUCCESS_SECONDS
        except Exception as e:
            logger.warning("Published keys not read: %s", type(e).__name__)
        finally:
            self._pause_until = self._clock.time() + pause


class PassChecker:
    def __init__(
        self,
        config: PassConfig,
        keys: KeyCache,
        is_mine: Callable[[str], bool],
        clock: Clock,
    ):
        self._config = config
        self._keys = keys
        self._is_mine = is_mine
        self._clock = clock

    def _claims_asker(self, claims: dict) -> Asker:
        return check_claims(claims, self._config, self._is_mine, self._clock.time())

    async def check(self, headers: list[bytes]) -> Asker:
        token = bearer_token(headers)
        header, claims = unverified(token)
        # A token that is not plausibly ours never causes a look at the keys.
        self._claims_asker(claims)

        key = await self._keys.key_for(header["kid"])
        if key is None:
            if not self._keys.ever_read:
                raise KeysNeverRead()
            raise PassRefused("unknown key")
        try:
            proven = jwt.decode(token, key, algorithms=["ES256"])
        except Exception:
            raise PassRefused("signature") from None

        # Again, on what the signature covers and at the time it is now.
        _check_header(proven.header)
        return self._claims_asker(proven.claims)
