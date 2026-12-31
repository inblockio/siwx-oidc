# SPDX-License-Identifier: Apache-2.0
#
# Copyright 2026 inblock.io assets GmbH
#
# Directory search for admitted service accounts (v1, in this file) and by a person's
# signed pass (v2, pass_search.py). Each is there only when its setting is.
#
# A service (for example a node's share dialog) asks "whom may this asker find
# under this term?" and gets exactly the rows Synapse's own user directory would
# give that asker, each with the raw DID profile field (`io.inblock.did`, or the
# `did_field` setting) of the local users. The module never verifies the proof in
# that field: the caller does.
#
# Contract: docs/directory-search.md. Tests: synapse-modules/inblock_directory_tests,
# run by synapse-modules/run-tests.sh against Synapse at the tag the Dockerfile pins.
#
# Public ModuleApi calls used: register_web_resource, get_user_by_req (its Requester's
# user and app_service_id), get_userinfo_by_id, is_mine. Synapse-internal calls (they
# can change in any release, which is why the bump procedure runs the tests): `api._hs`
# and from it get_clock(), get_datastores().main.get_profile_field(),
# get_user_directory_handler().search_users(),
# config.userdirectory.user_directory_search_enabled,
# config.ratelimiting.rc_user_directory, plus Ratelimiter and StoreError.
#
# The search by pass calls further internals, listed at the top of pass_search.py,
# pass_check.py and contacts.py.
#
# Nothing in this file may log, echo or put into an exception message the search
# term or the request body: the term is private to the asker.

import json
import logging
import math
import re
import unicodedata
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from twisted.internet.defer import CancelledError

from synapse.api.errors import StoreError
from synapse.api.ratelimiting import Ratelimiter
from synapse.config.ratelimiting import RatelimitSettings
from synapse.module_api import DirectServeJsonResource, ModuleApi
from synapse.module_api.errors import (
    Codes,
    ConfigError,
    InvalidClientCredentialsError,
    SynapseError,
)
from synapse.types import UserID

from inblock_directory import pass_search
from inblock_directory.pass_search import PassSearchResource, PassSettings

logger = logging.getLogger(__name__)

SEARCH_PATH = "/_synapse/client/io.inblock/directory/v1/search"

# The profile field siwx-oidc writes: {"did": ..., "proof": ...}. The default of the
# `did_field` setting; the entrypoint passes SIWX_DID_PROFILE_FIELD, the name the field
# protection denylists, so the module reads the field that is protected.
DEFAULT_DID_FIELD = "io.inblock.did"

# Our guest marker (the guest policy module's default guest_user_type). Synapse's
# own is_guest flag is never set under delegated auth, so the user type is the
# only signal there is. The default of the `guest_user_type` setting; the entrypoint
# passes GUEST_POLICY_USER_TYPE, the value the guest policy module is configured with.
DEFAULT_GUEST_USER_TYPE = "io.inblock.guest"

# The grammars the entrypoint enforces on the same two values: the guest type is
# [A-Za-z0-9._-]+ (apply_guest_policy), the field is Synapse's Common Namespaced
# Identifier Grammar (apply_did_field_protection).
_GUEST_USER_TYPE_RE = re.compile(r"[A-Za-z0-9._-]{1,255}")
_DID_FIELD_RE = re.compile(r"[a-z][a-z0-9_.-]{0,254}")

MAX_BODY_BYTES = 4096
TERM_MAX_CHARS = 64
DEFAULT_LIMIT = 10
DEFAULT_MAX_LIMIT = 20
# Element's own servlet clamps `limit` to 50; a larger cap here would be a bulk export.
MAX_LIMIT_CEILING = 50
MXID_MAX_CHARS = 255

_CONFIG_KEYS = {
    "admitted_services",
    "max_limit",
    "guest_user_type",
    "did_field",
    "pass",
}
_PASS_URL_KEYS = ("issuer", "receiver", "jwks_url")
# The limits of the search by pass, per second and in one burst.
_PASS_LIMITS = {"rc_person": (1.0, 30), "rc_app": (10.0, 200)}


def _is_mxid(value: object) -> bool:
    """A well-formed, printable, single-token Matrix user ID."""
    return (
        isinstance(value, str)
        and 0 < len(value) <= MXID_MAX_CHARS
        and value.isprintable()
        and " " not in value
        and UserID.is_valid(value)
        and bool(UserID.from_string(value).localpart)
    )


def _is_url(value: object) -> bool:
    """An http or https address with a host, without spaces or control characters."""
    if not isinstance(value, str) or not value.isprintable() or " " in value:
        return False
    try:
        parts = urlsplit(value)
        return parts.scheme in ("http", "https") and bool(parts.hostname)
    except ValueError:
        return False


def _parse_limit(name: str, value: object) -> RatelimitSettings:
    per_second, burst_count = _PASS_LIMITS[name]
    if not isinstance(value, dict) or not set(value) <= {"per_second", "burst_count"}:
        raise ConfigError(f"pass.{name} takes per_second and burst_count")
    per_second = value.get("per_second", per_second)
    if (
        type(per_second) not in (int, float)
        or not math.isfinite(per_second)
        or per_second <= 0
    ):
        raise ConfigError(f"pass.{name}.per_second must be a number above 0")
    burst_count = value.get("burst_count", burst_count)
    if type(burst_count) is not int or burst_count < 1:
        raise ConfigError(f"pass.{name}.burst_count must be an integer from 1 up")
    return RatelimitSettings(f"pass.{name}", per_second, burst_count)


def _parse_pass(value: object) -> PassSettings:
    """The `pass` setting. Anything wrong or missing stops the start."""
    if not isinstance(value, dict):
        raise ConfigError("pass must be a mapping")
    unknown = sorted(str(k) for k in set(value) - {*_PASS_URL_KEYS, *_PASS_LIMITS})
    if unknown:
        raise ConfigError(f"unknown pass setting(s): {', '.join(unknown)}")
    for name in _PASS_URL_KEYS:
        if not _is_url(value.get(name)):
            raise ConfigError(f"pass.{name} must be an http or https address")
    keys_at = urlsplit(value["jwks_url"])
    if keys_at.path in ("", "/") or keys_at.query or keys_at.fragment:
        # The issuer's metadata is looked for beside the keys.
        raise ConfigError("pass.jwks_url must be an address with a path and no query")
    return PassSettings(
        issuer=value["issuer"],
        receiver=value["receiver"],
        jwks_url=value["jwks_url"],
        **{
            name: _parse_limit(name, value[name] if name in value else {})
            for name in _PASS_LIMITS
        },
    )


@dataclass(frozen=True)
class DirectoryConfig:
    # Empty: no search for services (v1).
    admitted_services: frozenset[str]
    max_limit: int
    guest_user_type: str = DEFAULT_GUEST_USER_TYPE
    did_field: str = DEFAULT_DID_FIELD
    # None: no search by pass (v2).
    pass_search: PassSettings | None = None


class DirectoryModule:
    def __init__(self, config: DirectoryConfig, api: ModuleApi) -> None:
        by_pass = config.pass_search
        if (
            by_pass is not None
            and not api._hs.config.userdirectory.user_directory_search_enabled
        ):
            raise ConfigError(
                "pass needs the user directory, which is off (user_directory.enabled)"
            )
        # An admitted service is a local account (it signs in here); a foreign or
        # misspelt domain would never match and only hide the mistake.
        for service in sorted(config.admitted_services):
            if not api.is_mine(service):
                raise ConfigError(
                    f"admitted_services entry {service!r} is not a user of this homeserver"
                )
        if config.admitted_services:
            api.register_web_resource(SEARCH_PATH, _SearchResource(config, api))
            logger.info(
                "directory search registered at %s for %d admitted service account(s), max_limit=%d",
                SEARCH_PATH,
                len(config.admitted_services),
                config.max_limit,
            )
        if by_pass is not None:
            api.register_web_resource(
                pass_search.SEARCH_PATH,
                PassSearchResource(
                    by_pass, config.guest_user_type, config.did_field, api
                ),
            )
            logger.info(
                "directory search by pass registered at %s", pass_search.SEARCH_PATH
            )

    @staticmethod
    def parse_config(config: dict[str, Any]) -> DirectoryConfig:
        unknown = sorted(set(config) - _CONFIG_KEYS)
        if unknown:
            raise ConfigError(f"unknown directory module setting(s): {', '.join(unknown)}")

        by_pass = _parse_pass(config["pass"]) if "pass" in config else None

        services = config.get("admitted_services")
        if by_pass is not None and "admitted_services" not in config:
            services = []
        elif not isinstance(services, list) or not services:
            raise ConfigError("admitted_services must be a non-empty list of Matrix user IDs")
        for entry in services:
            if not _is_mxid(entry):
                raise ConfigError(f"admitted_services entry {entry!r} is not a Matrix user ID")

        max_limit = config.get("max_limit", DEFAULT_MAX_LIMIT)
        if type(max_limit) is not int or not 1 <= max_limit <= MAX_LIMIT_CEILING:
            raise ConfigError(f"max_limit must be an integer from 1 to {MAX_LIMIT_CEILING}")

        guest_user_type = config.get("guest_user_type", DEFAULT_GUEST_USER_TYPE)
        if not isinstance(guest_user_type, str) or not _GUEST_USER_TYPE_RE.fullmatch(
            guest_user_type
        ):
            raise ConfigError(
                "guest_user_type must be a string of 1 to 255 characters from A-Za-z0-9._-"
            )

        did_field = config.get("did_field", DEFAULT_DID_FIELD)
        if not isinstance(did_field, str) or not _DID_FIELD_RE.fullmatch(did_field):
            raise ConfigError(
                "did_field must be a profile field name: a lowercase letter, then up to 254 "
                "characters from a-z0-9_.-"
            )

        return DirectoryConfig(
            frozenset(services), max_limit, guest_user_type, did_field, by_pass
        )


class _SearchResource(DirectServeJsonResource):
    def __init__(self, config: DirectoryConfig, api: ModuleApi) -> None:
        hs = api._hs
        super().__init__(clock=hs.get_clock())
        self._api = api
        self._admitted = config.admitted_services
        self._max_limit = config.max_limit
        self._guest_user_type = config.guest_user_type
        self._did_field = config.did_field
        self._hs = hs
        self._profile_store = hs.get_datastores().main
        self._directory = hs.get_user_directory_handler()
        # The same limiter Element's servlet uses, keyed on the asker rather than
        # the calling service so that one person cannot drain another's allowance.
        self._ratelimiter = Ratelimiter(
            store=hs.get_datastores().main,
            clock=hs.get_clock(),
            cfg=hs.config.ratelimiting.rc_user_directory,
        )

    async def _async_render_POST(self, request: Any) -> tuple[int, dict[str, Any]]:
        try:
            requester = await self._api.get_user_by_req(request)
        except InvalidClientCredentialsError:
            # No token and an unknown token answer alike (contract 4.2). Synapse
            # itself would say M_MISSING_TOKEN for the first.
            raise SynapseError(401, "Unrecognised access token", Codes.UNKNOWN_TOKEN)
        service = requester.user.to_string()

        # An application service names the user it acts as with `?user_id=`, so for
        # one `requester.user` says nothing about who is calling: with the admitted
        # service's MXID in its namespace it would be admitted. Services sign in as
        # ordinary users; an application service never gets results.
        if requester.app_service_id is not None:
            logger.info(
                "directory search refused: requester is application service %s",
                requester.app_service_id,
            )
            raise SynapseError(403, "Not permitted", Codes.FORBIDDEN)

        if service not in self._admitted or not await self._account_ok(service):
            logger.info("directory search refused: requester=%s is not an admitted service", service)
            raise SynapseError(403, "Not permitted", Codes.FORBIDDEN)

        asker, term, limit = self._parse_request(request)

        if not self._hs.config.userdirectory.user_directory_search_enabled:
            return self._answer(service, asker, [], False)

        # Fail closed: Synapse's search alone would still return the members of
        # public rooms for an asker that does not exist.
        if not self._api.is_mine(asker) or not await self._account_ok(asker):
            return self._answer(service, asker, [], False)

        await self._ratelimiter.ratelimit(None, key=asker)

        try:
            found = await self._directory.search_users(asker, term, limit)
            rows = [await self._row(hit) for hit in found["results"]]
        except (SynapseError, CancelledError):
            raise
        except Exception as e:
            # Only the class: the message of a database error can carry the query.
            logger.error(
                "directory search failed: requester=%s asker=%s error=%s",
                service,
                asker,
                type(e).__name__,
            )
            raise SynapseError(500, "Directory search failed", Codes.UNKNOWN)

        return self._answer(service, asker, rows, bool(found["limited"]))

    def _answer(
        self, service: str, asker: str, rows: list[dict[str, Any]], limited: bool
    ) -> tuple[int, dict[str, Any]]:
        logger.info(
            "directory search: requester=%s asker=%s results=%d", service, asker, len(rows)
        )
        return 200, {"results": rows, "limited": limited}

    async def _account_ok(self, user_id: str) -> bool:
        """Synapse's token check ignores locked and deactivated accounts, so the
        module asks the account table itself. Any lookup error is a failed check."""
        try:
            info = await self._api.get_userinfo_by_id(user_id)
        except CancelledError:
            raise
        except Exception as e:
            logger.error("account lookup failed: user=%s error=%s", user_id, type(e).__name__)
            return False
        return (
            info is not None
            and not info.is_deactivated
            and not info.locked
            and info.user_type != self._guest_user_type
        )

    def _parse_request(self, request: Any) -> tuple[str, str, int]:
        # Not parse_json_object_from_request: on bad JSON it logs the body, and the
        # body holds the term.
        raw = request.content.read(MAX_BODY_BYTES + 1)
        if len(raw) > MAX_BODY_BYTES:
            raise SynapseError(413, "Request body too large", Codes.TOO_LARGE)
        try:
            body = json.loads(raw.decode("utf-8"), parse_constant=_reject_constant)
        except ValueError:  # includes UnicodeDecodeError
            raise SynapseError(400, "Content not JSON.", Codes.NOT_JSON)
        if not isinstance(body, dict):
            raise SynapseError(400, "Content must be a JSON object.", Codes.BAD_JSON)

        asker = body.get("asker")
        if not _is_mxid(asker):
            raise SynapseError(400, "`asker` must be a Matrix user ID", Codes.INVALID_PARAM)

        term = body.get("term")
        if not isinstance(term, str):
            raise SynapseError(400, "`term` must be a string", Codes.INVALID_PARAM)
        try:
            term.encode("utf-8")
        except UnicodeEncodeError:
            # JSON can escape a lone surrogate ("\ud800"). That is not text, and
            # Synapse's search fails on it with a 500.
            raise SynapseError(400, "`term` must be valid Unicode text", Codes.INVALID_PARAM)
        term = term.strip()
        if not 1 <= len(term) <= TERM_MAX_CHARS or any(
            unicodedata.category(c) == "Cc" for c in term
        ):
            raise SynapseError(
                400,
                f"`term` must be 1 to {TERM_MAX_CHARS} characters without control characters",
                Codes.INVALID_PARAM,
            )

        limit = body.get("limit", min(DEFAULT_LIMIT, self._max_limit))
        if type(limit) is not int or not 1 <= limit <= self._max_limit:
            raise SynapseError(
                400, f"`limit` must be an integer from 1 to {self._max_limit}", Codes.INVALID_PARAM
            )
        return asker, term, limit

    async def _row(self, hit: dict[str, Any]) -> dict[str, Any]:
        """One search hit as the contract returns it. Synapse's avatar_url is dropped."""
        user_id = hit["user_id"]
        row: dict[str, Any] = {"user_id": user_id, "display_name": hit.get("display_name")}
        if self._api.is_mine(user_id):
            try:
                value = await self._profile_store.get_profile_field(
                    UserID.from_string(user_id), self._did_field
                )
            except StoreError as e:
                # 404: no profile row or no such field. Anything else is an error.
                if e.code != 404:
                    raise
            else:
                if value is not None:
                    row["did_field"] = value
        return row


def _reject_constant(name: str) -> Any:
    raise ValueError(f"unsupported JSON constant {name}")
