# SPDX-License-Identifier: Apache-2.0
#
# Copyright 2026 inblock.io assets GmbH
#
# The search by pass (v2): an app sends a person's signed pass and a word, and gets the
# contacts of that person whose names match. Who asks is taken from the pass alone.
#
# Contract: docs/directory-search.md. The pass is checked in pass_check.py, the contacts
# are read in contacts.py.
#
# Public ModuleApi calls used: http_client, is_mine, server_name,
# run_as_background_process, delayed_background_call, looping_background_call.
# Synapse-internal calls (they can change in any release, the tests cover them):
# `api._hs` and from it get_clock() and get_datastores().main (for Ratelimiter and
# get_profile_field()), Ratelimiter, RatelimitSettings, StoreError,
# `synapse.logging.context`, `synapse.util.async_helpers.timeout_deferred`.
#
# Nothing in this file may log, echo or put into an exception message the search word,
# the request body, the asker or a contact.

import json
import logging
import unicodedata
from dataclasses import dataclass
from typing import Any

from twisted.internet.defer import CancelledError

from synapse.api.errors import StoreError
from synapse.api.ratelimiting import Ratelimiter
from synapse.config.ratelimiting import RatelimitSettings
from synapse.logging.context import make_deferred_yieldable, run_in_background
from synapse.module_api import DirectServeJsonResource, ModuleApi
from synapse.module_api.errors import Codes, SynapseError
from synapse.types import UserID
from synapse.util.async_helpers import timeout_deferred

from inblock_directory.contacts import (
    AccountRefused,
    Rebuilding,
    find_contacts,
    matches,
)
from inblock_directory.pass_check import (
    KEY_REFRESH_SECONDS,
    LOOK_TIMEOUT_SECONDS,
    KeyCache,
    KeysNotCurrent,
    PassChecker,
    PassConfig,
    PassRefused,
)

logger = logging.getLogger(__name__)

SEARCH_PATH = "/_synapse/client/io.inblock/directory/v2/search"
# Beside the published keys: where the issuer says its own name.
METADATA_PATH = "/.well-known/openid-configuration"

MAX_BODY_BYTES = 4096
TERM_MAX_CHARS = 64
DEFAULT_LIMIT = 10
MAX_LIMIT = 20


@dataclass(frozen=True)
class PassSettings(PassConfig):
    """The `pass` setting: what a pass must say, and the two limits."""

    rc_person: RatelimitSettings
    rc_app: RatelimitSettings


class PassSearchResource(DirectServeJsonResource):
    def __init__(
        self,
        config: PassSettings,
        guest_user_type: str,
        did_field: str,
        api: ModuleApi,
    ) -> None:
        hs = api._hs
        self._clock = hs.get_clock()
        super().__init__(clock=self._clock)
        self._api = api
        self._config = config
        self._guest_user_type = guest_user_type
        self._did_field = did_field
        self._store = hs.get_datastores().main
        keys = KeyCache(
            # Looked up at each call.
            lambda: api.http_client.get_json(config.jwks_url),
            self._clock,
            api.run_as_background_process,
        )
        self._keys = keys
        self._checker = PassChecker(config, keys, api.is_mine, self._clock)
        # Their keys come from a verified pass only, so a stranger adds nothing to them.
        self._person_limit = Ratelimiter(
            store=self._store, clock=self._clock, cfg=config.rc_person
        )
        self._app_limit = Ratelimiter(
            store=self._store, clock=self._clock, cfg=config.rc_app
        )
        self._metadata_read = False

        # Every instance answers requests, so every instance keeps its own key.
        api.delayed_background_call(0, self._look, desc="inblock_directory_look")
        api.looping_background_call(
            self._look,
            KEY_REFRESH_SECONDS * 1000,
            desc="inblock_directory_look",
            run_on_all_instances=True,
        )

    async def _look(self) -> None:
        await self._keys.look()
        if not self._metadata_read:
            await self._compare_issuer()

    async def _compare_issuer(self) -> None:
        """Says in the log when the issuer names itself differently than the setting does.
        It changes nothing: a pass is compared with the setting."""
        url = self._config.jwks_url.rsplit("/", 1)[0] + METADATA_PATH
        try:
            metadata = await make_deferred_yieldable(
                timeout_deferred(
                    deferred=run_in_background(self._api.http_client.get_json, url),
                    timeout=LOOK_TIMEOUT_SECONDS,
                    cancel_on_shutdown=True,
                    clock=self._clock,
                )
            )
            published = metadata["issuer"]
        except Exception as e:
            logger.warning("Issuer metadata not read: %s", type(e).__name__)
            return
        self._metadata_read = True
        if published != self._config.issuer:
            logger.error(
                "The setting pass.issuer is %r, but the issuer's metadata says %r. A pass "
                "must name the issuer exactly as the setting does.",
                self._config.issuer,
                published,
            )

    async def _async_render_POST(self, request: Any) -> tuple[int, dict[str, Any]]:
        try:
            return await self._search(request)
        except (SynapseError, CancelledError):
            raise
        except Exception as e:
            # Only the class: the message of an error can carry the query.
            logger.error("directory v2 failed: %s", type(e).__name__)
            raise SynapseError(500, "Directory search failed", Codes.UNKNOWN) from None

    async def _search(self, request: Any) -> tuple[int, dict[str, Any]]:
        # The pass comes first: until it is accepted nothing else of the request is read
        # and the database is not asked.
        try:
            asker = await self._checker.check(
                request.requestHeaders.getRawHeaders(b"Authorization", [])
            )
        except PassRefused as e:
            logger.info("directory v2 refused: %s", e)
            raise SynapseError(401, "Pass not accepted", Codes.UNKNOWN_TOKEN) from None
        except KeysNotCurrent as e:
            logger.info("directory v2 refused: no current key")
            raise _try_later(e.retry_after) from None

        term, limit = _parse_request(request)

        # The person first, so that one person cannot use up the app's share.
        await self._person_limit.ratelimit(None, key=asker.account)
        await self._app_limit.ratelimit(None, key=asker.app)

        try:
            contacts = await find_contacts(
                self._api, asker.account, self._api.server_name, self._guest_user_type
            )
        except AccountRefused:
            logger.info("directory v2 refused: account")
            raise SynapseError(403, "Not permitted", Codes.FORBIDDEN) from None
        except Rebuilding:
            logger.info("directory v2 refused: the user directory is being rebuilt")
            raise _try_later() from None

        found = sorted(
            (c for c in contacts if matches(term, c[0], c[1])), key=_name_order
        )
        results = [await self._row(user_id, name) for user_id, name in found[:limit]]
        app = asker.app if asker.app.isprintable() else repr(asker.app)
        logger.info("directory v2: app=%s results=%d", app, len(results))
        return 200, {
            "account": asker.account,
            "limited": len(found) > limit,
            "results": results,
        }

    async def _row(self, user_id: str, name: str | None) -> dict[str, Any]:
        """One contact as the contract returns it."""
        row: dict[str, Any] = {"user_id": user_id, "display_name": name}
        if self._api.is_mine(user_id):
            try:
                value = await self._store.get_profile_field(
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


def _name_order(contact: tuple[str, str | None]) -> tuple[str, str]:
    user_id, name = contact
    shown = name or user_id[1:].split(":")[0]
    return unicodedata.normalize("NFKC", shown).casefold(), user_id


def _try_later(seconds: int | None = None) -> SynapseError:
    headers = None if seconds is None else {"Retry-After": str(seconds)}
    return SynapseError(503, "Try again later", Codes.UNKNOWN, headers=headers)


def _parse_request(request: Any) -> tuple[str, int]:
    """The word and the limit. Anything else in the request is refused, above all
    anything that would name who asks."""
    if b"?" in request.uri:
        raise SynapseError(400, "No query string is accepted", Codes.INVALID_PARAM)
    # Not parse_json_object_from_request: on bad JSON it logs the body, and the body
    # holds the word.
    raw = request.content.read(MAX_BODY_BYTES + 1)
    if len(raw) > MAX_BODY_BYTES:
        raise SynapseError(413, "Request body too large", Codes.TOO_LARGE)
    try:
        body = json.loads(raw.decode("utf-8"), parse_constant=_reject_constant)
    except (ValueError, RecursionError):  # ValueError includes UnicodeDecodeError
        raise SynapseError(400, "Content not JSON.", Codes.NOT_JSON) from None
    if not isinstance(body, dict):
        raise SynapseError(400, "Content must be a JSON object.", Codes.BAD_JSON)
    if not set(body) <= {"term", "limit"}:
        raise SynapseError(
            400, "Only `term` and `limit` are accepted", Codes.INVALID_PARAM
        )

    term = body.get("term")
    if isinstance(term, str):
        term = term.strip()
    # Cs: a lone surrogate, which JSON can escape, is not text.
    if (
        not isinstance(term, str)
        or not 1 <= len(term) <= TERM_MAX_CHARS
        or any(unicodedata.category(c) in ("Cc", "Cs") for c in term)
    ):
        raise SynapseError(
            400,
            f"`term` must be 1 to {TERM_MAX_CHARS} characters without control characters",
            Codes.INVALID_PARAM,
        )

    limit = body.get("limit", DEFAULT_LIMIT)
    if type(limit) is not int or not 1 <= limit <= MAX_LIMIT:
        raise SynapseError(
            400,
            f"`limit` must be an integer from 1 to {MAX_LIMIT}",
            Codes.INVALID_PARAM,
        )
    return term, limit


def _reject_constant(name: str) -> Any:
    raise ValueError(f"unsupported JSON constant {name}")
