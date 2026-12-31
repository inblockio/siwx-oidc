# SPDX-License-Identifier: Apache-2.0
#
# Copyright 2026 inblock.io assets GmbH
#
# Who the contacts of an account are, and how a search word is compared with a name.
#
# A contact of an account shares a private room with it NOW, and both of them have
# written in that room. It is read from the database on every call: nothing is kept.
#
# - Private room: what Synapse lists in users_who_share_private_rooms (join rule not
#   public, history not world_readable). Both memberships are read from the current
#   state as well, so that leaving a room counts at once, whether or not Synapse's
#   directory updater has caught up.
# - Written: an m.room.message or m.room.encrypted event that is no state event.
#   Joins, name changes, reactions, stickers and polls do not count (in an encrypted
#   room the server cannot tell what is inside, so it counts). A redacted message
#   still counts: the person did write. A message the server has deleted (history
#   purge, retention) does not. Rejected events never count, nor do soft-failed ones,
#   which only events of other servers can be.
#
# Synapse internals used (they can change in any release, which is why the bump
# procedure runs the tests): the tables users, background_updates,
# users_who_share_private_rooms, current_state_events, events, event_json,
# room_memberships and user_directory.
#
# Nothing in this file logs, and no exception of its own carries a value.

import unicodedata
from typing import Any

from synapse.module_api import ModuleApi

# The background jobs with which Synapse rebuilds its user directory. While one of
# them is open the tables can be empty or half filled.
REBUILD_JOBS = (
    "populate_user_directory_createtables",
    "populate_user_directory_process_rooms",
    "populate_user_directory_process_users",
    "populate_user_directory_cleanup",
)

# One text for PostgreSQL and SQLite. No literal percent sign may appear in it: Synapse
# hands it to psycopg2 as a format string, so every pattern is a parameter.
# Parameters: asker, asker, pattern of our own accounts, pattern of soft-failed.
_CONTACTS_SQL = """
WITH mine AS (
    SELECT DISTINCT s.room_id, s.other_user_id AS other
    FROM users_who_share_private_rooms s
    JOIN current_state_events me ON me.room_id = s.room_id
        AND me.type = 'm.room.member' AND me.state_key = s.user_id
        AND me.membership = 'join'
    JOIN current_state_events th ON th.room_id = s.room_id
        AND th.type = 'm.room.member' AND th.state_key = s.other_user_id
        AND th.membership = 'join'
    WHERE s.user_id = ? AND s.other_user_id <> s.user_id
),
wrote AS (
    SELECT DISTINCT e.room_id, e.sender
    FROM events e
    WHERE e.room_id IN (SELECT room_id FROM mine)
        AND e.type IN ('m.room.message', 'm.room.encrypted')
        AND e.state_key IS NULL AND NOT e.outlier AND e.rejection_reason IS NULL
),
found AS (
    SELECT m.other, MIN(m.room_id) AS room_id
    FROM mine m
    JOIN wrote a ON a.room_id = m.room_id AND a.sender = ?
    JOIN wrote b ON b.room_id = m.room_id AND b.sender = m.other
    WHERE m.other LIKE ? OR EXISTS (
        SELECT 1 FROM events x
        JOIN event_json j ON j.event_id = x.event_id
        WHERE x.room_id = m.room_id AND x.sender = m.other
            AND x.type IN ('m.room.message', 'm.room.encrypted')
            AND x.state_key IS NULL AND NOT x.outlier AND x.rejection_reason IS NULL
            AND j.internal_metadata NOT LIKE ?
    )
    GROUP BY m.other
)
SELECT f.other, COALESCE(d.display_name, (
    SELECT rm.display_name FROM current_state_events c
    JOIN room_memberships rm ON rm.event_id = c.event_id
    WHERE c.room_id = f.room_id AND c.type = 'm.room.member'
        AND c.state_key = f.other
))
FROM found f
LEFT JOIN user_directory d ON d.user_id = f.other
LEFT JOIN users u ON u.name = f.other
WHERE u.name IS NULL OR (
    COALESCE(u.deactivated, 0) = 0
    AND COALESCE(u.locked, FALSE) = FALSE
    AND COALESCE(u.suspended, FALSE) = FALSE
)
"""


class Rebuilding(Exception):
    """Synapse is rebuilding its user directory: ask again later."""


class AccountRefused(Exception):
    """The asking account may not search: unknown, closed, locked or a guest."""


def _rebuilding(txn: Any) -> bool:
    marks = ", ".join("?" for _ in REBUILD_JOBS)
    txn.execute(
        f"SELECT 1 FROM background_updates WHERE update_name IN ({marks}) LIMIT 1",
        REBUILD_JOBS,
    )
    return txn.fetchone() is not None


def _read(
    txn: Any, asker: str, server_name: str, guest_user_type: str
) -> list[tuple[str, str | None]]:
    txn.execute(
        "SELECT deactivated, locked, suspended, user_type FROM users WHERE name = ?",
        (asker,),
    )
    account = txn.fetchone()
    if account is None or any(account[:3]) or account[3] == guest_user_type:
        raise AccountRefused()
    if _rebuilding(txn):
        raise Rebuilding()
    txn.execute(
        _CONTACTS_SQL,
        (asker, asker, "%:" + server_name, '%"soft_failed":true%'),
    )
    return [(user_id, name) for user_id, name in txn]


async def find_contacts(
    api: ModuleApi, asker: str, server_name: str, guest_user_type: str
) -> list[tuple[str, str | None]]:
    """The contacts of `asker`, an account of this server, as (user ID, display name
    or None), in no particular order.

    Raises AccountRefused or Rebuilding.
    """
    found = await api.run_db_interaction(
        "inblock_directory_contacts", _read, asker, server_name, guest_user_type
    )
    # Asked again in a transaction of its own: a rebuild that empties the tables
    # while the contacts are read must not come out as "nobody".
    if await api.run_db_interaction("inblock_directory_rebuild", _rebuilding):
        raise Rebuilding()
    return found


def _words_start(text: str) -> list[int]:
    """Where the words of `text` begin: at the start, after white space, and at a letter
    or digit that follows neither a letter, a digit nor a combining mark."""
    starts = []
    for i, char in enumerate(text):
        if i == 0 or text[i - 1].isspace():
            starts.append(i)
        elif unicodedata.category(char)[0] in "LN" and (
            unicodedata.category(text[i - 1])[0] not in "LNM"
        ):
            starts.append(i)
    return starts


def _fold(text: str) -> str:
    return unicodedata.normalize("NFKC", text).casefold()


def matches(term: str, user_id: str, name: str | None) -> bool:
    """Whether every word of `term` begins some word of `name` (without a name: of the
    localpart). Letter case and the way a letter is encoded do not matter; accents do.
    Every character stands for itself."""
    text = _fold(name or user_id[1:].split(":", 1)[0])
    starts = _words_start(text)
    words = _fold(term).split()
    return bool(words) and all(
        any(text.startswith(word, i) for i in starts) for word in words
    )
