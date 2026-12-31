# SPDX-License-Identifier: Apache-2.0
#
# Copyright 2026 inblock.io assets GmbH
#
# Tests for inblock_directory/contacts.py: who counts as a contact of an account, and
# how a search word is compared with a name. NOT shipped in the image. Run with
# synapse-modules/run-tests.sh (SQLite, or --postgres).
#
# A homeserver with delegated auth and real rooms; rows are only written by hand where
# the server has no way to produce the case in a test, and in the speed test.

import statistics
import sys
import time
from typing import Any
from unittest.mock import patch

from twisted.internet.testing import MemoryReactor

from synapse.api.room_versions import RoomVersions
from synapse.server import HomeServer
from synapse.types import JsonDict
from synapse.util.clock import Clock

from inblock_directory import contacts
from inblock_directory_tests import test_directory_module as base
from tests import unittest
from tests.unittest import override_config

GUEST_TYPE = base.GUEST_TYPE
MESSAGE = "m.room.message"


class _Homeserver(unittest.HomeserverTestCase):
    """The homeserver both test cases use; no tests of its own."""

    servlets = base.DirectoryModuleTestCase.servlets

    # The same accounts, rooms and remote members as in the tests of the module.
    make_homeserver = base.DirectoryModuleTestCase.make_homeserver
    make_user = base.DirectoryModuleTestCase.make_user
    make_room = base.DirectoryModuleTestCase.make_room
    add_remote_member = base.DirectoryModuleTestCase.add_remote_member
    settle = base.DirectoryModuleTestCase.settle
    tearDown = base.DirectoryModuleTestCase.tearDown

    def default_config(self) -> JsonDict:
        config = super().default_config()
        config["public_baseurl"] = "https://synapse/"
        config["disable_registration"] = True
        config["matrix_authentication_service"] = {
            "enabled": True,
            "endpoint": self.auth_stub.endpoint,
            "secret": self.auth_stub.secret,
        }
        config["update_user_directory_from_worker"] = None
        # The other server in these tests does not exist: nothing is sent to it.
        config["federation_domain_whitelist"] = []
        return config

    def prepare(self, reactor: MemoryReactor, clock: Clock, hs: HomeServer) -> None:
        self.store = hs.get_datastores().main
        self.directory_handler = hs.get_user_directory_handler()
        self.tokens: dict[str, str] = {}


class ContactsTestCase(_Homeserver):
    # ------------------------------------------------------------------ helpers

    def find(self, asker: str) -> dict[str, str | None]:
        found = self.get_success(
            contacts.find_contacts(self.hs.get_module_api(), asker, GUEST_TYPE)
        )
        self.assertEqual(len(found), len(dict(found)), "somebody is listed twice")
        return dict(found)

    def say(
        self,
        room_id: str,
        sender: str,
        event_type: str = MESSAGE,
        content: JsonDict | None = None,
    ) -> str:
        sent = self.helper.send_event(
            room_id,
            event_type,
            content or {"msgtype": "m.text", "body": "hello"},
            tok=self.tokens[sender],
        )
        self.settle()
        return sent["event_id"]

    def talk(self, room_id: str, *senders: str) -> None:
        for sender in senders:
            self.say(room_id, sender)

    def pair(self) -> tuple[str, str]:
        return self.make_user("a-user", "Ada Alpha"), self.make_user("b-user", "Bea Beta")

    def chat(self, a: str, b: str) -> str:
        """A private room of a and b in which both have written."""
        room_id = self.make_room(a, [b], public=False)
        self.talk(room_id, a, b)
        return room_id

    def set_state(
        self, room_id: str, sender: str, event_type: str, content: JsonDict
    ) -> None:
        self.helper.send_state(room_id, event_type, content, tok=self.tokens[sender])
        self.settle()

    def leave(self, room_id: str, user_id: str) -> None:
        self.helper.leave(room_id, user_id, tok=self.tokens[user_id])
        self.settle()

    def remote_message(
        self,
        room_id: str,
        sender: str,
        *,
        rejected: bool = False,
    ) -> None:
        """A message of a member of another server, stored the way federation would."""
        builder = self.hs.get_event_builder_factory().for_room_version(
            RoomVersions.V10,
            {
                "type": MESSAGE,
                "sender": sender,
                "room_id": room_id,
                "content": {"msgtype": "m.text", "body": "hello"},
            },
        )
        handler = self.hs.get_event_creation_handler()
        event, unpersisted = self.get_success(handler.create_new_client_event(builder))
        context = self.get_success(unpersisted.persist(event))
        if rejected:
            context.rejected = "auth_error"
        persistence = self.hs.get_storage_controllers().persistence
        assert persistence is not None
        self.get_success(persistence.persist_event(event, context))
        self.settle()

    def execute(self, sql: str, *args: Any) -> list[tuple]:
        def run(txn: Any) -> list[tuple]:
            txn.execute(sql, args)
            return list(txn) if txn.description else []

        return self.get_success(self.store.db_pool.runInteraction("test", run))

    def remote_room(self, display_name: str = "Remy Remote") -> tuple[str, str, str]:
        """The asker and a member of another server in a private room."""
        a = self.make_user("a-user", "Ada Alpha")
        room_id = self.make_room(a, [], public=False)
        remote = "@rem:elsewhere.example"
        self.add_remote_member(room_id, remote, display_name)
        self.say(room_id, a)
        return a, remote, room_id

    # -------------------------------------------------------------- who counts

    def test_shared_private_room_and_both_wrote(self) -> None:
        a, b = self.pair()
        self.chat(a, b)
        self.assertEqual(self.find(a), {b: "Bea Beta"})
        self.assertEqual(self.find(b), {a: "Ada Alpha"})

    def test_only_one_of_the_two_wrote(self) -> None:
        a, b = self.pair()
        c = self.make_user("c-user", "Cyd Gamma")
        self.talk(self.make_room(a, [b], public=False), a)
        self.talk(self.make_room(a, [c], public=False), c)
        self.assertEqual(self.find(a), {})
        self.assertEqual(self.find(b), {})
        self.assertEqual(self.find(c), {})

    def test_both_have_to_write_in_the_same_room(self) -> None:
        a, b = self.pair()
        self.talk(self.make_room(a, [b], public=False), a)
        self.talk(self.make_room(a, [b], public=False), b)
        self.assertEqual(self.find(a), {})

    def test_listed_once_with_several_shared_rooms(self) -> None:
        a, b = self.pair()
        self.chat(a, b)
        self.chat(a, b)
        self.assertEqual(self.find(a), {b: "Bea Beta"})

    def test_own_account_is_not_a_contact(self) -> None:
        a = self.make_user("a-user", "Ada Alpha")
        self.talk(self.make_room(a, [], public=False), a)
        self.assertEqual(self.find(a), {})

    def test_public_room_does_not_count(self) -> None:
        a, b = self.pair()
        lounge = self.make_room(a, [b], public=True)
        self.talk(lounge, a, b)
        self.assertEqual(self.find(a), {})

    def test_world_readable_room_does_not_count(self) -> None:
        a, b = self.pair()
        room_id = self.chat(a, b)
        self.set_state(
            room_id,
            a,
            "m.room.history_visibility",
            {"history_visibility": "world_readable"},
        )
        self.assertEqual(self.find(a), {})

    def test_room_turned_public_does_not_count_any_more(self) -> None:
        a, b = self.pair()
        room_id = self.chat(a, b)
        self.assertEqual(list(self.find(a)), [b])
        self.set_state(room_id, a, "m.room.join_rules", {"join_rule": "public"})
        self.assertEqual(self.find(a), {})

    def test_contact_who_left_is_gone_at_the_next_search(self) -> None:
        a, b = self.pair()
        room_id = self.chat(a, b)
        self.assertEqual(list(self.find(a)), [b])
        self.leave(room_id, b)
        self.assertEqual(self.find(a), {})

    def test_contact_who_left_is_gone_before_the_directory_noticed(self) -> None:
        a, b = self.pair()
        room_id = self.chat(a, b)

        async def nothing(*args: Any, **kwargs: Any) -> None:
            pass

        with patch.object(self.directory_handler, "_unsafe_process", nothing):
            self.leave(room_id, b)
            self.assertEqual(self.find(a), {})
            self.assertEqual(self.find(b), {})

    def test_asker_who_left_finds_nobody(self) -> None:
        a, b = self.pair()
        room_id = self.chat(a, b)
        self.leave(room_id, a)
        self.assertEqual(self.find(a), {})

    def test_room_both_left(self) -> None:
        a, b = self.pair()
        room_id = self.chat(a, b)
        self.leave(room_id, a)
        self.leave(room_id, b)
        self.assertEqual(self.find(a), {})
        self.assertEqual(self.find(b), {})

    def test_invited_again_is_not_in_the_room(self) -> None:
        a, b = self.pair()
        room_id = self.chat(a, b)
        self.leave(room_id, b)
        self.helper.invite(room_id, a, b, tok=self.tokens[a])
        self.settle()
        self.assertEqual(self.find(a), {})
        self.assertEqual(self.find(b), {})

    # ------------------------------------------------------------ what "wrote" is

    def test_encrypted_messages_count(self) -> None:
        a, b = self.pair()
        room_id = self.make_room(a, [b], public=False)
        secret = {"algorithm": "m.megolm.v1.aes-sha2", "ciphertext": "AwgAEnACfixture"}
        self.say(room_id, a, "m.room.encrypted", secret)
        self.say(room_id, b, "m.room.encrypted", secret)
        self.assertEqual(list(self.find(a)), [b])

    def test_joins_names_reactions_and_other_events_do_not_count(self) -> None:
        a, b = self.pair()
        room_id = self.make_room(a, [b], public=False)
        first = self.say(room_id, a)
        self.set_state(room_id, a, "m.room.topic", {"topic": "fixture"})
        self.helper.send_state(
            room_id,
            "m.room.member",
            {"membership": "join", "displayname": "Bea Renamed"},
            tok=self.tokens[b],
            state_key=b,
        )
        self.say(
            room_id,
            b,
            "m.reaction",
            {"m.relates_to": {"rel_type": "m.annotation", "event_id": first, "key": "+"}},
        )
        self.say(room_id, b, "m.sticker", {"body": "x", "url": "mxc://test/x", "info": {}})
        # A state event that borrows the type of a message is no message.
        self.helper.send_state(
            room_id,
            MESSAGE,
            {"msgtype": "m.text", "body": "state"},
            tok=self.tokens[a],
            state_key="x",
        )
        self.settle()
        self.assertEqual(self.find(a), {})

    def test_a_state_event_of_type_message_does_not_count(self) -> None:
        a, b = self.pair()
        room_id = self.make_room(a, [b], public=False)
        self.talk(room_id, b)
        # The type of a message, but sent as state: nobody has written with it.
        self.set_state(room_id, a, MESSAGE, {"msgtype": "m.text", "body": "hello"})
        self.assertEqual(self.find(a), {})
        self.assertEqual(self.find(b), {})

    def test_redacted_messages_still_count(self) -> None:
        a, b = self.pair()
        room_id = self.make_room(a, [b], public=False)
        for sender in (a, b):
            event_id = self.say(room_id, sender)
            channel = self.make_request(
                "POST",
                f"/_matrix/client/v3/rooms/{room_id}/redact/{event_id}",
                {},
                access_token=self.tokens[sender],
            )
            self.assertEqual(channel.code, 200, channel.result)
        self.settle()
        self.assertEqual(list(self.find(a)), [b])

    def test_purged_history_ends_the_contact(self) -> None:
        a, b = self.pair()
        room_id = self.chat(a, b)
        last = self.say(room_id, a, "org.example.marker", {"n": 1})
        token = self.get_success(self.store.get_topological_token_for_event(last))
        self.get_success(
            self.hs.get_storage_controllers().purge_events.purge_history(
                room_id, self.get_success(token.to_string(self.store)), True
            )
        )
        self.assertEqual(self.find(a), {})

    @override_config(
        {"retention": {"enabled": True, "purge_jobs": [{"interval": "1d"}]}}
    )
    def test_expired_messages_end_the_contact(self) -> None:
        a, b = self.pair()
        room_id = self.make_room(a, [b], public=False)
        self.set_state(room_id, a, "m.room.retention", {"max_lifetime": 86400000})
        self.talk(room_id, a, b)
        # The newest event of a room is never purged.
        self.say(room_id, a, "org.example.marker", {"n": 1})
        self.assertEqual(list(self.find(a)), [b])
        self.reactor.advance(3 * 86400)
        self.settle()
        self.assertEqual(self.find(a), {})

    def test_rejected_message_does_not_count(self) -> None:
        a, remote, room_id = self.remote_room()
        self.remote_message(room_id, remote, rejected=True)
        self.assertEqual(self.find(a), {})

    # ------------------------------------------------------------ names, accounts

    def test_contact_of_another_server_is_found_by_name(self) -> None:
        a, remote, room_id = self.remote_room()
        self.remote_message(room_id, remote)
        self.assertEqual(self.find(a), {remote: "Remy Remote"})
        # The directory may not have its row yet: the name in the shared room.
        self.execute("DELETE FROM user_directory WHERE user_id = ?", remote)
        self.assertEqual(self.find(a), {remote: "Remy Remote"})

    def test_contact_without_any_name(self) -> None:
        a, remote, room_id = self.remote_room("")
        self.remote_message(room_id, remote)
        self.execute("DELETE FROM user_directory WHERE user_id = ?", remote)
        self.execute(
            "UPDATE room_memberships SET display_name = NULL WHERE user_id = ?", remote
        )
        self.assertEqual(self.find(a), {remote: None})

    def test_two_people_see_only_their_own_contacts(self) -> None:
        a, b = self.pair()
        c = self.make_user("c-user", "Cyd Gamma")
        d = self.make_user("d-user", "Dee Delta")
        self.chat(a, b)
        self.chat(c, d)
        # In one public room everybody, which gives nobody a contact.
        self.talk(self.make_room(a, [b, c, d], public=True), a, b, c, d)
        self.assertEqual(list(self.find(a)), [b])
        self.assertEqual(list(self.find(c)), [d])

    def test_closed_locked_and_suspended_contacts_are_left_out(self) -> None:
        a, b = self.pair()
        closed = self.make_user("c-user", "Cyd Closed")
        locked = self.make_user("l-user", "Lou Locked")
        suspended = self.make_user("s-user", "Sam Suspended")
        for other in (b, closed, locked, suspended):
            self.chat(a, other)
        self.get_success(self.store.set_user_deactivated_status(closed, True))
        self.get_success(self.store.set_user_locked_status(locked, True))
        self.get_success(self.store.set_user_suspended_status(suspended, True))
        self.assertEqual(list(self.find(a)), [b])

    def test_guest_contact_is_found(self) -> None:
        a = self.make_user("a-user", "Ada Alpha")
        guest = self.make_user("g-user", "Gus Guest", user_type=GUEST_TYPE)
        self.chat(a, guest)
        self.assertEqual(self.find(a), {guest: "Gus Guest"})

    def test_refused_askers(self) -> None:
        a, b = self.pair()
        closed = self.make_user("c-user", "Cyd Closed")
        locked = self.make_user("l-user", "Lou Locked")
        suspended = self.make_user("s-user", "Sam Suspended")
        guest = self.make_user("g-user", "Gus Guest", user_type=GUEST_TYPE)
        for asker in (a, closed, locked, suspended, guest):
            self.chat(asker, b)
        self.get_success(self.store.set_user_deactivated_status(closed, True))
        self.get_success(self.store.set_user_locked_status(locked, True))
        self.get_success(self.store.set_user_suspended_status(suspended, True))
        self.assertEqual(list(self.find(a)), [b])
        for asker in (closed, locked, suspended, guest, "@nobody:test"):
            with self.subTest(asker=asker):
                self.get_failure(
                    contacts.find_contacts(
                        self.hs.get_module_api(), asker, GUEST_TYPE
                    ),
                    contacts.AccountRefused,
                )

    # ------------------------------------------------------------ while rebuilding

    def add_job(self, name: str) -> None:
        self.get_success(
            self.store.db_pool.simple_insert(
                "background_updates", {"update_name": name, "progress_json": "{}"}
            )
        )

    def assert_rebuilding(self, asker: str) -> None:
        self.get_failure(
            contacts.find_contacts(self.hs.get_module_api(), asker, GUEST_TYPE),
            contacts.Rebuilding,
        )

    def test_each_rebuild_job_means_try_later(self) -> None:
        a, b = self.pair()
        self.chat(a, b)
        for name in contacts.REBUILD_JOBS:
            with self.subTest(job=name):
                self.add_job(name)
                self.assert_rebuilding(a)
                self.execute(
                    "DELETE FROM background_updates WHERE update_name = ?", name
                )
                self.assertEqual(list(self.find(a)), [b])

    def test_emptied_tables_during_a_rebuild_are_not_nobody(self) -> None:
        a, b = self.pair()
        self.chat(a, b)
        self.add_job("populate_user_directory_process_rooms")
        self.execute("DELETE FROM users_who_share_private_rooms")
        self.execute("DELETE FROM user_directory")
        self.assert_rebuilding(a)

    def test_rebuild_that_starts_between_the_two_transactions(self) -> None:
        a, b = self.pair()
        self.chat(a, b)
        api = self.hs.get_module_api()
        real = api.run_db_interaction
        calls: list[str] = []

        async def run_then_start_a_rebuild(desc: str, func: Any, *args: Any) -> Any:
            result = await real(desc, func, *args)
            if not calls:
                await self.store.db_pool.simple_insert(
                    "background_updates",
                    {
                        "update_name": "populate_user_directory_createtables",
                        "progress_json": "{}",
                    },
                )
            calls.append(desc)
            return result

        with patch.object(api, "run_db_interaction", run_then_start_a_rebuild):
            self.get_failure(
                contacts.find_contacts(api, a, GUEST_TYPE),
                contacts.Rebuilding,
            )
        self.assertEqual(len(calls), 2)


class MatchesTestCase(unittest.TestCase):
    def assert_matches(self, name: str | None, yes: list[str], no: list[str]) -> None:
        for term in yes:
            self.assertTrue(
                contacts.matches(term, "@zed:test", name), f"{term!r} in {name!r}"
            )
        for term in no:
            self.assertFalse(
                contacts.matches(term, "@zed:test", name), f"{term!r} in {name!r}"
            )

    def test_beginnings_of_words(self) -> None:
        self.assert_matches(
            "Anna-Maria Weiß (Berlin)",
            yes=["a", "ann", "anna-ma", "mar", "MARIA", "weiss", "berl", "(ber", "we an"],
            no=["nna", "aria", "eiß", "lin", "anna bob", "annamaria", "", "   "],
        )

    def test_special_characters_are_only_themselves(self) -> None:
        self.assert_matches(
            "Bea Beta",
            yes=["bea", "beta b"],
            no=["%", "_", "*", ".*", "b%", "b_a", "b.a", "?", "[b]", "\\"],
        )
        self.assert_matches(
            "100% _under *star", yes=["100%", "_und", "*st"], no=[".*", "1000", "%"]
        )

    def test_accents_forms_and_combining_marks(self) -> None:
        # The two ways to write an accented letter are the same letter.
        self.assert_matches(
            "Rene\u0301e Zoë", yes=["ren\u00e9", "zoe\u0308"], no=["rene", "zoe", "e"]
        )
        # A mark that no single letter carries does not start a new word.
        self.assert_matches("q\u0303abc", yes=["q\u0303a"], no=["abc"])
        self.assert_matches("Ｆｕｌｌ width", yes=["full"], no=[])

    def test_without_a_name_the_localpart_counts(self) -> None:
        self.assert_matches(None, yes=["ze", "zed"], no=["test", "ed", "@"])
        self.assert_matches("", yes=["zed"], no=["test"])
        self.assert_matches("Yan", yes=["yan"], no=["zed"])


class ContactsSpeedTestCase(_Homeserver):
    """The answer time on a database filled by hand: an asker with 200 private rooms
    and 40,000 messages in them, rooms with 300 members, as much again that is not the
    asker's, and accounts with thousands of rows of people they share a room with."""

    timeout = 900

    SMALL = 185
    BIG = 15
    MEMBERS = 300
    WRITERS = 100
    MESSAGES = 40_000

    def seed(self, asker: str) -> set[str]:
        """Fills the tables and returns who the asker's contacts are."""

        def person(i: int, kind: str = "p") -> str:
            # One in ten is of another server.
            server = "far.example" if i % 10 == 0 else "test"
            return f"@{kind}{i}:{server}"

        users: set[str] = set()
        shares: list[tuple] = []
        state: list[tuple] = []
        events: list[tuple] = []
        bodies: list[tuple] = []
        number = 0

        def event(room_id: str, sender: str, etype: str, key: str | None) -> str:
            nonlocal number
            number += 1
            event_id = f"$seed{number}"
            events.append(
                (number, event_id, etype, room_id, True, False, number, sender,
                 -number, key)
            )
            bodies.append((event_id, room_id, "{}", "{}", 3))
            return event_id

        def join(room_id: str, user_id: str) -> None:
            users.add(user_id)
            event_id = event(room_id, user_id, "m.room.member", user_id)
            state.append((event_id, room_id, "m.room.member", user_id, "join"))

        def talk(room_id: str, senders: list[str], count: int) -> None:
            for i in range(count):
                event(room_id, senders[i % len(senders)], MESSAGE, None)

        found: set[str] = set()

        for i in range(self.SMALL):
            room_id, other = f"!small{i}:test", person(i, "s")
            join(room_id, asker)
            join(room_id, other)
            shares.append((asker, other, room_id))
            talk(room_id, [asker, other], 100)
            found.add(other)

        rest = self.MESSAGES - self.SMALL * 100
        for i in range(self.BIG):
            room_id = f"!big{i}:test"
            members = [person((i * 97 + j) % 1500) for j in range(self.MEMBERS - 1)]
            join(room_id, asker)
            for other in members:
                join(room_id, other)
                shares.append((asker, other, room_id))
            writers = members[: self.WRITERS]
            talk(room_id, [asker, *writers], rest // self.BIG + (i < rest % self.BIG))
            found.update(writers)

        # Rooms the asker is not in.
        for i in range(200):
            room_id = f"!other{i}:test"
            pair = [person(i, "s"), person(i, "t")]
            for user_id in pair:
                join(room_id, user_id)
            shares.append((pair[0], pair[1], room_id))
            talk(room_id, pair, 200)
        for i in range(3):
            room_id = f"!otherbig{i}:test"
            members = [person((i * 211 + j) % 1500) for j in range(self.MEMBERS)]
            for user_id in members:
                join(room_id, user_id)
            shares.extend(
                (one, two, room_id)
                for one in members
                for two in members
                if one != two and one.endswith(":test")
            )

        local = sorted(u for u in users - {asker} if u.endswith(":test"))
        named = sorted(u for u in users - {asker} if not u.endswith("0:far.example"))
        unnamed = sorted(users - {asker} - set(named))

        def fill(txn: Any) -> None:
            insert = self.store.db_pool.simple_insert_many_txn
            insert(
                txn,
                table="users",
                keys=("name", "creation_ts", "deactivated", "admin", "is_guest"),
                values=[(u, 0, 0, 0, 0) for u in local],
            )
            insert(
                txn,
                table="user_directory",
                keys=("user_id", "display_name"),
                values=[(u, f"Name {u[1:].split(':')[0]}") for u in named],
            )
            # For some of the others only the name in the room is known.
            insert(
                txn,
                table="room_memberships",
                keys=("event_id", "user_id", "sender", "room_id", "membership",
                      "display_name"),
                values=[
                    (row[0], row[3], row[3], row[1], "join", "Far Away")
                    for row in state
                    if row[3] in set(unnamed)
                ],
            )
            insert(
                txn,
                table="users_who_share_private_rooms",
                keys=("user_id", "other_user_id", "room_id"),
                values=shares,
            )
            insert(
                txn,
                table="current_state_events",
                keys=("event_id", "room_id", "type", "state_key", "membership"),
                values=state,
            )
            insert(
                txn,
                table="events",
                keys=("topological_ordering", "event_id", "type", "room_id",
                      "processed", "outlier", "depth", "sender", "stream_ordering",
                      "state_key"),
                values=events,
            )
            insert(
                txn,
                table="event_json",
                keys=("event_id", "room_id", "internal_metadata", "json",
                      "format_version"),
                values=bodies,
            )
            txn.execute("ANALYZE")

        self.get_success(self.store.db_pool.runInteraction("seed", fill))
        return found

    def test_answer_time(self) -> None:
        asker = self.make_user("speed-user", "Speed User")
        expected = self.seed(asker)
        api = self.hs.get_module_api()
        times = []
        for _ in range(5):
            start = time.perf_counter()
            found = self.get_success(
                contacts.find_contacts(api, asker, GUEST_TYPE)
            )
            times.append((time.perf_counter() - start) * 1000)
            self.assertEqual({user_id for user_id, _ in found}, expected)
            self.assertEqual(len(found), len(expected))
        median = statistics.median(times)
        engine = type(self.store.database_engine).__name__
        sys.__stdout__.write(
            f"\ncontacts speed: {engine}, {len(expected)} contacts, median "
            f"{median:.0f} ms, all {[round(t) for t in times]}\n"
        )
        sys.__stdout__.flush()
        # The goal is under 150 ms. The test fails far above it only, so that a slow
        # or busy machine does not turn it red: the line above says the real time.
        self.assertLess(median, 1000)
