"""Tests of the search by pass (v2): the route, its limits, its log and its settings, on a
real homeserver. The issuer's published keys and metadata come from a stand-in."""

import logging
from unittest.mock import AsyncMock, patch

from twisted.internet import defer

from synapse.http.client import SimpleHttpClient
from synapse.module_api.errors import ConfigError
from synapse.rest.client import room

from inblock_directory import DirectoryModule
from inblock_directory.contacts import AccountRefused, Rebuilding
from inblock_directory.pass_search import PassSearchResource
from tests import unittest
from tests.unittest import override_config

from inblock_directory_tests import test_directory_module as v1
from inblock_directory_tests.pass_helpers import (
    ABSENT,
    APP,
    ISSUER,
    JWKS_URL,
    RECEIVER,
    b64,
    claims,
    head,
    make_key,
    published,
    raw_token,
    sign,
)

SEARCH_V2 = "/_synapse/client/io.inblock/directory/v2/search"
METADATA_URL = "https://auth.example.org/.well-known/openid-configuration"
WIDE = {"per_second": 1000, "burst_count": 1000}
SETTING = {
    "issuer": ISSUER,
    "receiver": RECEIVER,
    "jwks_url": JWKS_URL,
    "rc_person": WIDE,
    "rc_app": WIDE,
}
REFUSED = {"errcode": "M_UNKNOWN_TOKEN", "error": "Pass not accepted"}
LATER = {"errcode": "M_UNKNOWN", "error": "Try again later"}
FAILED = {"errcode": "M_UNKNOWN", "error": "Directory search failed"}

ALICE = "@alice:test"


def pass_config(**settings):
    """An @override_config value: the module with the search by pass."""
    return v1.module_config(**{"pass": {**SETTING, **settings}})


def issuer_state(**state):
    """How the stand-in for the issuer behaves from the start of the homeserver on."""

    def mark(test):
        test.issuer_state = state
        return test

    return mark


class Issuer:
    def __init__(self):
        self.keys = [make_key("k1")]
        self.issuer = ISSUER
        self.error = None
        self.metadata_error = None
        self.metadata_hangs = False
        self.calls = []

    def get_json(self, uri):
        self.calls.append(uri)
        if uri == METADATA_URL:
            if self.metadata_hangs:
                return defer.Deferred()
            if self.metadata_error:
                return defer.fail(self.metadata_error)
            return defer.succeed({"issuer": self.issuer})
        if uri != JWKS_URL:
            return defer.fail(AssertionError(uri))
        if self.error:
            return defer.fail(self.error)
        return defer.succeed(published(*self.keys))


class _Records(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.records = []

    def emit(self, record):
        self.records.append(record)

    def errors(self):
        return [r.getMessage() for r in self.records if r.levelno >= logging.ERROR]


class PassSearchTestCase(unittest.HomeserverTestCase):
    servlets = [room.register_servlets]

    make_user = v1.DirectoryModuleTestCase.make_user
    settle = v1.DirectoryModuleTestCase.settle
    make_room = v1.DirectoryModuleTestCase.make_room
    set_did_field = v1.DirectoryModuleTestCase.set_did_field

    def create_resource_dict(self):
        resources = super().create_resource_dict()
        # As the real listener does with the resources that modules registered.
        resources.update(self.hs._module_web_resources)
        return resources

    def default_config(self):
        config = super().default_config()
        config["public_baseurl"] = "https://synapse/"
        config["disable_registration"] = True
        config["matrix_authentication_service"] = {
            "enabled": True,
            "endpoint": self.auth_stub.endpoint,
            "secret": self.auth_stub.secret,
        }
        config["update_user_directory_from_worker"] = None
        config.setdefault("modules", pass_config()["modules"])
        return config

    def make_homeserver(self, reactor, clock):
        self.auth_stub = v1.AuthServiceStub(v1.MAS_SECRET)
        self.issuer = Issuer()
        state = getattr(getattr(self, self._testMethodName), "issuer_state", {})
        for name, value in state.items():
            setattr(self.issuer, name, value)
        issuer = self.issuer
        self.patch(
            SimpleHttpClient,
            "get_json",
            lambda client, uri, *args, **kwargs: issuer.get_json(uri),
        )
        self.records = _Records()
        ours = logging.getLogger("inblock_directory")
        ours.addHandler(self.records)
        self.addCleanup(ours.removeHandler, self.records)
        return self.setup_test_homeserver()

    def prepare(self, reactor, clock, hs):
        self.store = hs.get_datastores().main
        self.directory_handler = hs.get_user_directory_handler()
        self.tokens = {}
        self.pump(0)

    def tearDown(self):
        self.auth_stub.close()

    # ------------------------------------------------------------------ helpers

    def contacts(self, *found, error=None):
        """Stands in for the database's list of the asker's contacts."""
        mock = AsyncMock(return_value=list(found), side_effect=error)
        patcher = patch("inblock_directory.pass_search.find_contacts", mock)
        patcher.start()
        self.addCleanup(patcher.stop)
        return mock

    def a_pass(self, account=ALICE, app=APP, key=None, header=None, **overrides):
        key = key or self.issuer.keys[0]
        now = int(self.hs.get_clock().time())
        payload = claims(
            **{
                "matrix_account": account,
                "client_id": app,
                "iat": now,
                "exp": now + 300,
                **overrides,
            }
        )
        return sign(key, payload, header)

    def post(self, body, headers, path=SEARCH_V2):
        return self.make_request(
            "POST", path, body, shorthand=False, custom_headers=headers
        )

    def search(self, term="a", limit=None, token=None, path=SEARCH_V2, body=None, **claim):
        if body is None:
            body = {"term": term}
            if limit is not None:
                body["limit"] = limit
        token = self.a_pass(**claim) if token is None else token
        return self.post(body, [("Authorization", "Bearer " + token)], path)

    def answer(self, channel, code, body=None):
        self.assertEqual(channel.code, code, channel.result)
        if body is not None:
            self.assertEqual(channel.json_body, body)

    def results(self, channel):
        self.answer(channel, 200)
        return [row["user_id"] for row in channel.json_body["results"]]

    def retry_after(self, channel):
        values = channel.headers.getRawHeaders("Retry-After")
        return None if values is None else int(values[0])

    def fetched(self, url=JWKS_URL):
        return self.issuer.calls.count(url)

    # ------------------------------------------------------------------ answers

    def test_the_answer(self):
        bea = self.make_user("bea", "Bea Beta")
        cyd = self.make_user("cyd", "Cyd Gamma")
        remote = "@rem:elsewhere.example"
        self.set_did_field(bea, {"did": "did:key:zFixture", "proof": "p.q.r"})
        found = self.contacts(
            (remote, "Bert Remote"), (cyd, "Cyd Gamma"), (bea, "Bea Beta")
        )

        self.answer(
            self.search("be"),
            200,
            {
                "account": ALICE,
                "limited": False,
                "results": [
                    {
                        "user_id": bea,
                        "display_name": "Bea Beta",
                        "did_field": {"did": "did:key:zFixture", "proof": "p.q.r"},
                    },
                    {"user_id": remote, "display_name": "Bert Remote"},
                ],
            },
        )
        # The account of the pass, and no other, is asked about.
        self.assertEqual(
            found.await_args.args[1:], (ALICE, "test", "io.inblock.guest")
        )
        # A local contact without the field has none in its row.
        self.assertEqual(
            self.search("cyd").json_body["results"],
            [{"user_id": cyd, "display_name": "Cyd Gamma"}],
        )

    def test_a_contact_without_a_name(self):
        self.contacts(("@nameless:elsewhere.example", None))
        self.assertEqual(
            self.search("name").json_body["results"],
            [{"user_id": "@nameless:elsewhere.example", "display_name": None}],
        )
        self.assertEqual(self.results(self.search("less")), [])

    def test_sorted_and_cut_to_the_limit(self):
        everybody = [("@w%02d:far.example" % i, "walt %02d" % i) for i in range(25)]
        everybody[0] = ("@w00:far.example", "Walt 00")
        self.contacts(*reversed(everybody))
        ids = [user_id for user_id, _ in everybody]

        channel = self.search("walt")
        self.assertEqual(self.results(channel), ids[:10])
        self.assertTrue(channel.json_body["limited"])
        channel = self.search("walt", 20)
        self.assertEqual(self.results(channel), ids[:20])
        self.assertTrue(channel.json_body["limited"])
        self.assertEqual(self.results(self.search("  walt 07 ", 1)), ids[7:8])

        self.contacts(*everybody[:10])
        channel = self.search("walt")
        self.assertEqual(len(self.results(channel)), 10)
        self.assertFalse(channel.json_body["limited"])

    @override_config(
        v1.module_config(
            guest_user_type="org.example.guest",
            did_field="org.example.identity",
            **{"pass": SETTING},
        )
    )
    def test_the_settings_shared_with_the_first_search(self):
        bea = self.make_user("bea", "Bea Beta")
        self.set_did_field(bea, "value", field="org.example.identity")
        found = self.contacts((bea, "Bea Beta"))
        self.assertEqual(
            self.search("bea").json_body["results"],
            [{"user_id": bea, "display_name": "Bea Beta", "did_field": "value"}],
        )
        self.assertEqual(found.await_args.args[3], "org.example.guest")

    # ------------------------------------------------------------------ refusals

    def test_every_refused_pass_gets_the_same_answer_before_the_database(self):
        session = self.make_user("alice", "Ada Alpha")
        service = self.make_user("dir-service", "Directory Service")
        bea = self.make_user("bea", "Bea Beta")
        found = self.contacts((bea, "Bea Beta"))
        key = self.issuer.keys[0]
        now = int(self.hs.get_clock().time())

        good = self.a_pass()
        first, second, signature = good.split(".")
        changed = "%s.%s.%s" % (first, second, signature[::-1])
        secret = str(published(key)).encode("utf-8")
        refused = {
            "a session token": self.tokens[session],
            "the token of a service": self.tokens[service],
            "another type": self.a_pass(header=head("k1", typ="JWT")),
            "an ID token": self.a_pass(header=head("k1", typ="JWT"), aud=APP, scope=ABSENT),
            "no signature": raw_token(head("k1", alg="none"), claims(iat=now, exp=now + 300), b"x"),
            "a shared secret": raw_token(head("k1", alg="HS256"), claims(iat=now, exp=now + 300), secret),
            "a changed signature": changed,
            "another key under our key id": self.a_pass(key=make_key("k1")),
            "another issuer": self.a_pass(iss="https://other.example.org/"),
            "the issuer without its slash": self.a_pass(iss=ISSUER.rstrip("/")),
            "another receiver": self.a_pass(aud="https://node.example.org/"),
            "a list of receivers": self.a_pass(aud=[RECEIVER]),
            "no scope word": self.a_pass(scope="openid"),
            "ended": self.a_pass(iat=now - 300, exp=now - 1),
            "not started": self.a_pass(iat=now + 60),
            "no start": self.a_pass(iat=ABSENT),
            "no end": self.a_pass(exp=ABSENT),
            "too long a life": self.a_pass(exp=now + 601),
            "no account": self.a_pass(matrix_account=ABSENT, sub=ALICE),
            "an account of another server": self.a_pass("@alice:elsewhere.example"),
            "no app": self.a_pass(client_id=ABSENT),
            "not a token": "a.b.c",
        }
        headers = {name: [("Authorization", "Bearer " + t)] for name, t in refused.items()}
        headers["no header"] = []
        headers["two headers"] = [("Authorization", "Bearer " + good)] * 2
        headers["not Bearer"] = [("Authorization", "Basic " + b64(b"alice:secret"))]
        headers["too long"] = [("Authorization", "Bearer " + "a" * 5000 + ".b.c")]

        expected = None
        for name, header in headers.items():
            with self.subTest(name):
                channel = self.post({"term": "bea"}, header)
                self.answer(channel, 401, REFUSED)
                self.assertEqual(channel.resource_usage.db_txn_count, 0, name)
                raw = sorted(channel.headers.getAllRawHeaders())
                expected = expected or (channel.result["body"], raw)
                self.assertEqual((channel.result["body"], raw), expected, name)
        # A key id that a look made for this request does not find.
        self.reactor.advance(30)
        channel = self.search("bea", key=make_key("unknown"))
        self.assertEqual(
            (channel.result["body"], sorted(channel.headers.getAllRawHeaders())), expected
        )
        self.assertEqual(channel.resource_usage.db_txn_count, 0)
        found.assert_not_awaited()

        # The same count sees the database when a pass is accepted.
        channel = self.search("bea", token=good)
        self.assertEqual(self.results(channel), [bea])
        self.assertGreater(channel.resource_usage.db_txn_count, 0)

    def test_no_request_can_name_an_asker(self):
        found = self.contacts()
        for body, path in (
            ({"term": "a", "asker": "@bea:test"}, SEARCH_V2),
            ({"term": "a", "account": "@bea:test"}, SEARCH_V2),
            ({"term": "a", "user_id": "@bea:test"}, SEARCH_V2),
            ({"term": "a"}, SEARCH_V2 + "?asker=@bea:test"),
            ({"term": "a"}, SEARCH_V2 + "?user_id=@bea:test"),
            ({"term": "a"}, SEARCH_V2 + "?"),
        ):
            channel = self.search(body=body, path=path)
            self.answer(channel, 400)
            self.assertEqual(channel.json_body["errcode"], "M_INVALID_PARAM")
            self.assertNotIn("bea", channel.json_body["error"])
            self.assertEqual(channel.resource_usage.db_txn_count, 0)
        found.assert_not_awaited()

        # Headers that name somebody are not read.
        token = self.a_pass()
        self.answer(
            self.post(
                {"term": "a"},
                [("Authorization", "Bearer " + token), ("X-Asker", "@bea:test")],
            ),
            200,
        )
        self.assertEqual(found.await_args.args[1], ALICE)

    def test_bad_requests(self):
        found = self.contacts()
        for body in (
            b"",
            b"not json",
            b"\xff\xfe",
            b'{"term": "a", "limit": NaN}',
            b"[" * 2000 + b"]" * 2000,
            b'{"term": ' + b"[" * 1500 + b"]" * 1500 + b"}",
            b"[]",
            b'"a"',
            b"{}",
            {"term": 7},
            {"term": None},
            {"term": ""},
            {"term": "   "},
            {"term": "a" * 65},
            {"term": "a\u0000b"},
            {"term": "a\u0085b"},
            b'{"term": "\\ud800"}',
            {"term": "a", "limit": 0},
            {"term": "a", "limit": 21},
            {"term": "a", "limit": -1},
            {"term": "a", "limit": "5"},
            {"term": "a", "limit": 1.5},
            {"term": "a", "limit": True},
            {"term": "a", "limit": None},
        ):
            with self.subTest(body=body):
                channel = self.search(body=body)
                self.answer(channel, 400)
                self.assertEqual(channel.resource_usage.db_txn_count, 0)
        self.answer(self.search(body=b'{"term": "a"}' + b" " * 4096), 413)
        found.assert_not_awaited()

        self.answer(self.search("a" * 64, 20), 200)
        self.answer(self.search("é" * 64, 1), 200)

    # ------------------------------------------------------ the asker's account

    def test_only_an_account_in_good_standing_is_answered(self):
        alice = self.make_user("alice", "Ada Alpha")
        guest = self.make_user("guest", "Gus Guest", user_type="io.inblock.guest")
        ok = {"account": alice, "limited": False, "results": []}
        forbidden = {"errcode": "M_FORBIDDEN", "error": "Not permitted"}
        self.answer(self.search(), 200, ok)

        for change in (
            self.store.set_user_suspended_status,
            self.store.set_user_locked_status,
            self.store.set_user_deactivated_status,
        ):
            self.get_success(change(alice, True))
            self.answer(self.search(), 403, forbidden)
            self.get_success(change(alice, False))
            self.answer(self.search(), 200, ok)

        self.answer(self.search(account=guest), 403, forbidden)
        self.answer(self.search(account="@nobody:test"), 403, forbidden)

    def test_contacts_from_the_database(self):
        alice = self.make_user("alice", "Ada Alpha")
        bea = self.make_user("bea", "Bea Beta")
        cyd = self.make_user("cyd", "Bea Silent")
        room_id = self.make_room(alice, [bea], public=False)
        quiet = self.make_room(alice, [cyd], public=False)
        self.helper.send(room_id, "hello", tok=self.tokens[alice])
        self.helper.send(room_id, "hi", tok=self.tokens[bea])
        self.helper.send(quiet, "only one side", tok=self.tokens[cyd])

        self.answer(
            self.search("bea"),
            200,
            {
                "account": alice,
                "limited": False,
                "results": [{"user_id": bea, "display_name": "Bea Beta"}],
            },
        )
        self.helper.leave(room_id, bea, tok=self.tokens[bea])
        self.assertEqual(self.results(self.search("bea")), [])

    def test_a_refused_account_and_a_rebuild(self):
        self.contacts(error=AccountRefused())
        self.answer(
            self.search(), 403, {"errcode": "M_FORBIDDEN", "error": "Not permitted"}
        )
        self.contacts(error=Rebuilding())
        channel = self.search()
        self.answer(channel, 503, LATER)
        self.assertIsNone(self.retry_after(channel))

    # ------------------------------------------------------------------ the keys

    @issuer_state(error=RuntimeError("down"))
    def test_no_key_read_yet_is_try_again_later(self):
        found = self.contacts()
        self.answer(self.search(aud="x"), 401, REFUSED)
        channel = self.search()
        self.answer(channel, 503, LATER)
        self.assertIn(self.retry_after(channel), range(1, 6))
        self.assertEqual(channel.resource_usage.db_txn_count, 0)
        found.assert_not_awaited()

        self.issuer.error = None
        self.reactor.advance(5)
        self.answer(self.search(), 200)

    def test_an_unknown_key_id_during_the_pause(self):
        self.contacts()
        channel = self.search(key=make_key("new"))
        self.answer(channel, 503, LATER)
        self.assertIn(self.retry_after(channel), range(1, 31))

    def test_an_old_key_is_not_used(self):
        self.contacts()
        self.issuer.error = RuntimeError("down")
        self.reactor.advance(16 * 60)
        channel = self.search()
        self.answer(channel, 503, LATER)
        self.assertIn(self.retry_after(channel), range(1, 6))

        self.issuer.error = None
        self.reactor.advance(5)
        self.answer(self.search(), 200)

    def test_the_keys_are_read_at_start_and_every_300_seconds(self):
        self.assertEqual((self.fetched(), self.fetched(METADATA_URL)), (1, 1))
        self.reactor.advance(299)
        self.assertEqual(self.fetched(), 1)
        self.reactor.advance(1)
        self.assertEqual(self.fetched(), 2)
        self.reactor.advance(300)
        # The metadata is read until it was read once.
        self.assertEqual((self.fetched(), self.fetched(METADATA_URL)), (3, 1))

    def test_every_instance_reads_the_keys(self):
        self.patch(self.hs.config.worker, "run_background_tasks", False)
        config = DirectoryModule.parse_config({"pass": SETTING})
        PassSearchResource(
            config.pass_search,
            config.guest_user_type,
            config.did_field,
            self.hs.get_module_api(),
        )
        self.reactor.advance(0)
        self.assertEqual(self.fetched(), 2)
        self.reactor.advance(300)
        self.assertEqual(self.fetched(), 4)

    @issuer_state(issuer=ISSUER.rstrip("/"))
    def test_another_published_issuer_is_logged_and_nothing_more(self):
        errors = self.records.errors()
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("issuer", errors[0])
        self.assertIn(repr(ISSUER), errors[0])
        self.assertIn(repr(ISSUER.rstrip("/")), errors[0])
        # The setting decides.
        self.contacts()
        self.answer(self.search(), 200)
        self.answer(self.search(iss=ISSUER.rstrip("/")), 401)
        self.reactor.advance(300)
        self.assertEqual(self.fetched(METADATA_URL), 1)

    def test_the_same_published_issuer_logs_no_error(self):
        self.assertEqual(self.records.errors(), [])

    @issuer_state(metadata_error=RuntimeError("down"))
    def test_unreadable_metadata_is_read_again(self):
        self.contacts()
        self.answer(self.search(), 200)
        self.issuer.metadata_error = None
        self.issuer.issuer = "https://other.example.org/"
        self.reactor.advance(300)
        self.assertEqual(self.fetched(METADATA_URL), 2)
        self.assertEqual(len(self.records.errors()), 1)
        self.reactor.advance(300)
        self.assertEqual(self.fetched(METADATA_URL), 2)

    @issuer_state(metadata_hangs=True)
    def test_metadata_that_never_ends_does_not_stop_the_timer(self):
        self.reactor.advance(11)
        self.reactor.advance(300)
        self.reactor.advance(11)
        self.reactor.advance(300)
        self.assertGreaterEqual(self.fetched(), 3)
        self.assertGreaterEqual(self.fetched(METADATA_URL), 2)

    # ------------------------------------------------------------------ limits

    @override_config(
        pass_config(
            rc_person={"per_second": 0.01, "burst_count": 2},
            rc_app={"per_second": 0.01, "burst_count": 3},
        )
    )
    def test_limits_per_person_and_per_app(self):
        found = self.contacts()
        for _ in range(2):
            self.answer(self.search(), 200)
        for _ in range(3):
            channel = self.search()
            self.limited(channel)
        self.assertEqual(found.await_count, 2)

        # The person who is limited has used none of the app's share.
        self.answer(self.search(account="@bea:test"), 200)
        self.limited(self.search(account="@bea:test"))
        # Another app has its own.
        self.answer(self.search(account="@cyd:test", app="app-2"), 200)
        self.assertEqual(found.await_count, 4)

    def limited(self, channel):
        self.answer(channel, 429)
        body = dict(channel.json_body)
        self.assertGreater(body.pop("retry_after_ms"), 0)
        self.assertEqual(
            body, {"errcode": "M_LIMIT_EXCEEDED", "error": "Too Many Requests"}
        )
        self.assertGreater(self.retry_after(channel), 0)
        self.assertEqual(channel.resource_usage.db_txn_count, 0)

    # ------------------------------------------------------------ errors and log

    def test_an_error_tells_nothing_and_changes_nothing(self):
        bea = self.make_user("bea", "Bea Beta")
        secret = RuntimeError("bea @alice:test SELECT")
        self.contacts(error=secret)
        self.answer(self.search("bea"), 500, FAILED)

        self.contacts((bea, "Bea Beta"))
        with patch.object(self.store, "get_profile_field", side_effect=secret):
            self.answer(self.search("bea"), 500, FAILED)
        with patch(
            "inblock_directory.pass_check.PassChecker.check", side_effect=secret
        ):
            self.answer(self.search("bea"), 500, FAILED)
        self.assertEqual(
            [e for e in self.records.errors()], ["directory v2 failed: RuntimeError"] * 3
        )
        self.assertEqual(self.results(self.search("bea")), [bea])

    def test_the_log_holds_no_word_asker_or_contact(self):
        hit = ("@marmalade:far.example", "Quizzical Marmalade")
        asker = "@heliotrope:test"
        with v1.capture_logs() as logs:
            self.contacts(hit)
            self.assertEqual(len(self.results(self.search("quizzical", account=asker))), 1)
            self.answer(self.search("quizzical", account=asker, aud="x"), 401)
            self.answer(
                self.search(body={"term": "quizzical", "asker": asker}, account=asker), 400
            )
            self.answer(self.search("quizzical" + "a" * 64, account=asker), 400)
            self.contacts(error=AccountRefused())
            self.answer(self.search("quizzical", account=asker), 403)
            self.contacts(error=Rebuilding())
            self.answer(self.search("quizzical", account=asker), 503)
            self.contacts(error=RuntimeError("quizzical heliotrope marmalade"))
            self.answer(self.search("quizzical", account=asker), 500)

        ours = [r for r in logs.records if r.name.startswith("inblock_directory")]
        others = [r for r in logs.records if r not in ours and r.levelno >= logging.INFO]
        for record in ours + others:
            text = record.getMessage()
            if record.exc_info:
                text += logging.Formatter().formatException(record.exc_info)
            for word in ("quizzical", "heliotrope", "marmalade"):
                self.assertNotIn(word, text.lower(), record.name)
        self.assertEqual(
            [r.getMessage() for r in ours],
            [
                "directory v2: app=app-1 results=1",
                "directory v2 refused: receiver",
                "directory v2 refused: account",
                "directory v2 refused: the user directory is being rebuilt",
                "directory v2 failed: RuntimeError",
            ],
        )

    def test_the_app_cannot_break_a_log_line(self):
        self.contacts()
        with v1.capture_logs() as logs:
            self.answer(self.search(app="app\nforged line"), 200)
        ours = logs.messages("inblock_directory")
        self.assertEqual(ours, [r"directory v2: app='app\nforged line' results=0"])

    # ------------------------------------------------------------------ settings

    def test_a_wrong_or_half_setting_fails_the_start(self):
        base = {"issuer": ISSUER, "receiver": RECEIVER, "jwks_url": JWKS_URL}
        wrong = [None, {}, [], "on", True, {**base, "more": 1}]
        for name in base:
            wrong.append({k: v for k, v in base.items() if k != name})
            for value in (
                "",
                None,
                7,
                [base[name]],
                "ftp://auth.example.org/jwk",
                "auth.example.org/jwk",
                "https://",
                "https://auth.example.org/a b",
                base[name] + "\n",
                "https://[",
            ):
                wrong.append({**base, name: value})
        # The metadata is looked for beside the keys, so the address needs a path.
        wrong.append({**base, "jwks_url": "https://auth.example.org"})
        wrong.append({**base, "jwks_url": "https://auth.example.org/"})
        wrong.append({**base, "jwks_url": JWKS_URL + "?a=b"})
        for name in ("rc_person", "rc_app"):
            for value in (
                None,
                5,
                {"per_second": 0, "burst_count": 3},
                {"per_second": -1},
                {"per_second": "1"},
                {"per_second": True},
                {"per_second": float("inf")},
                {"per_second": float("nan")},
                {"burst_count": 0},
                {"burst_count": 1.5},
                {"burst_count": True},
                {"burst": 3},
            ):
                wrong.append({**base, name: value})
        for setting in wrong:
            with self.subTest(setting=setting):
                error = self.assertRaises(
                    ConfigError, DirectoryModule.parse_config, {"pass": setting}
                )
                self.assertIn("pass", str(error))

        self.assertRaises(ConfigError, DirectoryModule.parse_config, {})
        self.assertRaises(
            ConfigError,
            DirectoryModule.parse_config,
            {"pass": base, "admitted_services": []},
        )

    def test_the_defaults_of_the_setting(self):
        base = {"issuer": ISSUER, "receiver": RECEIVER, "jwks_url": JWKS_URL}
        config = DirectoryModule.parse_config({"pass": base})
        self.assertEqual(config.admitted_services, frozenset())
        settings = config.pass_search
        self.assertEqual(
            (settings.issuer, settings.receiver, settings.jwks_url),
            (ISSUER, RECEIVER, JWKS_URL),
        )
        person, app = settings.rc_person, settings.rc_app
        self.assertEqual((person.per_second, person.burst_count), (1.0, 30))
        self.assertEqual((app.per_second, app.burst_count), (10.0, 200))
        half = DirectoryModule.parse_config(
            {"pass": {**base, "rc_person": {"burst_count": 5}}}
        ).pass_search.rc_person
        self.assertEqual((half.per_second, half.burst_count), (1.0, 5))
        internal = {**base, "jwks_url": "http://siwx-oidc:8080/jwk"}
        DirectoryModule.parse_config({"pass": internal})

    def test_it_needs_the_user_directory(self):
        config = DirectoryModule.parse_config({"pass": SETTING})
        self.patch(
            self.hs.config.userdirectory, "user_directory_search_enabled", False
        )
        error = self.assertRaises(
            ConfigError, DirectoryModule, config, self.hs.get_module_api()
        )
        self.assertIn("pass", str(error))

    def test_alone_there_is_no_first_search(self):
        channel = self.search(path=v1.SEARCH_PATH)
        self.answer(channel, 404)

    @override_config(v1.module_config(admitted_services=[v1.SERVICE]))
    def test_without_the_setting_there_is_no_second_search(self):
        alice = self.make_user("alice", "Ada Alpha")
        self.make_user("dir-service", "Directory Service")
        self.answer(self.search(), 404)
        channel = self.make_request(
            "POST",
            v1.SEARCH_PATH,
            {"asker": alice, "term": "ada"},
            access_token=self.tokens[v1.SERVICE],
            shorthand=False,
        )
        self.answer(channel, 200)
        self.assertEqual(self.fetched(), 0)

    @override_config(
        v1.module_config(admitted_services=[v1.SERVICE], **{"pass": SETTING})
    )
    def test_both_searches_side_by_side(self):
        self.contacts()
        self.make_user("dir-service", "Directory Service")
        self.answer(self.search(), 200)
        channel = self.make_request(
            "POST",
            v1.SEARCH_PATH,
            {"asker": "@x:test", "term": "ada"},
            access_token=self.tokens[v1.SERVICE],
            shorthand=False,
        )
        self.answer(channel, 200, {"results": [], "limited": False})
