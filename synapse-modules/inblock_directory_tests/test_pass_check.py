"""Tests of inblock_directory.pass_check. No homeserver: the published keys are served by a
stand-in and time is the test reactor's."""

import hashlib
import hmac
import json

from twisted.internet import defer

from synapse.metrics.background_process_metrics import run_as_background_process

from inblock_directory.pass_check import (
    Asker,
    KeyCache,
    KeysNotCurrent,
    PassChecker,
    PassConfig,
    PassRefused,
)
from tests import unittest
from tests.server import get_clock

from inblock_directory_tests.pass_helpers import (
    ABSENT,
    ACCOUNT,
    APP,
    ISSUER,
    JWKS_URL,
    NOW,
    RECEIVER,
    b64,
    bearer,
    claims,
    head,
    make_key,
    published,
    raw_token,
    sign,
)


class Published:
    """Stands in for the fetch of the published keys."""

    def __init__(self, *keys):
        self.answer = published(*keys)
        self.calls = 0
        self.error = None
        self.hold = False
        self.waiting = []

    def __call__(self):
        self.calls += 1
        if self.hold:
            d = defer.Deferred()
            self.waiting.append(d)
            return d
        if self.error:
            return defer.fail(self.error)
        return defer.succeed(self.answer)

    def release(self):
        waiting, self.waiting = self.waiting, []
        for d in waiting:
            d.callback(self.answer)


class PassCheckTestCase(unittest.TestCase):
    def setUp(self):
        self.reactor, self.clock = get_clock()
        self.reactor.advance(NOW)
        self.key = make_key("k1")
        self.published = Published(self.key)
        self.asked_is_mine = []
        self.keys = KeyCache(
            self.published,
            self.clock,
            lambda desc, func: run_as_background_process(desc, "test", func),
        )
        self.checker = PassChecker(
            PassConfig(issuer=ISSUER, receiver=RECEIVER, jwks_url=JWKS_URL),
            self.keys,
            self._is_mine,
            self.clock,
        )

    def _is_mine(self, user_id):
        self.asked_is_mine.append(user_id)
        return user_id.endswith(":test")

    def start(self, headers):
        return defer.ensureDeferred(self.checker.check(headers))

    def passes(self, token=None):
        token = sign(self.key) if token is None else token
        return self.successResultOf(self.start(bearer(token)))

    def refused(self, token=None, headers=None):
        headers = bearer(token) if headers is None else headers
        failure = self.failureResultOf(self.start(headers), PassRefused)
        reason = str(failure.value)
        # The reason goes to our log: a fixed word, nothing taken from the request.
        self.assertNotIn(ACCOUNT, reason)
        self.assertNotIn("eyJ", reason)
        self.assertLess(len(reason), 40)
        return reason

    def try_later(self, token=None):
        """The check answers "try again later"; gives the seconds it names."""
        token = sign(self.key) if token is None else token
        failure = self.failureResultOf(self.start(bearer(token)), KeysNotCurrent)
        self.assertIsInstance(failure.value.retry_after, int)
        return failure.value.retry_after

    def now_claims(self):
        now = int(self.clock.time())
        return claims(iat=now, exp=now + 300)

    def refused_claims(self, **overrides):
        self.refused(sign(self.key, claims(**overrides)))

    # A genuine pass

    def test_genuine_pass(self):
        self.assertEqual(self.passes(), Asker(account=ACCOUNT, app=APP))
        self.assertEqual(self.published.calls, 1)

    def test_scope_is_one_word_among_words(self):
        self.passes(sign(self.key, claims(scope="directory:search offline_access")))
        self.passes(sign(self.key, claims(scope="openid directory:search")))
        for scope in (
            "directory:searchx",
            "xdirectory:search",
            "",
            "openid",
            ["directory:search"],
        ):
            self.refused_claims(scope=scope)
        self.refused_claims(scope=ABSENT)

    def test_sub_plays_no_part(self):
        for sub in (ABSENT, "did:web:example.org", "@mallory:test", 7):
            asker = self.passes(sign(self.key, claims(sub=sub)))
            self.assertEqual(asker.account, ACCOUNT)

    # The header of the request

    def test_authorization_header(self):
        token = sign(self.key).encode("ascii")
        for headers in (
            [],
            [b"Bearer " + token, b"Bearer " + token],
            [token],
            [b"bearer " + token],
            [b"Basic " + token],
            [b"Bearer  " + token],
            [b"Bearer " + token + b" "],
            [b"Bearer " + token + b"\n"],
            [b"Bearer a.b"],
            [b"Bearer a.b.c.d.e"],
            [b"Bearer " + token + b"\xff"],
        ):
            self.refused(headers=headers)
        self.assertEqual(self.published.calls, 0)

    def test_too_long(self):
        token = sign(self.key, claims(filler="x" * 4000))
        self.assertGreater(len(token), 4096)
        self.refused(token)
        self.assertEqual(self.published.calls, 0)

    # The header of the token

    def test_other_type(self):
        for typ in ("JWT", "AT+JWT", "application/at+jwt", ABSENT):
            self.refused(sign(self.key, header=head("k1", typ=typ)))
        for typ in (None, 7, ["at+jwt"]):
            self.refused(raw_token(head("k1", typ=typ), claims()))
        self.assertEqual(self.published.calls, 0)

    def test_id_token(self):
        payload = claims(aud=APP, scope=ABSENT, matrix_account=ABSENT, client_id=ABSENT)
        self.refused(sign(self.key, payload, head("k1", typ="JWT")))
        self.assertEqual(self.published.calls, 0)

    def test_no_signature(self):
        self.refused(raw_token(head("k1", alg="none"), claims(), b""))
        self.refused(raw_token(head("k1", alg="none"), claims()))
        self.refused(raw_token(head("k1"), claims(), b""))
        self.assertEqual(self.published.calls, 0)

    def test_public_key_as_shared_secret(self):
        signed = ".".join(
            b64(json.dumps(part).encode())
            for part in (head("k1", alg="HS256"), claims())
        )
        for secret in (
            self.key.as_pem(private=False),
            json.dumps(self.key.as_dict(private=False)).encode(),
        ):
            mac = hmac.new(secret, signed.encode(), hashlib.sha256).digest()
            self.refused(signed + "." + b64(mac))
        self.assertEqual(self.published.calls, 0)

    def test_kid_must_be_a_string(self):
        for kid in (ABSENT, None, 1, ["k1"], {"k": 1}, ""):
            self.refused(raw_token(head("k1", kid=kid), claims()))
        self.assertEqual(self.published.calls, 0)

    # The signature

    def test_changed_body(self):
        header, _, signature = sign(self.key).split(".")
        other = b64(json.dumps(claims(matrix_account="@bob:test")).encode())
        self.refused(f"{header}.{other}.{signature}")

    def test_changed_signature(self):
        header, payload, signature = sign(self.key).split(".")
        first = "A" if signature[0] != "A" else "B"
        self.refused(f"{header}.{payload}.{first}{signature[1:]}")

    def test_other_key_under_our_kid(self):
        self.refused(sign(make_key("k1")))

    def test_key_named_in_the_token_is_not_used(self):
        other = make_key("k1")
        header = head("k1", jwk=other.as_dict(private=False))
        self.refused(sign(other, header=header))

    # The claims

    def test_issuer(self):
        for iss in (
            "https://other.example.org/",
            ISSUER.rstrip("/"),
            ISSUER + "/",
            [ISSUER],
            ABSENT,
        ):
            self.refused_claims(iss=iss)
        self.assertEqual(self.published.calls, 0)

    def test_receiver(self):
        for aud in (
            "https://matrix.example.org/other",
            [RECEIVER],
            [RECEIVER, "x"],
            RECEIVER + "/",
            ABSENT,
        ):
            self.refused_claims(aud=aud)
        self.assertEqual(self.published.calls, 0)

    def test_times(self):
        self.passes(sign(self.key, claims(iat=NOW + 5)))
        self.passes(sign(self.key, claims(exp=NOW + 1)))
        self.refused_claims(exp=NOW)
        self.refused_claims(exp=NOW - 1)
        self.refused_claims(iat=NOW + 6)
        for value in (ABSENT, True, False, None, str(NOW + 1), float(NOW + 1)):
            self.refused_claims(iat=value)
            self.refused_claims(exp=value)

    def test_not_before(self):
        self.passes(sign(self.key, claims(nbf=NOW + 5)))
        self.refused_claims(nbf=NOW + 6)
        self.refused_claims(nbf="0")

    def test_matrix_account(self):
        for account in (
            ABSENT,
            None,
            7,
            [ACCOUNT],
            "alice",
            "alice:test",
            "@alice",
            "@:test",
            "@alice:bad host",
            "@" + "a" * 255 + ":test",
            "@alice:elsewhere.example.org",
        ):
            self.refused_claims(matrix_account=account)
        self.assertEqual(self.published.calls, 0)

    def test_account_is_never_taken_from_sub(self):
        self.refused_claims(matrix_account=ABSENT, sub=ACCOUNT)
        self.assertEqual(self.asked_is_mine, [])

    def test_a_pass_that_lives_too_long(self):
        self.refused_claims(exp=NOW + 601)
        self.assertEqual(self.refused(sign(self.key, claims(exp=NOW + 601))), "lifetime")
        self.refused_claims(iat=NOW - 500, exp=NOW + 101)
        self.assertEqual(self.published.calls, 0)
        self.passes(sign(self.key, claims(exp=NOW + 600)))
        self.passes(sign(self.key, claims(iat=NOW - 500, exp=NOW + 100)))

    def test_client_id(self):
        self.passes(sign(self.key, claims(client_id="a" * 255)))
        for client_id in (ABSENT, "", None, 7, ["a"], "a" * 256):
            self.refused_claims(client_id=client_id)

    def test_odd_input_is_refused_and_nothing_else(self):
        good_head, good = head("k1"), claims()
        nested = b"[" * 1500 + b"]" * 1500
        for token in (
            raw_token(b"not json", good),
            raw_token(good_head, b"not json"),
            raw_token([1], good),
            raw_token(good_head, [1]),
            raw_token(good_head, "text"),
            raw_token(b"\xff\xfe", good),
            raw_token(good_head, json.dumps(good).encode("utf-16")),
            raw_token(nested, good),
            raw_token(good_head, b'{"a":' + nested + b"}"),
            raw_token(good_head, claims(matrix_account="@\ud800:test")),
            raw_token(good_head, claims(matrix_account="@alice:\ud800")),
            raw_token(good_head, claims(matrix_account="@alice:[")),
            "a.b.c",
            "abcde.abcde.abcde",
        ):
            self.refused(token)
        self.assertEqual(self.published.calls, 0)

    # The published keys

    def test_unknown_kid_one_look_then_the_pause(self):
        self.passes()
        new = make_key("k2")
        self.published.answer = published(new)

        # Within the pause after a look nobody can drive another one, and a key id we do not
        # hold cannot be judged: try again when the pause is over.
        self.reactor.advance(29)
        for _ in range(3):
            self.assertEqual(self.try_later(sign(new)), 1)
        self.assertEqual(self.published.calls, 1)

        self.reactor.advance(1)
        self.passes(sign(new))
        self.assertEqual(self.published.calls, 2)

        # A look made for this request succeeded and the key id is not in the set: refused.
        self.reactor.advance(30)
        self.refused(sign(make_key("invented")))
        self.assertEqual(self.try_later(sign(make_key("invented-2"))), 30)
        self.assertEqual(self.published.calls, 3)

    def test_unknown_kid_while_the_pause_of_a_successful_look_holds(self):
        self.passes()
        self.assertEqual(self.try_later(sign(make_key("invented"))), 30)
        self.reactor.advance(12.5)
        self.assertEqual(self.try_later(sign(make_key("invented"))), 18)
        self.reactor.advance(17.4)
        self.assertEqual(self.try_later(sign(make_key("invented"))), 1)
        # Known key ids are not touched by any of this.
        self.passes()
        self.assertEqual(self.published.calls, 1)

    def test_unknown_kid_after_a_failed_look(self):
        self.passes()
        self.published.error = RuntimeError("down")
        self.reactor.advance(30)
        self.assertEqual(self.try_later(sign(make_key("invented"))), 5)
        self.assertEqual(self.published.calls, 2)

        self.reactor.advance(4)
        for _ in range(3):
            self.assertEqual(self.try_later(sign(make_key("invented"))), 1)
        self.assertEqual(self.published.calls, 2)
        # The keys read before stay.
        self.passes()

        self.reactor.advance(1)
        self.assertEqual(self.try_later(sign(make_key("invented"))), 5)
        self.assertEqual(self.published.calls, 3)

    def test_unknown_kid_of_those_who_joined_a_look(self):
        self.passes()
        self.reactor.advance(30)
        for error, expected in ((None, PassRefused), (RuntimeError("down"), KeysNotCurrent)):
            self.published.hold = True
            checks = [
                self.start(bearer(sign(make_key("invented-%d" % i)))) for i in range(3)
            ]
            for check in checks:
                self.assertNoResult(check)
            if error is None:
                self.published.release()
            else:
                waiting, self.published.waiting = self.published.waiting, []
                waiting[0].errback(error)
            for check in checks:
                self.failureResultOf(check, expected)
            self.reactor.advance(30)
        self.assertEqual(self.published.calls, 3)

    def test_no_key_ever_read(self):
        self.published.error = RuntimeError("down")

        # A request that is not plausibly ours is refused and asks for nothing.
        self.refused(sign(self.key, claims(aud="x")))
        self.assertEqual(self.published.calls, 0)

        self.assertEqual(self.try_later(), 5)
        self.assertEqual(self.try_later(sign(make_key("invented"))), 5)
        self.assertEqual(self.published.calls, 1)

        self.published.error = None
        self.reactor.advance(5)
        self.passes()

    def test_a_kept_key_gets_too_old(self):
        self.passes()
        self.published.error = RuntimeError("down")

        self.reactor.advance(15 * 60)
        self.passes(sign(self.key, self.now_claims()))
        self.assertEqual(self.published.calls, 1)

        self.reactor.advance(60)
        token = sign(self.key, self.now_claims())
        self.assertEqual(self.try_later(token), 5)
        self.assertEqual(self.published.calls, 2)
        self.reactor.advance(2)
        self.assertEqual(self.try_later(token), 3)
        self.assertEqual(self.published.calls, 2)

        self.published.error = None
        self.reactor.advance(3)
        self.passes(token)
        self.assertEqual(self.published.calls, 3)
        self.passes(token)
        self.assertEqual(self.published.calls, 3)

    def test_an_old_key_waits_for_the_look(self):
        self.passes()
        self.reactor.advance(16 * 60)
        self.published.hold = True
        token = sign(self.key, self.now_claims())
        first, second = self.start(bearer(token)), self.start(bearer(token))
        self.assertNoResult(first)
        self.assertNoResult(second)
        self.published.release()
        self.assertEqual(self.successResultOf(first).account, ACCOUNT)
        self.assertEqual(self.successResultOf(second).account, ACCOUNT)
        self.assertEqual(self.published.calls, 2)

    def test_only_the_first_key_of_the_set_counts(self):
        second = make_key("k2")
        self.published.answer = published(self.key, second)
        self.refused(sign(second))
        self.passes()
        self.assertEqual(self.published.calls, 1)

    def test_the_first_key_changes(self):
        self.passes()
        new = make_key("k2")
        self.published.answer = published(new, self.key)
        self.reactor.advance(30)
        self.successResultOf(defer.ensureDeferred(self.keys.look()))
        self.passes(sign(new))
        self.reactor.advance(30)
        self.refused(sign(self.key))

    def test_ten_first_checks_wait_for_one_look(self):
        self.published.hold = True
        token = sign(self.key)
        checks = [self.start(bearer(token)) for _ in range(10)]
        for check in checks:
            self.assertNoResult(check)
        self.assertEqual(self.published.calls, 1)

        self.published.release()
        for check in checks:
            self.assertEqual(self.successResultOf(check).account, ACCOUNT)
        self.assertEqual(self.published.calls, 1)

    def test_a_cancelled_waiter_leaves_the_look_alone(self):
        self.published.hold = True
        token = sign(self.key)
        first, second = self.start(bearer(token)), self.start(bearer(token))
        first.cancel()
        self.failureResultOf(first, defer.CancelledError)
        self.assertNoResult(second)

        self.published.release()
        self.assertEqual(self.successResultOf(second).account, ACCOUNT)
        self.assertEqual(self.published.calls, 1)

    def test_pass_that_ends_while_waiting(self):
        self.published.hold = True
        check = self.start(bearer(sign(self.key, claims(exp=NOW + 2))))
        self.reactor.advance(3)
        self.published.release()
        self.failureResultOf(check, PassRefused)

    def test_a_hanging_look_ends_after_ten_seconds(self):
        self.published.hold = True
        check = self.start(bearer(sign(self.key)))
        self.reactor.advance(9.9)
        self.assertNoResult(check)
        self.reactor.advance(0.2)
        self.failureResultOf(check, KeysNotCurrent)

        # The pause counts from the end of the look, then a new look is made.
        self.published.hold = False
        self.reactor.advance(4.9)
        self.assertEqual(self.try_later(), 1)
        self.assertEqual(self.published.calls, 1)
        self.reactor.advance(0.2)
        self.passes()
        self.assertEqual(self.published.calls, 2)

    def test_a_key_taken_out_is_refused_after_a_refresh(self):
        self.passes()
        self.published.answer = published(make_key("k2"))
        # A known kid does not ask for a look; the look made on a timer does.
        self.passes()
        self.reactor.advance(30)
        self.successResultOf(defer.ensureDeferred(self.keys.look()))
        self.reactor.advance(30)
        self.refused(sign(self.key))

    def test_an_unreadable_answer_changes_nothing(self):
        self.passes()
        for answer in ([], {}, {"keys": "none"}, None, {"keys": []}):
            self.published.answer = answer
            self.reactor.advance(30)
            self.successResultOf(defer.ensureDeferred(self.keys.look()))
            self.passes()
            # It counts as a failed look: the short pause.
            self.assertEqual(self.try_later(sign(make_key("invented"))), 5)
        self.assertEqual(self.published.calls, 6)

    def test_a_first_entry_that_is_not_usable_is_a_failed_look(self):
        good = self.key.as_dict(private=False)
        unusable = (
            7,
            {"kty": "oct", "kid": "s", "k": "c2VjcmV0"},
            {**good, "crv": "P-384"},
            {**good, "kid": 7},
            {**good, "kid": ""},
            {**good, "kid": "broken", "x": "AA"},
        )
        for entry in unusable:
            self.published.answer = {"keys": [entry, good]}
            self.assertEqual(self.try_later(), 5)
            self.reactor.advance(5)
        self.assertEqual(self.published.calls, len(unusable))

        self.published.answer = {"keys": [good, 7]}
        self.passes()
        # Once a key is kept, such an answer leaves it in place.
        self.published.answer = {"keys": [unusable[0], good]}
        self.reactor.advance(30)
        self.successResultOf(defer.ensureDeferred(self.keys.look()))
        self.passes()

    def test_the_log_of_a_failed_look(self):
        self.published.error = RuntimeError("text that stays out of the log")
        with self.assertLogs("inblock_directory.pass_check", level="DEBUG") as logs:
            self.failureResultOf(self.start(bearer(sign(self.key))), KeysNotCurrent)
        out = "\n".join(logs.output)
        self.assertIn("RuntimeError", out)
        self.assertNotIn("stays out", out)
        self.assertNotIn(ACCOUNT, out)
