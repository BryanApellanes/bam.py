"""How HttpAccountChainSource judges a fetched chain against the cached one with AccountKeyChainPush.judge
(bam.protocol#252, mirroring bam.protocol#273's HttpAccountChainSourcePushShould; bam.py#27), and the reader fixes that
ride with it: a lagging repository costs one request per interval (bam.protocol#266), the home domain is never sent the
repository's ETag (bam.protocol#267), and a home document that doesn't read counts as the home domain being down
(bam.protocol#268)."""
import dataclasses
import hashlib
import logging
import threading
import time
import unittest
from unittest import mock

from bam_py import (
    AccountChainLookup,
    AccountKeyChainVerifier,
    HttpAccountChainSource,
    HttpAccountChainSourceOptions,
    LinkOperation,
    RelyingPartyEntry,
    RelyingPartyPolicy,
    RemoveDeviceOperation,
    SettleOperation,
    account_key_envelope_hash,
)
from bam_py.account_key_chain import AccountKeyChain, AccountKeyVerification
from bam_py.key_history import KeyHistoryProjection, encode_key_history
from chain_fixture import (
    ACCOUNT_ID,
    HOME,
    FakeReply,
    ManualClock,
    RoutedHttp,
    ScriptedHttp,
    VectorKey,
    dev_level,
    document_at,
    home_level,
    json_reply,
    status_reply,
    to_home,
)
from passkey_fixture import PASSKEYS, POLICY, PasskeyChain, RecoveryPasskey

MINUTES = 60
HOME_HOST = HOME.split("//")[1].rstrip("/")


def _tag(label):
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


class Branches:
    """The passkey vectors' account (device p, then q and w added, then the recovery passkey listed at seq 3), and the
    branches a test forks from it at seq 4: the laptop (device p) and the phone (device q)."""

    def __init__(self):
        self.laptop = VectorKey("account passkey device p", PASSKEYS)
        self.phone = VectorKey("account passkey device q", PASSKEYS)
        self.tablet = VectorKey("account passkey device w", PASSKEYS)
        self.passkey = RecoveryPasskey()
        self.account = PASSKEYS["accountId"]
        # Built once: ECDSA signatures are randomized, so each build of a branch has other envelope hashes.
        self._held = PasskeyChain().by_device(self.laptop, self._link("laptop"))
        self._pushed_envelopes = list(PasskeyChain().by_device(self.phone, self._link("phone")).envelopes)
        held_at_fork = account_key_envelope_hash(self._held.envelopes[4])
        self._settled = self.pushed().by_passkey(self.passkey, SettleOperation(4, held_at_fork))

    def held(self):
        return self._held

    def pushed(self):
        """A fresh copy of the phone's branch, so a test may add to it."""
        chain = PasskeyChain()
        chain.envelopes = list(self._pushed_envelopes)
        return chain

    def settled(self):
        """The phone's branch, settled by the shared passkey for the fork at seq 4."""
        return self._settled

    @staticmethod
    def document(chain):
        """The chain as the repository serves it: its key history document."""
        envelopes = AccountKeyChain(chain.envelopes)
        verified = AccountKeyChainVerifier("dev", relying_parties=POLICY).verify(envelopes)
        assert isinstance(verified, AccountKeyVerification.Verified), verified
        return encode_key_history(KeyHistoryProjection().project(envelopes, verified.state))

    @staticmethod
    def _link(label):
        return LinkOperation(_tag("domain " + label), _tag("handle " + label), "link-nonce-0000000001")


class SwitchedPolicy(RelyingPartyPolicy):
    """A relying-party policy that can be switched off, as a host's changed configuration would."""

    def __init__(self, inner):  # pylint: disable=super-init-not-called
        self.__dict__.update(inner.__dict__)
        self._inner = inner
        self.on = True

    def allows_rp_id(self, rp_id):
        return self.on and self._inner.allows_rp_id(rp_id)

    def allows_origin(self, rp_id, origin):
        return self.on and self._inner.allows_origin(rp_id, origin)


class Warnings(logging.Handler):
    """Collects the warnings logged to a logger of its own."""

    _count = 0

    def __init__(self):
        super().__init__(logging.WARNING)
        Warnings._count += 1
        self.logger = logging.getLogger("bam_py.tests.reader_push.%d" % Warnings._count)
        self.logger.propagate = False
        self.logger.addHandler(self)
        self.messages = []

    def emit(self, record):
        self.messages.append(record.getMessage())


def _if_none_match(seen):
    return seen[1].get("If-None-Match")


def _second(branches, held, second, options):
    """Caches held, then six minutes later is served second."""
    clock = ManualClock()
    http = ScriptedHttp(json_reply(branches.document(held)), json_reply(branches.document(second)))
    source = HttpAccountChainSource(dev_level(), options, http, clock, wall_clock=clock.wall)
    source.lookup(branches.account)
    clock.advance(6 * MINUTES)
    return source.lookup(branches.account), clock


def _found(lookup, head_seq, fetched_at=None):
    return (isinstance(lookup, AccountChainLookup.Found) and lookup.state.head_seq == head_seq
            and (fetched_at is None or lookup.fetched_at == fetched_at))


def _refused(lookup, code, contains=None):
    return (isinstance(lookup, AccountChainLookup.Refused) and lookup.code == code
            and (contains is None or contains in lookup.message))


class Judging(unittest.TestCase):
    def test_take_a_chain_that_settles_a_fork_over_the_cached_one(self):
        branches = Branches()
        with_policy = HttpAccountChainSourceOptions(relying_parties=POLICY)
        fork, _ = _second(branches, branches.held(), branches.pushed(), with_policy)
        settled, clock = _second(branches, branches.held(), branches.settled(), with_policy)
        no_policy, _ = _second(branches, branches.held(), branches.settled(), HttpAccountChainSourceOptions())
        self.assertTrue(_refused(fork, "Rewound", "forks"), fork)
        self.assertTrue(_found(settled, 5, clock()) and not settled.from_cache, settled)
        self.assertTrue(_refused(no_policy, "Unverified"), no_policy)

    def test_keep_a_settled_chain_when_the_discarded_branch_comes_back(self):
        branches = Branches()
        held, settled = branches.document(branches.held()), branches.document(branches.settled())
        clock = ManualClock()
        http = ScriptedHttp(json_reply(held, '"held"'), json_reply(settled, '"settled"'), json_reply(held, '"held"'),
                            status_reply(304))
        source = HttpAccountChainSource(dev_level(), HttpAccountChainSourceOptions(relying_parties=POLICY), http, clock, wall_clock=clock.wall)
        answers = []
        for _ in range(4):
            answers.append(source.lookup(branches.account))
            clock.advance(6 * MINUTES)
        self.assertTrue(_found(answers[1], 5), answers[1])
        self.assertTrue(_refused(answers[2], "Rewound"), answers[2])
        self.assertEqual(_if_none_match(http.seen[3]), '"settled"')
        self.assertTrue(_found(answers[3], 5), answers[3])

    def test_refuse_a_removed_device_rewriting_history(self):
        branches = Branches()
        removed = PasskeyChain().by_device(branches.phone, RemoveDeviceOperation(branches.tablet.fingerprint, "compromised",
                                                                                1764633600))
        rewritten = PasskeyChain().by_device(branches.tablet, Branches._link("tablet"))
        lookup, _ = _second(branches, removed, rewritten, HttpAccountChainSourceOptions())
        self.assertTrue(_refused(lookup, "Rewound", "removed"), lookup)

    def test_refuse_a_relying_party_policy_for_another_level(self):
        test_level = RelyingPartyPolicy.for_level("test", [RelyingPartyEntry("whoiam.is", ("https://test.whoiam.is",))])
        with self.assertRaises(ValueError) as raised:
            HttpAccountChainSource(dev_level(), HttpAccountChainSourceOptions(relying_parties=test_level), ScriptedHttp(),
                                   ManualClock())
        self.assertIn("test", str(raised.exception))
        with self.assertRaises(ValueError):
            HttpAccountChainSource(dev_level(), HttpAccountChainSourceOptions(relying_parties="whoiam.is"), ScriptedHttp(),
                                   ManualClock())

    def test_cut_a_cached_chain_that_no_longer_verifies_back_to_the_entries_that_do(self):
        # The settle at seq 5 stops verifying; what is left (head 4, the phone's link) still anchors the account, so the
        # laptop's branch, which forks from it at seq 4, is rewound.
        branches = Branches()
        warnings = Warnings()
        policy = SwitchedPolicy(POLICY)
        clock = ManualClock()
        http = ScriptedHttp(json_reply(branches.document(branches.settled())), json_reply(branches.document(branches.held())))
        source = HttpAccountChainSource(dev_level(), HttpAccountChainSourceOptions(relying_parties=policy), http, clock, wall_clock=clock.wall,
                                        logger=warnings.logger)
        source.lookup(branches.account)
        policy.on = False
        clock.advance(6 * MINUTES)
        after = source.lookup(branches.account)
        self.assertTrue(_refused(after, "Rewound", "head 4"), after)
        self.assertEqual(len(warnings.messages), 1, warnings.messages)
        self.assertIn(branches.account, warnings.messages[0])
        self.assertIn("seq 5", warnings.messages[0])

    def test_refuse_a_cached_chain_that_stopped_verifying_when_the_304_comes_back(self):
        branches = Branches()
        policy = SwitchedPolicy(POLICY)
        settled = branches.document(branches.settled())
        clock = ManualClock()
        http = ScriptedHttp(json_reply(settled, '"settled"'), status_reply(304), json_reply(settled, '"settled"'))
        source = HttpAccountChainSource(dev_level(), HttpAccountChainSourceOptions(relying_parties=policy), http, clock, wall_clock=clock.wall,
                                        logger=Warnings().logger)
        source.lookup(branches.account)
        policy.on = False
        clock.advance(6 * MINUTES)
        revalidated = source.lookup(branches.account)
        clock.advance(6 * MINUTES)
        again = source.lookup(branches.account)
        self.assertTrue(_refused(revalidated, "Unverified"), revalidated)
        self.assertTrue(_refused(again, "Unverified"), again)
        self.assertIsNone(_if_none_match(http.seen[2]), "the cut-back chain carries no ETag")

    def test_judge_outside_the_lock_every_account_shares(self):
        branches = Branches()
        held, fork = branches.document(branches.held()), branches.document(branches.pushed())
        fetches = []

        def route(url, headers):
            if ACCOUNT_ID in url:
                return json_reply(document_at(9))
            fetches.append(url)
            return json_reply(held if len(fetches) == 1 else fork)

        clock = ManualClock()
        source = HttpAccountChainSource(dev_level(), None, RoutedHttp(route), clock, wall_clock=clock.wall)
        source.lookup(branches.account)
        clock.advance(6 * MINUTES)
        entered, release = threading.Event(), threading.Event()
        inner = source._push

        class Held:
            def judge(self, accepted, pushed):
                entered.set()
                release.wait(20)
                return inner.judge(accepted, pushed)

        source._push = Held()
        judged = []
        judging = threading.Thread(target=lambda: judged.append(source.lookup(branches.account)))
        judging.start()
        try:
            self.assertTrue(entered.wait(10), "judge was reached")
            other = []
            meanwhile = threading.Thread(target=lambda: other.append(source.lookup(ACCOUNT_ID)))
            meanwhile.start()
            meanwhile.join(10)
            self.assertFalse(meanwhile.is_alive(), "another account's lookup finished while judge was held")
            self.assertTrue(_found(other[0], 9), other)
        finally:
            release.set()
            judging.join(30)
        self.assertTrue(_refused(judged[0], "Rewound"), judged)


class RefusingVerifier:
    """A verifier that refuses every chain at genesis, as no real verifier can after a policy change."""

    def verify(self, chain):
        return AccountKeyVerification.Refused("BadSignature", 0, "genesis no longer verifies")


class Undecided(unittest.TestCase):
    """The paths a real verifier and a single-request fetch can't reach today, held to their contract (bam.py#28 review)."""

    def test_verify_the_fetched_chain_alone_when_nothing_of_the_cached_one_verifies(self):
        warnings = Warnings()
        clock = ManualClock()
        http = ScriptedHttp(json_reply(document_at(9), '"a"'), status_reply(304), None)
        source = HttpAccountChainSource(dev_level(), None, http, clock, wall_clock=clock.wall, logger=warnings.logger)
        source.lookup(ACCOUNT_ID)
        source._verifier = RefusingVerifier()
        clock.advance(6 * MINUTES)
        revalidated = source.lookup(ACCOUNT_ID)
        clock.advance(6 * MINUTES)
        offline = source.lookup(ACCOUNT_ID)
        self.assertTrue(_refused(revalidated, "Unverified"), revalidated)
        self.assertEqual(len(warnings.messages), 1, warnings.messages)
        self.assertIn("no part of it does", warnings.messages[0])
        self.assertIsInstance(offline, AccountChainLookup.Unavailable, "the dropped chain is no longer cached")

    def test_answer_unavailable_and_keep_the_cache_when_the_judge_raises(self):
        clock = ManualClock()
        http = ScriptedHttp(json_reply(document_at(7)), json_reply(document_at(9)))
        source = HttpAccountChainSource(dev_level(), None, http, clock, wall_clock=clock.wall)
        source.lookup(ACCOUNT_ID)
        clock.advance(6 * MINUTES)

        class Raising:
            def judge(self, accepted, pushed):
                raise ValueError("The accepted chain doesn't verify.")

        source._push = Raising()
        lookup = source.lookup(ACCOUNT_ID, 9)
        self.assertIsInstance(lookup, AccountChainLookup.Unavailable, lookup)
        self.assertIn("verified and then didn't", lookup.message)
        self.assertEqual(source._cache[ACCOUNT_ID].state.head_seq, 7, "the cached chain is left as it was")

    def test_give_up_after_four_tries_when_the_cached_chain_keeps_changing(self):
        clock = ManualClock()
        http = ScriptedHttp(json_reply(document_at(7)), json_reply(document_at(9)))
        source = HttpAccountChainSource(dev_level(), None, http, clock, wall_clock=clock.wall)
        source.lookup(ACCOUNT_ID)
        clock.advance(6 * MINUTES)
        inner = source._push
        calls = []

        class Changing:
            def judge(self, accepted, pushed):
                calls.append(1)
                # Another writer replaces the entry while this one is judged.
                source._cache[ACCOUNT_ID] = dataclasses.replace(source._cache[ACCOUNT_ID])
                return inner.judge(accepted, pushed)

        source._push = Changing()
        lookup = source.lookup(ACCOUNT_ID, 9)
        self.assertIsInstance(lookup, AccountChainLookup.Unavailable, lookup)
        self.assertIn("kept changing", lookup.message)
        self.assertEqual(len(calls), 4)
        self.assertEqual(source._cache[ACCOUNT_ID].state.head_seq, 7)


class Renewing(unittest.TestCase):
    def test_renew_the_cached_chain_when_the_same_chain_comes_back(self):
        clock = ManualClock()
        start = clock()
        http = ScriptedHttp(json_reply(document_at(9), '"a"'), json_reply(document_at(9), '"b"'), None,
                            json_reply(document_at(9), '"c"'))
        source = HttpAccountChainSource(dev_level(), HttpAccountChainSourceOptions(maximum_stale_for=3600), http, clock, wall_clock=clock.wall)
        source.lookup(ACCOUNT_ID, 9)
        clock.advance(50 * MINUTES)
        again = source.lookup(ACCOUNT_ID, 9)
        clock.advance(20 * MINUTES)
        offline = source.lookup(ACCOUNT_ID, 9)
        clock.advance(1 * MINUTES)
        source.lookup(ACCOUNT_ID, 9)
        self.assertTrue(_found(again, 9, start + 50 * MINUTES), again)
        self.assertTrue(_found(offline, 9, start + 50 * MINUTES), offline)
        self.assertEqual(_if_none_match(http.seen[3]), '"b"')

    def test_never_hold_back_a_chain_the_fetch_stored_however_long_it_took(self):
        clock = ManualClock()
        start = clock()

        def slow():
            clock.advance(6)
            return json_reply(document_at(9))

        options = HttpAccountChainSourceOptions(cache_for=5, maximum_stale_for=5, fetch_timeout=10)
        lookup = HttpAccountChainSource(dev_level(), options, ScriptedHttp(slow), clock, wall_clock=clock.wall).lookup(ACCOUNT_ID, 9)
        self.assertTrue(_found(lookup, 9, start), lookup)

    def test_ask_a_lagging_repository_once_per_refetch_after(self):
        clock = ManualClock()
        start = clock()
        http = ScriptedHttp(json_reply(document_at(9)), json_reply(document_at(7)))
        source = HttpAccountChainSource(dev_level(), None, http, clock, wall_clock=clock.wall)
        source.lookup(ACCOUNT_ID, 9)
        clock.advance(6 * MINUTES)
        answers = [source.lookup(ACCOUNT_ID, 9) for _ in range(50)]
        within = len(http.seen)
        clock.advance(16)
        source.lookup(ACCOUNT_ID, 9)
        self.assertTrue(all(_found(answer, 9, start) for answer in answers), answers[:2])
        self.assertEqual(within, 2)
        self.assertEqual(len(http.seen), 3)


    def test_hold_a_replayed_older_chain_to_maximum_stale_for(self):
        clock = ManualClock()
        http = ScriptedHttp(json_reply(document_at(9)), json_reply(document_at(7)))
        source = HttpAccountChainSource(dev_level(), HttpAccountChainSourceOptions(maximum_stale_for=3600), http, clock, wall_clock=clock.wall)
        source.lookup(ACCOUNT_ID, 9)
        clock.advance(3590)
        behind = source.lookup(ACCOUNT_ID, 9)
        clock.advance(12)
        replayed = source.lookup(ACCOUNT_ID, 9)
        self.assertTrue(_found(behind, 9), behind)
        self.assertIsInstance(replayed, AccountChainLookup.Unavailable, replayed)
        self.assertIn("maximum_stale_for", replayed.message)
        self.assertEqual(len(http.seen), 2, "the replay answered without asking")


    def test_hold_a_seq_past_head_replayed_after_behind_to_maximum_stale_for(self):
        # bam.protocol#279: the seq-past-head replay is an answer from the cache too.
        clock = ManualClock()
        http = ScriptedHttp(json_reply(document_at(9)), json_reply(document_at(7)))
        source = HttpAccountChainSource(dev_level(), HttpAccountChainSourceOptions(maximum_stale_for=3600), http, clock, wall_clock=clock.wall)
        source.lookup(ACCOUNT_ID, 9)
        clock.advance(3590)
        source.lookup(ACCOUNT_ID, 9)
        clock.advance(12)
        past_head = source.lookup(ACCOUNT_ID, 10)
        self.assertIsInstance(past_head, AccountChainLookup.Unavailable, past_head)
        self.assertIn("maximum_stale_for", past_head.message)
        self.assertEqual(len(http.seen), 2, "the replay answered without asking")

    def test_hold_a_seq_past_head_replayed_after_a_chain_to_maximum_stale_for(self):
        clock = ManualClock()
        http = ScriptedHttp(json_reply(document_at(9)))
        options = HttpAccountChainSourceOptions(cache_for=5, refetch_after=15, maximum_stale_for=10)
        source = HttpAccountChainSource(dev_level(), options, http, clock, wall_clock=clock.wall)
        source.lookup(ACCOUNT_ID, 9)
        clock.advance(8)
        within = source.lookup(ACCOUNT_ID, 10)
        clock.advance(4)
        past = source.lookup(ACCOUNT_ID, 10)
        self.assertTrue(_found(within, 9), within)
        self.assertIsInstance(past, AccountChainLookup.Unavailable, past)
        self.assertIn("maximum_stale_for", past.message)
        self.assertEqual(len(http.seen), 1, "the replay answered without asking")

    def test_hold_the_chain_to_the_real_elapsed_time_after_the_clock_moves_back_and_catches_up(self):
        # bam.protocol#283: the wall clock is set back two days, then 48h10m really pass, so it reads ten minutes past
        # the fetch. The age is the time that really passed, so the chain is past maximum_stale_for.
        clock = ManualClock()
        up = [True]

        def route(url, headers):
            return json_reply(document_at(9)) if up[0] else status_reply(503)

        http = RoutedHttp(route)
        source = HttpAccountChainSource(dev_level(), HttpAccountChainSourceOptions(maximum_stale_for=86400), http, clock,
                                        wall_clock=clock.wall)
        source.lookup(ACCOUNT_ID, 9)
        up[0] = False
        clock.move_wall_by(-48 * 3600)
        clock.advance(48 * 3600 + 600)
        caught_up = source.lookup(ACCOUNT_ID, 9)
        self.assertIsInstance(caught_up, AccountChainLookup.Unavailable, caught_up)
        self.assertIn("173400 seconds ago", caught_up.message)

    def test_age_on_time_monotonic_and_time_time_when_no_clocks_are_given(self):
        # bam.py#34: the defaults are what every real reader uses. Each clock moved alone must count; and with the wall
        # clock set back two days while two hours pass, the age is those two hours, which holds only when time.monotonic
        # is the forward clock and time.time the wall clock (swapped, the forward clock would read earlier: age unknown).
        for moved, by in (("monotonic", {"monotonic": 7200}), ("time", {"time": 7200}),
                          ("set back", {"monotonic": 7200, "time": -48 * 3600})):
            with self.subTest(moved=moved):
                readings = {"monotonic": 5000.25, "time": 1_798_329_600.5}
                up = [True]

                def route(url, headers):
                    return json_reply(document_at(9)) if up[0] else status_reply(503)

                http = RoutedHttp(route)
                with mock.patch.object(time, "monotonic", lambda: readings["monotonic"]), \
                        mock.patch.object(time, "time", lambda: readings["time"]):
                    source = HttpAccountChainSource(dev_level(), HttpAccountChainSourceOptions(maximum_stale_for=3600), http)
                    source.lookup(ACCOUNT_ID, 9)
                    up[0] = False
                    for name, seconds in by.items():
                        readings[name] += seconds
                    stale = source.lookup(ACCOUNT_ID, 9)
                self.assertIsInstance(stale, AccountChainLookup.Unavailable, stale)
                self.assertIn("7200 seconds ago", stale.message)

    def test_go_stale_when_the_monotonic_clock_stops_while_the_machine_sleeps(self):
        # bam.protocol#283: only the wall clock moves (two hours of sleep), so the chain is past maximum_stale_for.
        clock = ManualClock()
        up = [True]

        def route(url, headers):
            return json_reply(document_at(9)) if up[0] else status_reply(503)

        http = RoutedHttp(route)
        source = HttpAccountChainSource(dev_level(), HttpAccountChainSourceOptions(maximum_stale_for=3600), http, clock,
                                        wall_clock=clock.wall)
        source.lookup(ACCOUNT_ID, 9)
        up[0] = False
        clock.move_wall_by(2 * 3600)
        slept = source.lookup(ACCOUNT_ID, 9)
        self.assertIsInstance(slept, AccountChainLookup.Unavailable, slept)
        self.assertIn("7200 seconds ago", slept.message)
        self.assertEqual(len(http.seen), 2, "past cache_for on the wall clock, the repository was asked")

    def test_keep_a_fresh_chain_fresh_when_the_wall_clock_steps_back(self):
        # bam.protocol#283: setting the clock back neither ends nor stretches cache_for.
        clock = ManualClock()
        http = ScriptedHttp(json_reply(document_at(9)), json_reply(document_at(9)))
        source = HttpAccountChainSource(dev_level(), None, http, clock, wall_clock=clock.wall)
        source.lookup(ACCOUNT_ID, 9)
        clock.move_wall_by(-48 * 3600)
        self.assertTrue(source.lookup(ACCOUNT_ID, 9).from_cache, "a step back doesn't end cache_for")
        clock.advance(HttpAccountChainSourceOptions().cache_for)
        self.assertFalse(source.lookup(ACCOUNT_ID, 9).from_cache, "nor does it stretch it")
        self.assertEqual(len(http.seen), 2)

    def test_report_when_the_chain_was_confirmed_on_the_wall_clock(self):
        clock = ManualClock()
        clock.move_wall_by(-1234)
        source = HttpAccountChainSource(dev_level(), None, ScriptedHttp(json_reply(document_at(9))), clock,
                                        wall_clock=clock.wall)
        found = source.lookup(ACCOUNT_ID, 9)
        confirmed = clock.wall()
        self.assertEqual(found.fetched_at, confirmed)
        self.assertNotEqual(found.fetched_at, clock())
        clock.advance(1)
        cached = source.lookup(ACCOUNT_ID, 9)
        self.assertTrue(cached.from_cache)
        self.assertEqual(cached.fetched_at, confirmed, "a cache hit reports the wall time the chain was confirmed")

    def test_treat_a_chain_confirmed_after_now_as_stale(self):
        # bam.protocol#280: the forward clock reads earlier than at the fetch (an injected clock; time.monotonic never
        # does), so the cached chain's age is unknown.
        clock = ManualClock()
        up = [True]

        def route(url, headers):
            return json_reply(document_at(9)) if up[0] else status_reply(503)

        http = RoutedHttp(route)
        source = HttpAccountChainSource(dev_level(), HttpAccountChainSourceOptions(maximum_stale_for=3600), http, clock, wall_clock=clock.wall)
        source.lookup(ACCOUNT_ID, 9)
        up[0] = False
        clock.advance(-48 * 3600)
        back = source.lookup(ACCOUNT_ID, 9)
        self.assertIsInstance(back, AccountChainLookup.Unavailable, back)
        self.assertIn("maximum_stale_for", back.message)
        self.assertIn("clock moved back", back.message)
        self.assertEqual(len(http.seen), 2, "a chain confirmed after now is not fresh, so the repository was asked")

    def test_hold_an_older_chain_served_after_the_clock_moved_back(self):
        # bam.protocol#280 through _unconfirmed: a lagging repository serves an older chain after the clock moved back.
        clock = ManualClock()
        http = ScriptedHttp(json_reply(document_at(9)), json_reply(document_at(7)))
        source = HttpAccountChainSource(dev_level(), HttpAccountChainSourceOptions(maximum_stale_for=3600), http, clock, wall_clock=clock.wall)
        source.lookup(ACCOUNT_ID, 9)
        clock.advance(-48 * 3600)
        behind = source.lookup(ACCOUNT_ID, 9)
        self.assertIsInstance(behind, AccountChainLookup.Unavailable, behind)
        self.assertIn("maximum_stale_for", behind.message)
        self.assertIn("clock moved back", behind.message)
        self.assertEqual(len(http.seen), 2)

    def test_hold_a_seq_past_head_when_the_clock_moved_back_during_the_fetch(self):
        # bam.protocol#280 through _past_head: the chain was confirmed at a time the clock has since gone back from.
        clock = ManualClock()

        def route(url, headers):
            clock.advance(-48 * 3600)
            return json_reply(document_at(9))

        http = RoutedHttp(route)
        source = HttpAccountChainSource(dev_level(), HttpAccountChainSourceOptions(maximum_stale_for=3600), http, clock, wall_clock=clock.wall)
        source.lookup(ACCOUNT_ID, 9)
        clock.advance(1)
        past_head = source.lookup(ACCOUNT_ID, 10)
        self.assertIsInstance(past_head, AccountChainLookup.Unavailable, past_head)
        self.assertIn("clock moved back", past_head.message)
        self.assertEqual(len(http.seen), 1, "the replay answered without asking")

    def test_say_a_clock_read_no_number_when_a_reading_is_not_finite(self):
        # bam.py#38: an age is also unknown when a clock reads nan or infinity, and the message says so.
        for reading in ("now", "wall_now"):
            for value in (float("nan"), float("inf")):
                with self.subTest(reading=reading, value=value):
                    clock = ManualClock()
                    up = [True]

                    def route(url, headers):
                        return json_reply(document_at(9)) if up[0] else status_reply(503)

                    http = RoutedHttp(route)
                    source = HttpAccountChainSource(dev_level(), HttpAccountChainSourceOptions(maximum_stale_for=3600), http, clock, wall_clock=clock.wall)
                    source.lookup(ACCOUNT_ID, 9)
                    up[0] = False
                    setattr(clock, reading, value)
                    unmeasured = source.lookup(ACCOUNT_ID, 9)
                    self.assertIsInstance(unmeasured, AccountChainLookup.Unavailable, unmeasured)
                    self.assertIn("maximum_stale_for", unmeasured.message)
                    self.assertIn("read no number", unmeasured.message)
                    self.assertEqual(len(http.seen), 2, "an unmeasurable age is not fresh, so the repository was asked")

class TheHomeDomain(unittest.TestCase):
    def test_never_send_the_home_domain_the_repositorys_etag(self):
        up = [True]

        def route(url, headers):
            if to_home(url):
                return json_reply(document_at(9), '"home9"')
            return json_reply(document_at(7), '"p7"') if up[0] else status_reply(503)

        clock = ManualClock()
        http = RoutedHttp(route)
        source = HttpAccountChainSource(dev_level(), None, http, clock, wall_clock=clock.wall, home_domain=home_level())
        source.lookup(ACCOUNT_ID)
        up[0] = False
        clock.advance(6 * MINUTES)
        source.lookup(ACCOUNT_ID, 7)
        to_repository = [seen for seen in http.seen if not to_home(seen[0])]
        home = [seen for seen in http.seen if to_home(seen[0])]
        self.assertEqual(_if_none_match(to_repository[1]), '"p7"')
        self.assertEqual(len(home), 1)
        self.assertIsNone(_if_none_match(home[0]))

    def test_keep_the_repositorys_etag_when_the_home_domain_serves_the_same_chain(self):
        calls = [0]

        def route(url, headers):
            if to_home(url):
                return json_reply(document_at(9), '"home9"')
            calls[0] += 1
            return status_reply(503) if calls[0] == 2 else json_reply(document_at(9), '"p9"')

        clock = ManualClock()
        start = clock()
        http = RoutedHttp(route)
        source = HttpAccountChainSource(dev_level(), None, http, clock, wall_clock=clock.wall, home_domain=home_level())
        source.lookup(ACCOUNT_ID, 9)
        clock.advance(6 * MINUTES)
        via_home = source.lookup(ACCOUNT_ID, 9)
        clock.advance(6 * MINUTES)
        source.lookup(ACCOUNT_ID, 9)
        to_repository = [seen for seen in http.seen if not to_home(seen[0])]
        self.assertTrue(_found(via_home, 9, start + 6 * MINUTES), via_home)
        self.assertEqual(_if_none_match(to_repository[2]), '"p9"')

    def test_treat_a_home_document_that_does_not_read_as_the_home_domain_being_down(self):
        warnings = Warnings()
        clock = ManualClock()
        start = clock()
        up = [True]

        def with_cache(url, headers):
            if to_home(url):
                return json_reply(b"<html>maintenance</html>")
            return json_reply(document_at(9)) if up[0] else None

        cached = HttpAccountChainSource(dev_level(), None, RoutedHttp(with_cache), clock, wall_clock=clock.wall, home_domain=home_level(),
                                        logger=warnings.logger)
        cached.lookup(ACCOUNT_ID)
        up[0] = False
        clock.advance(6 * MINUTES)
        malformed_with_cache = cached.lookup(ACCOUNT_ID, 9)

        too_large = RoutedHttp(lambda url, headers: FakeReply(200, bytes(2048)) if to_home(url) else None)
        small = HttpAccountChainSourceOptions(maximum_document_bytes=1024, maximum_cached_bytes=1024)
        too_large_no_cache = HttpAccountChainSource(dev_level(), small, too_large, clock, wall_clock=clock.wall, home_domain=home_level(),
                                                    logger=warnings.logger).lookup(ACCOUNT_ID)

        everywhere = RoutedHttp(lambda url, headers: json_reply(b"<html>maintenance</html>"))
        from_repository = HttpAccountChainSource(dev_level(), None, everywhere, clock, wall_clock=clock.wall, home_domain=home_level(),
                                                 logger=warnings.logger).lookup(ACCOUNT_ID)

        self.assertTrue(_found(malformed_with_cache, 9, start), malformed_with_cache)
        self.assertIsInstance(too_large_no_cache, AccountChainLookup.Unavailable)
        self.assertIn("TooLarge", too_large_no_cache.message)
        self.assertTrue(_refused(from_repository, "Malformed"), from_repository)
        self.assertEqual(len(warnings.messages), 2, warnings.messages)
        self.assertTrue(all(HOME_HOST in message for message in warnings.messages), warnings.messages)


if __name__ == "__main__":
    unittest.main()
