"""HttpAccountChainSource's cache, its offline behaviour and what it refuses (bam.py#8), mirroring bam.protocol's
HttpAccountChainSourceShould. The repository is scripted, or a loopback HTTP server for the standard-library layer;
the documents are the key-history vectors."""
import gc
import http.server
import socket
import threading
import time
import unittest
import warnings

from bam_py import (
    AccountChainLookup,
    AccountKeyStatusKind,
    HttpAccountChainSource,
    HttpAccountChainSourceOptions,
    RepositoryLevel,
    StdlibChainHttp,
)
from chain_fixture import (
    ACCOUNT_ID,
    REPOSITORY,
    Background,
    BrokenBody,
    FakeReply,
    GatedHttp,
    HOME,
    ManualClock,
    RoutedHttp,
    ScriptedHttp,
    account_id_of,
    dev_level,
    document_at,
    envelope_bytes,
    forked_document,
    home_level,
    json_reply,
    other_account_document,
    status_reply,
    to_home,
    watching_joins,
)

MINUTES = 60
REFETCH_AFTER = HttpAccountChainSourceOptions().refetch_after
NOT_FOUND_FOR = HttpAccountChainSourceOptions().not_found_for


def source(http, clock=None, options=None):
    clock = clock or ManualClock()
    return HttpAccountChainSource(dev_level(), options, http, clock, wall_clock=clock.wall)


def source_with_home(http, clock=None, options=None):
    clock = clock or ManualClock()
    return HttpAccountChainSource(dev_level(), options, http, clock, home_domain=home_level(), wall_clock=clock.wall)


HOUR = HttpAccountChainSourceOptions(maximum_stale_for=3600)


_NO_READING = object()


class _RaisingClock(ManualClock):
    """A ManualClock whose next forward reading raises ``raise_next``, or returns ``read_next``, once, when it is set."""

    def __init__(self):
        super().__init__()
        self.raise_next = None
        self.read_next = _NO_READING

    def __call__(self):
        error, self.raise_next = self.raise_next, None
        if error is not None:
            raise error
        reading, self.read_next = self.read_next, _NO_READING
        if reading is not _NO_READING:
            return reading
        return super().__call__()


def found(lookup, head_seq=None, from_cache=None):
    return (isinstance(lookup, AccountChainLookup.Found)
            and (head_seq is None or lookup.state.head_seq == head_seq)
            and (from_cache is None or lookup.from_cache == from_cache))


class TheCache(unittest.TestCase):
    def test_fetches_once_then_serves_from_the_cache(self):
        http = ScriptedHttp(json_reply(document_at(9)))
        reader = source(http)
        first = reader.lookup(ACCOUNT_ID, 0)
        second = reader.lookup(ACCOUNT_ID, 9)
        chain = reader.find(ACCOUNT_ID)
        self.assertTrue(found(first, 9, False), first)
        self.assertTrue(found(second, from_cache=True), second)
        self.assertEqual(len(chain.envelopes), 10)
        self.assertEqual(len(http.seen), 1)
        self.assertEqual(http.seen[0][0], REPOSITORY + "keys/" + ACCOUNT_ID)
        self.assertEqual(http.seen[0][1].get("Accept"), "application/json")
        self.assertNotIn("If-None-Match", http.seen[0][1])

    def test_a_caller_cant_replace_a_member_of_a_shared_state(self):
        # bam.py#31: the cached state is shared by every cache hit, so a write must not reach the next caller.
        http = ScriptedHttp(json_reply(document_at(9)))
        reader = source(http)
        first = reader.lookup(ACCOUNT_ID, 0)
        self.assertTrue(found(first, 9, False), first)
        state = first.state
        with self.assertRaises(AttributeError):
            state.key_status_at = lambda fingerprint: "forged"
        with self.assertRaises(AttributeError):
            state.account_id = "0" * 64
        with self.assertRaises(AttributeError):
            state.extra = 1
        with self.assertRaises(AttributeError):
            del state.level
        hit = reader.lookup(ACCOUNT_ID, 0)
        self.assertTrue(found(hit, from_cache=True), hit)
        self.assertIs(hit.state, state)
        self.assertEqual(hit.state.account_id, ACCOUNT_ID)
        self.assertEqual(hit.state.key_status_at("0" * 64).kind, AccountKeyStatusKind.UNKNOWN)
        self.assertEqual(len(http.seen), 1)

    def test_fetches_when_the_cached_chain_does_not_reach_the_seq(self):
        clock = ManualClock()
        http = ScriptedHttp(json_reply(document_at(7)), json_reply(document_at(9)))
        reader = source(http, clock)
        self.assertTrue(found(reader.lookup(ACCOUNT_ID, 0), 7))
        clock.advance(REFETCH_AFTER)
        self.assertEqual(len(reader.find(ACCOUNT_ID, 9).envelopes), 10)
        self.assertEqual(len(http.seen), 2)

    def test_revalidates_with_the_etag_and_sees_a_later_removal(self):
        clock = ManualClock()
        http = ScriptedHttp(json_reply(document_at(7), '"h7"'), status_reply(304), json_reply(document_at(9), '"h9"'))
        reader = source(http, clock)
        first = reader.lookup(ACCOUNT_ID)
        clock.advance(6 * MINUTES)
        revalidated = reader.lookup(ACCOUNT_ID)
        clock.advance(6 * MINUTES)
        later = reader.lookup(ACCOUNT_ID)
        third = first.state.device_listed_at(4).device_fingerprint
        self.assertTrue(found(revalidated, 7, True), revalidated)
        self.assertEqual(http.seen[1][1].get("If-None-Match"), '"h7"')
        self.assertEqual(first.state.key_status_at(third).kind, AccountKeyStatusKind.CURRENT)
        after = later.state.key_status_at(third)
        self.assertEqual((after.kind, after.reason, after.removed_seq), (AccountKeyStatusKind.REMOVED, "compromised", 9))
        self.assertEqual(len(http.seen), 3)
        # A 304 keeps the cached entry and its ETag.
        self.assertEqual(http.seen[2][1].get("If-None-Match"), '"h7"')

    def test_answers_a_shorter_chain_with_the_cached_one(self):
        clock = ManualClock()
        reader = source(ScriptedHttp(json_reply(document_at(9)), json_reply(document_at(7))), clock)
        reader.lookup(ACCOUNT_ID)
        clock.advance(6 * MINUTES)
        shorter = reader.lookup(ACCOUNT_ID)
        self.assertTrue(found(shorter, 9, True), shorter)
        self.assertEqual(len(reader.find(ACCOUNT_ID).envelopes), 10)

    def test_refuses_a_chain_that_forks_below_the_cached_head(self):
        clock = ManualClock()
        reader = source(ScriptedHttp(json_reply(document_at(9)), json_reply(forked_document()), None), clock)
        reader.lookup(ACCOUNT_ID)
        clock.advance(6 * MINUTES)
        forked = reader.lookup(ACCOUNT_ID)
        self.assertIsInstance(forked, AccountChainLookup.Refused)
        self.assertEqual(forked.code, "Rewound")
        self.assertTrue(found(source(ScriptedHttp(json_reply(forked_document())), clock).lookup(ACCOUNT_ID), 7))
        # The cached head 9 is still there: with the repository gone, it answers once the refusal is no longer replayed.
        clock.advance(REFETCH_AFTER)
        self.assertTrue(found(reader.lookup(ACCOUNT_ID), 9, True))

    def test_returns_not_found_but_keeps_the_cached_head_on_404(self):
        clock = ManualClock()
        reader = source(ScriptedHttp(json_reply(document_at(9)), status_reply(404), json_reply(forked_document()),
                                     json_reply(document_at(7))), clock)
        reader.lookup(ACCOUNT_ID)
        clock.advance(6 * MINUTES)
        missing = reader.lookup(ACCOUNT_ID)
        clock.advance(NOT_FOUND_FOR)
        forked = reader.lookup(ACCOUNT_ID)
        clock.advance(REFETCH_AFTER)
        older = reader.lookup(ACCOUNT_ID)
        self.assertIsInstance(missing, AccountChainLookup.NotFound)
        self.assertEqual(getattr(forked, "code", None), "Rewound")
        self.assertTrue(found(older, 9), older)

    def test_a_304_without_a_cached_chain_is_unavailable(self):
        self.assertIsInstance(source(ScriptedHttp(status_reply(304))).lookup(ACCOUNT_ID), AccountChainLookup.Unavailable)


class SharedFetches(unittest.TestCase):
    """Lookups for one account share one request while it is in flight (bam.py#12, mirroring bam.protocol#260)."""

    def seeded(self, etag=None):
        clock = ManualClock()
        http = GatedHttp()
        reader = source(http, clock)
        seed = Background(lambda: reader.lookup(ACCOUNT_ID))
        http.wait_for_request()
        http.answer(0, json_reply(document_at(7), etag))
        self.assertTrue(found(seed.get(), 7))
        clock.advance(6 * MINUTES)
        return http, reader

    def test_share_one_request_between_concurrent_lookups(self):
        with watching_joins() as joins:
            http, reader = self.seeded('"h7"')
            first = Background(lambda: reader.lookup(ACCOUNT_ID))
            http.wait_for_request()
            second = Background(lambda: reader.lookup(ACCOUNT_ID))
            third = Background(lambda: reader.lookup(ACCOUNT_ID, 9))
            joins.wait_for_join(2)
            http.answer(1, json_reply(document_at(9), '"h9"'))
            asked, joined, joined_for_9 = first.get(), second.get(), third.get()
        afterwards = reader.lookup(ACCOUNT_ID)
        self.assertTrue(found(asked, 9, False), asked)
        self.assertTrue(found(joined, 9), joined)
        self.assertTrue(found(joined_for_9, 9), joined_for_9)
        self.assertTrue(found(afterwards, 9, True), afterwards)
        self.assertEqual(http.arrived, 2)

    def test_fall_back_per_caller_when_a_shared_fetch_fails(self):
        with watching_joins() as joins:
            http, reader = self.seeded()
            reaching = Background(lambda: reader.lookup(ACCOUNT_ID, 7))
            http.wait_for_request()
            beyond = Background(lambda: reader.lookup(ACCOUNT_ID, 9))
            joins.wait_for_join(1)
            http.answer(1, status_reply(500))
            reached, past = reaching.get(), beyond.get()
        replayed = reader.lookup(ACCOUNT_ID, 9)
        self.assertTrue(found(reached, 7, True), reached)
        self.assertIsInstance(past, AccountChainLookup.Unavailable)
        self.assertIsInstance(replayed, AccountChainLookup.Unavailable)
        self.assertEqual(http.arrived, 2)

    def test_pass_an_unexpected_exception_to_every_waiter_and_ask_again_after(self):
        with watching_joins() as joins:
            http = GatedHttp()
            reader = source(http)
            first = Background(lambda: reader.lookup(ACCOUNT_ID))
            http.wait_for_request()
            second = Background(lambda: reader.lookup(ACCOUNT_ID))
            joins.wait_for_join(1)
            http.answer(0, RuntimeError("the layer broke"))
            with self.assertRaises(RuntimeError):
                first.get()
            with self.assertRaises(RuntimeError):
                second.get()
            third = Background(lambda: reader.lookup(ACCOUNT_ID))
            http.wait_for_request()
            http.answer(1, json_reply(document_at(9)))
            # The slot was cleared and nothing remembered, so the next lookup asks.
            self.assertTrue(found(third.get(), 9, False))
        self.assertEqual(http.arrived, 2)

    def test_clear_the_slot_and_wake_the_waiters_when_the_clock_raises_after_the_fetch(self):
        # bam.py#39: an injected clock that raises when the answer's time is read is a failed fetch like any other.
        with watching_joins() as joins:
            clock = _RaisingClock()
            http = GatedHttp()
            reader = source(http, clock)
            first = Background(lambda: reader.lookup(ACCOUNT_ID))
            http.wait_for_request()
            second = Background(lambda: reader.lookup(ACCOUNT_ID))
            joins.wait_for_join(1)
            # Nothing reads the clock between the request and the answer's time, so the next reading is that one.
            clock.raise_next = RuntimeError("the clock broke")
            http.answer(0, json_reply(document_at(9)))
            with self.assertRaisesRegex(RuntimeError, "the clock broke"):
                first.get()
            with self.assertRaisesRegex(RuntimeError, "the clock broke",
                                        msg="the waiting lookup gets the error rather than blocking"):
                second.get()
            # The fetch cached the verified chain before the clock raised, so ask past its head: a lookup that still
            # joined the failed fetch's slot would block here instead of asking.
            third = Background(lambda: reader.lookup(ACCOUNT_ID, 10))
            http.wait_for_request()
            http.answer(1, json_reply(document_at(9)))
            self.assertTrue(found(third.get(), 9, False))
        self.assertEqual(http.arrived, 2)

    def test_clear_the_slot_and_wake_the_waiters_when_remembering_the_answer_raises(self):
        # bam.py#39 review: a clock reading that isn't a number passes the read, then makes remembering the answer raise
        # when it is compared with another account's remembered answer. That is a failed fetch too.
        other = ACCOUNT_ID[::-1]
        with watching_joins() as joins:
            clock = _RaisingClock()
            http = GatedHttp()
            reader = source(http, clock)
            seed = Background(lambda: reader.lookup(other))
            http.wait_for_request()
            http.answer(0, status_reply(404))
            self.assertIsInstance(seed.get(), AccountChainLookup.NotFound)
            first = Background(lambda: reader.lookup(ACCOUNT_ID))
            http.wait_for_request()
            second = Background(lambda: reader.lookup(ACCOUNT_ID))
            joins.wait_for_join(1)
            clock.read_next = None
            http.answer(1, status_reply(404))
            with self.assertRaises(TypeError):
                first.get()
            with self.assertRaises(TypeError, msg="the waiting lookup gets the error rather than blocking"):
                second.get()
            self.assertNotIn(ACCOUNT_ID, reader._in_flight)
            third = Background(lambda: reader.lookup(ACCOUNT_ID))
            http.wait_for_request()
            http.answer(2, json_reply(document_at(9)))
            self.assertTrue(found(third.get(), 9, False))
        self.assertEqual(http.arrived, 3)

    def test_hand_an_interrupt_to_the_waiters_as_a_runtime_error(self):
        with watching_joins() as joins:
            http = GatedHttp()
            reader = source(http)
            first = Background(lambda: reader.lookup(ACCOUNT_ID))
            http.wait_for_request()
            second = Background(lambda: reader.lookup(ACCOUNT_ID))
            joins.wait_for_join(1)
            http.answer(0, KeyboardInterrupt())
            with self.assertRaises(KeyboardInterrupt):
                first.get()
            with self.assertRaises(RuntimeError):
                second.get()


class RememberedAnswers(unittest.TestCase):
    """After the repository answers, the reader answers that account again without asking for a while (bam.py#12)."""

    def test_answer_a_seq_past_the_head_from_the_cache_until_refetch_after(self):
        clock = ManualClock()
        http = ScriptedHttp(json_reply(document_at(7)))
        reader = source(http, clock)
        reader.lookup(ACCOUNT_ID)
        within = []
        for _ in range(50):
            within.append(reader.lookup(ACCOUNT_ID, 9))
            clock.advance(0.25)
        requests_within = len(http.seen)
        clock.advance(3)
        for _ in range(50):
            reader.lookup(ACCOUNT_ID, 9)
        self.assertTrue(all(found(lookup, 7, True) for lookup in within))
        self.assertEqual(requests_within, 1)
        self.assertEqual(len(http.seen), 2)

    def test_never_replay_a_chain_that_reaches_the_seq_past_cache_for(self):
        clock = ManualClock()
        http = ScriptedHttp(json_reply(document_at(7)), json_reply(document_at(9)))
        reader = source(http, clock, HttpAccountChainSourceOptions(cache_for=5))
        reader.lookup(ACCOUNT_ID)
        clock.advance(10)
        later = reader.lookup(ACCOUNT_ID, 4)
        uncached_http = ScriptedHttp(json_reply(document_at(9)))
        uncached = source(uncached_http, clock, HttpAccountChainSourceOptions(cache_for=0))
        uncached.lookup(ACCOUNT_ID)
        uncached.lookup(ACCOUNT_ID)
        self.assertTrue(found(later, 9, False), later)
        self.assertEqual(len(http.seen), 2)
        self.assertEqual(len(uncached_http.seen), 2)

    def test_keep_the_replay_to_its_interval_when_the_wall_clock_steps_back(self):
        # bam.protocol#283: the replay neither ends nor stretches when the clock is set back.
        clock = ManualClock()
        http = ScriptedHttp(json_reply(document_at(7)), json_reply(document_at(7)))
        reader = source(http, clock)
        reader.lookup(ACCOUNT_ID)
        clock.move_wall_by(-3600)
        reader.lookup(ACCOUNT_ID, 9)
        self.assertEqual(len(http.seen), 1, "the step back didn't end the replay")
        clock.advance(REFETCH_AFTER)
        reader.lookup(ACCOUNT_ID, 9)
        self.assertEqual(len(http.seen), 2, "nor stretch it")

    def test_ask_again_rather_than_replay_for_ever_when_a_clock_reads_nan(self):
        # bam.py#36: an injected clock that reads nan leaves the age unknown, so a remembered 404 isn't replayed for ever.
        for reading in ("now", "wall_now"):
            with self.subTest(reading=reading):
                clock = ManualClock()
                http = ScriptedHttp(status_reply(404), json_reply(document_at(9)))
                reader = source(http, clock)
                missing = reader.lookup(ACCOUNT_ID)
                setattr(clock, reading, float("nan"))
                after = reader.lookup(ACCOUNT_ID)
                self.assertIsInstance(missing, AccountChainLookup.NotFound)
                self.assertIsInstance(after, AccountChainLookup.Found, after)
                self.assertEqual(len(http.seen), 2)

    def test_end_the_replay_when_the_forward_clock_reads_earlier(self):
        # An injected forward clock that reads earlier (time.monotonic never does) leaves the age unknown, so it asks.
        clock = ManualClock()
        http = ScriptedHttp(json_reply(document_at(7)))
        reader = source(http, clock)
        reader.lookup(ACCOUNT_ID)
        reader.lookup(ACCOUNT_ID, 9)
        before_step = len(http.seen)
        clock.advance(-1)
        reader.lookup(ACCOUNT_ID, 9)
        self.assertEqual(before_step, 1)
        self.assertEqual(len(http.seen), 2)

    def test_replay_a_refusal_until_refetch_after(self):
        clock = ManualClock()
        http = ScriptedHttp(json_reply(other_account_document()), json_reply(document_at(9)))
        reader = source(http, clock)
        first = reader.lookup(ACCOUNT_ID)
        replayed = reader.lookup(ACCOUNT_ID)
        requests_within = len(http.seen)
        clock.advance(REFETCH_AFTER)
        later = reader.lookup(ACCOUNT_ID)
        self.assertEqual(getattr(first, "code", None), "WrongAccount")
        self.assertEqual(getattr(replayed, "code", None), "WrongAccount")
        self.assertEqual(requests_within, 1)
        self.assertTrue(found(later, 9, False), later)
        self.assertEqual(len(http.seen), 2)

    def test_replay_an_unavailable_answer_with_the_cached_chain_only_when_it_reaches_the_seq(self):
        clock = ManualClock()
        http = ScriptedHttp(json_reply(document_at(9)), None)
        reader = source(http, clock)
        reader.lookup(ACCOUNT_ID)
        clock.advance(6 * MINUTES)
        asked = reader.lookup(ACCOUNT_ID, 9)
        replayed = reader.lookup(ACCOUNT_ID, 9)
        beyond = reader.lookup(ACCOUNT_ID, 10)
        self.assertTrue(found(asked, 9, True), asked)
        self.assertTrue(found(replayed, 9, True), replayed)
        self.assertIsInstance(beyond, AccountChainLookup.Unavailable)
        self.assertEqual(len(http.seen), 2)

    def test_ask_every_time_when_the_intervals_are_zero(self):
        clock = ManualClock()
        chains = ScriptedHttp(json_reply(document_at(7)))
        no_replay = source(chains, clock, HttpAccountChainSourceOptions(refetch_after=0))
        no_replay.lookup(ACCOUNT_ID)
        for _ in range(3):
            no_replay.lookup(ACCOUNT_ID, 9)
        missing = ScriptedHttp(status_reply(404))
        no_negative = source(missing, clock, HttpAccountChainSourceOptions(not_found_for=0))
        for _ in range(3):
            no_negative.lookup(ACCOUNT_ID)
        self.assertEqual(len(chains.seen), 4)
        self.assertEqual(len(missing.seen), 3)

    def test_remember_a_404_for_not_found_for(self):
        clock = ManualClock()
        http = ScriptedHttp(status_reply(404), json_reply(document_at(9)))
        reader = source(http, clock)
        all_missing = True
        for _ in range(50):
            all_missing &= isinstance(reader.lookup(ACCOUNT_ID), AccountChainLookup.NotFound)
            clock.advance(1)
        requests_within = len(http.seen)
        clock.advance(10)
        created = reader.lookup(ACCOUNT_ID)
        self.assertTrue(all_missing)
        self.assertEqual(requests_within, 1)
        self.assertTrue(found(created, 9, False), created)
        self.assertEqual(len(http.seen), 2)

    def test_keep_the_remembered_answers_bounded(self):
        clock = ManualClock()
        http = ScriptedHttp(status_reply(404))
        reader = source(http, clock, HttpAccountChainSourceOptions(maximum_cached_accounts=2))
        accounts = ["a" * 64, "b" * 64, "c" * 64]
        for account in accounts:
            reader.lookup(account)
        after_three = len(http.seen)
        reader.lookup(accounts[2])
        after_newest = len(http.seen)
        reader.lookup(accounts[0])
        self.assertEqual(after_three, 3)
        self.assertEqual(after_newest, 3)
        self.assertEqual(len(http.seen), 4)

    def test_drop_answers_too_old_to_replay(self):
        clock = ManualClock()
        http = ScriptedHttp(status_reply(404))
        reader = source(http, clock)
        reader.lookup("a" * 64)
        clock.advance(NOT_FOUND_FOR)
        reader.lookup("b" * 64)
        self.assertEqual(list(reader._asked), ["b" * 64])


class Offline(unittest.TestCase):
    def test_falls_back_when_the_body_stalls_or_breaks(self):
        quick = HttpAccountChainSourceOptions(fetch_timeout=0.3)
        clock = ManualClock()
        stalled = source(ScriptedHttp(FakeReply(200, stream=BrokenBody(True))), clock, quick)
        reset = source(ScriptedHttp(FakeReply(200, stream=BrokenBody(False))), clock, quick)
        with_cache = source(ScriptedHttp(json_reply(document_at(9)), lambda: FakeReply(200, stream=BrokenBody(True))), clock, quick)
        with_cache.lookup(ACCOUNT_ID)
        clock.advance(6 * MINUTES)
        started = time.monotonic()
        stall = stalled.lookup(ACCOUNT_ID)
        elapsed = time.monotonic() - started
        self.assertIsInstance(stall, AccountChainLookup.Unavailable)
        self.assertLess(elapsed, 5)
        self.assertIsInstance(reset.lookup(ACCOUNT_ID), AccountChainLookup.Unavailable)
        self.assertTrue(found(with_cache.lookup(ACCOUNT_ID, 9), 9, True))

    def test_a_layer_that_overruns_the_timeout_still_counts_as_a_timeout(self):
        class Slow:
            def open(self, url, headers, timeout):
                time.sleep(0.4)
                return json_reply(document_at(9))

        lookup = source(Slow(), options=HttpAccountChainSourceOptions(fetch_timeout=0.2)).lookup(ACCOUNT_ID)
        self.assertIsInstance(lookup, AccountChainLookup.Unavailable)
        self.assertIn("didn't answer within", lookup.message)

    def test_fails_closed_with_no_cache(self):
        unreachable = source(ScriptedHttp(None))
        self.assertIsInstance(unreachable.lookup(ACCOUNT_ID), AccountChainLookup.Unavailable)
        self.assertIsNone(unreachable.find(ACCOUNT_ID))
        self.assertIsInstance(source(ScriptedHttp(status_reply(503))).lookup(ACCOUNT_ID), AccountChainLookup.Unavailable)
        for status in (301, 302, 307, 308):
            redirected = source(ScriptedHttp(status_reply(status, {"Location": "https://elsewhere.example/keys/x"})))
            self.assertIsInstance(redirected.lookup(ACCOUNT_ID), AccountChainLookup.Unavailable)

    def test_uses_a_cached_chain_offline_only_when_it_reaches_the_seq(self):
        clock = ManualClock()
        reader = source(ScriptedHttp(json_reply(document_at(9)), None), clock)
        reader.lookup(ACCOUNT_ID)
        clock.advance(3600)
        self.assertTrue(found(reader.lookup(ACCOUNT_ID, 9), from_cache=True))
        self.assertIsInstance(reader.lookup(ACCOUNT_ID, 10), AccountChainLookup.Unavailable)


class Staleness(unittest.TestCase):
    """A cached chain stands in only while the repository or the home domain confirmed it within maximum_stale_for
    (bam.py#13, mirroring bam.protocol#249)."""

    def test_stop_using_a_stale_chain_past_maximum_stale_for(self):
        clock = ManualClock()
        repository = ScriptedHttp(json_reply(document_at(9)), None)
        bounded = source(repository, clock, HOUR)
        unbounded = source(ScriptedHttp(json_reply(document_at(9)), None), clock,
                           HttpAccountChainSourceOptions(maximum_stale_for=None))
        bounded.lookup(ACCOUNT_ID)
        unbounded.lookup(ACCOUNT_ID)
        clock.advance(59 * MINUTES + 50)
        within = bounded.lookup(ACCOUNT_ID, 9)
        requests_before_replay = len(repository.seen)
        clock.advance(11)
        replayed_past = bounded.lookup(ACCOUNT_ID, 9)
        replay_asked = len(repository.seen) != requests_before_replay
        clock.advance(HOUR.refetch_after)
        fetched_past = bounded.lookup(ACCOUNT_ID, 9)
        clock.advance(10 * 86400)
        no_bound = unbounded.lookup(ACCOUNT_ID, 9)
        self.assertTrue(found(within, 9, True), within)
        self.assertIsInstance(replayed_past, AccountChainLookup.Unavailable)
        self.assertIn("maximum_stale_for", replayed_past.message)
        self.assertFalse(replay_asked)
        self.assertIsInstance(fetched_past, AccountChainLookup.Unavailable)
        self.assertIn("maximum_stale_for", fetched_past.message)
        self.assertTrue(found(no_bound, from_cache=True), no_bound)

    def test_say_when_a_repository_last_confirmed_the_chain(self):
        clock = ManualClock()
        start = clock.now
        reader = source(ScriptedHttp(json_reply(document_at(7), '"h7"'), status_reply(304), json_reply(document_at(0)),
                                     None), clock)
        fetched = reader.lookup(ACCOUNT_ID).fetched_at
        clock.advance(1 * MINUTES)
        cache_hit = reader.lookup(ACCOUNT_ID).fetched_at
        clock.advance(5 * MINUTES)
        revalidated_at = clock.now
        revalidated = reader.lookup(ACCOUNT_ID).fetched_at
        clock.advance(6 * MINUTES)
        shorter = reader.lookup(ACCOUNT_ID).fetched_at
        clock.advance(6 * MINUTES)
        fell_back = reader.lookup(ACCOUNT_ID)
        self.assertEqual(fetched, start)
        self.assertEqual(cache_hit, start)
        self.assertEqual(revalidated, revalidated_at)
        # A shorter chain didn't confirm the cached one, so the time stays.
        self.assertEqual(shorter, revalidated_at)
        self.assertTrue(found(fell_back, 7, True), fell_back)
        self.assertEqual(fell_back.fetched_at, revalidated_at)

    def test_hold_an_older_chain_from_either_source_to_maximum_stale_for(self):
        home_clock = ManualClock()
        start = home_clock.now
        repository_up = [True]
        via_home = RoutedHttp(lambda url, headers: json_reply(document_at(7)) if to_home(url)
                              else json_reply(document_at(9)) if repository_up[0] else None)
        with_home = source_with_home(via_home, home_clock, HOUR)
        with_home.lookup(ACCOUNT_ID)
        repository_up[0] = False
        home_clock.advance(30 * MINUTES)
        home_within = with_home.lookup(ACCOUNT_ID, 9)
        home_clock.advance(31 * MINUTES)
        home_past = with_home.lookup(ACCOUNT_ID, 9)

        repository_clock = ManualClock()
        repository_only = source(ScriptedHttp(json_reply(document_at(9)), json_reply(document_at(7))), repository_clock, HOUR)
        repository_only.lookup(ACCOUNT_ID)
        repository_clock.advance(30 * MINUTES)
        repository_within = repository_only.lookup(ACCOUNT_ID, 9)
        repository_clock.advance(31 * MINUTES)
        repository_past = repository_only.lookup(ACCOUNT_ID, 9)

        self.assertTrue(found(home_within, 9), home_within)
        self.assertEqual(home_within.fetched_at, start)
        self.assertIsInstance(home_past, AccountChainLookup.Unavailable)
        self.assertIn("older chain", home_past.message)
        self.assertIn("maximum_stale_for", home_past.message)
        self.assertTrue(found(repository_within, 9), repository_within)
        self.assertEqual(repository_within.fetched_at, start)
        self.assertIsInstance(repository_past, AccountChainLookup.Unavailable)
        self.assertIn("older chain", repository_past.message)


class HomeDomain(unittest.TestCase):
    """An optional second address at the repository's level, asked only when the repository is down (bam.py#13)."""

    def test_ask_the_home_domain_when_the_repository_is_down(self):
        clock = ManualClock()
        unreachable = RoutedHttp(lambda url, headers: json_reply(document_at(9), '"home9"') if to_home(url) else None)
        via_home = source_with_home(unreachable, clock).lookup(ACCOUNT_ID, 9)
        failing = RoutedHttp(lambda url, headers: json_reply(document_at(9)) if to_home(url) else status_reply(503))
        after_503 = source_with_home(failing, clock).lookup(ACCOUNT_ID, 9)
        missing = RoutedHttp(lambda url, headers: json_reply(document_at(9)) if to_home(url) else status_reply(404))
        after_404 = source_with_home(missing, clock).lookup(ACCOUNT_ID, 9)
        self.assertTrue(found(via_home, 9, False), via_home)
        self.assertEqual(via_home.fetched_at, clock.now)
        self.assertEqual([url for url, _ in unreachable.seen], [REPOSITORY + "keys/" + ACCOUNT_ID, HOME + "keys/" + ACCOUNT_ID])
        self.assertNotIn("If-None-Match", unreachable.seen[1][1])
        self.assertTrue(found(after_503, 9), after_503)
        # A 404 is an answer, not an outage.
        self.assertIsInstance(after_404, AccountChainLookup.NotFound)
        self.assertEqual(len(missing.seen), 1)

    def test_hold_the_home_domain_to_the_same_anchor_and_checks(self):
        clock = ManualClock()
        home_answers = [json_reply(forked_document()), json_reply(document_at(7)), json_reply(other_account_document()),
                        status_reply(404)]
        repository_up = [True]
        http = RoutedHttp(lambda url, headers: home_answers.pop(0) if to_home(url)
                          else json_reply(document_at(9)) if repository_up[0] else None)
        reader = source_with_home(http, clock)
        reader.lookup(ACCOUNT_ID)
        repository_up[0] = False
        clock.advance(6 * MINUTES)
        fork = reader.lookup(ACCOUNT_ID)
        clock.advance(6 * MINUTES)
        older = reader.lookup(ACCOUNT_ID)
        clock.advance(6 * MINUTES)
        other = reader.lookup(ACCOUNT_ID)
        clock.advance(6 * MINUTES)
        home_missing = reader.lookup(ACCOUNT_ID, 10)
        self.assertEqual(getattr(fork, "code", None), "Rewound")
        self.assertTrue(found(older, 9, True), older)
        self.assertEqual(getattr(other, "code", None), "WrongAccount")
        self.assertIsInstance(home_missing, AccountChainLookup.Unavailable)
        self.assertIn("repository", home_missing.message)
        self.assertIn("home domain", home_missing.message)

    def test_keep_only_the_repositorys_etags(self):
        clock = ManualClock()
        calls = [0]

        def route(url, headers):
            if to_home(url):
                return json_reply(document_at(9), '"home9"')
            calls[0] += 1
            return (json_reply(document_at(7), '"p7"') if calls[0] == 1 else status_reply(503) if calls[0] == 2
                    else json_reply(document_at(9), '"p9"'))

        http = RoutedHttp(route)
        reader = source_with_home(http, clock)
        reader.lookup(ACCOUNT_ID)
        clock.advance(6 * MINUTES)
        via_home = reader.lookup(ACCOUNT_ID, 9)
        clock.advance(6 * MINUTES)
        reader.lookup(ACCOUNT_ID)
        to_repository = [headers for url, headers in http.seen if not to_home(url)]
        to_home_domain = [headers for url, headers in http.seen if to_home(url)]
        self.assertTrue(found(via_home, 9), via_home)
        # The home domain was asked while the repository's "p7" chain was cached, and was sent no ETag.
        self.assertEqual(len(to_home_domain), 1)
        self.assertNotIn("If-None-Match", to_home_domain[0])
        self.assertEqual(to_repository[1].get("If-None-Match"), '"p7"')
        self.assertNotIn("If-None-Match", to_repository[2])

    def test_refuse_a_home_domain_it_cannot_use(self):
        dev = dev_level()
        for bad in (RepositoryLevel("prod", HOME, ()), RepositoryLevel("dev", dev.base_uri, ()),
                    RepositoryLevel("dev", "http://whoiam.example/", ()), "https://dev.whoiam.example/"):
            with self.subTest(bad):
                with self.assertRaises(ValueError):
                    HttpAccountChainSource(dev, home_domain=bad)
        self.assertEqual(HttpAccountChainSource(dev, home_domain=home_level()).home_domain.base_uri, HOME)
        self.assertIsNone(HttpAccountChainSource(dev).home_domain)
        options = HttpAccountChainSourceOptions
        self.assertIsNotNone(options(maximum_stale_for=0).problem())
        self.assertIsNotNone(options(maximum_stale_for=-1).problem())
        self.assertIsNotNone(options(maximum_stale_for=float("nan")).problem())
        self.assertIsNotNone(options(maximum_stale_for=True).problem())
        self.assertIsNone(options(maximum_stale_for=None).problem())
        self.assertEqual(options().maximum_stale_for, 86400)
        self.assertIsNotNone(options(cache_for=7200, maximum_stale_for=3600).problem())
        self.assertIsNone(options(cache_for=3600, maximum_stale_for=3600).problem())
        self.assertIsNone(options(cache_for=3 * 86400, maximum_stale_for=None).problem())


class Limits(unittest.TestCase):
    def test_refuses_a_document_over_the_size_limit(self):
        small = HttpAccountChainSourceOptions(maximum_document_bytes=100, maximum_cached_bytes=75)
        lookup = source(ScriptedHttp(json_reply(document_at(9))), options=small).lookup(ACCOUNT_ID)
        self.assertEqual(getattr(lookup, "code", None), "TooLarge")

        class Declared:
            def __init__(self):
                self.read_called = False
                self.status = 200
                self.headers = {"content-length": "101"}

            def read(self, size, timeout):
                self.read_called = True
                return b""

            def close(self):
                pass

        reply = Declared()
        lookup = source(ScriptedHttp(reply), options=small).lookup(ACCOUNT_ID)
        self.assertEqual(getattr(lookup, "code", None), "TooLarge")
        self.assertFalse(reply.read_called)

    def test_evicts_the_oldest_account_when_the_byte_budget_is_full(self):
        first, second = document_at(0), other_account_document()
        largest = max(len(first), len(second))
        tight = HttpAccountChainSourceOptions(maximum_document_bytes=largest, maximum_cached_bytes=largest * 3 // 4)
        a, b = envelope_bytes(first), envelope_bytes(second)
        self.assertIsNone(tight.problem())
        self.assertTrue(a <= tight.maximum_cached_bytes and b <= tight.maximum_cached_bytes and a + b > tight.maximum_cached_bytes)
        clock = ManualClock()
        http = ScriptedHttp(json_reply(first), json_reply(second), json_reply(first))
        reader = source(http, clock, tight)
        self.assertTrue(found(reader.lookup(ACCOUNT_ID), 0))
        clock.advance(1)
        self.assertTrue(found(reader.lookup(account_id_of(second)), 0))
        kept = reader.lookup(account_id_of(second))
        evicted = reader.lookup(ACCOUNT_ID)
        self.assertTrue(found(kept, from_cache=True), kept)
        self.assertTrue(found(evicted, from_cache=False), evicted)
        self.assertEqual(len(http.seen), 3)

    def test_evicts_the_oldest_account_when_the_account_limit_is_reached(self):
        clock = ManualClock()
        http = ScriptedHttp(json_reply(document_at(9)), json_reply(other_account_document()), json_reply(document_at(9)))
        reader = source(http, clock, HttpAccountChainSourceOptions(maximum_cached_accounts=1))
        reader.lookup(ACCOUNT_ID)
        clock.advance(1)
        other = account_id_of(other_account_document())
        reader.lookup(other)
        kept = reader.lookup(other)
        evicted = reader.lookup(ACCOUNT_ID)
        self.assertTrue(found(kept, from_cache=True))
        self.assertTrue(found(evicted, 9, False))
        self.assertEqual(len(http.seen), 3)

    def test_refuses_options_and_levels_it_cannot_use(self):
        options = HttpAccountChainSourceOptions
        for bad in (options(cache_for=-1), options(fetch_timeout=0), options(fetch_timeout=7200), options(maximum_cached_bytes=0),
                    options(maximum_document_bytes=1000, maximum_cached_bytes=749), options(maximum_entries=0),
                    options(maximum_cached_accounts=0), options(maximum_document_bytes=0), options(fetch_timeout=float("nan")),
                    options(maximum_entries=True), options(refetch_after=-1), options(refetch_after=3601),
                    options(not_found_for=-1), options(not_found_for=3601), options(refetch_after=float("nan")),
                    options(not_found_for=True)):
            with self.subTest(bad):
                self.assertIsNotNone(bad.problem())
        self.assertIsNone(options(maximum_document_bytes=1000, maximum_cached_bytes=750, fetch_timeout=3600).problem())
        self.assertIsNone(options(refetch_after=0, not_found_for=0).problem())
        self.assertIsNone(options(refetch_after=3600, not_found_for=3600).problem())
        self.assertIsNone(options().problem())
        with self.assertRaises(ValueError):
            HttpAccountChainSource(RepositoryLevel("dev", "http://keys.example/", ()))
        with self.assertRaises(ValueError):
            HttpAccountChainSource(dev_level(), options(cache_for=-1))
        with self.assertRaises(TypeError):
            HttpAccountChainSource()  # no default level
        http = ScriptedHttp(json_reply(document_at(9)))
        with self.assertRaises(ValueError):
            source(http).lookup("../admin")
        self.assertEqual(http.seen, [])


class _Repository(http.server.BaseHTTPRequestHandler):
    """A loopback key repository for the standard-library layer: /keys/<id> with an ETag, /moved redirects there,
    and /stall sends headers and part of a body, then nothing."""

    document = b""
    requests = []

    def do_GET(self):
        type(self).requests.append((self.path, self.headers.get("If-None-Match")))
        if self.path.startswith("/moved/"):
            self.send_response(302)
            self.send_header("Location", "/keys/" + ACCOUNT_ID)
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path.startswith("/slowheaders/"):
            self._trickle(b"HTTP/1.1 200 OK\r\nX-Slow: " + b"a" * 60)
        elif self.path.startswith("/slowchunks/"):
            self._trickle(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + b"0" * 60, start=48)
        elif self.path.startswith("/cut/"):
            self.send_response(200)
            self.send_header("Content-Length", str(len(self.document)))
            self.end_headers()
            self.wfile.write(self.document[:len(self.document) // 2])
            self.wfile.flush()
            self.close_connection = True
        elif self.path.startswith("/stall/"):
            self.send_response(200)
            self.send_header("Content-Length", str(len(self.document)))
            self.end_headers()
            self.wfile.write(self.document[:10])
            self.wfile.flush()
            time.sleep(1.5)
        elif self.headers.get("If-None-Match") == '"h9"':
            self.send_response(304)
            self.send_header("ETag", '"h9"')
            self.end_headers()
        else:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("ETag", '"h9"')
            self.send_header("Content-Length", str(len(self.document)))
            self.end_headers()
            self.wfile.write(self.document)

    def _trickle(self, data: bytes, start: int = 17) -> None:
        """Sends the first bytes at once, then one byte every 50 ms: each socket read gets something, so only a deadline
        over the whole fetch ends it."""
        try:
            self.wfile.write(data[:start])
            self.wfile.flush()
            for index in range(start, len(data)):
                time.sleep(0.05)
                self.wfile.write(data[index:index + 1])
                self.wfile.flush()
        except OSError:
            pass
        self.close_connection = True

    def log_message(self, *args):
        pass


class TheStandardLibraryLayer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _Repository.document = document_at(9)
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Repository)
        cls.server.daemon_threads = True
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.origin = "http://127.0.0.1:%d" % cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        _Repository.requests = []

    def reader(self, path="/", options=None, clock=None):
        return HttpAccountChainSource(RepositoryLevel("dev", self.origin + path, ()), options, StdlibChainHttp(), clock or ManualClock())

    def test_fetches_verifies_and_revalidates_with_the_etag(self):
        clock = ManualClock()
        reader = self.reader(clock=clock)
        self.assertTrue(found(reader.lookup(ACCOUNT_ID), 9, False))
        clock.advance(6 * MINUTES)
        self.assertTrue(found(reader.lookup(ACCOUNT_ID), 9, True))
        self.assertEqual(_Repository.requests, [("/keys/" + ACCOUNT_ID, None), ("/keys/" + ACCOUNT_ID, '"h9"')])

    def test_does_not_follow_a_redirect(self):
        lookup = self.reader("/moved/").lookup(ACCOUNT_ID)
        self.assertIsInstance(lookup, AccountChainLookup.Unavailable)
        self.assertIn("302", lookup.message)
        self.assertEqual(_Repository.requests, [("/moved/keys/" + ACCOUNT_ID, None)])

    def test_ends_a_stalled_body_at_the_fetch_timeout(self):
        started = time.monotonic()
        lookup = self.reader("/stall/", HttpAccountChainSourceOptions(fetch_timeout=0.3)).lookup(ACCOUNT_ID)
        self.assertIsInstance(lookup, AccountChainLookup.Unavailable)
        self.assertLess(time.monotonic() - started, 1.2)

    def test_ends_headers_sent_a_byte_at_a_time_at_the_fetch_timeout(self):
        started = time.monotonic()
        lookup = self.reader("/slowheaders/", HttpAccountChainSourceOptions(fetch_timeout=0.3)).lookup(ACCOUNT_ID)
        self.assertIsInstance(lookup, AccountChainLookup.Unavailable)
        self.assertIn("didn't answer within", lookup.message)
        self.assertLess(time.monotonic() - started, 1.2)

    def test_ends_a_chunk_size_sent_a_byte_at_a_time_at_the_fetch_timeout(self):
        started = time.monotonic()
        lookup = self.reader("/slowchunks/", HttpAccountChainSourceOptions(fetch_timeout=0.3)).lookup(ACCOUNT_ID)
        self.assertIsInstance(lookup, AccountChainLookup.Unavailable)
        self.assertIn("didn't answer within", lookup.message)
        self.assertLess(time.monotonic() - started, 1.2)

    def test_gives_up_connecting_at_the_fetch_timeout_across_several_addresses(self):
        port = self.server.server_address[1]
        unroutable = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.255.255.%d" % last, port)) for last in (1, 2, 3)]
        loopback = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]
        http_layer = StdlibChainHttp(resolve=lambda host, _: unroutable + loopback)
        reader = HttpAccountChainSource(RepositoryLevel("dev", self.origin + "/", ()), HttpAccountChainSourceOptions(fetch_timeout=0.5),
                                        http_layer, ManualClock())
        started = time.monotonic()
        lookup = reader.lookup(ACCOUNT_ID)
        elapsed = time.monotonic() - started
        # Where 10.255.255.x is dropped, the deadline ends the lookup; where it's refused at once, the loopback answers.
        self.assertTrue(isinstance(lookup, AccountChainLookup.Unavailable) or found(lookup, 9, False), lookup)
        self.assertLess(elapsed, 1.2)

    def test_ends_a_tls_handshake_sent_a_byte_at_a_time_at_the_fetch_timeout(self):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(5)

        def trickle():
            try:
                peer, _ = listener.accept()
            except OSError:
                return
            with peer:
                try:
                    peer.recv(4096)
                    peer.sendall(b"\x16\x03\x03\x40\x00")  # a handshake record header promising 16 KiB
                    for _ in range(60):
                        time.sleep(0.05)
                        peer.sendall(b"\x00")
                except OSError:
                    pass

        thread = threading.Thread(target=trickle, daemon=True)
        thread.start()
        try:
            origin = "https://127.0.0.1:%d/" % listener.getsockname()[1]
            reader = HttpAccountChainSource(RepositoryLevel("dev", origin, ()), HttpAccountChainSourceOptions(fetch_timeout=0.3),
                                            StdlibChainHttp(), ManualClock())
            started = time.monotonic()
            lookup = reader.lookup(ACCOUNT_ID)
            self.assertIsInstance(lookup, AccountChainLookup.Unavailable)
            self.assertIn("didn't answer within", lookup.message)
            self.assertLess(time.monotonic() - started, 1.2)
        finally:
            listener.close()
            thread.join(5)

    def test_closes_the_socket_when_the_tls_handshake_fails(self):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(5)
        seen = {}

        def plaintext():
            try:
                peer, _ = listener.accept()
            except OSError:
                return
            with peer:
                try:
                    peer.recv(4096)
                    peer.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                    peer.settimeout(1)
                    while peer.recv(4096):  # OpenSSL 3.5 sends an alert record before it closes
                        pass
                    seen["eof"] = True
                except TimeoutError:
                    seen["eof"] = False  # still open a second later: the reader didn't close it
                except OSError:
                    seen["eof"] = True  # a reset is a close too

        thread = threading.Thread(target=plaintext, daemon=True)
        thread.start()
        try:
            origin = "https://127.0.0.1:%d/" % listener.getsockname()[1]
            reader = HttpAccountChainSource(RepositoryLevel("dev", origin, ()), HttpAccountChainSourceOptions(fetch_timeout=2),
                                            StdlibChainHttp(), ManualClock())
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always", ResourceWarning)
                lookup = reader.lookup(ACCOUNT_ID)
                gc.collect()
            thread.join(5)
            self.assertIsInstance(lookup, AccountChainLookup.Unavailable)
            self.assertEqual([str(w.message) for w in caught if issubclass(w.category, ResourceWarning)], [])
            self.assertTrue(seen.get("eof"), "the peer saw the connection closed")
        finally:
            listener.close()

    def test_falls_back_when_a_body_breaks_off_before_its_content_length(self):
        clock = ManualClock()
        cut = self.reader("/cut/")
        self.assertIsInstance(cut.lookup(ACCOUNT_ID), AccountChainLookup.Unavailable)

        class Switching(StdlibChainHttp):
            def open(inner, url, headers, timeout):
                return StdlibChainHttp.open(inner, url.replace("/keys/", "/cut/keys/") if inner.cut else url, headers, timeout)

        layer = Switching()
        layer.cut = False
        reader = HttpAccountChainSource(RepositoryLevel("dev", self.origin + "/", ()), None, layer, clock, wall_clock=clock.wall)
        self.assertTrue(found(reader.lookup(ACCOUNT_ID), 9, False))
        clock.advance(6 * MINUTES)
        layer.cut = True
        self.assertTrue(found(reader.lookup(ACCOUNT_ID, 9), 9, True))

    def test_an_unreachable_repository_is_unavailable(self):
        closed = http.server.HTTPServer(("127.0.0.1", 0), _Repository)
        port = closed.server_address[1]
        closed.server_close()
        reader = HttpAccountChainSource(RepositoryLevel("dev", "http://127.0.0.1:%d/" % port, ()), None, StdlibChainHttp(), ManualClock())
        self.assertIsInstance(reader.lookup(ACCOUNT_ID), AccountChainLookup.Unavailable)


if __name__ == "__main__":
    unittest.main()
