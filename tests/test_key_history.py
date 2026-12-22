"""Holds the key history document codec, its projection and RepositoryLevel (bam.py#8) to bam.protocol's
key-history vectors, which spec/vectors/tools/generate.py writes independently of the C# code."""
import base64
import json
import unittest

from bam_py import (
    AccountChainLookup,
    AccountKeyChain,
    HttpAccountChainSource,
    KeyHistoryError,
    KeyHistoryProjection,
    KeyHistoryRemoval,
    RepositoryLevel,
    decode_key_history,
    encode_key_history,
    verify_account_key_chain,
)
from chain_fixture import (
    ACCOUNT_ID,
    HISTORY,
    REPOSITORY,
    FakeReply,
    ManualClock,
    ScriptedHttp,
    dev_level,
    document_at,
    forked_document,
    json_reply,
)


def body_of(item):
    if "documentBase64" in item:
        return base64.b64decode(item["documentBase64"])
    return item["documentJson"].encode("utf-8")


def edited(head_seq, edit):
    document = json.loads(document_at(head_seq))
    edit(document)
    return json.dumps(document).encode("utf-8")


class TheVectorDocuments(unittest.TestCase):
    def test_each_document_reads_verifies_projects_agrees_and_round_trips(self):
        self.assertEqual(len(HISTORY["documents"]), 5)
        projection = KeyHistoryProjection()
        for item in HISTORY["documents"]:
            with self.subTest(item["name"]):
                claimed = decode_key_history(item["documentJson"].encode("utf-8"))
                chain = AccountKeyChain(claimed.envelopes)
                verified = verify_account_key_chain(chain, "dev")
                self.assertTrue(verified.is_verified, verified)
                projected = projection.project(chain, verified.state)
                self.assertTrue(KeyHistoryProjection.agrees(claimed, projected))
                self.assertEqual(claimed.head_seq, item["headSeq"])
                again = decode_key_history(encode_key_history(projected))
                self.assertEqual(again, projected)
                self.assertEqual(json.loads(encode_key_history(projected)), json.loads(item["documentJson"]))

    def test_shows_retired_compromised_and_narrowed_keys(self):
        def removal(head, line):
            return decode_key_history(document_at(head)).keys[line].removal

        self.assertEqual(len(decode_key_history(document_at(1)).keys), 4)
        self.assertEqual(removal(7, 0), KeyHistoryRemoval("retired", 7, None))
        self.assertEqual(removal(8, 0), KeyHistoryRemoval("compromised", 7, 1764460800))
        self.assertEqual(removal(9, 4), KeyHistoryRemoval("compromised", 9, 1764547200))
        self.assertIsNone(removal(9, 2))

    def test_projection_needs_the_state_of_the_same_chain(self):
        nine = decode_key_history(document_at(9))
        seven = decode_key_history(document_at(7))
        state = verify_account_key_chain(nine.envelopes, "dev").state
        with self.assertRaises(ValueError):
            KeyHistoryProjection().project(AccountKeyChain(seven.envelopes), state)

    def test_refuses_each_refused_document_with_its_code(self):
        self.assertEqual(len(HISTORY["refusedDocuments"]), 23)
        for item in HISTORY["refusedDocuments"]:
            with self.subTest(item["name"]):
                source = HttpAccountChainSource(dev_level(), http=ScriptedHttp(FakeReply(200, body_of(item))), clock=ManualClock())
                lookup = source.lookup(ACCOUNT_ID)
                self.assertIsInstance(lookup, AccountChainLookup.Refused)
                self.assertEqual(lookup.code, item["refusal"], lookup.message)

    def test_the_forked_document_is_valid_alone_and_rewound_once_head_9_is_cached(self):
        clock = ManualClock()
        alone = HttpAccountChainSource(dev_level(), http=ScriptedHttp(json_reply(forked_document())), clock=clock, wall_clock=clock.wall).lookup(ACCOUNT_ID)
        self.assertIsInstance(alone, AccountChainLookup.Found)
        self.assertEqual(alone.state.head_seq, 7)
        source = HttpAccountChainSource(dev_level(), http=ScriptedHttp(json_reply(document_at(9)), json_reply(forked_document())), clock=clock, wall_clock=clock.wall)
        source.lookup(ACCOUNT_ID)
        clock.advance(360)
        forked = source.lookup(ACCOUNT_ID)
        self.assertIsInstance(forked, AccountChainLookup.Refused)
        self.assertEqual(forked.code, "Rewound")


class TheCodec(unittest.TestCase):
    def refuses(self, data, maximum_entries=1024):
        with self.assertRaises(KeyHistoryError):
            decode_key_history(data, maximum_entries)

    def test_ignores_fields_it_does_not_know_even_twice(self):
        document = document_at(9).decode("utf-8")
        loose = document.replace('{"level"', '{"note":1,"note":[{"a":null}],"level"', 1)
        loose = loose.replace('"addedSeq":0', '"extra":"x","addedSeq":0', 1)
        self.assertEqual(decode_key_history(loose.encode("utf-8")), decode_key_history(document_at(9)))

    def test_refuses_a_known_field_twice_in_a_key_line(self):
        document = document_at(9).decode("utf-8")
        self.refuses(document.replace('"addedSeq":0', '"addedSeq":0,"addedSeq":0', 1).encode("utf-8"))

    def test_allows_eight_levels_of_nesting_and_no_more(self):
        def nested(depth):
            value = "1"
            for _ in range(depth - 1):
                value = "[" + value + "]"
            return document_at(0).decode("utf-8").replace('{"level"', '{"deep":%s,"level"' % value, 1).encode("utf-8")

        self.assertEqual(decode_key_history(nested(8)).head_seq, 0)
        self.refuses(nested(9))
        self.refuses(b"[" * 100000 + b"]" * 100000)

    def test_refuses_numbers_that_are_not_whole_and_non_negative(self):
        for value in ("true", "9.0", "9e0", "-1", "9223372036854775808", "NaN", "Infinity", '"9"', "null"):
            with self.subTest(value):
                self.refuses(document_at(9).replace(b'"headSeq":9', b'"headSeq":' + value.encode("ascii")))
        self.assertEqual(decode_key_history(document_at(9).replace(b'"headSeq":9', b'"headSeq":-0')).head_seq, 0)

    def test_holds_envelopes_and_lines_to_their_limits(self):
        self.refuses(document_at(9), maximum_entries=9)
        self.assertEqual(decode_key_history(document_at(9), maximum_entries=10).head_seq, 9)
        self.refuses(document_at(1), maximum_entries=1)  # 2 envelopes
        self.refuses(edited(0, lambda d: d["keys"].extend(d["keys"])), maximum_entries=1)  # 4 lines for 1 entry
        self.assertTrue(decode_key_history(document_at(0), maximum_entries=1))

    def test_refuses_envelopes_that_are_not_strict_base64(self):
        envelope = json.loads(document_at(0))["envelopes"][0]
        for bad in ("", envelope.rstrip("="), envelope[:-4] + "=" + envelope[-3:], envelope.replace("+", "-", 1),
                    " " + envelope, "A" * 349532, 7):
            with self.subTest(str(bad)[:20]):
                self.refuses(edited(0, lambda d: d.__setitem__("envelopes", [bad])))

    def test_refuses_text_that_is_not_valid(self):
        self.refuses(b'\xff' + document_at(0))
        lone = document_at(0).decode("utf-8").replace('{"level"', '{"note":"\\ud800","level"', 1)
        self.refuses(lone.encode("utf-8"))
        pair = document_at(0).decode("utf-8").replace('{"level"', '{"note":"\\ud83d\\udd11","level"', 1)
        self.assertEqual(decode_key_history(pair.encode("utf-8")).head_seq, 0)
        self.assertEqual(decode_key_history(b"\xef\xbb\xbf" + document_at(0)).head_seq, 0)

    def test_needs_compromised_since_exactly_for_a_compromised_removal(self):
        def compromised_without_since(document):
            document["keys"][0]["removal"]["compromisedSince"] = None

        self.refuses(edited(8, compromised_without_since))
        self.refuses(edited(8, lambda d: d["keys"][0]["removal"].pop("compromisedSince")))
        self.refuses(edited(8, lambda d: d["keys"][0].__setitem__("role", "Device")))
        self.refuses(b"[]")


class TheRepositoryLevel(unittest.TestCase):
    def test_says_what_makes_a_level_unusable(self):
        def problem(**changes):
            fields = {"level": "dev", "base_uri": REPOSITORY, "trusted_receipt_domains": ()}
            fields.update(changes)
            return RepositoryLevel(**fields).problem()

        self.assertIsNone(problem())
        self.assertIsNone(problem(base_uri="http://localhost:5000/"))
        self.assertIsNone(problem(base_uri="http://127.0.0.1:5000/keys/"))
        self.assertIsNone(problem(base_uri="https://keys.example"))
        self.assertIsNone(problem(trusted_receipt_domains=("startribe.io",)))
        for changes in ({"base_uri": "http://keys.example/"}, {"base_uri": "https://keys.example/repo"},
                        {"base_uri": "https://keys.example/?x=1"}, {"base_uri": "https://keys.example/#top"},
                        {"base_uri": "https://user@keys.example/"}, {"base_uri": "keys.example/"},
                        {"base_uri": "ftp://keys.example/"}, {"base_uri": "https://keys.example:99999/"},
                        {"level": "staging"}, {"level": None}, {"trusted_receipt_domains": ("StarTribe.io",)},
                        {"trusted_receipt_domains": "startribe.io"}, {"base_uri": "https://b\u00fccher.example/"}):
            with self.subTest(changes):
                self.assertIsNotNone(problem(**changes))

    def test_puts_only_an_account_id_in_the_path(self):
        self.assertEqual(dev_level().document_uri(ACCOUNT_ID), REPOSITORY + "keys/" + ACCOUNT_ID)
        self.assertEqual(RepositoryLevel("dev", "https://keys.example", ()).document_uri(ACCOUNT_ID),
                         "https://keys.example/keys/" + ACCOUNT_ID)
        for bad in ("../admin", ACCOUNT_ID.upper(), ACCOUNT_ID + "/", None):
            with self.subTest(bad), self.assertRaises(ValueError):
                dev_level().document_uri(bad)


if __name__ == "__main__":
    unittest.main()
