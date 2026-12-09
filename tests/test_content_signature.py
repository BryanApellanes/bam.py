"""Holds the content-signature verifier (bam.py#5) to bam.protocol's content-signature vectors.

These are the same vectors the C# ContentSignatureVerifier and bam.js are held to. Step 4, the SKIP certificate and
chain rules, is a stand-in here that accepts at the signer's time and records what it was given. Porting the rules
themselves comes later.
"""
import base64
import json
import os
import time
import unittest

from bam_py import (
    CHAIN_REF_OID,
    MAXIMUM_ENVELOPE_BYTES,
    RULES_NOT_PORTED,
    CertificateVerdict,
    ChainRef,
    ContentSignatureError,
    Refusal,
    decode_chain_ref,
    decode_envelope,
    decode_payload,
    encode_payload,
    is_canonical_signature,
    is_media_type,
    read_certificate,
    read_inline,
    verify_content,
    verify_inline,
)

VECTORS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors")


def _load(name):
    with open(os.path.join(VECTORS, name), encoding="utf-8") as handle:
        return json.load(handle)


VECTOR = _load("content-signature.json")
SIGNER = VECTOR["signer"]


def b64(text):
    return base64.b64decode(text)


class StandInRules:
    """TEST ONLY. Step 4's stand-in: accepts at the signer's own time and keeps each check it was asked. Accepting
    without the SKIP rules makes any forged post verify (see verify_content), so nothing outside these tests may."""

    def __init__(self, verdict=None):
        self.checks = []
        self.verdict = verdict

    def check(self, check):
        self.checks.append(check)
        return self.verdict or CertificateVerdict.accept(check.payload.signed, False)


class FixedRules:
    def __init__(self, verdict):
        self.verdict = verdict

    def check(self, check):
        return self.verdict


def der(tag, *contents):
    body = b"".join(contents)
    n = len(body)
    if n < 0x80:
        length = bytes([n])
    elif n < 0x100:
        length = bytes([0x81, n])
    elif n < 0x10000:
        length = bytes([0x82]) + n.to_bytes(2, "big")
    else:
        length = bytes([0x83]) + n.to_bytes(3, "big")
    return bytes([tag]) + length + body


ALGORITHM = bytes.fromhex("300a06082a8648ce3d040302")
COMMON_NAME = bytes.fromhex("550403")
_DEFAULT = object()


def certificate(version=_DEFAULT, name_oid=COMMON_NAME, not_before=None, not_after=None, spki=None, after=(), validity=None):
    """A certificate built field by field, so each test can change one field and keep the rest DER."""
    version = der(0xA0, der(0x02, b"\x02")) if version is _DEFAULT else version
    not_before = not_before or der(0x17, b"250101000000Z")
    not_after = not_after or der(0x18, b"20991231235959Z")
    name = der(0x30, der(0x31, der(0x30, der(0x06, name_oid), der(0x0C, b"test"))))
    key = spki or read_certificate(b64(SIGNER["processCertificateBase64"])).spki
    fields = ([version] if version else []) + [der(0x02, b"\x01"), ALGORITHM, name, validity or der(0x30, not_before, not_after), name, key] + list(after)
    return der(0x30, der(0x30, *fields), ALGORITHM, der(0x03, b"\x00\x01\x02\x03"))


class ContentSignatureVectors(unittest.TestCase):
    def test_every_valid_vector_verifies_at_the_signers_time(self):
        for vector in VECTOR["valid"]:
            rules = StandInRules()
            result = verify_content(b64(vector["contentBase64"]), b64(vector["envelopeBase64"]), rules)
            expect = vector["expect"]
            self.assertEqual((result.verified, result.refusal, result.account_id, result.type, result.reference_time, result.time_from_receipt),
                             (True, Refusal.NONE, expect["accountId"], expect["type"], expect["referenceTime"], False), vector["name"])
            self.assertEqual((result.payload.length, result.payload.sha256, result.payload.signed), (expect["length"], expect["sha256"], expect["signed"]))
            self.assertEqual(len(rules.checks), 1)
        self.assertEqual(len(VECTOR["valid"]), 4)

    def test_the_rules_get_the_signers_certificates_payload_and_chain_ref(self):
        vector = VECTOR["valid"][0]
        rules = StandInRules()
        verify_content(b64(vector["contentBase64"]), b64(vector["envelopeBase64"]), rules)
        check = rules.checks[0]
        self.assertEqual(check.process_certificate, b64(SIGNER["processCertificateBase64"]))
        self.assertEqual(check.device_certificate, b64(SIGNER["deviceCertificateBase64"]))
        self.assertEqual(check.process_chain_ref, ChainRef(SIGNER["accountId"], SIGNER["chainSeq"], SIGNER["chainEnvelopeHash"]))
        self.assertEqual(check.envelope.receipts, ())

    def test_every_refused_vector_is_refused_at_its_step_with_its_code(self):
        for vector in VECTOR["refused"]:
            rules = StandInRules()
            result = verify_content(b64(vector["contentBase64"]), b64(vector["envelopeBase64"]), rules)
            self.assertEqual((result.verified, result.refusal, result.certificate_code), (False, vector["refusal"], vector.get("certificateCode")), vector["name"])
            self.assertEqual((result.account_id, result.type, result.reference_time), (None, None, None), vector["name"])
            self.assertEqual(rules.checks, [], vector["name"])
        self.assertEqual(len(VECTOR["refused"]), 30)

    def test_a_refusal_from_the_rules_comes_back_with_their_code(self):
        vector = VECTOR["valid"][0]
        content, envelope = b64(vector["contentBase64"]), b64(vector["envelopeBase64"])
        result = verify_content(content, envelope, FixedRules(CertificateVerdict.refuse("KeyRemoved", "The device key was removed.")))
        self.assertEqual((result.verified, result.refusal, result.certificate_code, result.message, result.account_id),
                         (False, Refusal.CERTIFICATE_REFUSED, "KeyRemoved", "The device key was removed.", None))
        for verdict in (None, "yes", CertificateVerdict(accepted=False, code="  ")):
            odd = verify_content(content, envelope, FixedRules(verdict))
            self.assertEqual((odd.verified, odd.refusal), (False, Refusal.CERTIFICATE_REFUSED), repr(verdict))

    def test_rules_not_ported_refuses_and_an_accept_without_a_reference_time_is_a_refusal(self):
        vector = VECTOR["valid"][0]
        content, envelope = b64(vector["contentBase64"]), b64(vector["envelopeBase64"])
        result = verify_content(content, envelope, RULES_NOT_PORTED)
        self.assertEqual((result.verified, result.refusal, result.certificate_code, result.account_id), (False, Refusal.CERTIFICATE_REFUSED, "RulesNotPorted", None))
        for reference_time in (None, -1, 1.5, "1765587600", True):
            odd = verify_content(content, envelope, FixedRules(CertificateVerdict(True, reference_time)))
            self.assertEqual((odd.verified, odd.certificate_code), (False, "NoReferenceTime"), repr(reference_time))

    def test_every_malformed_envelope_is_refused_and_a_long_one_before_it_is_read(self):
        content = b64(VECTOR["valid"][0]["contentBase64"])
        for vector in VECTOR["malformedEnvelopes"]:
            self.assertEqual(verify_content(content, b64(vector["envelopeBase64"]), StandInRules()).refusal, vector["refusal"], vector["name"])
        too_long = bytes(MAXIMUM_ENVELOPE_BYTES + 1)
        self.assertEqual(verify_content(content, too_long, StandInRules()).refusal, Refusal.ENVELOPE_TOO_LARGE)
        with self.assertRaises(ContentSignatureError) as raised:
            decode_envelope(too_long)
        self.assertEqual(raised.exception.refusal, Refusal.ENVELOPE_TOO_LARGE)

    def test_eight_receipts_decode_and_still_verify(self):
        envelope = b64(VECTOR["eightReceipts"]["envelopeBase64"])
        self.assertEqual(len(decode_envelope(envelope).receipts), VECTOR["eightReceipts"]["receiptCount"])
        rules = StandInRules()
        self.assertEqual(verify_content(b64(VECTOR["valid"][0]["contentBase64"]), envelope, rules).refusal, Refusal.NONE)
        self.assertEqual(len(rules.checks[0].envelope.receipts), 8)

    def test_every_malformed_payload_is_refused_and_the_valid_ones_are_their_one_encoding(self):
        for vector in VECTOR["malformedPayloads"]:
            with self.assertRaises(ContentSignatureError, msg=vector["name"]) as raised:
                decode_payload(b64(vector["payloadBase64"]))
            self.assertEqual(raised.exception.refusal, Refusal.MALFORMED_PAYLOAD, vector["name"])
        for vector in VECTOR["valid"]:
            self.assertEqual(encode_payload(decode_payload(vector["payloadText"].encode("utf-8"))), vector["payloadText"].encode("utf-8"))
        self.assertEqual(len(VECTOR["malformedPayloads"]), 24)

    def test_encode_payload_refuses_a_length_or_signed_time_that_is_not_a_whole_number(self):
        payload = decode_payload(VECTOR["valid"][0]["payloadText"].encode("utf-8"))
        for field, value in (("length", 1.5), ("length", "abc"), ("signed", -1), ("signed", 2 ** 53), ("length", True)):
            with self.assertRaises(ValueError, msg="%s %r" % (field, value)) as raised:
                encode_payload(payload.__class__(**{**payload.__dict__, field: value}))
            self.assertTrue(str(raised.exception).startswith(field), str(raised.exception))

    def test_inline_texts_split_stay_whole_or_are_refused_as_the_vectors_say(self):
        signed = 0
        for vector in VECTOR["inline"]:
            text = vector["postText"].encode("utf-8")
            read = read_inline(text)
            result = verify_inline(text, StandInRules())
            if vector["result"] == "Signed":
                signed += 1
                self.assertEqual((read.kind, read.content, read.envelope), ("Signed", b64(vector["contentBase64"]), b64(vector["envelopeBase64"])), vector["name"])
                self.assertEqual(result.refusal, Refusal.NONE, vector["name"])
            elif vector["result"] == "None":
                self.assertEqual((read.kind, result), ("None", None), vector["name"])
            else:
                # A line that isn't strict base64url is refused as it is read; one that decodes to something other
                # than an envelope is read as Signed and refused when the envelope doesn't decode.
                self.assertIn(read.kind, ("Malformed", "Signed"), vector["name"])
                self.assertEqual((result.verified, result.refusal), (False, vector["result"]), vector["name"])
        self.assertEqual((len(VECTOR["inline"]), signed), (15, 4))

    def test_the_signers_and_the_refused_process_certificates_read_as_one_der_certificate(self):
        for name in ("processCertificateBase64", "deviceCertificateBase64"):
            read = read_certificate(b64(SIGNER[name]))
            self.assertIsNotNone(read, name)
            chain_ref = [extension for extension in read.extensions if extension.oid == CHAIN_REF_OID]
            self.assertTrue(chain_ref and chain_ref[0].critical, name)
            self.assertEqual(decode_chain_ref(chain_ref[0].value), ChainRef(SIGNER["accountId"], SIGNER["chainSeq"], SIGNER["chainEnvelopeHash"]))
        for vector in VECTOR["processCertificatesRefused"]["certificates"]:
            self.assertIsNotNone(read_certificate(b64(vector["certificateBase64"])), vector["name"])

    def test_chain_ref_values_must_be_strict_der(self):
        def ref(account_length, seq_hex, hash_length, extra=""):
            body = ("04%02x" % account_length + "11" * account_length + "02%02x" % (len(seq_hex) // 2) + seq_hex
                    + "04%02x" % hash_length + "22" * hash_length + extra)
            return bytes.fromhex("30%02x" % (len(body) // 2) + body)
        self.assertEqual(decode_chain_ref(ref(32, "01", 32)), ChainRef("11" * 32, 1, "22" * 32))
        self.assertEqual(decode_chain_ref(ref(32, "1fffffffffffff", 32)).seq, 2 ** 53 - 1)
        for name, value in (("past 2^53 - 1", ref(32, "20000000000000", 32)), ("negative", ref(32, "ff", 32)), ("leading zero", ref(32, "0001", 32)),
                            ("31-byte account", ref(31, "01", 32)), ("33-byte hash", ref(32, "01", 33)), ("a fourth field", ref(32, "01", 32, "0500"))):
            self.assertIsNone(decode_chain_ref(value), name)

    def test_signatures_must_be_strict_der_with_a_low_s(self):
        order = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"
        half = "7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8"

        def sig(r, s):
            return bytes.fromhex("30%02x02%02x%s02%02x%s" % ((len(r) + len(s)) // 2 + 4, len(r) // 2, r, len(s) // 2, s))
        self.assertTrue(is_canonical_signature(sig("01", half)))
        self.assertFalse(is_canonical_signature(sig("01", "00ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550")))
        self.assertFalse(is_canonical_signature(sig("00" + order, "01")))
        for r in ("00", "0001", "81"):
            self.assertFalse(is_canonical_signature(sig(r, "01")), r)

    def test_media_types_follow_the_payloads_rule(self):
        for value in ("text/plain", "image/png", "application/vnd.bam+json", "a/b", "x/1!#$&-^_.+"):
            self.assertTrue(is_media_type(value), value)
        for value in ("text", "Text/plain", "text/plain; charset=utf-8", "/plain", "text/", "a/b/c", "-a/b", "a/.b", "ab", "a/" + "b" * 126):
            self.assertFalse(is_media_type(value), value)

    def test_the_certificate_reader_holds_tbs_certificate_to_der_and_rfc_5280_shapes(self):
        self.assertIsNotNone(read_certificate(certificate()))
        self.assertIsNotNone(read_certificate(certificate(version=None)), "a v1 certificate leaves its version out")
        self.assertIsNotNone(read_certificate(certificate(after=[der(0x81, b"\x00\xaa")])), "a primitive issuerUniqueID")
        for name, options in (
                ("an explicit v1 version", {"version": der(0xA0, der(0x02, b"\x00"))}),
                ("a version past v3", {"version": der(0xA0, der(0x02, b"\x03"))}),
                ("a UTCTime that is not a time", {"not_before": der(0x17, b"25zz01000000Z")}),
                ("a UTCTime without its Z", {"not_before": der(0x17, b"2501010000000")}),
                ("February 30th", {"not_after": der(0x18, b"20990230000000Z")}),
                ("fractional seconds", {"not_after": der(0x18, b"20991231235959.5Z")}),
                ("a constructed issuerUniqueID", {"after": [der(0xA1, der(0x03, b"\x00\xaa"))]}),
                ("a key that is not SEQUENCE { AlgorithmIdentifier, BIT STRING }", {"spki": der(0x30, b"\x05\x00")})):
            self.assertIsNone(read_certificate(certificate(**options)), name)

    def test_a_long_form_length_that_fits_the_short_form_is_refused(self):
        times = der(0x17, b"250101000000Z") + der(0x18, b"20991231235959Z")
        self.assertIsNotNone(read_certificate(certificate(validity=b"\x30" + bytes([len(times)]) + times)))
        self.assertIsNone(read_certificate(certificate(validity=b"\x30\x81" + bytes([len(times)]) + times)))

    def test_a_hostile_oid_arc_is_refused_quickly(self):
        arc = b"\x81" * 59999 + b"\x01"
        started = time.perf_counter()
        read = read_certificate(certificate(name_oid=b"\x2a" + arc))
        elapsed = time.perf_counter() - started
        self.assertIsNone(read)
        self.assertLess(elapsed, 0.25, "read in %.1f ms" % (elapsed * 1000))
        self.assertIsNotNone(read_certificate(certificate(name_oid=b"\x2a" + b"\x81" * 31 + b"\x01")), "a 32-byte arc still reads")

    def test_a_hostile_signature_line_is_refused_quickly_and_a_long_one_unread(self):
        content = b"a post\n"
        just_under = content + b"bam-signature:" + b"A" * (349526 - 2) + b"B"
        started = time.perf_counter()
        result = verify_inline(just_under, StandInRules())
        elapsed = time.perf_counter() - started
        self.assertEqual(result.refusal, Refusal.MALFORMED_ENVELOPE)
        self.assertLess(elapsed, 0.25, "read in %.1f ms" % (elapsed * 1000))
        too_long = content + b"bam-signature:" + b"A" * 349527
        self.assertEqual(read_inline(too_long).kind, "TooLarge")
        self.assertEqual(verify_inline(too_long, StandInRules()).refusal, Refusal.ENVELOPE_TOO_LARGE)
        for line, kind in ((b"QUJD", "Signed"), (b"QUI", "Signed"), (b"QUJ", "Malformed"), (b"QUI=", "Malformed"), (b"QU+D", "Malformed"), (b"Q", "Malformed"),
                           ("QUJ\u00e9".encode("utf-8"), "Malformed")):
            self.assertEqual(read_inline(b"x\nbam-signature:" + line).kind, kind, line)

    def test_trailing_whitespace_is_trimmed_quickly_and_strictness_comes_before_the_cap(self):
        started = time.perf_counter()
        result = verify_inline(b"post\nbam-signature:A" + b"\r" * 10_000_000, StandInRules())
        elapsed = time.perf_counter() - started
        self.assertEqual(result.refusal, Refusal.MALFORMED_ENVELOPE)
        self.assertLess(elapsed, 0.25, "read in %.1f ms" % (elapsed * 1000))
        over = 349_529
        for name, line, refusal in (
                ("an over-cap line of !", b"!" * over, Refusal.MALFORMED_ENVELOPE),
                ("an over-cap alphabet line of length 1 mod 4", b"A" * (over - over % 4 + 1), Refusal.MALFORMED_ENVELOPE),
                ("an over-cap line ending in QUJ", b"A" * (over - over % 4) + b"QUJ", Refusal.MALFORMED_ENVELOPE),
                ("an over-cap clean line", b"A" * (over - over % 4), Refusal.ENVELOPE_TOO_LARGE)):
            self.assertEqual(verify_inline(b"x\nbam-signature:" + line, StandInRules()).refusal, refusal, name)

    def test_the_public_readers_refuse_what_isnt_bytes(self):
        for reader in (read_certificate, decode_chain_ref, decode_envelope, decode_payload, read_inline):
            with self.assertRaises(TypeError, msg=reader.__name__):
                reader("not bytes")


if __name__ == "__main__":
    unittest.main()
