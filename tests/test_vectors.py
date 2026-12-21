"""Holds bam.py to the known-answer vectors shared with the C# implementation.

The files in tests/vectors are copied from bam.protocol's spec/vectors; tests/vectors/SOURCE.md names
the commit. tools/sync_vectors.py refreshes them.
"""
import base64
import json
import os
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from bam_py import (
    MemoryActorKeyStore,
    body_digest,
    canonical_audience,
    compose,
    decode_token,
    der_to_raw,
    encode_token,
    fingerprint_of,
    is_origin_form,
    is_well_formed_nonce,
    load_public_key,
    raw_to_der,
    split_target,
    verify,
    verify_token,
)
from standin import judge_proof

VECTORS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors")
ALLOWED = ("sha256withecdsa",)


def read(name):
    with open(os.path.join(VECTORS, name), encoding="utf-8") as handle:
        return json.load(handle)


KEYS = {key["name"]: key for key in read("keys.json")["keys"]}


def public_key(name):
    return load_public_key(base64.b64decode(KEYS[name]["spkiNamedCurveBase64"]))


def key_store(name):
    scalar = int(KEYS[name]["privateScalarHex"], 16)
    return MemoryActorKeyStore(ec.derive_private_key(scalar, ec.SECP256R1()))


class KeyVectors(unittest.TestCase):
    def test_every_encoding_of_a_key_has_its_one_fingerprint(self):
        document = read("keys.json")
        checked = 0
        for key in document["keys"] + document["publicOnly"]:
            for form in ("spkiNamedCurveBase64", "spkiExplicitParametersBase64", "spkiCompressedPointBase64"):
                with self.subTest(key=key["name"], form=form):
                    self.assertEqual(fingerprint_of(load_public_key(base64.b64decode(key[form]))), key["fingerprint"])
                    checked += 1
        self.assertEqual(checked, 12)

    def test_reads_the_explicit_form_from_pem_and_refuses_other_curves(self):
        key = read("keys.json")["keys"][0]
        body = key["spkiExplicitParametersBase64"]
        pem = "-----BEGIN PUBLIC KEY-----\n" + "\n".join(body[i:i + 64] for i in range(0, len(body), 64)) + "\n-----END PUBLIC KEY-----\n"
        self.assertEqual(fingerprint_of(load_public_key(pem.encode("ascii"))), key["fingerprint"])
        tampered = bytearray(base64.b64decode(body))
        tampered[40] ^= 1
        with self.assertRaises(ValueError):
            load_public_key(bytes(tampered))
        other = ec.generate_private_key(ec.SECP384R1()).public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        with self.assertRaises(ValueError):
            load_public_key(other)

    def test_a_private_scalar_gives_its_public_key_and_fingerprint(self):
        for name, key in KEYS.items():
            with self.subTest(key=name):
                store = key_store(name)
                self.assertEqual(store.fingerprint(), key["fingerprint"])
                self.assertEqual(fingerprint_of(load_public_key(store.public_key_pem().encode("ascii"))), key["fingerprint"])


class CanonicalRequestVectors(unittest.TestCase):
    def setUp(self):
        self.document = read("canonical-request.json")

    def test_composes_the_recorded_text(self):
        self.assertGreaterEqual(len(self.document["cases"]), 9)
        for case in self.document["cases"]:
            with self.subTest(case=case["name"]):
                body = bytes.fromhex(case["bodyHex"])
                self.assertEqual(split_target(case["target"]), (case["path"], case["query"]))
                self.assertEqual(body_digest(body), case["bodySha256Hex"])
                text = compose(case["method"], case["target"], case["timestamp"], case["nonce"], body)
                self.assertEqual(text, case["canonical"])
                self.assertEqual(text.encode("utf-8").hex(), case["canonicalUtf8Hex"])

    def test_refuses_the_recorded_targets(self):
        self.assertGreaterEqual(len(self.document["refusedTargets"]), 6)
        for case in self.document["refusedTargets"]:
            with self.subTest(case=case["name"]):
                self.assertFalse(is_origin_form(case["target"]))
                with self.assertRaises(ValueError):
                    split_target(case["target"])

    def test_tells_well_formed_nonces_from_malformed_ones(self):
        for nonce in self.document["wellFormedNonces"]:
            self.assertTrue(is_well_formed_nonce(nonce), nonce)
        self.assertGreaterEqual(len(self.document["malformedNonces"]), 8)
        for case in self.document["malformedNonces"]:
            with self.subTest(case=case["name"]):
                self.assertFalse(is_well_formed_nonce(case["nonce"]))


class SignatureVectors(unittest.TestCase):
    def test_verifies_each_signature_as_recorded(self):
        cases = read("signatures.json")["cases"] + read("csharp-produced.json")["signatures"]
        self.assertGreaterEqual(len(cases), 13)
        for case in cases:
            with self.subTest(case=case["name"]):
                allowed = (case["algorithm"] or "SHA256WITHECDSA").lower() in ALLOWED
                signature = base64.b64decode(case["signatureBase64"])
                verified = allowed and verify(public_key(case["key"]), case["text"].encode("utf-8"), signature)
                self.assertEqual(verified, case["verifies"])

    def test_converts_a_signature_between_der_and_raw(self):
        cases = read("der-raw.json")["cases"]
        self.assertGreaterEqual(len(cases), 6)
        for case in cases:
            with self.subTest(case=case["name"]):
                self.assertEqual(der_to_raw(bytes.fromhex(case["derHex"])).hex(), case["rawHex"])
                self.assertEqual(raw_to_der(bytes.fromhex(case["rawHex"])).hex(), case["derHex"])

    def test_refuses_a_raw_signature_of_the_wrong_length(self):
        with self.assertRaises(ValueError):
            raw_to_der(b"\x01" * 63)


class TokenVectors(unittest.TestCase):
    def test_reads_and_verifies_each_recorded_token(self):
        cases = read("tokens.json")["cases"] + read("csharp-produced.json")["tokens"]
        self.assertGreaterEqual(len(cases), 6)
        for case in cases:
            with self.subTest(case=case["name"]):
                self.assertTrue(verify_token(case["token"], public_key(case["key"])))
                self.assertEqual(decode_token(case["token"]), case["claims"])

    def test_writes_tokens_the_recorded_key_verifies(self):
        for case in read("tokens.json")["cases"]:
            with self.subTest(case=case["name"]):
                token = encode_token(case["claims"], key_store(case["key"]).sign)
                self.assertTrue(verify_token(token, public_key(case["key"])))
                self.assertEqual(decode_token(token), case["claims"])
                self.assertFalse(verify_token(token, public_key("other")))

    def test_refuses_each_recorded_bad_token(self):
        cases = read("tokens.json")["refused"]
        self.assertGreaterEqual(len(cases), 5)
        for case in cases:
            with self.subTest(case=case["name"]):
                self.assertFalse(verify_token(case["token"], public_key(case["key"])))


class RequestProofVectors(unittest.TestCase):
    """Holds the stand-in host's judgement to the real host's recorded verdicts."""

    def test_judges_each_request_as_recorded(self):
        checked = 0
        for document in (read("request-proof.json"), read("csharp-produced.json")["requestProofs"]):
            caller = public_key(document["signingKey"])
            for case in document["cases"]:
                with self.subTest(case=case["name"]):
                    headers = {name.lower(): value for name, value in case["headers"].items()}
                    verdict = judge_proof(case["method"], case["target"], bytes.fromhex(case["bodyHex"]), headers,
                                          caller, document["nowUnixSeconds"], set())
                    self.assertEqual(verdict, case["verified"])
                    checked += 1
            for case in document["replays"]:
                with self.subTest(case=case["name"]):
                    headers = {name.lower(): value for name, value in case["headers"].items()}
                    seen = set()
                    arguments = (case["method"], case["target"], bytes.fromhex(case["bodyHex"]), headers, caller,
                                 document["nowUnixSeconds"], seen)
                    self.assertTrue(judge_proof(*arguments))
                    self.assertFalse(judge_proof(*arguments))
                    checked += 1
        self.assertGreaterEqual(checked, 22)


class RequestProofV2Vectors(unittest.TestCase):
    """Version 2 proofs (bam.py#4, bam.protocol#112): the audience rules, the signed text and the host's verdicts."""

    def setUp(self):
        self.document = read("request-proof-v2.json")

    def test_canonicalises_each_recorded_audience(self):
        self.assertGreaterEqual(len(self.document["audiences"]), 11)
        for case in self.document["audiences"]:
            with self.subTest(case=case["name"]):
                self.assertEqual(canonical_audience(case["input"]), case["canonical"])
                self.assertEqual(canonical_audience(case["canonical"]), case["canonical"])

    def test_refuses_each_recorded_audience(self):
        self.assertGreaterEqual(len(self.document["refusedAudiences"]), 22)
        for case in self.document["refusedAudiences"]:
            with self.subTest(case=case["name"]):
                with self.assertRaises(ValueError):
                    canonical_audience(case["input"])

    def test_composes_the_signed_text_of_each_case(self):
        composed = 0
        for case in self.document["cases"]:
            stated = case["headers"].get("X-Bam-Proof-Version")
            if not case["verified"] or "signedText" not in case:
                continue
            with self.subTest(case=case["name"]):
                version = 1 if stated is None else int(stated)
                text = compose(case["method"], case["target"], int(case["headers"]["X-Bam-Timestamp"]),
                               case["headers"]["X-Bam-Proof-Nonce"], bytes.fromhex(case["bodyHex"]), version,
                               self.document["hostAudience"] if version == 2 else None)
                self.assertEqual(text, case["signedText"])
                composed += 1
        self.assertGreaterEqual(composed, 2)

    def test_judges_each_request_as_recorded(self):
        caller = public_key(self.document["signingKey"])
        accepted = tuple(self.document["acceptedVersions"])
        self.assertGreaterEqual(len(self.document["cases"]), 8)
        for case in self.document["cases"]:
            with self.subTest(case=case["name"]):
                headers = {name.lower(): value for name, value in case["headers"].items()}
                verdict = judge_proof(case["method"], case["target"], bytes.fromhex(case["bodyHex"]), headers, caller,
                                      self.document["nowUnixSeconds"], set(), self.document["maxAgeSeconds"],
                                      accepted_versions=accepted, audience=self.document["hostAudience"])
                self.assertEqual(verdict, case["verified"])

    def test_composes_version_2_only_with_a_canonical_audience(self):
        for audience in (None, "https://Www.bamapps.net", "https://www.bamapps.net/"):
            with self.subTest(audience=audience), self.assertRaises(ValueError):
                compose("GET", "/", 1790000000, "proof-nonce-0002", b"", 2, audience)
        for version, audience in ((3, None), (True, None), (1, "https://www.bamapps.net")):
            with self.subTest(version=version), self.assertRaises(ValueError):
                compose("GET", "/", 1790000000, "proof-nonce-0002", b"", version, audience)

    def test_refuses_an_ipv6_audience_that_embeds_ipv4(self):
        # Python versions write these differently, so the same text can't be signed everywhere.
        for audience in ("http://[::ffff:1.2.3.4]", "http://[::ffff:102:304]", "http://[2002:102:304::1]",
                         "http://[2001:0:4136:e378:8000:63bf:3fff:fdd2]", "http://[::1.2.3.4]"):
            with self.subTest(audience=audience), self.assertRaises(ValueError):
                canonical_audience(audience)
        self.assertEqual(canonical_audience("http://[2001:db8::1]:8080"), "http://[2001:db8::1]:8080")

    def test_produce_vectors_writes_proofs_a_version_1_host_accepts(self):
        import importlib.util, tempfile
        tools = os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir, "tools", "produce_vectors.py")
        spec = importlib.util.spec_from_file_location("produce_vectors", tools)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "produced.json")
            module.main(path)
            with open(path, encoding="utf-8") as handle:
                proofs = json.load(handle)["requestProofs"]
        caller = public_key(proofs["signingKey"])
        self.assertEqual(len(proofs["cases"]), 3)
        for case in proofs["cases"]:
            with self.subTest(case=case["name"]):
                self.assertNotIn("X-Bam-Proof-Version", case["headers"])
                headers = {name.lower(): value for name, value in case["headers"].items()}
                self.assertTrue(judge_proof(case["method"], case["target"], bytes.fromhex(case["bodyHex"]), headers,
                                            caller, proofs["nowUnixSeconds"], set()))


if __name__ == "__main__":
    unittest.main()
