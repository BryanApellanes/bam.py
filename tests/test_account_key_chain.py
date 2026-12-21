"""Holds the account key chain verifier (bam.py#8) to bam.protocol's account-key-chain vectors, and to the rules the
vectors don't reach: the structure limits, the delayed entries' NotYetSupported, and the entry codec's spellings.

The vectors are the ones the C# AccountKeyChainVerifier is held to, written by spec/vectors/tools/generate.py.
"""
import unittest

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

from bam_py import (
    AccountChainRefResolution,
    AccountDeviceKey,
    AccountKeyChain,
    AccountKeyChainVerifier,
    AccountKeyCodecError,
    AccountKeyEntry,
    AccountKeyEnvelope,
    AccountKeyRefusal,
    AccountKeySigner,
    AccountKeyStatusKind,
    AccountKeyVerification,
    AddDeviceOperation,
    AddRecoveryOperation,
    ChainRef,
    GenesisOperation,
    LinkOperation,
    RemoveDeviceOperation,
    RemoveRecoveryOperation,
    ResetDevicesOperation,
    account_key_envelope_hash,
    canonicalize_signature,
    decode_account_key_entry,
    decode_account_key_envelope,
    decode_chain_ref,
    encode_account_key_entry,
    encode_account_key_envelope,
    is_canonical_signature,
    verify_account_key_chain,
)
from chain_fixture import CHAIN, VectorKey, b64, chain_envelopes

ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
DEVICE_A = VectorKey("account device a")
REQUEST_A = VectorKey("account request a")
DEVICE_B = VectorKey("account device b")
REQUEST_B = VectorKey("account request b")
DEVICE_X = VectorKey("account device x")
REQUEST_X = VectorKey("account request x")
TAG_1 = "1" * 64
TAG_2 = "2" * 64
COSE_KEY = b64("pQECAyYgASFYIAsoOlBup3WCuOtpB1mswUHQ357nu+ZRVDPcBoRRbZV2IlggRT+0H7sGAjIlLb/iuzGE2IEA+YWXmDG6SGO3y2PTBIY=")


def verified_state():
    result = verify_account_key_chain(chain_envelopes(), "dev")
    assert isinstance(result, AccountKeyVerification.Verified), result
    return result.state


class ChainWriter:
    """Writes a chain from genesis with device a (hardware) as its first key."""

    def __init__(self, level="dev"):
        self.account = DEVICE_A.fingerprint
        self.envelopes = []
        self.add(DEVICE_A, GenesisOperation(AccountDeviceKey(DEVICE_A.spki, REQUEST_A.spki, "Laptop", "hardware"), level))

    def entry(self, operation, signer):
        seq = len(self.envelopes)
        prev = account_key_envelope_hash(self.envelopes[-1]) if self.envelopes else ""
        return AccountKeyEntry(self.account, seq, prev, operation, signer)

    def add(self, key, operation):
        self.envelopes.append(key.envelope(self.entry(operation, AccountKeySigner.device(key.fingerprint))))
        return self

    def verify(self, **limits):
        return AccountKeyChainVerifier("dev", **limits).verify(self.envelopes)


def refusal(result):
    return "%s@%d" % (result.code, result.seq) if isinstance(result, AccountKeyVerification.Refused) else "Verified"


class TheVectorChain(unittest.TestCase):
    def test_verifies_to_the_vector_state(self):
        state = verified_state()
        expected = CHAIN["state"]
        self.assertEqual(state.account_id, CHAIN["accountId"])
        self.assertEqual(state.level, expected["level"])
        self.assertEqual(state.head_seq, expected["headSeq"])
        self.assertEqual(state.head_hash, expected["headHash"])
        self.assertEqual(sorted(state.devices), sorted(expected["currentDevices"]))
        self.assertEqual([(r.rp_tag, r.credential_id) for r in state.recoveries],
                         [(r["rpTag"], b64(r["credentialBase64Url"].replace("-", "+").replace("_", "/") + "=="))
                          for r in expected["recoveries"]])
        self.assertEqual(sorted(state.links), sorted(expected["linkedDomainTags"]))
        for item in expected["keyStatus"]:
            status = state.key_status_at(item["fingerprint"])
            self.assertEqual(status.kind, item["kind"], item["fingerprint"])
            self.assertEqual(status.role, item["role"].lower())
            self.assertEqual(status.added_seq, item["addedSeq"])
            self.assertEqual(status.reason, item["reason"].lower() if item["reason"] else None)
            self.assertEqual(status.compromised_since, item["compromisedSince"])
            self.assertEqual(status.removed_seq, item["removedSeq"])
        self.assertEqual(state.key_status_at("0" * 64).kind, AccountKeyStatusKind.UNKNOWN)
        self.assertEqual(state.key_status_at("0" * 64).added_seq, -1)

    def test_each_entry_hashes_and_re_encodes_as_the_vectors_say(self):
        state = verified_state()
        for item in CHAIN["chain"]:
            envelope = b64(item["envelopeBase64"])
            self.assertEqual(account_key_envelope_hash(envelope), item["hash"])
            self.assertEqual(state.hash_at(item["seq"]), item["hash"])
            decoded = decode_account_key_envelope(envelope)
            self.assertEqual(decoded.payload, item["payloadText"].encode("utf-8"))
            self.assertEqual(encode_account_key_envelope(decoded), envelope)
            entry = decode_account_key_entry(decoded.payload)
            self.assertEqual((entry.seq, entry.operation.op, str(entry.signer)), (item["seq"], item["op"], item["signer"]))
            self.assertEqual(encode_account_key_entry(entry), decoded.payload)
        self.assertIsNone(state.hash_at(len(CHAIN["chain"])))
        self.assertIsNone(state.hash_at(-1))

    def test_lists_each_device_at_the_entry_that_added_it_even_after_it_is_removed(self):
        state = verified_state()
        self.assertEqual(state.device_listed_at(0).device_fingerprint, DEVICE_A.fingerprint)
        self.assertEqual(state.device_listed_at(0).request_fingerprint, REQUEST_A.fingerprint)
        self.assertEqual(state.device_listed_at(1).device_fingerprint, DEVICE_B.fingerprint)
        self.assertEqual(state.device_listed_at(4).name, "Browser")
        self.assertIsNone(state.device_listed_at(2))
        self.assertIsNone(state.device_listed_at(99))

    def test_refuses_each_refused_chain_with_its_code_and_seq(self):
        self.assertTrue(CHAIN["refusedChains"])
        codes = {value for name, value in vars(AccountKeyRefusal).items() if name.isupper()}
        self.assertEqual(len(codes), 33)
        for item in CHAIN["refusedChains"]:
            self.assertIn(item["refusal"], codes)
            with self.subTest(item["name"]):
                result = verify_account_key_chain([b64(e) for e in item["envelopesBase64"]], "dev")
                self.assertEqual(refusal(result), "%s@%d" % (item["refusal"], item["seq"]))

    def test_refuses_each_malformed_payload(self):
        self.assertTrue(CHAIN["malformedPayloads"])
        for item in CHAIN["malformedPayloads"]:
            with self.subTest(item["name"]):
                payload = item["payloadText"].encode("utf-8")
                with self.assertRaises(AccountKeyCodecError):
                    decode_account_key_entry(payload)
                envelope = encode_account_key_envelope(AccountKeyEnvelope.der(payload, b"\x30\x00"))
                self.assertEqual(refusal(verify_account_key_chain([envelope], "dev")), "MalformedEntry@0")

    def test_refuses_each_malformed_envelope(self):
        self.assertTrue(CHAIN["malformedEnvelopes"])
        for item in CHAIN["malformedEnvelopes"]:
            with self.subTest(item["name"]):
                envelope = b64(item["envelopeBase64"])
                with self.assertRaises(AccountKeyCodecError):
                    decode_account_key_envelope(envelope)
                self.assertEqual(refusal(verify_account_key_chain([envelope], "dev")), "MalformedEnvelope@0")

    def test_reads_and_writes_the_webauthn_envelope_layout(self):
        vector = CHAIN["webAuthnEnvelope"]
        encoded = b64(vector["envelopeBase64"])
        envelope = decode_account_key_envelope(encoded)
        self.assertEqual(envelope.kind, 2)
        self.assertEqual(envelope.rp_id, vector["rpId"])
        self.assertEqual(envelope.salt.hex(), vector["saltHex"])
        built = AccountKeyEnvelope.webauthn(vector["payloadText"].encode("utf-8"), b64(vector["authenticatorDataBase64"]),
                                            b64(vector["clientDataJsonBase64"]), b64(vector["signatureBase64"]),
                                            vector["rpId"], bytes.fromhex(vector["saltHex"]))
        self.assertEqual(encode_account_key_envelope(built), encoded)
        # Its payload names a device key, which signs as DER only.
        self.assertEqual(refusal(verify_account_key_chain([encoded], "dev")), "WrongSignatureKind@0")


class ChainRefs(unittest.TestCase):
    def test_each_reference_decodes_and_resolves_as_listed(self):
        state = verified_state()
        self.assertTrue(CHAIN["chainRef"]["references"])
        for item in CHAIN["chainRef"]["references"]:
            with self.subTest(item["name"]):
                reference = decode_chain_ref(bytes.fromhex(item["derHex"]))
                self.assertEqual(reference, ChainRef(item["accountId"], item["seq"], item["envelopeHash"]))
                self.assertEqual(state.resolve_chain_ref(reference, item["keyFingerprint"], item["role"].lower()),
                                 item["resolution"])

    def test_each_malformed_reference_is_refused(self):
        for item in CHAIN["chainRef"]["malformed"]:
            with self.subTest(item["name"]):
                self.assertIsNone(decode_chain_ref(bytes.fromhex(item["derHex"])))

    def test_a_request_key_resolves_only_in_its_role(self):
        state = verified_state()
        reference = ChainRef(DEVICE_A.fingerprint, 0, state.hash_at(0))
        self.assertEqual(state.resolve_chain_ref(reference, REQUEST_A.fingerprint, "request"), AccountChainRefResolution.RESOLVED)
        self.assertEqual(state.resolve_chain_ref(reference, DEVICE_A.fingerprint, "request"),
                         AccountChainRefResolution.KEY_NOT_LISTED_THERE)


class TheVerifier(unittest.TestCase):
    def test_needs_a_level_and_limits_in_range(self):
        for level in (None, "", "Dev", "staging"):
            with self.assertRaises(ValueError):
                AccountKeyChainVerifier(level)
        with self.assertRaises(TypeError):
            AccountKeyChainVerifier()  # no default level
        with self.assertRaises(ValueError):
            AccountKeyChainVerifier("dev", maximum_entries=0)
        with self.assertRaises(ValueError):
            AccountKeyChainVerifier("dev", maximum_envelope_bytes=262145)

    def test_refuses_a_chain_from_another_level(self):
        self.assertEqual(refusal(AccountKeyChainVerifier("test").verify(chain_envelopes())), "WrongLevel@0")
        self.assertEqual(refusal(ChainWriter(level="prod").verify()), "WrongLevel@0")

    def test_refuses_the_whole_chain_with_seq_minus_one(self):
        self.assertEqual(refusal(verify_account_key_chain([], "dev")), "EmptyChain@-1")
        self.assertEqual(refusal(AccountKeyChainVerifier("dev", maximum_entries=9).verify(chain_envelopes())), "TooManyEntries@-1")
        self.assertEqual(refusal(AccountKeyChainVerifier("dev", maximum_entries=10).verify(AccountKeyChain(chain_envelopes()))), "Verified")

    def test_refuses_an_envelope_over_the_limit(self):
        envelopes = chain_envelopes()
        limit = max(len(e) for e in envelopes[:3])
        self.assertEqual(refusal(AccountKeyChainVerifier("dev", maximum_envelope_bytes=limit).verify(envelopes[:3])), "Verified")
        self.assertEqual(refusal(AccountKeyChainVerifier("dev", maximum_envelope_bytes=limit - 1).verify(envelopes[:3])).split("@")[0],
                         "EnvelopeTooLarge")
        self.assertEqual(refusal(verify_account_key_chain([envelopes[0], None], "dev")), "EnvelopeTooLarge@1")

    def test_holds_a_passkey_signer_to_a_webauthn_envelope_and_waits_for_the_delay_rules(self):
        # The passkey rules themselves are in test_account_key_passkeys.py.
        writer = ChainWriter()
        passkey = writer.entry(LinkOperation(TAG_1, TAG_2, "A" * 16), AccountKeySigner.passkey("whoiam.is", b"\x01\x02"))
        signed = encode_account_key_envelope(AccountKeyEnvelope.der(encode_account_key_entry(passkey), b"\x30\x00"))
        self.assertEqual(refusal(verify_account_key_chain(writer.envelopes + [signed], "dev")), "WrongSignatureKind@1")
        writer = ChainWriter().add(DEVICE_A, ResetDevicesOperation(AccountDeviceKey(DEVICE_B.spki, REQUEST_B.spki, "Phone", "hardware"), 0))
        self.assertEqual(refusal(writer.verify()), "NotYetSupported@1")

    def test_refuses_what_breaks_a_device_rule(self):
        recovery = AddRecoveryOperation(TAG_1, b"\x07", COSE_KEY)
        self.assertEqual(refusal(ChainWriter().add(DEVICE_A, recovery).add(DEVICE_A, recovery).verify()), "RecoveryAlreadyListed@2")
        self.assertEqual(refusal(ChainWriter().add(DEVICE_A, RemoveRecoveryOperation(TAG_1, b"\x07")).verify()), "UnknownRecovery@1")
        self.assertEqual(refusal(ChainWriter().add(DEVICE_A, recovery).add(DEVICE_A, RemoveRecoveryOperation(TAG_1, b"\x07")).verify()), "Verified")
        link = LinkOperation(TAG_1, TAG_2, "A" * 16)
        self.assertEqual(refusal(ChainWriter().add(DEVICE_A, link).add(DEVICE_A, link).verify()), "DomainAlreadyLinked@2")
        reuse = AddDeviceOperation(AccountDeviceKey(DEVICE_B.spki, REQUEST_A.spki, "Phone", "hardware"))
        self.assertEqual(refusal(ChainWriter().add(DEVICE_A, reuse).verify()), "KeyAlreadyListed@1")

    def test_checks_the_genesis_signer_and_account(self):
        genesis = GenesisOperation(AccountDeviceKey(DEVICE_A.spki, REQUEST_A.spki, "Laptop", "hardware"), "dev")
        entry = AccountKeyEntry(DEVICE_A.fingerprint, 0, "", genesis, AccountKeySigner.device(DEVICE_X.fingerprint))
        self.assertEqual(refusal(verify_account_key_chain([DEVICE_X.envelope(entry)], "dev")), "SignerNotCurrent@0")
        entry = AccountKeyEntry(DEVICE_X.fingerprint, 0, "", genesis, AccountKeySigner.device(DEVICE_A.fingerprint))
        self.assertEqual(refusal(verify_account_key_chain([DEVICE_A.envelope(entry)], "dev")), "WrongAccount@0")
        writer = ChainWriter()
        writer.account = DEVICE_X.fingerprint
        writer.add(DEVICE_A, LinkOperation(TAG_1, TAG_2, "A" * 16))
        self.assertEqual(refusal(writer.verify()), "WrongAccount@1")

    def test_lets_the_last_device_remove_itself_and_then_accepts_no_device_entry(self):
        writer = ChainWriter().add(DEVICE_A, RemoveDeviceOperation(DEVICE_A.fingerprint, "retired", None))
        result = writer.verify()
        self.assertEqual(refusal(result), "Verified")
        self.assertEqual(dict(result.state.devices), {})
        self.assertEqual(result.state.key_status_at(REQUEST_A.fingerprint).kind, AccountKeyStatusKind.REMOVED)
        self.assertEqual(refusal(writer.add(DEVICE_A, LinkOperation(TAG_1, TAG_2, "A" * 16)).verify()), "SignerNotCurrent@2")

    def test_accepts_only_low_s_strict_der_signatures(self):
        payload = b"low s"
        der = DEVICE_A.private.sign(payload, ec.ECDSA(hashes.SHA256()))
        low = canonicalize_signature(der)
        r, s = decode_dss_signature(low)
        high = encode_dss_signature(r, ORDER - s)
        self.assertTrue(is_canonical_signature(low))
        self.assertFalse(is_canonical_signature(high))
        self.assertEqual(canonicalize_signature(high), low)
        self.assertEqual(canonicalize_signature(low), low)
        for bad in (b"", b"\x30\x00", low + b"\x00"):
            with self.assertRaises(ValueError):
                canonicalize_signature(bad)


class TheEntryCodec(unittest.TestCase):
    def device(self, name="Laptop", protection="hardware"):
        return AccountDeviceKey(DEVICE_A.spki, REQUEST_A.spki, name, protection)

    def genesis(self, device):
        return AccountKeyEntry(DEVICE_A.fingerprint, 0, "", GenesisOperation(device, "dev"), AccountKeySigner.device(DEVICE_A.fingerprint))

    def test_counts_a_name_in_code_points_and_refuses_white_space_at_its_ends(self):
        self.assertTrue(encode_account_key_entry(self.genesis(self.device("\U0001F511" * 64))))
        for name in ("\U0001F511" * 65, "", " Laptop", "Laptop　", "Lap top", "Lap\ntop", "Lap\x85top", "Lap\ud800top"):
            with self.subTest(repr(name)), self.assertRaises(AccountKeyCodecError):
                encode_account_key_entry(self.genesis(self.device(name)))
        self.assertTrue(encode_account_key_entry(self.genesis(self.device("Lap top"))))

    def test_refuses_fields_out_of_their_form(self):
        same_keys = AccountDeviceKey(DEVICE_A.spki, DEVICE_A.spki, "Laptop", "hardware")
        for entry in (
                self.genesis(same_keys),
                self.genesis(self.device(protection="tpm")),
                AccountKeyEntry(DEVICE_A.fingerprint.upper(), 0, "", GenesisOperation(self.device(), "dev"), AccountKeySigner.device(DEVICE_A.fingerprint)),
                AccountKeyEntry(DEVICE_A.fingerprint, 1, "", LinkOperation(TAG_1, TAG_2, "A" * 16), AccountKeySigner.device(DEVICE_A.fingerprint)),
                AccountKeyEntry(DEVICE_A.fingerprint, 1, TAG_1, LinkOperation(TAG_1, TAG_2, "A" * 15), AccountKeySigner.device(DEVICE_A.fingerprint)),
                AccountKeyEntry(DEVICE_A.fingerprint, 1, TAG_1, GenesisOperation(self.device(), "dev"), AccountKeySigner.device(DEVICE_A.fingerprint)),
                AccountKeyEntry(DEVICE_A.fingerprint, 1, TAG_1, RemoveDeviceOperation(TAG_1, "retired", 5), AccountKeySigner.device(DEVICE_A.fingerprint)),
                AccountKeyEntry(DEVICE_A.fingerprint, 1, TAG_1, AddRecoveryOperation(TAG_1, b"\x01", b"\xa0"), AccountKeySigner.device(DEVICE_A.fingerprint)),
                AccountKeyEntry(DEVICE_A.fingerprint, 1, TAG_1, AddRecoveryOperation(TAG_1, b"\x01", COSE_KEY[:-1]), AccountKeySigner.device(DEVICE_A.fingerprint)),
                AccountKeyEntry(DEVICE_A.fingerprint, 1, TAG_1, AddRecoveryOperation(TAG_1, b"", COSE_KEY), AccountKeySigner.device(DEVICE_A.fingerprint)),
                AccountKeyEntry(DEVICE_A.fingerprint, 1, TAG_1, LinkOperation(TAG_1, TAG_2, "A" * 16), AccountKeySigner.passkey("WhoIAm.is", b"\x01")),
        ):
            with self.subTest(entry), self.assertRaises(AccountKeyCodecError):
                encode_account_key_entry(entry)

    def test_refuses_a_payload_with_a_control_character_or_bad_utf8(self):
        good = encode_account_key_entry(self.genesis(self.device()))
        for payload in (good.replace(b"Laptop", b"Lap\rtop"), good.replace(b"Laptop", b"Lap\xfftop"), good + b"\n",
                        good.replace(b"prev:", b"prev: ")):
            with self.subTest(payload[-40:]), self.assertRaises(AccountKeyCodecError):
                decode_account_key_entry(payload)

    def test_reads_a_recovery_entry_only_with_a_cose_key(self):
        entry = AccountKeyEntry(DEVICE_A.fingerprint, 1, TAG_1, AddRecoveryOperation(TAG_1, b"\x01", COSE_KEY),
                                AccountKeySigner.device(DEVICE_A.fingerprint))
        payload = encode_account_key_entry(entry)
        self.assertEqual(decode_account_key_entry(payload), entry)
        broken = payload.replace(b"cosekey:pQEC", b"cosekey:pQED")  # kty 3 (RSA) with alg -7
        with self.assertRaises(AccountKeyCodecError):
            decode_account_key_entry(broken)


if __name__ == "__main__":
    unittest.main()
