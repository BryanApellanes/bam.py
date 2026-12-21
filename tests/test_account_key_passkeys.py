"""Holds passkey-signed account key chain entries (bam.py#20, bam.protocol#251) to bam.protocol's
account-key-chain-passkeys vectors, and to the rules the vectors don't reach: the settle entry, the relying-party policy,
and the corners of a WebAuthn assertion's one form.

The vectors are the ones the C# AccountKeyChainVerifier and AccountKeyPasskeyCheck are held to.
"""
import hashlib
import unittest

from bam_py import (
    AccountKeyChainVerifier,
    AccountKeyCodecError,
    AccountKeyEntry,
    AccountKeyRefusal,
    AccountKeySigner,
    AccountKeyStatusKind,
    AccountKeyVerification,
    AddDeviceOperation,
    AccountDeviceKey,
    AddRecoveryOperation,
    LinkOperation,
    MarkCompromisedOperation,
    RelyingPartyEntry,
    RelyingPartyPolicy,
    RemoveDeviceOperation,
    RemoveRecoveryOperation,
    ResetDevicesOperation,
    SettleOperation,
    account_key_envelope_hash,
    b64url_decode,
    b64url_encode,
    challenge_for,
    decode_account_key_entry,
    decode_account_key_envelope,
    encode_account_key_entry,
    encode_account_key_envelope,
    is_supported_recovery_key,
    rp_tag,
)
from chain_fixture import VectorKey, b64
from passkey_fixture import PASSKEYS, POLICY, PasskeyChain, RecoveryPasskey, cose_key_of

DEVICE_P = VectorKey("account passkey device p", PASSKEYS)  # hardware, genesis
DEVICE_Q = VectorKey("account passkey device q", PASSKEYS)  # strongbox
DEVICE_W = VectorKey("account passkey device w", PASSKEYS)  # software
REQUEST_W = VectorKey("account passkey request w", PASSKEYS)
STRANGER = VectorKey("account passkey stranger", PASSKEYS)
TAG = "1" * 64


def verifier(policy=POLICY):
    return AccountKeyChainVerifier("dev", relying_parties=policy)


def refusal(result):
    return "%s@%d" % (result.code, result.seq) if isinstance(result, AccountKeyVerification.Refused) else "Verified"


def retire(key):
    return RemoveDeviceOperation(key.fingerprint, "retired", None)


class ThePasskeyVectors(unittest.TestCase):
    def test_verifies_the_chain_to_the_vector_state(self):
        result = verifier().verify([b64(item["envelopeBase64"]) for item in PASSKEYS["chain"]])
        self.assertTrue(result.is_verified, result)
        state, expected = result.state, PASSKEYS["state"]
        self.assertEqual((state.account_id, state.level), (PASSKEYS["accountId"], expected["level"]))
        self.assertEqual((state.head_seq, state.head_hash), (expected["headSeq"], expected["headHash"]))
        self.assertEqual(sorted(state.devices), sorted(expected["currentDevices"]))
        self.assertEqual([(r.rp_tag, r.credential_id) for r in state.recoveries],
                         [(r["rpTag"], b64url_decode(r["credentialBase64Url"])) for r in expected["recoveries"]])
        for item in expected["keyStatus"]:
            status = state.key_status_at(item["fingerprint"])
            self.assertEqual(status.kind, item["kind"], item["fingerprint"])
            self.assertEqual(status.role, item["role"].lower())
            self.assertEqual(status.added_seq, item["addedSeq"])
            self.assertEqual(status.reason, item["reason"].lower() if item["reason"] else None)
            self.assertEqual(status.compromised_since, item["compromisedSince"])
            self.assertEqual(status.removed_seq, item["removedSeq"])

    def test_each_entry_hashes_and_re_encodes_as_the_vectors_say(self):
        for item in PASSKEYS["chain"]:
            envelope = b64(item["envelopeBase64"])
            self.assertEqual(account_key_envelope_hash(envelope), item["hash"])
            decoded = decode_account_key_envelope(envelope)
            self.assertEqual(encode_account_key_envelope(decoded), envelope)
            entry = decode_account_key_entry(decoded.payload)
            self.assertEqual((entry.seq, entry.operation.op, str(entry.signer)), (item["seq"], item["op"], item["signer"]))

    def test_refuses_each_refused_chain_with_its_code_and_seq(self):
        self.assertEqual(len(PASSKEYS["refusedChains"]), 29)
        codes = {value for name, value in vars(AccountKeyRefusal).items() if name.isupper()}
        for item in PASSKEYS["refusedChains"]:
            self.assertIn(item["refusal"], codes)
            with self.subTest(item["name"]):
                result = verifier().verify([b64(e) for e in item["envelopesBase64"]])
                self.assertEqual(refusal(result), "%s@%d" % (item["refusal"], item["seq"]))

    def test_the_recovery_tag_and_challenge_are_as_the_vectors_say(self):
        recovery = PASSKEYS["recovery"]
        self.assertEqual(rp_tag(bytes.fromhex(recovery["saltHex"]), recovery["rpId"]), recovery["rpTag"])
        self.assertTrue(is_supported_recovery_key(b64url_decode(recovery["coseKeyBase64Url"])))
        payload = decode_account_key_envelope(b64(PASSKEYS["chain"][4]["envelopeBase64"])).payload
        self.assertEqual(challenge_for(payload), b64url_encode(hashlib.sha256(payload).digest()))

    def test_refuses_every_passkey_entry_without_a_relying_party_policy(self):
        envelopes = [b64(item["envelopeBase64"]) for item in PASSKEYS["chain"]]
        self.assertEqual(refusal(AccountKeyChainVerifier("dev").verify(envelopes)), "RpIdNotAllowed@4")
        self.assertEqual(refusal(AccountKeyChainVerifier("dev").verify(envelopes[:4])), "Verified")


class TheSettleEntry(unittest.TestCase):
    def setUp(self):
        self.passkey = RecoveryPasskey()
        # seq 4 is a passkey's remove-device, so seq 5 can settle a fork at 1 to 4
        self.chain = PasskeyChain().by_passkey(self.passkey, retire(DEVICE_W))

    def test_reads_and_writes_its_one_spelling(self):
        entry = self.chain.entry(SettleOperation(3, "ab" * 32), self.passkey.signer())
        payload = encode_account_key_entry(entry)
        self.assertIn(b"\nop:settle\nforkseq:3\ndiscarded:" + b"ab" * 32, payload)
        self.assertEqual(decode_account_key_entry(payload), entry)

    def test_refuses_a_settle_out_of_its_form(self):
        signer = self.passkey.signer()
        for operation in (SettleOperation(0, "ab" * 32), SettleOperation(1, "AB" * 32), SettleOperation(1, "ab" * 31),
                          SettleOperation(True, "ab" * 32)):
            with self.subTest(operation=operation), self.assertRaises(AccountKeyCodecError):
                encode_account_key_entry(self.chain.entry(operation, signer))
        good = encode_account_key_entry(self.chain.entry(SettleOperation(1, "ab" * 32), signer))
        for bad in (b"forkseq:01\n", b"forkseq:+1\n", b"forkseq:0\n", b"forkseq:\n"):
            with self.subTest(bad=bad), self.assertRaises(AccountKeyCodecError):
                decode_account_key_entry(good.replace(b"forkseq:1\n", bad))

    def test_a_passkey_settles_a_fork_before_it_and_changes_no_keys(self):
        before = verifier().verify(self.chain.envelopes).state
        self.chain.by_passkey(self.passkey, SettleOperation(3, "cd" * 32))
        after = verifier().verify(self.chain.envelopes)
        self.assertTrue(after.is_verified, after)
        self.assertEqual(sorted(after.state.devices), sorted(before.devices))
        self.assertEqual(after.state.recoveries, before.recoveries)
        self.assertEqual(after.state.head_seq, 5)

    def test_refuses_a_settle_at_or_after_its_own_seq_or_of_its_own_entry(self):
        own = verifier().verify(self.chain.envelopes).state.hash_at(2)
        for operation in (SettleOperation(5, "cd" * 32), SettleOperation(6, "cd" * 32), SettleOperation(2, own)):
            with self.subTest(operation=operation):
                chain = PasskeyChain().by_passkey(self.passkey, retire(DEVICE_W)).by_passkey(self.passkey, operation)
                self.assertEqual(refusal(verifier().verify(chain.envelopes)), "BadSettle@5")

    def test_refuses_a_settle_signed_by_a_device_key(self):
        self.chain.by_device(DEVICE_P, SettleOperation(3, "cd" * 32))
        self.assertEqual(refusal(verifier().verify(self.chain.envelopes)), "BadSettle@5")


class WhatAPasskeyMaySign(unittest.TestCase):
    def setUp(self):
        self.passkey = RecoveryPasskey()

    def check(self, chain):
        return refusal(verifier().verify(chain.envelopes))

    def test_removes_a_device_at_once_and_marks_a_removed_one_compromised(self):
        chain = PasskeyChain().by_passkey(self.passkey, retire(DEVICE_W)).by_passkey(
            self.passkey, MarkCompromisedOperation(DEVICE_W.fingerprint, 1_700_000_000))
        state = verifier().verify(chain.envelopes).state
        status = state.key_status_at(DEVICE_W.fingerprint)
        self.assertEqual((status.kind, status.reason, status.compromised_since, status.removed_seq),
                         (AccountKeyStatusKind.REMOVED, "compromised", 1_700_000_000, 4))

    def test_mark_compromised_only_tightens_without_d8(self):
        chain = PasskeyChain().by_device(DEVICE_W, RemoveDeviceOperation(DEVICE_W.fingerprint, "compromised", 1_700_000_000))
        chain.by_passkey(self.passkey, MarkCompromisedOperation(DEVICE_W.fingerprint, 1_700_000_000))
        self.assertEqual(self.check(chain), "WouldLoosenRemoval@5")

    def test_reset_devices_waits_for_the_delay_rules(self):
        device = AccountDeviceKey(STRANGER.spki, REQUEST_W.spki, "Spare", "hardware")
        self.assertEqual(self.check(PasskeyChain().by_passkey(self.passkey, ResetDevicesOperation(device, 0))), "NotYetSupported@4")
        self.assertEqual(self.check(PasskeyChain().by_passkey(self.passkey, AddDeviceOperation(device))), "NotYetSupported@4")
        self.assertEqual(self.check(PasskeyChain().by_device(DEVICE_P, ResetDevicesOperation(device, 0))), "NotYetSupported@4")

    def test_signs_nothing_else(self):
        for operation in (LinkOperation(TAG, TAG, "A" * 16), RemoveRecoveryOperation(self.passkey.rp_tag, self.passkey.credential_id)):
            with self.subTest(op=operation.op):
                self.assertEqual(self.check(PasskeyChain().by_passkey(self.passkey, operation)), "PasskeyCannotSign@4")

    def test_a_removed_recovery_no_longer_signs(self):
        chain = PasskeyChain().by_device(DEVICE_P, RemoveRecoveryOperation(self.passkey.rp_tag, self.passkey.credential_id))
        chain.by_passkey(self.passkey, retire(DEVICE_W))
        self.assertEqual(self.check(chain), "UnknownRecovery@5")

    def test_a_recovery_listed_twice_under_two_salts_signs_under_either(self):
        second = RecoveryPasskey(salt=b"\x07" * 16)
        chain = PasskeyChain().by_device(DEVICE_P, second.listing()).by_passkey(second, retire(DEVICE_W))
        self.assertEqual(self.check(chain), "Verified")


class TheAssertionsOneForm(unittest.TestCase):
    """The corners of clientDataJSON and authenticatorData the vectors don't reach; each is BadAssertion."""

    def setUp(self):
        self.passkey = RecoveryPasskey()

    def check(self, **bend):
        return refusal(verifier().verify(PasskeyChain().by_passkey(self.passkey, retire(DEVICE_W), **bend).envelopes))

    def test_accepts_the_browser_form_with_extra_members_and_an_extension_map(self):
        self.assertEqual(self.check(client_data={"other_keys_can_be_added_here": "do not compare clientDataJSON"}), "Verified")
        self.assertEqual(self.check(client_data={"crossOrigin": None}), "Verified")
        header = hashlib.sha256(b"whoiam.is").digest() + bytes([0x85]) + bytes(4)
        self.assertEqual(self.check(authenticator_data=header + bytes([0xA1, 0x01, 0x02])), "Verified")

    def test_refuses_client_data_out_of_form(self):
        for name, client_data in (
                ("an array", b"[]"),
                ("trailing text", None),
                ("NaN", None),
                ("too deep", None),
                ("a lone surrogate member name", None),
                ("a byte order mark", None),
                ("crossOrigin as text", {"crossOrigin": "false"}),
                ("an empty origin", {"origin": ""}),
                ("no type", {"type": None}),
                ("a numeric challenge", {"challenge": 7}),
                ("another challenge", {"challenge": "x"})):
            with self.subTest(name):
                if client_data is None:
                    client_data = self.bent_json(name)
                self.assertEqual(self.check(client_data=client_data), "BadAssertion@4")

    def bent_json(self, name):
        entry = PasskeyChain().entry(retire(DEVICE_W), self.passkey.signer())
        challenge = challenge_for(encode_account_key_entry(entry)).encode("ascii")
        body = b'"type":"webauthn.get","challenge":"' + challenge + b'","origin":"https://dev.whoiam.is"'
        return {"trailing text": b"{" + body + b"} x",
                "NaN": b"{" + body + b',"n":NaN}',
                "a lone surrogate member name": b"{" + body + b',"\\ud800":1}',
                "a byte order mark": b"\xef\xbb\xbf{" + body + b"}",
                "too deep": b"{" + body + b',"x":' + b"[" * 64 + b"]" * 64 + b"}"}[name]

    def test_holds_integers_to_newtonsofts_380_characters(self):
        # C#'s Newtonsoft refuses a longer integer literal, sign included, so the entry is BadAssertion there.
        self.assertEqual(self.check(client_data={"n": int("9" * 380)}), "Verified")
        self.assertEqual(self.check(client_data={"n": -int("9" * 379)}), "Verified")
        self.assertEqual(self.check(client_data={"n": int("9" * 381)}), "BadAssertion@4")
        self.assertEqual(self.check(client_data={"n": -int("9" * 380)}), "BadAssertion@4")
        self.assertEqual(self.check(client_data={"n": [1, {"m": int("9" * 381)}]}), "BadAssertion@4")
        self.assertEqual(self.check(client_data={"n": float("1e300")}), "Verified")

    def test_answers_the_same_whatever_the_process_allows_int_to_parse(self):
        import sys
        entry = PasskeyChain().entry(retire(DEVICE_W), self.passkey.signer())
        challenge = challenge_for(encode_account_key_entry(entry)).encode("ascii")
        body = b'{"type":"webauthn.get","challenge":"' + challenge + b'","origin":"https://dev.whoiam.is","n":'
        limit = sys.get_int_max_str_digits()
        try:
            for setting in (0, 640):
                sys.set_int_max_str_digits(setting)
                with self.subTest(setting=setting):
                    self.assertEqual(self.check(client_data=body + b"9" * 5000 + b"}"), "BadAssertion@4")
                    self.assertEqual(self.check(client_data=body + b"9" * 380 + b"}"), "Verified")
        finally:
            sys.set_int_max_str_digits(limit)

    def test_an_integer_never_passes_for_a_string(self):
        self.assertEqual(self.check(client_data={"type": 7}), "BadAssertion@4")
        self.assertEqual(self.check(client_data={"crossOrigin": 0}), "BadAssertion@4")

    def test_accepts_sixty_four_nested_containers(self):
        entry = PasskeyChain().entry(retire(DEVICE_W), self.passkey.signer())
        challenge = challenge_for(encode_account_key_entry(entry)).encode("ascii")
        nested = (b'{"type":"webauthn.get","challenge":"' + challenge + b'","origin":"https://dev.whoiam.is","x":'
                  + b"[" * 63 + b"]" * 63 + b"}")
        self.assertEqual(self.check(client_data=nested), "Verified")

    def test_refuses_authenticator_data_out_of_form(self):
        header = hashlib.sha256(b"whoiam.is").digest()
        for name, data in (("short", header + bytes([0x05]) + bytes(3)),
                           ("trailing bytes", header + bytes([0x05]) + bytes(5)),
                           ("ED with nothing after", header + bytes([0x85]) + bytes(4)),
                           ("ED with two items", header + bytes([0x85]) + bytes(4) + bytes([0xA0, 0xA0])),
                           ("ED with a tagged map", header + bytes([0x85]) + bytes(4) + bytes([0xC1, 0xA0]))):
            with self.subTest(name):
                self.assertEqual(self.check(authenticator_data=data), "BadAssertion@4")

    def test_checks_the_origin_only_after_the_client_data_form(self):
        self.assertEqual(self.check(client_data={"origin": "https://evil.example"}), "OriginNotAllowed@4")
        self.assertEqual(self.check(client_data={"origin": "https://evil.example", "type": "webauthn.create"}), "BadAssertion@4")

    def test_refuses_a_passkey_signed_genesis(self):
        genesis = decode_account_key_entry(decode_account_key_envelope(b64(PASSKEYS["chain"][0]["envelopeBase64"])).payload)
        entry = AccountKeyEntry(PASSKEYS["accountId"], 0, "", genesis.operation, self.passkey.signer())
        self.assertEqual(refusal(verifier().verify([self.passkey.envelope(entry)])), "PasskeyCannotSign@0")


class TheRecoveryListing(unittest.TestCase):
    def test_a_software_key_changes_no_recovery(self):
        passkey = RecoveryPasskey(salt=b"\x09" * 16)
        self.assertEqual(refusal(verifier().verify(PasskeyChain().by_device(DEVICE_W, passkey.listing()).envelopes)),
                         "SoftwareKeyCannotChangeRecovery@4")

    def test_lists_only_an_es256_key_on_the_curve(self):
        passkey = RecoveryPasskey(salt=b"\x09" * 16)
        good = cose_key_of(passkey.private)
        off_curve = good[:-1] + bytes([good[-1] ^ 1])
        es384_label = good.replace(bytes([0x03, 0x26]), bytes([0x03, 0x38, 0x22]), 1)
        self.assertTrue(is_supported_recovery_key(good))
        for name, cose_key in (("off the curve", off_curve), ("ES384 label on a P-256 point", es384_label)):
            with self.subTest(name):
                self.assertFalse(is_supported_recovery_key(cose_key))
        listing = AddRecoveryOperation(passkey.rp_tag, passkey.credential_id, off_curve)
        self.assertEqual(refusal(verifier().verify(PasskeyChain().by_device(DEVICE_P, listing).envelopes)),
                         "UnsupportedRecoveryKey@4")


class TheRelyingPartyPolicy(unittest.TestCase):
    def test_allows_only_its_rp_ids_and_their_origins(self):
        self.assertTrue(POLICY.allows_rp_id("whoiam.is"))
        self.assertFalse(POLICY.allows_rp_id("dev.whoiam.is"))
        self.assertTrue(POLICY.allows_origin("whoiam.is", "https://dev.whoiam.is"))
        self.assertFalse(POLICY.allows_origin("whoiam.is", "https://whoiam.is"))
        self.assertFalse(POLICY.allows_origin("other.example", "https://dev.whoiam.is"))
        self.assertFalse(RelyingPartyPolicy.NONE.allows_rp_id("whoiam.is"))

    def test_refuses_entries_out_of_form(self):
        for level, entries in (("staging", []),
                               ("dev", [RelyingPartyEntry("WhoIAm.is", ("https://dev.whoiam.is",))]),
                               ("dev", [RelyingPartyEntry("whoiam.is", ())]),
                               ("dev", [RelyingPartyEntry("whoiam.is", "https://dev.whoiam.is")]),
                               ("dev", [RelyingPartyEntry("whoiam.is", b"https://dev.whoiam.is")]),
                               ("dev", [RelyingPartyEntry("whoiam.is", 7)]),
                               ("dev", [RelyingPartyEntry("whoiam.is", (" ",))]),
                               ("dev", [RelyingPartyEntry("whoiam.is", ("https://a",)), RelyingPartyEntry("whoiam.is", ("https://b",))])):
            with self.subTest(level=level, entries=entries), self.assertRaises(ValueError):
                RelyingPartyPolicy.for_level(level, entries)

    def test_is_made_only_for_a_level_or_as_none(self):
        # As in C#, whose constructor is private: a policy without a level is NONE and allows nothing.
        with self.assertRaises(TypeError):
            RelyingPartyPolicy(None, {"whoiam.is": frozenset({"https://dev.whoiam.is"})})
        with self.assertRaises(TypeError):
            RelyingPartyPolicy("prod", {"WhoIAm.is": frozenset({" "})})
        with self.assertRaises(AttributeError):
            POLICY.level = None
        self.assertEqual(POLICY.level, "dev")
        self.assertIsNone(RelyingPartyPolicy.NONE.level)

    def test_the_verifier_refuses_a_policy_for_another_level(self):
        prod = RelyingPartyPolicy.for_level("prod", [RelyingPartyEntry("whoiam.is", ("https://whoiam.is",))])
        with self.assertRaises(ValueError):
            AccountKeyChainVerifier("dev", relying_parties=prod)
        with self.assertRaises(ValueError):
            AccountKeyChainVerifier("dev", relying_parties="whoiam.is")
        self.assertIs(AccountKeyChainVerifier("dev").relying_parties, RelyingPartyPolicy.NONE)


if __name__ == "__main__":
    unittest.main()
