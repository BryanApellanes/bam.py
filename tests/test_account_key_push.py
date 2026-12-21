"""Holds the push judge (bam.py#19, bam.protocol#252) to bam.protocol's account-key-chain-push vectors, the ones the C#
AccountKeyChainPush is held to, and to what they don't reach: the broken accepted chain, a refused push, and the inputs."""
import unittest

from bam_py import (
    AccountKeyChain,
    AccountKeyChainPush,
    AccountKeyChainVerifier,
    AccountKeyPushResult,
    AccountKeyVerification,
    RemoveDeviceOperation,
    RemoveRecoveryOperation,
    SettleOperation,
    account_key_envelope_hash,
)
from chain_fixture import VectorKey, b64
from passkey_fixture import PASSKEYS, POLICY, PUSH, PasskeyChain, RecoveryPasskey, policy_of

PAIRS = 27
REFUSED_CHAINS = 4


def verifier():
    return AccountKeyChainVerifier(PUSH["level"], relying_parties=policy_of(PUSH))


def chain(envelopes):
    return [b64(envelope) for envelope in envelopes]


def expected(expect):
    """The expected result in one spelling: its name, then each field the file gives for it (as the C# test spells it)."""
    result = expect["result"]
    if result == "Extended":
        return "Extended first=%d head=%d" % (expect["firstNewSeq"], expect["headSeq"])
    if result == "ConflictBelowHead":
        return "ConflictBelowHead seq=%d hash=%s signer=%s" % (expect["seq"], expect["envelopeHash"], expect["signer"])
    if result == "Fork":
        return "Fork seq=%d held=%s pushed=%s" % (expect["forkSeq"], ",".join(expect["heldBranch"]), ",".join(expect["pushedBranch"]))
    if result == "Settled":
        return "Settled seq=%d discarded=%s head=%d" % (expect["forkSeq"], ",".join(expect["discardedBranch"]), expect["headSeq"])
    return result


def actual(result):
    if isinstance(result, AccountKeyPushResult.Extended):
        return "Extended first=%d head=%d" % (result.first_new_seq, result.state.head_seq)
    if isinstance(result, AccountKeyPushResult.ConflictBelowHead):
        return "ConflictBelowHead seq=%d hash=%s signer=%s" % (result.seq, result.envelope_hash, result.signer)
    if isinstance(result, AccountKeyPushResult.Fork):
        return "Fork seq=%d held=%s pushed=%s" % (result.fork_seq, ",".join(result.held_branch), ",".join(result.pushed_branch))
    if isinstance(result, AccountKeyPushResult.Settled):
        return "Settled seq=%d discarded=%s head=%d" % (result.fork_seq, ",".join(result.discarded_branch), result.state.head_seq)
    if isinstance(result, AccountKeyPushResult.Refused):
        return "Refused %s@%d" % (result.code, result.seq)
    return type(result).__name__


class ThePushVectors(unittest.TestCase):
    def test_judges_every_pair_as_the_file_says(self):
        self.assertEqual(len(PUSH["pairs"]), PAIRS)
        judge = AccountKeyChainPush(verifier())
        for pair in PUSH["pairs"]:
            with self.subTest(pair["name"]):
                result = judge.judge(chain(pair["acceptedBase64"]), chain(pair["pushedBase64"]))
                self.assertEqual(actual(result), expected(pair["expect"]))
                self.assertEqual(result.accepted, pair["expect"]["result"] in ("Extended", "Settled"))

    def test_refuses_every_bad_settle_where_the_file_says(self):
        self.assertEqual(len(PUSH["refusedChains"]), REFUSED_CHAINS)
        for item in PUSH["refusedChains"]:
            with self.subTest(item["name"]):
                result = verifier().verify(chain(item["envelopesBase64"]))
                self.assertIsInstance(result, AccountKeyVerification.Refused)
                self.assertEqual("%s@%d" % (result.code, result.seq), "%s@%d" % (item["refusal"], item["seq"]))

    def test_needs_the_relying_parties_to_settle(self):
        # Without a policy no passkey-signed entry verifies, so a settling push is refused before it is judged.
        pair = next(pair for pair in PUSH["pairs"] if pair["expect"]["result"] == "Settled")
        result = AccountKeyChainPush(AccountKeyChainVerifier(PUSH["level"])).judge(chain(pair["acceptedBase64"]),
                                                                                  chain(pair["pushedBase64"]))
        self.assertEqual(actual(result).split("@")[0], "Refused RpIdNotAllowed")


class TheJudge(unittest.TestCase):
    def setUp(self):
        self.judge = AccountKeyChainPush(verifier())
        self.pair = PUSH["pairs"][1]  # a longer chain: accepted 4 entries, pushed 5

    def test_takes_a_chain_or_its_envelopes(self):
        accepted, pushed = chain(self.pair["acceptedBase64"]), chain(self.pair["pushedBase64"])
        self.assertEqual(actual(self.judge.judge(AccountKeyChain(accepted), AccountKeyChain(pushed))), "Extended first=4 head=4")
        self.assertEqual(actual(self.judge.judge(tuple(accepted), iter(pushed))), "Extended first=4 head=4")
        self.assertEqual(actual(self.judge.judge([], pushed)), "Extended first=0 head=4")

    def test_refuses_a_push_that_does_not_verify_without_raising(self):
        accepted, pushed = chain(self.pair["acceptedBase64"]), chain(self.pair["pushedBase64"])
        self.assertEqual(actual(self.judge.judge(accepted, [])), "Refused EmptyChain@-1")
        self.assertEqual(actual(self.judge.judge(accepted, pushed[:2] + [b"not an envelope"])), "Refused MalformedEnvelope@2")
        self.assertEqual(actual(self.judge.judge(accepted, pushed[:2] + [None])), "Refused EnvelopeTooLarge@2")
        self.assertEqual(actual(self.judge.judge(accepted, pushed[1:])), "Refused SeqOutOfOrder@0")
        self.assertFalse(self.judge.judge(accepted, []).accepted)

    def test_raises_when_the_accepted_chain_itself_does_not_verify(self):
        pushed = chain(self.pair["pushedBase64"])
        for broken in (pushed[1:], pushed[:2] + [b"x"]):
            with self.assertRaises(ValueError):
                self.judge.judge(broken, pushed)

    def test_settles_only_on_a_settle_naming_the_fork_seq_itself(self):
        # The held entry's hash under another fork seq doesn't settle this fork (C#: settle.ForkSeq == forkSeq).
        passkey = RecoveryPasskey()
        device_q = VectorKey("account passkey device q", PASSKEYS)
        device_w = VectorKey("account passkey device w", PASSKEYS)
        judge = AccountKeyChainPush(AccountKeyChainVerifier("dev", relying_parties=POLICY))

        def retire(key):
            return RemoveDeviceOperation(key.fingerprint, "retired", None)

        held = PasskeyChain().by_passkey(passkey, retire(device_w))
        held_at_fork = account_key_envelope_hash(held.envelopes[4])
        for named, verdict in ((5, "Fork"), (4, "Settled")):
            with self.subTest(fork_seq_named=named):
                pushed = PasskeyChain().by_passkey(passkey, retire(device_q)).by_passkey(passkey, retire(device_w))
                pushed.by_passkey(passkey, SettleOperation(named, held_at_fork))
                result = judge.judge(held.envelopes, pushed.envelopes)
                self.assertEqual(type(result).__name__, verdict)
                self.assertEqual(result.fork_seq, 4)

    def test_judges_every_settle_in_one_pass(self):
        # C#: AccountKeyChainPushShould.JudgeEverySettleInOnePass. A thief's settles don't hide the shared passkey's.
        shared = RecoveryPasskey()
        thief = RecoveryPasskey("account passkey stranger", salt=b"\x03" * 16, credential_id=b"\x04" * 16)
        device_q = VectorKey("account passkey device q", PASSKEYS)
        device_w = VectorKey("account passkey device w", PASSKEYS)
        judge = AccountKeyChainPush(AccountKeyChainVerifier("dev", relying_parties=POLICY))
        held = PasskeyChain().by_passkey(shared, RemoveDeviceOperation(device_w.fingerprint, "retired", None))
        settle = SettleOperation(4, account_key_envelope_hash(held.envelopes[4]))
        pushed = PasskeyChain().by_device(device_q, thief.listing())
        for _ in range(5):
            pushed.by_passkey(thief, settle)
        self.assertEqual(actual(judge.judge(held.envelopes, pushed.envelopes)).split(" held=")[0], "Fork seq=4")
        pushed.by_passkey(shared, settle)
        self.assertEqual(actual(judge.judge(held.envelopes, pushed.envelopes)).split(" discarded=")[0], "Settled seq=4")

    def test_a_held_settle_by_a_passkey_relisted_after_the_fork_is_not_the_first_settle(self):
        # A stolen device removes the shared passkey and lists the same rptag and credential id with its own key (it holds
        # the salt), then settles with it. That settle doesn't endorse the held branch.
        shared = RecoveryPasskey()
        clone = RecoveryPasskey("account passkey stranger")
        device_q = VectorKey("account passkey device q", PASSKEYS)
        device_w = VectorKey("account passkey device w", PASSKEYS)
        judge = AccountKeyChainPush(AccountKeyChainVerifier("dev", relying_parties=POLICY))
        held = PasskeyChain().by_device(device_q, RemoveRecoveryOperation(shared.rp_tag, shared.credential_id))
        held.by_device(device_q, clone.listing()).by_passkey(clone, SettleOperation(4, "cd" * 32))
        self.assertEqual(clone.rp_tag, shared.rp_tag)
        pushed = PasskeyChain().by_passkey(shared, RemoveDeviceOperation(device_w.fingerprint, "retired", None))
        pushed.by_passkey(shared, SettleOperation(4, account_key_envelope_hash(held.envelopes[4])))
        self.assertEqual(actual(judge.judge(held.envelopes, pushed.envelopes)).split(" discarded=")[0], "Settled seq=4")

    def test_needs_a_verifier(self):
        with self.assertRaises(TypeError):
            AccountKeyChainPush("dev")
        with self.assertRaises(TypeError):
            self.judge.judge(None, chain(self.pair["pushedBase64"]))


if __name__ == "__main__":
    unittest.main()
