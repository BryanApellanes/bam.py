"""What a domain does with an account key chain pushed to it, judged against the chain it already accepted (bam.protocol's
spec/account-key-chain.md, "Pushing a chain"; D4, threeheadz-tracker#45; bam.protocol#252).

This mirrors bam.protocol's C# ``AccountKeyChainPush`` and ``AccountKeyPushResult``. The pushed chain must verify from
genesis on its own. Then, by where the two first differ:

- nowhere: ``AlreadyHeld``, ``Extended`` or ``Behind``, by length;
- at seq f, in this order: ``Fork`` when the accepted chain carries, at or after f, any ``settle`` by a recovery listed
  before f (the first settle wins); ``Settled`` when the pushed chain carries a ``settle`` naming f and the held entry's
  hash, signed by a recovery listed before f that its branch didn't add or remove again between f and that settle;
  ``ConflictBelowHead`` when the pushed entry at f was signed by a device key the accepted chain removed; else ``Fork``.

A recovery is named by its rptag and credential id together. A credential id alone is public: a stolen device can list
it again under a fresh salt with its own key. A fork at seq 0 (no shared genesis) is never settled.
"""
from dataclasses import dataclass
from typing import Callable, Iterable, Tuple, Union

from .account_key_chain import (
    AccountKeyChain,
    AccountKeyChainVerifier,
    AccountKeyState,
    AccountKeyStatusKind,
    AccountKeyVerification,
)
from .account_key_entry import (
    AddRecoveryOperation,
    RemoveRecoveryOperation,
    SettleOperation,
    decode_account_key_entry,
    decode_account_key_envelope,
)
from .webauthn import rp_tag


class AccountKeyPushResult:
    """The outcomes of judging a push. ``accepted`` says whether the domain takes the pushed chain."""

    @dataclass(frozen=True)
    class Extended:
        """The pushed chain is the accepted one with entries after its head (or the domain held none)."""

        state: AccountKeyState
        first_new_seq: int
        accepted = True

    @dataclass(frozen=True)
    class AlreadyHeld:
        """The pushed chain is exactly the accepted one."""

        accepted = False

    @dataclass(frozen=True)
    class Behind:
        """The pushed chain is a strict prefix of the accepted one: the domain already holds more."""

        accepted = False

    @dataclass(frozen=True)
    class Refused:
        """The pushed chain doesn't verify from genesis on its own. ``seq`` is -1 for the chain as a whole."""

        code: str
        seq: int
        message: str
        accepted = False

    @dataclass(frozen=True)
    class ConflictBelowHead:
        """The pushed chain rewrites an accepted entry with a device key the accepted chain later removed."""

        seq: int
        envelope_hash: str
        signer: str
        accepted = False

    @dataclass(frozen=True)
    class Fork:
        """The two chains split at ``fork_seq``, and nothing settles which branch wins."""

        fork_seq: int
        held_branch: Tuple[str, ...]
        pushed_branch: Tuple[str, ...]
        accepted = False

    @dataclass(frozen=True)
    class Settled:
        """The pushed branch carries a ``settle`` that decides the fork for it: the one lawful rewind. The domain
        replaces its accepted chain; ``discarded_branch`` is the accepted chain's hashes from ``fork_seq`` on."""

        state: AccountKeyState
        fork_seq: int
        discarded_branch: Tuple[str, ...]
        accepted = True


AccountKeyPushOutcome = Union[AccountKeyPushResult.Extended, AccountKeyPushResult.AlreadyHeld, AccountKeyPushResult.Behind,
                              AccountKeyPushResult.Refused, AccountKeyPushResult.ConflictBelowHead,
                              AccountKeyPushResult.Fork, AccountKeyPushResult.Settled]


class AccountKeyChainPush:
    """Judges chains pushed to a domain, verifying them with the domain's verifier: its level, limits and relying parties."""

    def __init__(self, verifier: AccountKeyChainVerifier):
        if not isinstance(verifier, AccountKeyChainVerifier):
            raise TypeError("The judge needs an AccountKeyChainVerifier.")
        self.verifier = verifier

    def judge(self, accepted: Union[AccountKeyChain, Iterable[bytes]], pushed: Union[AccountKeyChain, Iterable[bytes]]) -> AccountKeyPushOutcome:
        """Judges ``pushed`` against ``accepted`` (empty when the domain holds none). Never raises for a bad push.

        Raises ValueError when ``accepted`` is non-empty and doesn't verify: the domain's own record is broken, which no
        push can be judged against, and the host has to repair it.
        """
        held = _envelopes(accepted)
        offered = _envelopes(pushed)
        pushed_result = self.verifier.verify(offered)
        if isinstance(pushed_result, AccountKeyVerification.Refused):
            return AccountKeyPushResult.Refused(pushed_result.code, pushed_result.seq, pushed_result.message)
        pushed_state = pushed_result.state
        if not held:
            return AccountKeyPushResult.Extended(pushed_state, 0)
        accepted_result = self.verifier.verify(held)
        if not isinstance(accepted_result, AccountKeyVerification.Verified):
            raise ValueError("The accepted chain doesn't verify.")
        accepted_state = accepted_result.state

        held_count, pushed_count = accepted_state.head_seq + 1, pushed_state.head_seq + 1
        fork_seq = next((seq for seq in range(min(held_count, pushed_count))
                         if accepted_state.hash_at(seq) != pushed_state.hash_at(seq)), -1)
        if fork_seq < 0:
            if pushed_count == held_count:
                return AccountKeyPushResult.AlreadyHeld()
            if pushed_count > held_count:
                return AccountKeyPushResult.Extended(pushed_state, held_count)
            return AccountKeyPushResult.Behind()

        held_branch = _branch(accepted_state, fork_seq)
        pushed_branch = _branch(pushed_state, fork_seq)
        # The entries below f are shared, so the recoveries listed before the fork are the same on both branches.
        listed = () if fork_seq == 0 else self.verifier.verify(held[:fork_seq]).state.recoveries

        # The first settle wins: any settle in the accepted chain after f, by a recovery listed before f, endorses the
        # accepted branch, whichever fork it names.
        if _settles_after(held, listed, fork_seq, lambda settle: True):
            return AccountKeyPushResult.Fork(fork_seq, held_branch, pushed_branch)

        # A settle is checked before ConflictBelowHead: the settling passkey was listed before the fork, which a thief
        # holding a removed device doesn't hold.
        discarded = accepted_state.hash_at(fork_seq)
        if _settles_after(offered, listed, fork_seq,
                          lambda settle: settle.fork_seq == fork_seq and settle.discarded_hash == discarded):
            return AccountKeyPushResult.Settled(pushed_state, fork_seq, held_branch)

        fork_entry = _entry(offered[fork_seq])
        signer = fork_entry.signer
        if not signer.is_passkey and accepted_state.key_status_at(signer.device_fingerprint).kind == AccountKeyStatusKind.REMOVED:
            return AccountKeyPushResult.ConflictBelowHead(fork_seq, pushed_state.hash_at(fork_seq), signer.device_fingerprint)
        return AccountKeyPushResult.Fork(fork_seq, held_branch, pushed_branch)


def _settles_after(carrier: Tuple[bytes, ...], listed_before_fork, fork_seq: int,
                   matches: Callable[[SettleOperation], bool]) -> bool:
    """Whether ``carrier``, a chain that verified, carries at or after ``fork_seq`` a matching ``settle`` signed by a
    recovery listed before the fork whose listing its branch hasn't touched since. One pass, decoding only."""
    if not listed_before_fork:
        return False
    listed = {_recovery_name(recovery.rp_tag, recovery.credential_id) for recovery in listed_before_fork}
    touched = set()
    for encoded in carrier[fork_seq:]:
        envelope = decode_account_key_envelope(encoded)
        entry = decode_account_key_entry(envelope.payload)
        operation = entry.operation
        if isinstance(operation, (AddRecoveryOperation, RemoveRecoveryOperation)):
            touched.add(_recovery_name(operation.rp_tag, operation.credential_id))
            continue
        if (not isinstance(operation, SettleOperation) or not matches(operation) or not entry.signer.is_passkey
                or envelope.salt is None or envelope.rp_id is None):
            continue
        signer = _recovery_name(rp_tag(envelope.salt, envelope.rp_id), entry.signer.credential_id)
        if signer in listed and signer not in touched:
            return True
    return False


def _recovery_name(tag: str, credential_id: bytes) -> str:
    return tag + ":" + bytes(credential_id).hex()


def _branch(state: AccountKeyState, fork_seq: int) -> Tuple[str, ...]:
    return tuple(state.hash_at(seq) for seq in range(fork_seq, state.head_seq + 1))


def _entry(encoded: bytes):
    # Only called on envelopes of a chain that verified, so both decodes succeed.
    return decode_account_key_entry(decode_account_key_envelope(encoded).payload)


def _envelopes(chain) -> Tuple[bytes, ...]:
    if isinstance(chain, AccountKeyChain):
        return chain.envelopes
    if chain is None:
        raise TypeError("A chain is an AccountKeyChain or its envelopes.")
    return tuple(chain)
