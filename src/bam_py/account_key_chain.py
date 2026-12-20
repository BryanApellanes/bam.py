"""Verifies an account key chain from genesis (bam.protocol's spec/account-key-chain.md, "Verifying").

A chain is an account's envelopes in order. The verifier checks each entry in turn: it decodes, sits at its place,
links to the envelope before, is signed by a key that may sign it, and keeps the rules of its operation. It stops at
the first entry that fails and says why. If every entry passes, it gives the state at the head: the current devices,
recovery passkeys and linked domains, and the status of every key the chain ever listed.

This mirrors bam.protocol's C# ``AccountKeyChainVerifier``, ``AccountKeyFolder`` and ``AccountKeyState``, and covers
part B of bam.protocol#103: entries signed by device keys. Entries signed by recovery passkeys, and ``reset-devices``,
are refused as ``NotYetSupported`` until part C brings their rules.
"""
from dataclasses import dataclass
from types import MappingProxyType
from typing import Iterable, Mapping, Optional, Union

from .account_key_entry import (
    MAXIMUM_ACCOUNT_KEY_ENVELOPE_BYTES,
    AccountDeviceKey,
    AccountKeyCodecError,
    AccountKeyEntry,
    AddDeviceOperation,
    AddRecoveryOperation,
    GenesisOperation,
    Level,
    LinkOperation,
    MarkCompromisedOperation,
    Protection,
    RemovalReason,
    RemoveDeviceOperation,
    RemoveRecoveryOperation,
    ResetDevicesOperation,
    SignatureKind,
    UnlinkOperation,
    account_key_envelope_hash,
    decode_account_key_entry,
    decode_account_key_envelope,
)
from .content_signature import ChainRef, _process_key, is_canonical_signature
from .encoding import b64url_encode
from .keys import verify

DEFAULT_MAXIMUM_ENTRIES = 1024


class AccountKeyRefusal:
    """Why a chain was refused. The names are the spec's codes."""

    EMPTY_CHAIN = "EmptyChain"
    TOO_MANY_ENTRIES = "TooManyEntries"
    ENVELOPE_TOO_LARGE = "EnvelopeTooLarge"
    MALFORMED_ENVELOPE = "MalformedEnvelope"
    MALFORMED_ENTRY = "MalformedEntry"
    SEQ_OUT_OF_ORDER = "SeqOutOfOrder"
    WRONG_ACCOUNT = "WrongAccount"
    BAD_PREV = "BadPrev"
    SIGNER_NOT_CURRENT = "SignerNotCurrent"
    REQUEST_KEY_CANNOT_SIGN = "RequestKeyCannotSign"
    WRONG_SIGNATURE_KIND = "WrongSignatureKind"
    NON_CANONICAL_SIGNATURE = "NonCanonicalSignature"
    BAD_SIGNATURE = "BadSignature"
    WRONG_LEVEL = "WrongLevel"
    SOFTWARE_KEY_CANNOT_ADD_DEVICE = "SoftwareKeyCannotAddDevice"
    SOFTWARE_KEY_CANNOT_REMOVE_HARDWARE = "SoftwareKeyCannotRemoveHardware"
    KEY_ALREADY_LISTED = "KeyAlreadyListed"
    UNKNOWN_KEY = "UnknownKey"
    WOULD_LOOSEN_REMOVAL = "WouldLoosenRemoval"
    RECOVERY_ALREADY_LISTED = "RecoveryAlreadyListed"
    UNKNOWN_RECOVERY = "UnknownRecovery"
    DOMAIN_ALREADY_LINKED = "DomainAlreadyLinked"
    DOMAIN_NOT_LINKED = "DomainNotLinked"
    NOT_YET_SUPPORTED = "NotYetSupported"


class AccountKeyStatusKind:
    """Whether a key is current, removed, or not in the chain at all."""

    UNKNOWN = "Unknown"
    CURRENT = "Current"
    REMOVED = "Removed"


class AccountKeyRole:
    """Which of a device's two keys a fingerprint names. A request key never signs an entry."""

    NONE = "none"
    DEVICE = "device"
    REQUEST = "request"


class AccountChainRefResolution:
    """How a certificate's chainRef resolved against a chain."""

    RESOLVED = "Resolved"
    WRONG_ACCOUNT = "WrongAccount"
    NO_SUCH_ENTRY = "NoSuchEntry"
    HASH_MISMATCH = "HashMismatch"
    KEY_NOT_LISTED_THERE = "KeyNotListedThere"


@dataclass(frozen=True)
class AccountKeyChain:
    """An account's encoded envelopes, genesis first. Building one checks nothing; the verifier does."""

    envelopes: tuple

    def __init__(self, envelopes: Iterable[bytes]):
        object.__setattr__(self, "envelopes", tuple(envelopes))

    @property
    def next_seq(self) -> int:
        """The seq the next entry takes."""
        return len(self.envelopes)

    @property
    def next_prev(self) -> str:
        """What the next entry carries as prev: empty for an empty chain."""
        return account_key_envelope_hash(self.envelopes[-1]) if self.envelopes else ""

    def append(self, envelope: bytes) -> "AccountKeyChain":
        """A new chain with one more envelope at the end. This one is unchanged."""
        return AccountKeyChain(self.envelopes + (bytes(envelope),))


@dataclass(frozen=True)
class AccountDeviceRecord:
    """A current device key, with the seq of the entry that added it."""

    key: AccountDeviceKey
    added_seq: int


@dataclass(frozen=True)
class AccountRecoveryRecord:
    """A current recovery passkey."""

    rp_tag: str
    credential_id: bytes
    cose_key: bytes
    added_seq: int


@dataclass(frozen=True)
class AccountLinkRecord:
    """A linked domain."""

    domain_tag: str
    handle_tag: str
    nonce: str
    linked_seq: int


@dataclass(frozen=True)
class AccountKeyStatus:
    """A key's status at the head. For a removed key the latest removal decides, so a mark-compromised overrides an
    earlier retired, and ``removed_seq`` stays the seq of the remove-device entry."""

    kind: str
    role: str = AccountKeyRole.NONE
    added_seq: int = -1
    reason: Optional[str] = None
    compromised_since: Optional[int] = None
    removed_seq: Optional[int] = None


@dataclass(frozen=True)
class _Removal:
    reason: str
    compromised_since: Optional[int]
    removed_seq: int


class _KeyRecord:
    def __init__(self, role: str, added_seq: int, device_fingerprint: str, protection: str):
        self.role = role
        self.added_seq = added_seq
        self.device_fingerprint = device_fingerprint
        self.protection = protection
        self.removal: Optional[_Removal] = None


class AccountKeyState:
    """What a verified chain says at its head. Built by the verifier; read-only to everyone else."""

    def __init__(self, account_id: str, level: str):
        self.account_id = account_id
        self.level = level
        self._keys: dict = {}
        self._devices: dict = {}
        self._recoveries: dict = {}
        self._links: dict = {}
        self._hashes: list = []
        self._listed: dict = {}

    @property
    def head_seq(self) -> int:
        """The seq of the last entry."""
        return len(self._hashes) - 1

    @property
    def head_hash(self) -> str:
        """The hash of the last envelope: what the next entry carries as prev."""
        return self._hashes[-1]

    @property
    def devices(self) -> Mapping[str, AccountDeviceRecord]:
        """The current device keys, by device key fingerprint."""
        return MappingProxyType(self._devices)

    @property
    def recoveries(self) -> tuple:
        """The current recovery passkeys."""
        return tuple(self._recoveries.values())

    @property
    def links(self) -> Mapping[str, AccountLinkRecord]:
        """The linked domains, by domain tag."""
        return MappingProxyType(self._links)

    def key_status_at(self, fingerprint: str) -> AccountKeyStatus:
        """The status at the head of a device key or request key: current, removed (and why), or unknown."""
        record = self._keys.get(fingerprint)
        if record is None:
            return AccountKeyStatus(AccountKeyStatusKind.UNKNOWN)
        if record.removal is None:
            return AccountKeyStatus(AccountKeyStatusKind.CURRENT, record.role, record.added_seq)
        removal = record.removal
        return AccountKeyStatus(AccountKeyStatusKind.REMOVED, record.role, record.added_seq, removal.reason,
                                removal.compromised_since, removal.removed_seq)

    def device_listed_at(self, seq: int) -> Optional[AccountDeviceKey]:
        """The device the genesis or add-device entry at this seq listed, still current or not; None when that entry
        listed no device or there is no such entry. A process certificate's request key comes from here."""
        return self._listed.get(seq)

    def hash_at(self, seq: int) -> Optional[str]:
        """The hash of the envelope at a seq, or None when the chain has no such entry."""
        return self._hashes[seq] if isinstance(seq, int) and 0 <= seq < len(self._hashes) else None

    def resolve_chain_ref(self, reference: ChainRef, key_fingerprint: str, role: str) -> str:
        """Checks a certificate's chainRef against this chain, in the spec's order: the account, an entry at its seq,
        that entry's envelope hash, and that the entry listed the key in this role. It says where the key was listed,
        not whether it is still current: that is key_status_at's answer."""
        if reference.account_id != self.account_id:
            return AccountChainRefResolution.WRONG_ACCOUNT
        digest = self.hash_at(reference.seq)
        if digest is None:
            return AccountChainRefResolution.NO_SUCH_ENTRY
        if digest != reference.envelope_hash:
            return AccountChainRefResolution.HASH_MISMATCH
        status = self.key_status_at(key_fingerprint)
        if status.kind != AccountKeyStatusKind.UNKNOWN and status.role == role and status.added_seq == reference.seq:
            return AccountChainRefResolution.RESOLVED
        return AccountChainRefResolution.KEY_NOT_LISTED_THERE

    def _role_of(self, fingerprint: str) -> str:
        record = self._keys.get(fingerprint)
        return record.role if record else AccountKeyRole.NONE

    def _protection_of(self, fingerprint: str) -> Optional[str]:
        record = self._keys.get(fingerprint)
        return record.protection if record else None

    def _recorded(self, digest: str) -> None:
        self._hashes.append(digest)

    def _add_device(self, device: AccountDeviceKey, seq: int) -> None:
        self._devices[device.device_fingerprint] = AccountDeviceRecord(device, seq)
        self._listed[seq] = device
        self._keys[device.device_fingerprint] = _KeyRecord(AccountKeyRole.DEVICE, seq, device.device_fingerprint, device.protection)
        self._keys[device.request_fingerprint] = _KeyRecord(AccountKeyRole.REQUEST, seq, device.device_fingerprint, device.protection)

    def _remove_device(self, fingerprint: str, reason: str, compromised_since: Optional[int], seq: int) -> None:
        device = self._devices.pop(fingerprint)
        removal = _Removal(reason, compromised_since, seq)
        self._keys[fingerprint].removal = removal
        self._keys[device.key.request_fingerprint].removal = removal

    def _mark_compromised(self, fingerprint: str, since: int) -> None:
        for record in self._keys.values():
            if record.device_fingerprint == fingerprint:
                record.removal = _Removal(RemovalReason.COMPROMISED, since, record.removal.removed_seq)

    @staticmethod
    def _recovery_key(rp_tag: str, credential_id: bytes) -> str:
        return rp_tag + ":" + b64url_encode(credential_id)


class AccountKeyVerification:
    """The two results of verifying a chain."""

    @dataclass(frozen=True)
    class Verified:
        """The chain verified from genesis; ``state`` is what it says at its head."""

        state: AccountKeyState

        @property
        def is_verified(self) -> bool:
            return True

    @dataclass(frozen=True)
    class Refused:
        """The chain was refused. ``seq`` is the position of the entry refused, or -1 when the whole chain was."""

        code: str
        seq: int
        message: str

        @property
        def is_verified(self) -> bool:
            return False


AccountKeyVerificationResult = Union[AccountKeyVerification.Verified, AccountKeyVerification.Refused]


class AccountKeyChainVerifier:
    """Verifies chains for one level. The level has no default: a host says which level it accepts, and a chain whose
    genesis names another is refused as WrongLevel.

    Raises ValueError when the level isn't dev, test or prod, or a limit is out of range.
    """

    def __init__(self, expected_level: str, maximum_entries: int = DEFAULT_MAXIMUM_ENTRIES,
                 maximum_envelope_bytes: int = MAXIMUM_ACCOUNT_KEY_ENVELOPE_BYTES):
        if expected_level not in Level.ALL:
            raise ValueError("The expected level must be dev, test or prod.")
        if not _is_count(maximum_entries):
            raise ValueError("A chain must be allowed at least one entry.")
        if not _is_count(maximum_envelope_bytes) or maximum_envelope_bytes > MAXIMUM_ACCOUNT_KEY_ENVELOPE_BYTES:
            raise ValueError("maximum_envelope_bytes must be 1 to %d." % MAXIMUM_ACCOUNT_KEY_ENVELOPE_BYTES)
        self.expected_level = expected_level
        self.maximum_entries = maximum_entries
        self.maximum_envelope_bytes = maximum_envelope_bytes

    def verify(self, chain: Union[AccountKeyChain, Iterable[bytes]]) -> AccountKeyVerificationResult:
        """Verifies a whole chain from genesis. Never raises for bad input: the result says what failed."""
        envelopes = chain.envelopes if isinstance(chain, AccountKeyChain) else tuple(chain)
        if not envelopes:
            return _refuse(AccountKeyRefusal.EMPTY_CHAIN, -1, "The chain has no entries.")
        if len(envelopes) > self.maximum_entries:
            return _refuse(AccountKeyRefusal.TOO_MANY_ENTRIES, -1, "The chain has %d entries; at most %d are allowed."
                           % (len(envelopes), self.maximum_entries))
        state: Optional[AccountKeyState] = None
        prev = ""
        for position, encoded in enumerate(envelopes):
            if not isinstance(encoded, (bytes, bytearray)) or len(encoded) > self.maximum_envelope_bytes:
                return _refuse(AccountKeyRefusal.ENVELOPE_TOO_LARGE, position,
                               "The envelope is missing or larger than %d bytes." % self.maximum_envelope_bytes)
            encoded = bytes(encoded)
            try:
                envelope = decode_account_key_envelope(encoded)
            except AccountKeyCodecError as error:
                return _refuse(AccountKeyRefusal.MALFORMED_ENVELOPE, position, str(error))
            try:
                entry = decode_account_key_entry(envelope.payload)
            except AccountKeyCodecError as error:
                return _refuse(AccountKeyRefusal.MALFORMED_ENTRY, position, str(error))
            refused = self._check_place(entry, position, prev, state)
            if refused is not None:
                return refused
            if entry.signer.is_passkey or isinstance(entry.operation, ResetDevicesOperation):
                return _refuse(AccountKeyRefusal.NOT_YET_SUPPORTED, position,
                               "Passkey-signed entries and reset-devices are checked by rules that aren't here yet "
                               "(bam.protocol#103 part C).")
            signer = _signer_of(entry, state)
            if isinstance(signer, AccountKeyVerification.Refused):
                return _refuse(signer.code, position, signer.message)
            if envelope.kind != SignatureKind.DER:
                return _refuse(AccountKeyRefusal.WRONG_SIGNATURE_KIND, position, "A device key's signature is carried as DER.")
            if not is_canonical_signature(envelope.signature):
                return _refuse(AccountKeyRefusal.NON_CANONICAL_SIGNATURE, position, "The signature is not strict DER with a low S.")
            key = _process_key(signer.device_spki)
            if key is None or not verify(key, envelope.payload, envelope.signature):
                return _refuse(AccountKeyRefusal.BAD_SIGNATURE, position,
                               "The signature doesn't verify over the payload with the signer's device key.")
            if state is None:
                state = AccountKeyState(entry.account_id, entry.operation.level)
            broken = _apply(state, entry, signer)
            if broken is not None:
                return _refuse(broken[0], position, broken[1])
            prev = account_key_envelope_hash(encoded)
            state._recorded(prev)
        return AccountKeyVerification.Verified(state)

    def _check_place(self, entry: AccountKeyEntry, position: int, prev: str, state: Optional[AccountKeyState]):
        if entry.seq != position:
            return _refuse(AccountKeyRefusal.SEQ_OUT_OF_ORDER, position, "The entry at position %d says seq %d." % (position, entry.seq))
        if position == 0:
            genesis = entry.operation  # the codec lets only genesis sit at seq 0
            if entry.account_id != genesis.device.device_fingerprint:
                return _refuse(AccountKeyRefusal.WRONG_ACCOUNT, position, "The account id is the genesis device key's fingerprint.")
            if genesis.level != self.expected_level:
                return _refuse(AccountKeyRefusal.WRONG_LEVEL, position, "The chain is a %s chain; this verifier accepts %s chains."
                               % (genesis.level, self.expected_level))
            return None
        if entry.account_id != state.account_id:
            return _refuse(AccountKeyRefusal.WRONG_ACCOUNT, position, "The entry names a different account.")
        return None if entry.prev == prev else _refuse(AccountKeyRefusal.BAD_PREV, position, "prev isn't the hash of the envelope before it.")


def verify_account_key_chain(envelopes: Union[AccountKeyChain, Iterable[bytes]], expected_level: str) -> AccountKeyVerificationResult:
    """Verifies a chain at a level with the default limits."""
    return AccountKeyChainVerifier(expected_level).verify(envelopes)


def _signer_of(entry: AccountKeyEntry, state: Optional[AccountKeyState]):
    fingerprint = entry.signer.device_fingerprint
    if isinstance(entry.operation, GenesisOperation):
        if fingerprint == entry.operation.device.device_fingerprint:
            return entry.operation.device
        return _refuse(AccountKeyRefusal.SIGNER_NOT_CURRENT, 0, "The genesis entry is signed by the key it lists.")
    record = state._devices.get(fingerprint)
    if record is not None:
        return record.key
    if state._role_of(fingerprint) == AccountKeyRole.REQUEST:
        return _refuse(AccountKeyRefusal.REQUEST_KEY_CANNOT_SIGN, 0, "A request key never signs an entry (D7).")
    return _refuse(AccountKeyRefusal.SIGNER_NOT_CURRENT, 0, "The signer isn't a current device key.")


def _apply(state: AccountKeyState, entry: AccountKeyEntry, signer: AccountDeviceKey):
    """Applies the operation's rules; returns (code, message) for the rule it breaks, or None once applied."""
    operation = entry.operation
    if isinstance(operation, GenesisOperation):
        state._add_device(operation.device, entry.seq)
        return None
    if isinstance(operation, AddDeviceOperation):
        if signer.protection == Protection.SOFTWARE:
            return AccountKeyRefusal.SOFTWARE_KEY_CANNOT_ADD_DEVICE, "A Software device key can't sign add-device (D8)."
        device = operation.device
        if device.device_fingerprint in state._keys or device.request_fingerprint in state._keys:
            return AccountKeyRefusal.KEY_ALREADY_LISTED, "add-device lists a key the chain already listed; a removed key never comes back."
        state._add_device(device, entry.seq)
        return None
    if isinstance(operation, RemoveDeviceOperation):
        if operation.fingerprint not in state._devices:
            return AccountKeyRefusal.UNKNOWN_KEY, "remove-device names a key that isn't a current device key."
        if _software_reaches_past(state, signer, operation.fingerprint):
            return AccountKeyRefusal.SOFTWARE_KEY_CANNOT_REMOVE_HARDWARE, "A Software device key may remove only Software keys (D8)."
        state._remove_device(operation.fingerprint, operation.reason, operation.compromised_since, entry.seq)
        return None
    if isinstance(operation, MarkCompromisedOperation):
        status = state.key_status_at(operation.fingerprint)
        if status.kind != AccountKeyStatusKind.REMOVED or status.role != AccountKeyRole.DEVICE:
            return AccountKeyRefusal.UNKNOWN_KEY, "mark-compromised names a key that isn't a removed device key."
        if _software_reaches_past(state, signer, operation.fingerprint):
            return AccountKeyRefusal.SOFTWARE_KEY_CANNOT_REMOVE_HARDWARE, "A Software device key may mark only Software keys compromised (D8)."
        if status.reason == RemovalReason.COMPROMISED and operation.since >= status.compromised_since:
            return AccountKeyRefusal.WOULD_LOOSEN_REMOVAL, ("The key is already compromised since %d; mark-compromised can only move that earlier."
                                                            % status.compromised_since)
        state._mark_compromised(operation.fingerprint, operation.since)
        return None
    if isinstance(operation, AddRecoveryOperation):
        key = state._recovery_key(operation.rp_tag, operation.credential_id)
        if key in state._recoveries:
            return AccountKeyRefusal.RECOVERY_ALREADY_LISTED, "add-recovery lists a passkey already listed."
        state._recoveries[key] = AccountRecoveryRecord(operation.rp_tag, operation.credential_id, operation.cose_key, entry.seq)
        return None
    if isinstance(operation, RemoveRecoveryOperation):
        key = state._recovery_key(operation.rp_tag, operation.credential_id)
        if key not in state._recoveries:
            return AccountKeyRefusal.UNKNOWN_RECOVERY, "remove-recovery names a passkey that isn't listed."
        del state._recoveries[key]
        return None
    if isinstance(operation, LinkOperation):
        if operation.domain_tag in state._links:
            return AccountKeyRefusal.DOMAIN_ALREADY_LINKED, "link names a domain already linked."
        state._links[operation.domain_tag] = AccountLinkRecord(operation.domain_tag, operation.handle_tag, operation.nonce, entry.seq)
        return None
    if isinstance(operation, UnlinkOperation):
        if operation.domain_tag not in state._links:
            return AccountKeyRefusal.DOMAIN_NOT_LINKED, "unlink names a domain that isn't linked."
        del state._links[operation.domain_tag]
        return None
    return AccountKeyRefusal.NOT_YET_SUPPORTED, "%s is checked by the passkey rules, which aren't here yet." % operation.op


def _software_reaches_past(state: AccountKeyState, signer: AccountDeviceKey, target: str) -> bool:
    """D8: a Software signer can't remove, or mark compromised, a key whose device isn't Software."""
    return signer.protection == Protection.SOFTWARE and state._protection_of(target) != Protection.SOFTWARE


def _refuse(code: str, seq: int, message: str) -> AccountKeyVerification.Refused:
    return AccountKeyVerification.Refused(code, seq, message)


def _is_count(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 1
