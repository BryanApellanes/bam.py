"""Account key chain entries and envelopes (bam.protocol's spec/account-key-chain.md).

An entry is the text a device key signs: the tag ``BAM-ACCOUNT-KEY-1``, then one ``key:value`` line per field in a
fixed order. An envelope carries the entry and its signature. Every value has exactly one spelling, so reading is
strict: a payload is accepted only when encoding what was read gives back the same bytes.

This mirrors bam.protocol's C# ``AccountKeyEntryCodec``, ``AccountKeyEnvelopeCodec``, ``AccountKeyText`` and
``AccountKeyDerSignature``.
"""
import hashlib
import unicodedata
from dataclasses import dataclass
from typing import Optional, Union

from .content_signature import _decimal, _process_key, _signature_integer, _strict_base64url
from .encoding import b64url_encode

ACCOUNT_KEY_TAG = "BAM-ACCOUNT-KEY-1"
ACCOUNT_KEY_ENVELOPE_MAGIC = "BAMAKE1"

MAXIMUM_ACCOUNT_KEY_PART_BYTES = 64 * 1024
MAXIMUM_ACCOUNT_KEY_ENVELOPE_BYTES = 256 * 1024
SALT_BYTES = 16
MAXIMUM_NAME_LENGTH = 64
MAXIMUM_CREDENTIAL_ID_BYTES = 1023
MAXIMUM_COSE_KEY_BYTES = 1024

_MAGIC = ACCOUNT_KEY_ENVELOPE_MAGIC.encode("ascii")
_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_HALF_ORDER = _ORDER >> 1
_MAXIMUM_LONG = 2 ** 63 - 1
_BASE64URL_ALPHABET = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
_HEX = frozenset("0123456789abcdef")
_RP_ID = frozenset("abcdefghijklmnopqrstuvwxyz0123456789.-")
# Unicode White_Space, exactly what .NET's Rune.IsWhiteSpace reports. A name may not start or end with one.
_WHITE_SPACE = frozenset([*range(0x09, 0x0E), 0x20, 0x85, 0xA0, 0x1680, *range(0x2000, 0x200B), 0x2028, 0x2029,
                          0x202F, 0x205F, 0x3000])


class SignatureKind:
    """How an envelope carries its signature."""

    DER = 1
    WEBAUTHN = 2


class Level:
    """The deployment levels a chain can belong to. Genesis names one, and nothing changes it."""

    DEV = "dev"
    TEST = "test"
    PROD = "prod"
    ALL = ("dev", "test", "prod")


class Protection:
    """The protection a device's key store reported."""

    SOFTWARE = "software"
    HARDWARE = "hardware"
    STRONGBOX = "strongbox"
    ALL = ("software", "hardware", "strongbox")


class RemovalReason:
    """Why a device key was removed."""

    RETIRED = "retired"
    COMPROMISED = "compromised"
    ALL = ("retired", "compromised")


class AccountKeyCodecError(ValueError):
    """Why bytes aren't an envelope or an entry, or why an entry can't be written."""


@dataclass(frozen=True)
class AccountKeyEnvelope:
    """An entry as it is stored and sent: its payload and its signature.

    For a DER envelope only ``payload`` and ``signature`` are set. A WebAuthn envelope also carries the assertion's
    authenticatorData and clientDataJSON, the passkey's RP id and the 16-byte salt of its recovery tag.
    """

    kind: int
    payload: bytes
    signature: bytes
    authenticator_data: Optional[bytes] = None
    client_data_json: Optional[bytes] = None
    rp_id: Optional[str] = None
    salt: Optional[bytes] = None

    @staticmethod
    def der(payload: bytes, signature: bytes) -> "AccountKeyEnvelope":
        return AccountKeyEnvelope(SignatureKind.DER, bytes(payload), bytes(signature))

    @staticmethod
    def webauthn(payload: bytes, authenticator_data: bytes, client_data_json: bytes, signature: bytes, rp_id: str,
                 salt: bytes) -> "AccountKeyEnvelope":
        return AccountKeyEnvelope(SignatureKind.WEBAUTHN, bytes(payload), bytes(signature), bytes(authenticator_data),
                                  bytes(client_data_json), rp_id, bytes(salt))


@dataclass(frozen=True)
class AccountDeviceKey:
    """A device as an entry lists it: its device key and request key (canonical P-256 SubjectPublicKeyInfo), a name
    for people, and the protection its store reported."""

    device_spki: bytes
    request_spki: bytes
    name: str
    protection: str

    @property
    def device_fingerprint(self) -> str:
        return hashlib.sha256(self.device_spki).hexdigest()

    @property
    def request_fingerprint(self) -> str:
        return hashlib.sha256(self.request_spki).hexdigest()


@dataclass(frozen=True)
class GenesisOperation:
    """``genesis``: the first device key, which signs it, and the chain's level."""

    device: AccountDeviceKey
    level: str
    op = "genesis"


@dataclass(frozen=True)
class AddDeviceOperation:
    """``add-device``: another device key and its request key."""

    device: AccountDeviceKey
    op = "add-device"


@dataclass(frozen=True)
class RemoveDeviceOperation:
    """``remove-device``: removes a device key and its request key. ``compromised_since`` is set only for
    ``compromised``."""

    fingerprint: str
    reason: str
    compromised_since: Optional[int]
    op = "remove-device"


@dataclass(frozen=True)
class AddRecoveryOperation:
    """``add-recovery``: a recovery passkey, its domain named only by tag."""

    rp_tag: str
    credential_id: bytes
    cose_key: bytes
    op = "add-recovery"


@dataclass(frozen=True)
class RemoveRecoveryOperation:
    """``remove-recovery``: removes a recovery passkey."""

    rp_tag: str
    credential_id: bytes
    op = "remove-recovery"


@dataclass(frozen=True)
class LinkOperation:
    """``link``: links a domain, named only by tag."""

    domain_tag: str
    handle_tag: str
    nonce: str
    op = "link"


@dataclass(frozen=True)
class UnlinkOperation:
    """``unlink``: unlinks a domain."""

    domain_tag: str
    op = "unlink"


@dataclass(frozen=True)
class MarkCompromisedOperation:
    """``mark-compromised``: a removed device key may have been in someone else's hands since this Unix time."""

    fingerprint: str
    since: int
    op = "mark-compromised"


@dataclass(frozen=True)
class ResetDevicesOperation:
    """``reset-devices``: a recovery passkey replaces every device key. Read here; verified only in part C."""

    device: AccountDeviceKey
    cancelled_seq: int
    op = "reset-devices"


@dataclass(frozen=True)
class SettleOperation:
    """``settle``: a recovery passkey settles a fork for the branch that carries this entry (D4, bam.protocol#252).

    It changes no keys. ``fork_seq`` is where the two branches first differ (at least 1, and before this entry's seq),
    and ``discarded_hash`` the envelope hash, in lowercase hex, of the losing branch's entry there. The push judge reads it.
    """

    fork_seq: int
    discarded_hash: str
    op = "settle"


AccountKeyOperation = Union[GenesisOperation, AddDeviceOperation, RemoveDeviceOperation, AddRecoveryOperation,
                            RemoveRecoveryOperation, LinkOperation, UnlinkOperation, MarkCompromisedOperation,
                            ResetDevicesOperation, SettleOperation]

OPERATIONS = ("genesis", "add-device", "remove-device", "add-recovery", "remove-recovery", "link", "unlink",
              "mark-compromised", "reset-devices", "settle")


@dataclass(frozen=True)
class AccountKeySigner:
    """Who signed an entry: a device key by fingerprint, or a recovery passkey by RP id and credential id."""

    device_fingerprint: Optional[str] = None
    rp_id: Optional[str] = None
    credential_id: Optional[bytes] = None

    @property
    def is_passkey(self) -> bool:
        return self.rp_id is not None

    @staticmethod
    def device(fingerprint: str) -> "AccountKeySigner":
        return AccountKeySigner(device_fingerprint=fingerprint)

    @staticmethod
    def passkey(rp_id: str, credential_id: bytes) -> "AccountKeySigner":
        return AccountKeySigner(rp_id=rp_id, credential_id=bytes(credential_id))

    def __str__(self) -> str:
        if self.is_passkey:
            return "passkey:%s:%s" % (self.rp_id, b64url_encode(self.credential_id or b""))
        return self.device_fingerprint or ""


@dataclass(frozen=True)
class AccountKeyEntry:
    """One entry: what a device key or passkey signs."""

    account_id: str
    seq: int
    prev: str
    operation: AccountKeyOperation
    signer: AccountKeySigner


def is_hex64(text) -> bool:
    """64 lowercase hex characters: a fingerprint, a SHA-256 or an HMAC-SHA256 tag."""
    return isinstance(text, str) and len(text) == 64 and all(c in _HEX for c in text)


def is_rp_id(text) -> bool:
    """A lowercase DNS name of 1 to 253 characters from a-z, 0-9, '.' and '-'."""
    return isinstance(text, str) and 0 < len(text) <= 253 and all(c in _RP_ID for c in text)


def is_canonical_spki(spki: bytes) -> bool:
    """Whether a public key is P-256 in the one form entries carry: named-curve DER SubjectPublicKeyInfo with an
    uncompressed point on the curve. Any other encoding of the same key is refused, not rewritten."""
    return isinstance(spki, (bytes, bytearray)) and _process_key(bytes(spki)) is not None


def canonicalize_signature(der: bytes) -> bytes:
    """The one form a device key's signature takes in an envelope: strict DER with S replaced by n - S when S is above
    n/2. ECDSA libraries produce either, and both verify, so a writer calls this before enveloping a signature.

    Raises ValueError when the bytes aren't a strict DER P-256 signature."""
    der = bytes(der)
    r = _signature_integer(der, 2) if len(der) >= 8 and der[0] == 0x30 and der[1] < 0x80 and der[1] == len(der) - 2 else None
    s = _signature_integer(der, r[1]) if r else None
    if r is None or s is None or s[1] != len(der) or r[0] >= _ORDER or s[0] >= _ORDER:
        raise ValueError("The bytes are not a strict DER P-256 ECDSA signature.")
    low = _ORDER - s[0] if s[0] > _HALF_ORDER else s[0]
    integers = _der_unsigned(r[0]) + _der_unsigned(low)
    return bytes([0x30, len(integers)]) + integers


def encode_account_key_envelope(envelope: AccountKeyEnvelope) -> bytes:
    """Writes an envelope: ``BAMAKE1``, one kind byte, then each part as a 4-byte big-endian length and its bytes.

    Raises AccountKeyCodecError for an empty part, a part or the whole over its limit, a bad RP id or salt."""
    parts = [envelope.payload]
    if envelope.kind == SignatureKind.WEBAUTHN:
        if not is_rp_id(envelope.rp_id):
            raise AccountKeyCodecError("The RP id must be a lowercase DNS name.")
        if envelope.salt is None or len(envelope.salt) != SALT_BYTES:
            raise AccountKeyCodecError("The salt must be %d bytes." % SALT_BYTES)
        parts += [envelope.authenticator_data or b"", envelope.client_data_json or b"", envelope.signature,
                  envelope.rp_id.encode("ascii"), envelope.salt]
    elif envelope.kind == SignatureKind.DER:
        parts.append(envelope.signature)
    else:
        raise AccountKeyCodecError("%r is not a signature kind." % (envelope.kind,))
    if any(len(part) == 0 or len(part) > MAXIMUM_ACCOUNT_KEY_PART_BYTES for part in parts):
        raise AccountKeyCodecError("Every part must be 1 to %d bytes." % MAXIMUM_ACCOUNT_KEY_PART_BYTES)
    encoded = _MAGIC + bytes([envelope.kind]) + b"".join(len(part).to_bytes(4, "big") + bytes(part) for part in parts)
    if len(encoded) > MAXIMUM_ACCOUNT_KEY_ENVELOPE_BYTES:
        raise AccountKeyCodecError("The envelope would be %d bytes; at most %d are allowed."
                                   % (len(encoded), MAXIMUM_ACCOUNT_KEY_ENVELOPE_BYTES))
    return encoded


def decode_account_key_envelope(encoded: bytes) -> AccountKeyEnvelope:
    """Reads an envelope. Raises AccountKeyCodecError for the wrong magic, an unknown kind, a part that is empty, over
    its limit or cut short, the wrong number of parts, bytes after the last part, or a bad RP id or salt."""
    if not isinstance(encoded, (bytes, bytearray)):
        raise TypeError("An envelope is bytes.")
    encoded = bytes(encoded)
    if len(encoded) > MAXIMUM_ACCOUNT_KEY_ENVELOPE_BYTES:
        raise AccountKeyCodecError("The envelope is %d bytes; at most %d are allowed."
                                   % (len(encoded), MAXIMUM_ACCOUNT_KEY_ENVELOPE_BYTES))
    if len(encoded) < len(_MAGIC) + 1 or not encoded.startswith(_MAGIC):
        raise AccountKeyCodecError("The envelope doesn't start with BAMAKE1.")
    kind = encoded[len(_MAGIC)]
    count = {SignatureKind.DER: 2, SignatureKind.WEBAUTHN: 6}.get(kind)
    if count is None:
        raise AccountKeyCodecError("%d is not a signature kind." % kind)
    parts = []
    offset = len(_MAGIC) + 1
    for index in range(count):
        if len(encoded) - offset < 4:
            raise AccountKeyCodecError("The envelope ends before part %d's length." % (index + 1))
        length = int.from_bytes(encoded[offset:offset + 4], "big")
        if length == 0 or length > MAXIMUM_ACCOUNT_KEY_PART_BYTES:
            raise AccountKeyCodecError("Part %d must be 1 to %d bytes." % (index + 1, MAXIMUM_ACCOUNT_KEY_PART_BYTES))
        if len(encoded) - offset - 4 < length:
            raise AccountKeyCodecError("The envelope ends inside part %d." % (index + 1))
        parts.append(encoded[offset + 4:offset + 4 + length])
        offset += 4 + length
    if offset != len(encoded):
        raise AccountKeyCodecError("The envelope has bytes after its last part.")
    if kind == SignatureKind.DER:
        return AccountKeyEnvelope.der(parts[0], parts[1])
    try:
        rp_id = parts[4].decode("utf-8")
    except UnicodeDecodeError:
        raise AccountKeyCodecError("The RP id is not UTF-8.") from None
    if not is_rp_id(rp_id):
        raise AccountKeyCodecError("The RP id must be a lowercase DNS name.")
    if len(parts[5]) != SALT_BYTES:
        raise AccountKeyCodecError("The salt must be %d bytes." % SALT_BYTES)
    return AccountKeyEnvelope.webauthn(parts[0], parts[1], parts[2], parts[3], rp_id, parts[5])


def account_key_envelope_hash(encoded: bytes) -> str:
    """What the next entry carries as ``prev``: lowercase hex SHA-256 of the whole encoded envelope."""
    return hashlib.sha256(bytes(encoded)).hexdigest()


def encode_account_key_entry(entry: AccountKeyEntry) -> bytes:
    """Writes an entry as the payload its signer signs. Raises AccountKeyCodecError for a field out of its form."""
    problem = _entry_problem(entry)
    if problem is not None:
        raise AccountKeyCodecError(problem)
    lines = ["account:" + entry.account_id, "seq:%d" % entry.seq, "prev:" + entry.prev, "op:" + entry.operation.op]
    lines += _operation_lines(entry.operation)
    lines.append("signer:" + str(entry.signer))
    for index, field in enumerate(lines):
        problem = _field_problem(field)
        if problem is not None:
            raise AccountKeyCodecError("Field %d %s" % (index + 1, problem))
    return "\n".join([ACCOUNT_KEY_TAG] + lines).encode("utf-8")


def decode_account_key_entry(payload: bytes) -> AccountKeyEntry:
    """Reads a payload. Raises AccountKeyCodecError when it isn't UTF-8 or isn't tagged BAM-ACCOUNT-KEY-1, for an
    unknown op, a field missing, extra, out of order or out of its form, and for any spelling but the one
    encode_account_key_entry writes."""
    if not isinstance(payload, (bytes, bytearray)):
        raise TypeError("A payload is bytes.")
    payload = bytes(payload)
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError:
        raise AccountKeyCodecError("The payload is not UTF-8.") from None
    lines = text.split("\n")
    if lines[0] != ACCOUNT_KEY_TAG:
        raise AccountKeyCodecError("The payload is not tagged %s." % ACCOUNT_KEY_TAG)
    reader = _FieldReader(lines)
    account = reader.next("account")
    seq_text = reader.next("seq")
    prev = reader.next("prev")
    op = reader.next("op")
    seq = _decimal(seq_text)
    if seq is None:
        raise AccountKeyCodecError("seq is not a decimal in its one spelling.")
    if op not in OPERATIONS:
        raise AccountKeyCodecError("The op is not an operation.")
    operation = _read_operation(op, reader)
    signer = _parse_signer(reader.next("signer"))
    if not reader.at_end:
        raise AccountKeyCodecError("The payload has lines after signer.")
    if signer is None:
        raise AccountKeyCodecError("signer is neither a fingerprint nor passkey:<rp id>:<credential id>.")
    entry = AccountKeyEntry(account, seq, prev, operation, signer)
    if encode_account_key_entry(entry) != payload:
        raise AccountKeyCodecError("The payload is not in its one encoding.")
    return entry


class _FieldReader:
    """Reads ``key:value`` lines in order, refusing the first line that isn't the one expected."""

    def __init__(self, lines):
        self._lines = lines
        self._index = 1

    @property
    def at_end(self) -> bool:
        return self._index >= len(self._lines)

    def next(self, key: str) -> str:
        if self._index >= len(self._lines):
            raise AccountKeyCodecError("The payload ends before %s." % key)
        line = self._lines[self._index]
        prefix = key + ":"
        if not line.startswith(prefix):
            raise AccountKeyCodecError("Expected %s at line %d." % (key, self._index + 1))
        self._index += 1
        return line[len(prefix):]


def _read_operation(op: str, reader: _FieldReader) -> AccountKeyOperation:
    if op in ("genesis", "add-device", "reset-devices"):
        device = _read_device(reader)
        if op == "add-device":
            return AddDeviceOperation(device)
        if op == "genesis":
            level = reader.next("level")
            if level not in Level.ALL:
                raise AccountKeyCodecError("level is not dev, test or prod.")
            return GenesisOperation(device, level)
        cancelled = _decimal(reader.next("cancelled"))
        if cancelled is None:
            raise AccountKeyCodecError("cancelled is not a decimal in its one spelling.")
        return ResetDevicesOperation(device, cancelled)
    if op == "remove-device":
        fingerprint, reason, since = reader.next("fingerprint"), reader.next("reason"), reader.next("since")
        if reason == RemovalReason.RETIRED:
            if since:
                raise AccountKeyCodecError("A key removed as retired has no since time.")
            return RemoveDeviceOperation(fingerprint, reason, None)
        if reason != RemovalReason.COMPROMISED:
            raise AccountKeyCodecError("reason is neither retired nor compromised.")
        value = _decimal(since)
        if value is None:
            raise AccountKeyCodecError("A key removed as compromised needs since, a decimal Unix time in seconds.")
        return RemoveDeviceOperation(fingerprint, reason, value)
    if op == "add-recovery":
        rp_tag, credential, cose_key = reader.next("rptag"), reader.next("credential"), reader.next("cosekey")
        credential_id, cose_key_bytes = _base64url(credential), _base64url(cose_key)
        if credential_id is None or cose_key_bytes is None:
            raise AccountKeyCodecError("credential and cosekey must be base64url without padding.")
        return AddRecoveryOperation(rp_tag, credential_id, cose_key_bytes)
    if op == "remove-recovery":
        rp_tag, credential = reader.next("rptag"), reader.next("credential")
        credential_id = _base64url(credential)
        if credential_id is None:
            raise AccountKeyCodecError("credential must be base64url without padding.")
        return RemoveRecoveryOperation(rp_tag, credential_id)
    if op == "link":
        return LinkOperation(reader.next("domaintag"), reader.next("handletag"), reader.next("nonce"))
    if op == "unlink":
        return UnlinkOperation(reader.next("domaintag"))
    if op == "settle":
        fork_seq, discarded = reader.next("forkseq"), reader.next("discarded")
        value = _decimal(fork_seq)
        if value is None:
            raise AccountKeyCodecError("forkseq is not a decimal in its one spelling.")
        return SettleOperation(value, discarded)
    fingerprint, since = reader.next("fingerprint"), reader.next("since")
    value = _decimal(since)
    if value is None:
        raise AccountKeyCodecError("since is not a decimal in its one spelling.")
    return MarkCompromisedOperation(fingerprint, value)


def _read_device(reader: _FieldReader) -> AccountDeviceKey:
    device, request = reader.next("device"), reader.next("request")
    name, protection = reader.next("name"), reader.next("protection")
    device_spki, request_spki = _base64url(device), _base64url(request)
    if device_spki is None or request_spki is None:
        raise AccountKeyCodecError("device and request must be base64url without padding.")
    if protection not in Protection.ALL:
        raise AccountKeyCodecError("protection is not software, hardware or strongbox.")
    return AccountDeviceKey(device_spki, request_spki, name, protection)


def _parse_signer(text: str) -> Optional[AccountKeySigner]:
    if is_hex64(text):
        return AccountKeySigner.device(text)
    if not text.startswith("passkey:"):
        return None
    rp_id, colon, credential = text[len("passkey:"):].partition(":")
    if not colon or not is_rp_id(rp_id):
        return None
    credential_id = _base64url(credential)
    return None if credential_id is None else AccountKeySigner.passkey(rp_id, credential_id)


def _operation_lines(operation: AccountKeyOperation) -> list:
    if isinstance(operation, GenesisOperation):
        return _device_lines(operation.device) + ["level:" + operation.level]
    if isinstance(operation, AddDeviceOperation):
        return _device_lines(operation.device)
    if isinstance(operation, RemoveDeviceOperation):
        since = "" if operation.compromised_since is None else "%d" % operation.compromised_since
        return ["fingerprint:" + operation.fingerprint, "reason:" + operation.reason, "since:" + since]
    if isinstance(operation, AddRecoveryOperation):
        return ["rptag:" + operation.rp_tag, "credential:" + b64url_encode(operation.credential_id),
                "cosekey:" + b64url_encode(operation.cose_key)]
    if isinstance(operation, RemoveRecoveryOperation):
        return ["rptag:" + operation.rp_tag, "credential:" + b64url_encode(operation.credential_id)]
    if isinstance(operation, LinkOperation):
        return ["domaintag:" + operation.domain_tag, "handletag:" + operation.handle_tag, "nonce:" + operation.nonce]
    if isinstance(operation, UnlinkOperation):
        return ["domaintag:" + operation.domain_tag]
    if isinstance(operation, MarkCompromisedOperation):
        return ["fingerprint:" + operation.fingerprint, "since:%d" % operation.since]
    if isinstance(operation, SettleOperation):
        return ["forkseq:%d" % operation.fork_seq, "discarded:" + operation.discarded_hash]
    return _device_lines(operation.device) + ["cancelled:%d" % operation.cancelled_seq]


def _device_lines(device: AccountDeviceKey) -> list:
    return ["device:" + b64url_encode(device.device_spki), "request:" + b64url_encode(device.request_spki),
            "name:" + device.name, "protection:" + device.protection]


def _entry_problem(entry: AccountKeyEntry) -> Optional[str]:
    """The first field out of its form, or None."""
    if not is_hex64(entry.account_id):
        return "account must be a fingerprint: 64 lowercase hex characters."
    if not _is_long(entry.seq):
        return "seq must be a whole number from 0 to 2^63 - 1."
    if (entry.prev != "") if entry.seq == 0 else not is_hex64(entry.prev):
        return "prev is empty at seq 0, and otherwise the SHA-256 of the previous envelope in lowercase hex."
    if isinstance(entry.operation, GenesisOperation) != (entry.seq == 0):
        return "genesis is the entry at seq 0, and only it."
    signer = entry.signer
    if signer.is_passkey:
        if not is_rp_id(signer.rp_id) or not _credential_in_form(signer.credential_id):
            return "signer must be a fingerprint, or a passkey with a lowercase RP id and a credential id."
    elif not is_hex64(signer.device_fingerprint):
        return "signer must be a fingerprint, or a passkey with a lowercase RP id and a credential id."
    return _operation_problem(entry.operation)


def _operation_problem(operation) -> Optional[str]:
    if isinstance(operation, GenesisOperation):
        return "level is not dev, test or prod." if operation.level not in Level.ALL else _device_problem(operation.device)
    if isinstance(operation, AddDeviceOperation):
        return _device_problem(operation.device)
    if isinstance(operation, RemoveDeviceOperation):
        if not is_hex64(operation.fingerprint):
            return "fingerprint must be 64 lowercase hex characters."
        if operation.reason not in RemovalReason.ALL:
            return "reason is not a removal reason."
        compromised = operation.reason == RemovalReason.COMPROMISED
        if compromised != (operation.compromised_since is not None) or (compromised and not _is_long(operation.compromised_since)):
            return "A compromised removal has a since time (a non-negative Unix time in seconds), and a retired one has none."
        return None
    if isinstance(operation, AddRecoveryOperation):
        if not is_hex64(operation.rp_tag):
            return "rptag must be 64 lowercase hex characters."
        if not _credential_in_form(operation.credential_id):
            return "credential must be 1 to %d bytes." % MAXIMUM_CREDENTIAL_ID_BYTES
        return _cose_key_problem(operation.cose_key)
    if isinstance(operation, RemoveRecoveryOperation):
        if not is_hex64(operation.rp_tag):
            return "rptag must be 64 lowercase hex characters."
        return None if _credential_in_form(operation.credential_id) else "credential must be 1 to %d bytes." % MAXIMUM_CREDENTIAL_ID_BYTES
    if isinstance(operation, LinkOperation):
        if not is_hex64(operation.domain_tag) or not is_hex64(operation.handle_tag):
            return "domaintag and handletag must be 64 lowercase hex characters."
        nonce = operation.nonce
        if not isinstance(nonce, str) or not 16 <= len(nonce) <= 128 or any(c not in _BASE64URL_ALPHABET for c in nonce):
            return "nonce must be 16 to 128 base64url characters."
        return None
    if isinstance(operation, UnlinkOperation):
        return None if is_hex64(operation.domain_tag) else "domaintag must be 64 lowercase hex characters."
    if isinstance(operation, MarkCompromisedOperation):
        if not is_hex64(operation.fingerprint):
            return "fingerprint must be 64 lowercase hex characters."
        return None if _is_long(operation.since) else "since must be a whole number from 0 to 2^63 - 1."
    if isinstance(operation, SettleOperation):
        if not _is_long(operation.fork_seq) or operation.fork_seq < 1:
            return "forkseq must be at least 1: two branches always share genesis."
        return None if is_hex64(operation.discarded_hash) else "discarded must be 64 lowercase hex characters."
    if isinstance(operation, ResetDevicesOperation):
        return "cancelled must be a whole number from 0 to 2^63 - 1." if not _is_long(operation.cancelled_seq) else _device_problem(operation.device)
    return "Not an operation."


def _device_problem(device: AccountDeviceKey) -> Optional[str]:
    if not is_canonical_spki(device.device_spki) or not is_canonical_spki(device.request_spki):
        return "device and request must be P-256 public keys in canonical DER SubjectPublicKeyInfo form."
    if bytes(device.device_spki) == bytes(device.request_spki):
        return "The request key must be a different key from the device key."
    if not _is_name(device.name):
        return "name must be 1 to %d code points, with no Unicode White_Space at either end." % MAXIMUM_NAME_LENGTH
    if "\u2028" in device.name or "\u2029" in device.name:
        return "name may not contain a line or paragraph separator (U+2028, U+2029): a screen could show one name as two lines."
    return None if device.protection in Protection.ALL else "protection is not software, hardware or strongbox."


def _is_name(name) -> bool:
    """1 to 64 code points, no lone surrogate, and no White_Space first or last."""
    if not isinstance(name, str) or not 0 < len(name) <= MAXIMUM_NAME_LENGTH:
        return False
    if any(0xD800 <= ord(c) <= 0xDFFF for c in name):
        return False
    return ord(name[0]) not in _WHITE_SPACE and ord(name[-1]) not in _WHITE_SPACE


def _field_problem(field: str) -> Optional[str]:
    """What TaggedPayload refuses in a field: a control character (Cc), a line or paragraph separator (Zl, Zp) or a
    lone surrogate."""
    for c in field:
        if unicodedata.category(c) == "Cc":
            return "contains a control character."
        if c in "\u2028\u2029":
            return "contains a line or paragraph separator."
        if 0xD800 <= ord(c) <= 0xDFFF:
            return "is not valid text (a lone surrogate)."
    return None


def _credential_in_form(credential_id) -> bool:
    return isinstance(credential_id, (bytes, bytearray)) and 0 < len(credential_id) <= MAXIMUM_CREDENTIAL_ID_BYTES


def _is_long(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= _MAXIMUM_LONG


def _base64url(text: str) -> Optional[bytes]:
    return _strict_base64url(text.encode("ascii")) if text.isascii() else None


def _der_unsigned(value: int) -> bytes:
    magnitude = value.to_bytes((value.bit_length() + 7) // 8 or 1, "big")
    if magnitude[0] & 0x80:
        magnitude = b"\x00" + magnitude
    return bytes([0x02, len(magnitude)]) + magnitude


# COSE_Key, as bam.encryption's CoseKey.Parse reads it: well-formed CBOR (definite lengths, at most 32 levels deep,
# text in UTF-8, map keys integers or text and never repeated, nothing after the item), a map whose kty and alg agree,
# and the parameters of an ES256, ES384, ES512 or RS256 key.
_COSE_ALGORITHMS = {-7: (2, 1, 32), -35: (2, 2, 48), -36: (2, 3, 66), -257: (3, None, None)}
_CBOR_MAXIMUM_DEPTH = 32
_MAXIMUM_ULONG_AS_LONG = 2 ** 63 - 1


class _NotCbor(Exception):
    pass


def _cose_key_problem(cose_key) -> Optional[str]:
    if not isinstance(cose_key, (bytes, bytearray)) or not 0 < len(cose_key) <= MAXIMUM_COSE_KEY_BYTES:
        return "cosekey must be 1 to %d bytes." % MAXIMUM_COSE_KEY_BYTES
    data = bytes(cose_key)
    try:
        value, end = _cbor_item(data, 0, 0)
        if end != len(data):
            raise _NotCbor()
    except _NotCbor:
        return "cosekey is not a COSE_Key: it is not well-formed CBOR."
    if value[0] != "map":
        return "cosekey is not a COSE_Key: it is not a CBOR map."
    entries = value[1]

    def integer(label):
        item = entries.get(("int", label))
        return item[1] if item is not None and item[0] == "int" else None

    def octets(label):
        item = entries.get(("int", label))
        return item[1] if item is not None and item[0] == "bytes" else None

    key_type, algorithm = integer(1), integer(3)
    if key_type is None or algorithm is None or algorithm not in _COSE_ALGORITHMS:
        return "cosekey is not a COSE_Key: kty or alg is missing or not supported."
    expected_type, curve, size = _COSE_ALGORITHMS[algorithm]
    if key_type != expected_type:
        return "cosekey is not a COSE_Key: kty doesn't match alg."
    if key_type == 2:
        x, y = octets(-2), octets(-3)
        if integer(-1) != curve or x is None or y is None or len(x) != size or len(y) != size:
            return "cosekey is not a COSE_Key: the EC2 parameters don't match alg."
        return None
    modulus, exponent = octets(-1), octets(-2)
    if modulus is None or len(modulus) < 256 or not modulus[0] & 0x80 or not modulus[-1] & 1:
        return "cosekey is not a COSE_Key: the RSA modulus is not an odd integer of at least 2048 bits."
    if exponent is None or not 0 < len(exponent) <= 8 or exponent[0] == 0 or not exponent[-1] & 1 or (len(exponent) == 1 and exponent[0] < 3):
        return "cosekey is not a COSE_Key: the RSA exponent is not an odd integer from 3, of at most 8 bytes."
    return None


def _cbor_item(data: bytes, position: int, depth: int):
    """One CBOR data item: (("int", n) | ("bytes", b) | ("text", s) | ("map", {key: value}) | ("other", None), end)."""
    if depth > _CBOR_MAXIMUM_DEPTH or position >= len(data):
        raise _NotCbor()
    initial = data[position]
    major, additional = initial >> 5, initial & 0x1F
    position += 1
    if major == 7:
        if additional == 24:
            if position >= len(data) or data[position] < 32:
                raise _NotCbor()
            return ("other", None), position + 1
        if additional in (25, 26, 27):
            width = {25: 2, 26: 4, 27: 8}[additional]
            if position + width > len(data):
                raise _NotCbor()
            return ("other", None), position + width
        if additional < 24:
            return ("other", None), position
        raise _NotCbor()
    argument, position = _cbor_argument(data, position, additional)
    if major == 0:
        if argument > _MAXIMUM_ULONG_AS_LONG:
            raise _NotCbor()
        return ("int", argument), position
    if major == 1:
        if argument > _MAXIMUM_ULONG_AS_LONG:
            raise _NotCbor()
        return ("int", -1 - argument), position
    if major in (2, 3):
        if argument > len(data) - position:
            raise _NotCbor()
        content = data[position:position + argument]
        if major == 2:
            return ("bytes", content), position + argument
        try:
            return ("text", content.decode("utf-8")), position + argument
        except UnicodeDecodeError:
            raise _NotCbor() from None
    if major == 6:
        return _cbor_item(data, position, depth + 1)
    if argument > len(data) - position:
        raise _NotCbor()
    if major == 4:
        for _ in range(argument):
            _, position = _cbor_item(data, position, depth + 1)
        return ("other", None), position
    entries = {}
    for _ in range(argument):
        key, position = _cbor_item(data, position, depth + 1)
        if key[0] not in ("int", "text") or key in entries:
            raise _NotCbor()
        value, position = _cbor_item(data, position, depth + 1)
        entries[key] = value
    return ("map", entries), position


def _cbor_argument(data: bytes, position: int, additional: int):
    if additional < 24:
        return additional, position
    width = {24: 1, 25: 2, 26: 4, 27: 8}.get(additional)
    if width is None or position + width > len(data):
        raise _NotCbor()
    return int.from_bytes(data[position:position + width], "big"), position + width

