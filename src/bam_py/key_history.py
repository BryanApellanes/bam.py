"""Key history documents (bam.protocol's spec/key-history.md).

A key repository publishes each account's chain as a JSON document: the raw envelopes, and a line per key for
people to read. A reader never trusts the lines. It verifies the envelopes from genesis, projects them, and refuses
a document whose head or lines say anything else.

This mirrors bam.protocol's C# ``KeyHistoryDocument``, ``KeyHistoryDocumentCodec``, ``KeyHistoryProjection`` and
``RepositoryLevel``.
"""
import base64
import json
import re
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urlsplit

from .account_key_chain import (
    DEFAULT_MAXIMUM_ENTRIES,
    AccountKeyChain,
    AccountKeyRole,
    AccountKeyState,
    AccountKeyStatusKind,
)
from .account_key_entry import (
    MAXIMUM_ACCOUNT_KEY_ENVELOPE_BYTES,
    Level,
    Protection,
    RemovalReason,
    account_key_envelope_hash,
    is_hex64,
    is_rp_id,
)
from .transport import _is_loopback

# The deepest nesting a document may have. A valid document needs four levels (document, keys, line, removal).
MAXIMUM_DOCUMENT_DEPTH = 8

_DOCUMENT_FIELDS = ("level", "accountId", "headSeq", "headHash", "envelopes", "keys")
_LINE_FIELDS = ("fingerprint", "role", "name", "protection", "addedSeq", "removal")
_REMOVAL_FIELDS = ("reason", "removedSeq", "compromisedSince")
_ROLES = (AccountKeyRole.DEVICE, AccountKeyRole.REQUEST)
_MAXIMUM_LONG = 2 ** 63 - 1
_MAXIMUM_ENVELOPE_TEXT = (MAXIMUM_ACCOUNT_KEY_ENVELOPE_BYTES + 2) // 3 * 4
_BASE64 = re.compile(r"[A-Za-z0-9+/]*={0,2}")


class KeyHistoryError(ValueError):
    """Why bytes aren't a key history document."""


@dataclass(frozen=True)
class KeyHistoryRemoval:
    """How a key left the account. ``removed_seq`` is the remove-device entry's seq; a later mark-compromised narrows
    ``reason`` and sets ``compromised_since`` but leaves it alone."""

    reason: str
    removed_seq: int
    compromised_since: Optional[int]


@dataclass(frozen=True)
class KeyHistoryLine:
    """One key's status at the head, for display."""

    fingerprint: str
    role: str
    name: str
    protection: str
    added_seq: int
    removal: Optional[KeyHistoryRemoval]


@dataclass(frozen=True)
class KeyHistoryDocument:
    """One account's published key history at one level: the envelopes, genesis first, and a line per key the chain
    ever listed, in the order it listed them."""

    level: str
    account_id: str
    head_seq: int
    head_hash: str
    envelopes: tuple
    keys: tuple


def encode_key_history(document: KeyHistoryDocument) -> bytes:
    """Writes a document as UTF-8 JSON, in the spellings the chain uses. Envelopes are standard base64 with padding."""
    def removal(item: Optional[KeyHistoryRemoval]):
        if item is None:
            return None
        return {"reason": item.reason, "removedSeq": item.removed_seq, "compromisedSince": item.compromised_since}

    value = {
        "level": document.level,
        "accountId": document.account_id,
        "headSeq": document.head_seq,
        "headHash": document.head_hash,
        "envelopes": [base64.b64encode(envelope).decode("ascii") for envelope in document.envelopes],
        "keys": [{"fingerprint": line.fingerprint, "role": line.role, "name": line.name, "protection": line.protection,
                  "addedSeq": line.added_seq, "removal": removal(line.removal)} for line in document.keys],
    }
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def decode_key_history(data: bytes, maximum_entries: int = DEFAULT_MAXIMUM_ENTRIES) -> KeyHistoryDocument:
    """Reads a document. Raises KeyHistoryError when it isn't JSON of the document's shape: a field missing, written
    twice or of the wrong type, a string that isn't valid text, nesting deeper than 8, more than ``maximum_entries``
    envelopes or an envelope over its limits, or more than twice that many key lines. Fields it doesn't know are
    ignored. A document that reads is not yet one to trust: nothing here verifies the envelopes."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("A document is bytes.")
    try:
        text = bytes(data).decode("utf-8")
    except UnicodeDecodeError:
        raise KeyHistoryError("The document has a string that isn't valid text.") from None
    if text.startswith("\ufeff"):
        text = text[1:]
    if _depth(text) > MAXIMUM_DOCUMENT_DEPTH:
        raise KeyHistoryError("The document is nested deeper than %d." % MAXIMUM_DOCUMENT_DEPTH)
    try:
        root = json.loads(text, object_pairs_hook=_Pairs, parse_constant=_not_json)
    except (ValueError, RecursionError):
        raise KeyHistoryError("The document isn't JSON.") from None
    if not _is_text(root):
        raise KeyHistoryError("The document has a string that isn't valid text.")
    return _read_document(root, maximum_entries)


class KeyHistoryProjection:
    """Turns a verified chain and its state into the document it should be published as, and compares documents."""

    def project(self, chain: AccountKeyChain, state: AccountKeyState) -> KeyHistoryDocument:
        """The document for a verified chain, at the level genesis names. Keys come in the order the chain listed
        them, each device key before its request key. Raises ValueError when the state isn't this chain's."""
        envelopes = chain.envelopes if isinstance(chain, AccountKeyChain) else tuple(chain)
        if len(envelopes) != state.head_seq + 1 or account_key_envelope_hash(envelopes[-1]) != state.head_hash:
            raise ValueError("The state isn't the state of this chain: its head differs.")
        keys = []
        for seq in range(state.head_seq + 1):
            device = state.device_listed_at(seq)
            if device is not None:
                keys.append(_line(state, device.device_fingerprint, device, seq))
                keys.append(_line(state, device.request_fingerprint, device, seq))
        return KeyHistoryDocument(state.level, state.account_id, state.head_seq, state.head_hash, tuple(envelopes), tuple(keys))

    @staticmethod
    def agrees(claimed: KeyHistoryDocument, projected: KeyHistoryDocument) -> bool:
        """Whether a document says what its envelopes verify to: the same level, account, head and key lines as the
        projection of those envelopes. The envelopes themselves aren't compared: the projection is made from them."""
        return (claimed.level == projected.level and claimed.account_id == projected.account_id
                and claimed.head_seq == projected.head_seq and claimed.head_hash == projected.head_hash
                and tuple(claimed.keys) == tuple(projected.keys))


@dataclass(frozen=True)
class RepositoryLevel:
    """Which key repository a reader trusts for a level, and whose receipts count there.

    ``level`` is dev, test or prod, with no default. ``base_uri`` is the repository's address, ending in ``/``:
    HTTPS, or HTTP to a loopback host for local work. ``trusted_receipt_domains`` is read by the receipt work in
    bam.protocol#199.
    """

    level: str
    base_uri: str
    trusted_receipt_domains: tuple = field(default=())

    def problem(self) -> Optional[str]:
        """Why this level can't be used, or None when it can."""
        if self.level not in Level.ALL:
            return "level must be dev, test or prod."
        uri = self.base_uri
        try:
            parts = urlsplit(uri) if isinstance(uri, str) else None
            port_ok = parts is not None and (parts.port is None or parts.port >= 0)
        except ValueError:
            parts, port_ok = None, False
        if parts is None or not parts.scheme or not parts.hostname or not port_ok or not parts.hostname.isascii():
            return "base_uri must be an absolute address."
        if not (parts.scheme == "https" or (parts.scheme == "http" and _is_loopback(parts.hostname))):
            return "base_uri must be HTTPS, or HTTP to a loopback host."
        if not (parts.path or "/").endswith("/") or "?" in uri or "#" in uri or "@" in parts.netloc:
            return "base_uri must end in / and carry no query, fragment or user info."
        domains = self.trusted_receipt_domains
        if isinstance(domains, str) or not all(is_rp_id(domain) for domain in domains):
            return "trusted_receipt_domains must be a list of lowercase domain names."
        return None

    def document_uri(self, account_id: str) -> str:
        """The address of an account's document. Raises ValueError unless the id is 64 lowercase hex digits, so
        nothing else ever reaches the path."""
        if not is_hex64(account_id):
            raise ValueError("An account id is 64 lowercase hex digits.")
        parts = urlsplit(self.base_uri)
        base = self.base_uri if parts.path else self.base_uri + "/"
        return base + "keys/" + account_id


def _line(state: AccountKeyState, fingerprint: str, device, seq: int) -> KeyHistoryLine:
    status = state.key_status_at(fingerprint)
    removal = None
    if status.kind == AccountKeyStatusKind.REMOVED and status.reason is not None and status.removed_seq is not None:
        removal = KeyHistoryRemoval(status.reason, status.removed_seq, status.compromised_since)
    return KeyHistoryLine(fingerprint, status.role, device.name, device.protection, seq, removal)


class _Pairs(list):
    """A JSON object as the pairs it was written with, so a repeated name can be seen."""


def _not_json(constant: str):
    raise ValueError("%s is not JSON." % constant)


def _depth(text: str) -> int:
    """The deepest nesting of arrays and objects, outside strings."""
    depth = deepest = 0
    in_string = escaped = False
    for c in text:
        if in_string:
            if escaped:
                escaped = False
            elif c == "\\":
                escaped = True
            elif c == '"':
                in_string = False
        elif c == '"':
            in_string = True
        elif c in "[{":
            depth += 1
            deepest = max(deepest, depth)
        elif c in "]}":
            depth -= 1
    return deepest


def _is_text(value) -> bool:
    """Whether every string, names included, is valid text: an escape can leave a lone surrogate."""
    if isinstance(value, str):
        try:
            value.encode("utf-8")
            return True
        except UnicodeEncodeError:
            return False
    if isinstance(value, _Pairs):
        return all(_is_text(name) and _is_text(item) for name, item in value)
    if isinstance(value, list):
        return all(_is_text(item) for item in value)
    return True


def _fields(value, names, what: str) -> dict:
    if not isinstance(value, _Pairs):
        raise KeyHistoryError(what + " must be a JSON object.")
    fields = {}
    for name, item in value:
        if name in names:
            if name in fields:
                raise KeyHistoryError("%s has %s twice." % (what, name))
            fields[name] = item
    for name in names:
        if name not in fields:
            raise KeyHistoryError("%s has no %s." % (what, name))
    return fields


def _seq(value) -> Optional[int]:
    return value if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= _MAXIMUM_LONG else None


def _read_document(root, maximum_entries: int) -> KeyHistoryDocument:
    fields = _fields(root, _DOCUMENT_FIELDS, "The document")
    level = fields["level"]
    if level not in Level.ALL:
        raise KeyHistoryError("level is not dev, test or prod.")
    if not is_hex64(fields["accountId"]) or not is_hex64(fields["headHash"]):
        raise KeyHistoryError("accountId and headHash must be 64 lowercase hex characters.")
    head_seq = _seq(fields["headSeq"])
    if head_seq is None:
        raise KeyHistoryError("headSeq must be a non-negative integer.")
    items = fields["envelopes"]
    if not isinstance(items, list) or isinstance(items, _Pairs):
        raise KeyHistoryError("envelopes must be an array.")
    if not 0 < len(items) <= maximum_entries:
        raise KeyHistoryError("envelopes must hold 1 to %d entries." % maximum_entries)
    envelopes = tuple(_envelope(item) for item in items)
    keys = fields["keys"]
    if not isinstance(keys, list) or isinstance(keys, _Pairs) or len(keys) > 2 * maximum_entries:
        raise KeyHistoryError("keys must be an array of at most %d lines." % (2 * maximum_entries))
    return KeyHistoryDocument(level, fields["accountId"], head_seq, fields["headHash"], envelopes,
                              tuple(_read_line(item) for item in keys))


def _envelope(item) -> bytes:
    if not isinstance(item, str) or len(item) > _MAXIMUM_ENVELOPE_TEXT:
        raise KeyHistoryError("Each envelope must be a base64 string of at most %d bytes." % MAXIMUM_ACCOUNT_KEY_ENVELOPE_BYTES)
    if not item.isascii() or _BASE64.fullmatch(item) is None or len(item) % 4:
        raise KeyHistoryError("Each envelope must be standard base64, with no spaces or line breaks.")
    envelope = base64.b64decode(item)
    if not 0 < len(envelope) <= MAXIMUM_ACCOUNT_KEY_ENVELOPE_BYTES:
        raise KeyHistoryError("Each envelope must be 1 to %d bytes." % MAXIMUM_ACCOUNT_KEY_ENVELOPE_BYTES)
    return envelope


def _read_line(item) -> KeyHistoryLine:
    fields = _fields(item, _LINE_FIELDS, "A key line")
    if not is_hex64(fields["fingerprint"]):
        raise KeyHistoryError("fingerprint must be 64 lowercase hex characters.")
    if fields["role"] not in _ROLES:
        raise KeyHistoryError("role is not device or request.")
    if not isinstance(fields["name"], str):
        raise KeyHistoryError("name must be a string.")
    if fields["protection"] not in Protection.ALL:
        raise KeyHistoryError("protection is not software, hardware or strongbox.")
    added_seq = _seq(fields["addedSeq"])
    if added_seq is None:
        raise KeyHistoryError("addedSeq must be a non-negative integer.")
    removal = None if fields["removal"] is None else _read_removal(fields["removal"])
    return KeyHistoryLine(fields["fingerprint"], fields["role"], fields["name"], fields["protection"], added_seq, removal)


def _read_removal(item) -> KeyHistoryRemoval:
    fields = _fields(item, _REMOVAL_FIELDS, "A removal")
    reason = fields["reason"]
    if reason not in RemovalReason.ALL:
        raise KeyHistoryError("reason is not retired or compromised.")
    removed_seq = _seq(fields["removedSeq"])
    if removed_seq is None:
        raise KeyHistoryError("removedSeq must be a non-negative integer.")
    since = fields["compromisedSince"]
    if since is not None and _seq(since) is None:
        raise KeyHistoryError("compromisedSince must be null or a non-negative integer.")
    if (reason == RemovalReason.COMPROMISED) != (since is not None):
        raise KeyHistoryError("A compromised removal has a compromisedSince time, and a retired one has none.")
    return KeyHistoryRemoval(reason, removed_seq, since)
