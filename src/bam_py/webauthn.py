"""The WebAuthn pieces a recovery passkey's signature is checked with (bam.protocol's spec/account-key-chain.md,
"WebAuthn"; bam.protocol#251).

This mirrors bam.encryption's ``ClientData``, ``AuthenticatorData``, ``TaggedPayload.ChallengeFor`` and ``CoseKey`` as
the C# ``AccountKeyPasskeyCheck`` uses them, and bam.protocol's ``RelyingPartyPolicy``. Each reader says what is wrong
in words; the chain verifier turns that into the spec's refusal code.
"""
import hashlib
import hmac
import json
from dataclasses import dataclass
from typing import Iterable, Mapping, Optional, Tuple

from cryptography.hazmat.primitives.asymmetric import ec

from .account_key_entry import _WHITE_SPACE, Level, _cbor_item, _cose_key_problem, _NotCbor, is_rp_id
from .encoding import b64url_encode

TYPE_GET = "webauthn.get"
TYPE_CREATE = "webauthn.create"

FLAG_USER_PRESENT = 0x01
FLAG_USER_VERIFIED = 0x04
FLAG_ATTESTED_CREDENTIAL = 0x40
FLAG_EXTENSIONS = 0x80

AUTHENTICATOR_HEADER_BYTES = 37
# System.Text.Json's Utf8JsonReader, which the C# check reads clientDataJSON with, refuses a 65th nested container.
_MAXIMUM_JSON_DEPTH = 64
# Newtonsoft, which reads it next, refuses an integer literal longer than this, sign included.
_MAXIMUM_INTEGER_CHARACTERS = 380
_ES256 = -7


def rp_tag(salt: bytes, rp_id: str) -> str:
    """A recovery passkey's ``rptag``: HMAC-SHA256(salt, RP id), lowercase hex, as its ``add-recovery`` carries it."""
    return hmac.new(bytes(salt), rp_id.encode("ascii"), hashlib.sha256).hexdigest()


def challenge_for(payload: bytes) -> str:
    """The WebAuthn challenge that signs a payload: base64url, without padding, of its SHA-256."""
    return b64url_encode(hashlib.sha256(bytes(payload)).digest())


@dataclass(frozen=True)
class ClientData:
    """The members of clientDataJSON the check reads."""

    type: str
    challenge: str
    origin: str
    cross_origin: bool


def read_client_data(raw: bytes) -> Tuple[Optional[ClientData], Optional[str]]:
    """Reads clientDataJSON in its one form: strict UTF-8, one JSON object, no member repeated in any object, and
    string ``type``, ``challenge`` and ``origin``, with ``crossOrigin`` absent, null or a boolean.

    Returns the client data, or None and why not.
    """
    problem = _strict_json_problem(raw)
    if problem is not None:
        return None, "clientDataJSON " + problem
    members = _loads(bytes(raw).decode("utf-8"))
    values = [members.get(name) for name in ("type", "challenge", "origin")]
    if any(not isinstance(value, str) or value == "" for value in values):
        return None, "clientDataJSON is missing type, challenge or origin, or one of them is not a string."
    cross_origin = members.get("crossOrigin")
    if cross_origin is not None and not isinstance(cross_origin, bool):
        return None, "clientDataJSON crossOrigin is not a boolean."
    return ClientData(values[0], values[1], values[2], bool(cross_origin)), None


@dataclass(frozen=True)
class AuthenticatorData:
    """An assertion's authenticatorData: the RP id hash, the flags and the sign count."""

    rp_id_hash: bytes
    flags: int
    sign_count: int
    extensions_are_a_map: bool

    @property
    def user_present(self) -> bool:
        return bool(self.flags & FLAG_USER_PRESENT)

    @property
    def user_verified(self) -> bool:
        return bool(self.flags & FLAG_USER_VERIFIED)


def read_assertion_authenticator_data(raw: bytes) -> Tuple[Optional[AuthenticatorData], Optional[str]]:
    """Reads an assertion's authenticatorData: the 37-byte header, no attested credential, and an extension block,
    when the ED flag says there is one, that is one well-formed CBOR item running to the end.

    Returns the data, or None and why not. Whether the extensions are a map is left to the caller, in its order.
    """
    data = bytes(raw) if isinstance(raw, (bytes, bytearray)) else b""
    if len(data) < AUTHENTICATOR_HEADER_BYTES:
        return None, "authenticatorData is shorter than 37 bytes."
    flags = data[32]
    if flags & FLAG_ATTESTED_CREDENTIAL:
        return None, "An assertion's authenticatorData has no attested credential."
    position = AUTHENTICATOR_HEADER_BYTES
    if flags & FLAG_EXTENSIONS:
        try:
            _, position = _cbor_item(data, position, 0)
        except _NotCbor:
            return None, "authenticatorData extensions are not valid CBOR."
    if position != len(data):
        return None, "authenticatorData has %d trailing bytes." % (len(data) - position)
    extensions_are_a_map = not flags & FLAG_EXTENSIONS or data[AUTHENTICATOR_HEADER_BYTES] >> 5 == 5
    return AuthenticatorData(data[:32], flags, int.from_bytes(data[33:37], "big"), extensions_are_a_map), None


def recovery_public_key(cose_key: bytes) -> Optional[ec.EllipticCurvePublicKey]:
    """The public key of a COSE_Key a recovery passkey may sign with (EC2, ES256, P-256, a point on the curve), or None."""
    if _cose_key_problem(cose_key) is not None:
        return None
    entries = _cbor_item(bytes(cose_key), 0, 0)[0][1]
    if entries.get(("int", 3)) != ("int", _ES256):
        return None
    x, y = entries[("int", -2)][1], entries[("int", -3)][1]
    try:
        return ec.EllipticCurvePublicNumbers(int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1()).public_key()
    except ValueError:
        return None


def is_supported_recovery_key(cose_key: bytes) -> bool:
    """Whether an ``add-recovery`` may list this COSE_Key: ES256 on P-256, so the passkey can sign later."""
    return recovery_public_key(cose_key) is not None


@dataclass(frozen=True)
class RelyingPartyEntry:
    """One relying party: its RP id, and the origins a passkey assertion for it may come from."""

    rp_id: str
    origins: Tuple[str, ...]


class RelyingPartyPolicy:
    """The relying parties of a level: which RP ids a recovery passkey may be for, and from which origins.

    ``RelyingPartyPolicy.NONE`` allows none, so every passkey-signed entry is refused as RpIdNotAllowed. Build one for a
    level with :meth:`for_level`, which raises ValueError when an entry is out of form.
    """

    NONE: "RelyingPartyPolicy"

    def __init__(self, level: Optional[str], origins: Mapping[str, frozenset], _made_here=None):
        # Only for_level and NONE make one, as only they do in C#: a policy without a level then always allows nothing,
        # so it can't carry RP ids past the verifier's level check.
        if _made_here is not _MADE_HERE:
            raise TypeError("Make a policy with RelyingPartyPolicy.for_level, or use RelyingPartyPolicy.NONE.")
        self._level = level
        self._origins = dict(origins)

    @property
    def level(self) -> Optional[str]:
        """The level the policy is for, or None for NONE."""
        return self._level

    @staticmethod
    def for_level(level: str, entries: Iterable[RelyingPartyEntry]) -> "RelyingPartyPolicy":
        if level not in Level.ALL:
            raise ValueError("The level must be dev, test or prod.")
        origins = {}
        for entry in entries:
            if not isinstance(entry, RelyingPartyEntry) or not is_rp_id(entry.rp_id):
                raise ValueError("Every RP id must be a lowercase DNS name.")
            if isinstance(entry.origins, (str, bytes, bytearray)):
                raise ValueError("%s's origins must be a list of origins, never one string." % entry.rp_id)
            try:
                listed = tuple(entry.origins) if entry.origins is not None else ()
            except TypeError:
                raise ValueError("%s's origins must be a list of origins." % entry.rp_id) from None
            if not listed or any(not isinstance(origin, str) or _is_blank(origin) for origin in listed):
                raise ValueError("%s must have at least one origin, and no blank one." % entry.rp_id)
            if entry.rp_id in origins:
                raise ValueError("%s appears twice." % entry.rp_id)
            origins[entry.rp_id] = frozenset(listed)
        return RelyingPartyPolicy(level, origins, _MADE_HERE)

    def allows_rp_id(self, rp_id: str) -> bool:
        return isinstance(rp_id, str) and rp_id in self._origins

    def allows_origin(self, rp_id: str, origin: str) -> bool:
        return isinstance(rp_id, str) and isinstance(origin, str) and origin in self._origins.get(rp_id, ())


_MADE_HERE = object()
RelyingPartyPolicy.NONE = RelyingPartyPolicy(None, {}, _MADE_HERE)


def _is_blank(text: str) -> bool:
    return all(ord(character) in _WHITE_SPACE for character in text)


def _strict_json_problem(raw: bytes) -> Optional[str]:
    """Why bytes aren't one JSON object in its one form, or None: strict UTF-8, valid JSON, an object at the top, no
    member repeated in any object (parsers disagree on which copy wins), and at most 64 nested containers."""
    try:
        text = bytes(raw).decode("utf-8")
    except (UnicodeDecodeError, TypeError):
        return "is not UTF-8."
    if _too_deep(text):
        return "is not valid JSON."
    try:
        value = _loads(text)
    except _RepeatedMember:
        return "repeats a member."
    except (ValueError, RecursionError):
        return "is not valid JSON."
    return None if isinstance(value, dict) else "is not a JSON object."


class _RepeatedMember(ValueError):
    pass


class _Integer:
    """A JSON integer, kept as its text: never a str, so it can't pass as one, and never int(), so the answer doesn't
    depend on sys.int_max_str_digits."""

    def __init__(self, literal: str):
        self.literal = literal


def _loads(text: str):
    return json.loads(text, object_pairs_hook=_members, parse_constant=_no_constant, parse_int=_integer)


def _integer(literal: str) -> _Integer:
    if len(literal) > _MAXIMUM_INTEGER_CHARACTERS:
        raise ValueError("An integer is longer than %d characters." % _MAXIMUM_INTEGER_CHARACTERS)
    return _Integer(literal)


def _members(pairs):
    names = set()
    for name, _ in pairs:
        if name in names:
            raise _RepeatedMember()
        if any(0xD800 <= ord(character) <= 0xDFFF for character in name):
            raise ValueError("A member name holds a lone surrogate.")
        names.add(name)
    return dict(pairs)


def _no_constant(name):
    raise ValueError("%s is not JSON." % name)


def _too_deep(text: str) -> bool:
    depth, in_string, escaped = 0, False, False
    for character in text:
        if in_string:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                in_string = False
        elif character == '"':
            in_string = True
        elif character in "[{":
            depth += 1
            if depth > _MAXIMUM_JSON_DEPTH:
                return True
        elif character in "]}":
            depth -= 1
    return False
