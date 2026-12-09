"""Content signatures (bam.protocol's spec/content-signature.md).

Checks that a post, a photo or a video came from an account, from its exact bytes and a BAMCSE1 envelope. This
mirrors bam.protocol's ContentSignatureVerifier: one entry point runs steps 1 to 3 and then hands the certificates to
the caller's rules for step 4.

Every part of an envelope comes from anyone, so nothing here reads ASN.1 recursively: certificates are read element
by element, a fixed number of levels deep, and every length is checked against what holds it.
"""
import base64
import calendar
import hashlib
import re
from dataclasses import dataclass, field
from typing import Optional, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

CONTENT_TAG = "BAM-CONTENT-1"
ENVELOPE_MAGIC = "BAMCSE1"
INLINE_PREFIX = "bam-signature:"
CHAIN_REF_OID = "1.3.6.1.4.1.64015.1.1"
MALFORMED_CERTIFICATE = "MalformedCertificate"

MAXIMUM_PART_BYTES = 65536
MAXIMUM_RECEIPTS = 8
MAXIMUM_ENVELOPE_BYTES = 262144


class Refusal:
    """The refusal codes, in the order the verifier reaches them. ``NONE`` means it verified."""

    NONE = "None"
    MALFORMED_ENVELOPE = "MalformedEnvelope"
    ENVELOPE_TOO_LARGE = "EnvelopeTooLarge"
    MALFORMED_PAYLOAD = "MalformedPayload"
    CONTENT_MISMATCH = "ContentMismatch"
    NON_CANONICAL_SIGNATURE = "NonCanonicalSignature"
    BAD_SIGNATURE = "BadSignature"
    CERTIFICATE_REFUSED = "CertificateRefused"
    ACCOUNT_MISMATCH = "AccountMismatch"


_REQUIRED_PARTS = 4
_PROCESS_KEY_KIND = 1
_MAXIMUM_INTEGER = 2 ** 53 - 1
_FIELDS = ("account", "type", "length", "sha256", "signed")
_TYPE_PUNCTUATION = "!#$&-^_.+"
_MAGIC = ENVELOPE_MAGIC.encode("ascii")
_PREFIX = INLINE_PREFIX.encode("ascii")
# An OID arc longer than this many base-128 bytes (224 bits) is refused, so reading stays linear in the certificate's
# size (bam.js#34 review). The longest arcs in use, 2.25.<uuid>, take 19.
_MAXIMUM_ARC_BYTES = 32
_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_HALF_ORDER = _ORDER >> 1
# ecdsa-with-SHA256 with its parameters absent: the only signature algorithm a certificate here may declare.
_ECDSA_WITH_SHA256 = bytes.fromhex("300a06082a8648ce3d040302")
# The named-curve P-256 SubjectPublicKeyInfo up to its 65-byte uncompressed point: the one form a key may take.
_SPKI_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004")
_BASE64URL = re.compile(rb"[A-Za-z0-9_-]+")
# The longest base64url an envelope at MAXIMUM_ENVELOPE_BYTES takes; a longer signature line is refused unread.
_MAXIMUM_INLINE_CHARACTERS = -(-MAXIMUM_ENVELOPE_BYTES * 4 // 3)
_HEX64 = re.compile(r"[0-9a-f]{64}")
_DIGITS = re.compile(r"[0-9]+")


class ContentSignatureError(ValueError):
    """Why an envelope or a payload wasn't read; ``refusal`` is one of :class:`Refusal`."""

    def __init__(self, refusal: str, message: str):
        super().__init__(message)
        self.refusal = refusal


@dataclass(frozen=True)
class Envelope:
    payload: bytes
    signature: bytes
    process_certificate: bytes
    device_certificate: bytes
    receipts: tuple


@dataclass(frozen=True)
class Payload:
    account_id: str
    type: str
    length: int
    sha256: str
    signed: int


@dataclass(frozen=True)
class ChainRef:
    account_id: str
    seq: int
    envelope_hash: str


@dataclass(frozen=True)
class Extension:
    oid: str
    critical: bool
    value: bytes


@dataclass(frozen=True)
class Certificate:
    """What step 3 reads from a certificate: its SubjectPublicKeyInfo bytes and its extensions."""

    spki: bytes
    extensions: tuple


@dataclass(frozen=True)
class InlineRead:
    """A text split at its inline signature: kind is ``None``, ``Malformed`` or ``Signed``."""

    kind: str
    content: bytes
    envelope: bytes


@dataclass(frozen=True)
class CertificateCheck:
    """What steps 1 to 3 established, for the certificate and chain rules. The certificates are DER bytes."""

    envelope: Envelope
    payload: Payload
    process_certificate: bytes
    device_certificate: bytes
    process_chain_ref: ChainRef


@dataclass(frozen=True)
class CertificateVerdict:
    """What the rules decided: accepted with a reference time, or refused with their own code."""

    accepted: bool
    reference_time: Optional[int] = None
    time_from_receipt: bool = False
    code: Optional[str] = None
    message: Optional[str] = None

    @staticmethod
    def accept(reference_time: int, time_from_receipt: bool) -> "CertificateVerdict":
        return CertificateVerdict(True, reference_time, time_from_receipt)

    @staticmethod
    def refuse(code: str, message: str) -> "CertificateVerdict":
        if not code or not code.strip():
            raise ValueError("A refusal has a code.")
        return CertificateVerdict(False, code=code, message=message)


class _RulesNotPorted:
    def check(self, check: CertificateCheck) -> CertificateVerdict:
        return CertificateVerdict.refuse("RulesNotPorted", "The certificate and chain rules are not checked here, so this proves nothing about the account.")


class CertificateRules(Protocol):
    """Step 4: the certificate and chain rules, as bam.protocol's IContentCertificateRules."""

    def check(self, check: CertificateCheck) -> CertificateVerdict:
        ...


@dataclass(frozen=True)
class ContentSignatureResult:
    """The outcome. A refusal names the first step that failed; the payload is there once it decoded, but nothing
    vouches for it unless ``verified``. ``reference_time`` is Unix seconds."""

    refusal: str
    message: Optional[str] = None
    certificate_code: Optional[str] = None
    payload: Optional[Payload] = None
    reference_time: Optional[int] = None
    time_from_receipt: bool = False

    @property
    def verified(self) -> bool:
        return self.refusal == Refusal.NONE

    @property
    def account_id(self) -> Optional[str]:
        return self.payload.account_id if self.verified and self.payload else None

    @property
    def type(self) -> Optional[str]:
        return self.payload.type if self.verified and self.payload else None


def decode_envelope(encoded: bytes) -> Envelope:
    """Reads a BAMCSE1 envelope. Raises :class:`ContentSignatureError` with EnvelopeTooLarge or MalformedEnvelope."""
    if not isinstance(encoded, (bytes, bytearray)):
        raise TypeError("An envelope is bytes.")
    encoded = bytes(encoded)
    if len(encoded) > MAXIMUM_ENVELOPE_BYTES:
        raise ContentSignatureError(Refusal.ENVELOPE_TOO_LARGE, "The envelope is larger than %d bytes." % MAXIMUM_ENVELOPE_BYTES)

    def malformed(message: str) -> ContentSignatureError:
        return ContentSignatureError(Refusal.MALFORMED_ENVELOPE, message)

    if len(encoded) < len(_MAGIC) + 1 or not encoded.startswith(_MAGIC):
        raise malformed("The envelope doesn't start with %s." % ENVELOPE_MAGIC)
    if encoded[len(_MAGIC)] != _PROCESS_KEY_KIND:
        raise malformed("Kind %d is not one version 1 defines." % encoded[len(_MAGIC)])
    parts = []
    position = len(_MAGIC) + 1
    while position < len(encoded):
        if len(parts) == _REQUIRED_PARTS + MAXIMUM_RECEIPTS:
            raise malformed("An envelope has at most %d parts." % (_REQUIRED_PARTS + MAXIMUM_RECEIPTS))
        if len(encoded) - position < 4:
            raise malformed("Bytes after the last part.")
        declared = int.from_bytes(encoded[position:position + 4], "big")
        position += 4
        if declared == 0 or declared > MAXIMUM_PART_BYTES:
            raise malformed("Part %d declares %d bytes; every part is 1 to %d." % (len(parts) + 1, declared, MAXIMUM_PART_BYTES))
        if declared > len(encoded) - position:
            raise malformed("Part %d is cut short." % (len(parts) + 1))
        parts.append(encoded[position:position + declared])
        position += declared
    if len(parts) < _REQUIRED_PARTS:
        raise malformed("An envelope has the payload, the signature and two certificates; this one has %d parts." % len(parts))
    return Envelope(parts[0], parts[1], parts[2], parts[3], tuple(parts[_REQUIRED_PARTS:]))


def decode_payload(encoded: bytes) -> Payload:
    """Reads a BAM-CONTENT-1 payload. Raises :class:`ContentSignatureError` with MalformedPayload for anything but the
    one encoding of valid fields."""
    if not isinstance(encoded, (bytes, bytearray)):
        raise TypeError("A payload is bytes.")
    encoded = bytes(encoded)

    def malformed(message: str) -> ContentSignatureError:
        return ContentSignatureError(Refusal.MALFORMED_PAYLOAD, message)

    try:
        text = encoded.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise malformed("The payload is not UTF-8.") from None
    lines = text.split("\n")
    if len(lines) != len(_FIELDS) + 1 or lines[0] != CONTENT_TAG:
        raise malformed("A payload is the tag %s and five fields, one per line." % CONTENT_TAG)
    values = []
    for index, name in enumerate(_FIELDS):
        line = lines[index + 1]
        if not line.startswith(name + ":"):
            raise malformed("Line %d must be the %s field." % (index + 2, name))
        values.append(line[len(name) + 1:])
    length = _decimal(values[2])
    signed = _decimal(values[4])
    if length is None or signed is None:
        raise malformed("length and signed are decimal integers with no sign and no leading zero.")
    payload = Payload(values[0], values[1], length, values[3], signed)
    problem = _payload_problem(payload)
    if problem:
        raise malformed(problem)
    # Every rule above is about characters, so this only catches a reading that isn't the one encoding.
    if encode_payload(payload) != encoded:
        raise malformed("The payload is not the one encoding of its fields.")
    return payload


def encode_payload(payload: Payload) -> bytes:
    """Writes a payload's one encoding. Raises ValueError when a field is outside its rule."""
    problem = _payload_problem(payload)
    if problem:
        raise ValueError(problem)
    return "\n".join((CONTENT_TAG, "account:" + payload.account_id, "type:" + payload.type, "length:%d" % payload.length,
                      "sha256:" + payload.sha256, "signed:%d" % payload.signed)).encode("utf-8")


def is_media_type(value: str) -> bool:
    """Whether a string is a media type the payload's ``type`` field allows: lowercase type/subtype, no parameters."""
    if not isinstance(value, str) or len(value) < 3 or len(value) > 127:
        return False
    slash = value.find("/")
    if slash <= 0 or slash != value.rfind("/") or slash == len(value) - 1:
        return False
    if not _is_lower_alphanumeric(value[0]) or not _is_lower_alphanumeric(value[slash + 1]):
        return False
    return all(c == "/" or _is_lower_alphanumeric(c) or c in _TYPE_PUNCTUATION for c in value)


def read_inline(text: bytes) -> InlineRead:
    """Splits a text that may end with an inline signature line.

    ``kind`` is ``None`` (no signature line; ``content`` is the whole text), ``Malformed`` (the line isn't strict
    base64url), ``TooLarge`` (longer than any envelope's base64url, refused unread) or ``Signed``.
    """
    if not isinstance(text, (bytes, bytearray)):
        raise TypeError("A text is its bytes.")
    text = bytes(text)
    last_line_feed = text.rfind(b"\n")
    start = last_line_feed + 1
    if last_line_feed < 0 or not text.startswith(_PREFIX, start):
        return InlineRead("None", text, b"")
    content = text[:last_line_feed]
    # bytes.rstrip runs at C speed; the prefix has no whitespace, so it can't eat into it.
    encoded = text[start + len(_PREFIX):].rstrip(b" \t\r")
    # Strictness first, so a line that isn't strict base64url is Malformed however long it is (spec "Carrying it",
    # C# and bam.js); only a strict line past the cap is TooLarge. A group's unused bits depend only on that group,
    # so checking the final partial group alone is exact.
    tail = len(encoded) % 4
    if (not encoded or tail == 1 or not _BASE64URL.fullmatch(encoded)
            or (tail and _strict_base64url(encoded[-tail:]) is None)):
        return InlineRead("Malformed", content, b"")
    if len(encoded) > _MAXIMUM_INLINE_CHARACTERS:
        return InlineRead("TooLarge", content, b"")
    envelope = _strict_base64url(encoded)
    return InlineRead("Malformed", content, b"") if envelope is None else InlineRead("Signed", content, envelope)


def is_canonical_signature(der: bytes) -> bool:
    """Whether a DER ECDSA signature is strict DER with both integers in range and a low S (s <= n/2)."""
    if not isinstance(der, (bytes, bytearray)) or len(der) < 8 or der[0] != 0x30 or der[1] >= 0x80 or der[1] != len(der) - 2:
        return False
    r = _signature_integer(der, 2)
    if r is None:
        return False
    s = _signature_integer(der, r[1])
    return s is not None and s[1] == len(der) and r[0] < _ORDER and s[0] <= _HALF_ORDER


def read_certificate(part: bytes) -> Optional[Certificate]:
    """Reads exactly one DER X.509 certificate, flat, the way the verifier needs it, or returns None.

    This checks the certificate's shape for steps 3 and 4; it is not X.509 validation (no signature, issuer, dates or key
    checks), so the certificate rules must re-check whatever they rely on. It is stricter inside tbsCertificate than
    bam.protocol's C# verifier, which leaves that to its platform's loader: a known divergence, which bam.protocol#202
    moves into the spec.

    The outer structure is DER with minimal lengths and nothing after it, ecdsa-with-SHA256 is declared with no
    parameters both outside and inside tbsCertificate, and every field of tbsCertificate down to its extensions reads
    as DER.
    """
    if not isinstance(part, (bytes, bytearray)):
        raise TypeError("A certificate is bytes.")
    part = bytes(part)
    try:
        outer = _element(part, 0, len(part))
        if outer.tag != 0x30 or outer.end != len(part):
            return None
        tbs = _element(part, outer.start, outer.end)
        if tbs.tag != 0x30:
            return None
        algorithm = _element(part, tbs.end, outer.end)
        if part[algorithm.offset:algorithm.end] != _ECDSA_WITH_SHA256:
            return None
        signature_value = _element(part, algorithm.end, outer.end)
        if signature_value.tag != 0x03 or signature_value.end != outer.end or not _is_der_bit_string(part, signature_value):
            return None
        return _read_tbs(part, tbs)
    except _NotDer:
        return None


def decode_chain_ref(value: bytes) -> Optional[ChainRef]:
    """Reads a chainRef extension's value, or returns None when it isn't strict DER of one."""
    if not isinstance(value, (bytes, bytearray)):
        raise TypeError("A chainRef value is bytes.")
    value = bytes(value)
    try:
        outer = _element(value, 0, len(value))
        if outer.tag != 0x30 or outer.end != len(value):
            return None
        account = _element(value, outer.start, outer.end)
        seq = _element(value, account.end, outer.end)
        digest = _element(value, seq.end, outer.end)
        if digest.end != outer.end or account.tag != 0x04 or seq.tag != 0x02 or digest.tag != 0x04:
            return None
        if account.end - account.start != 32 or digest.end - digest.start != 32:
            return None
        number = _der_integer(value[seq.start:seq.end])
        if number is None or number < 0 or number > _MAXIMUM_INTEGER:
            return None
        return ChainRef(value[account.start:account.end].hex(), number, value[digest.start:digest.end].hex())
    except _NotDer:
        return None


def chain_ref_of(certificate: Certificate):
    """A certificate's chainRef: exactly one extension with the chainRef OID, marked critical, whose value decodes.

    Returns ``(chain_ref, None)`` or ``(None, error)``.
    """
    found = [extension for extension in certificate.extensions if extension.oid == CHAIN_REF_OID]
    if not found:
        return None, "The certificate has no chainRef extension."
    if len(found) > 1:
        return None, "The certificate has more than one chainRef extension."
    if not found[0].critical:
        return None, "The chainRef extension is not marked critical."
    chain_ref = decode_chain_ref(found[0].value)
    return (chain_ref, None) if chain_ref else (None, "The chainRef is not DER of an account id, a seq and an envelope hash.")


RULES_NOT_PORTED: CertificateRules = _RulesNotPorted()
"""Step 4 for a page that can only show steps 1 to 3: refuses every envelope with the code ``RulesNotPorted``, so nothing
reads as verified. Pass it rather than rules that accept."""


def verify_content(content: bytes, envelope: bytes, rules: CertificateRules) -> ContentSignatureResult:
    """Verifies a detached signature over some content: the content's exact bytes, and the envelope's (a .bamsig).

    Steps 1 to 3 do not establish the account. Whoever makes a process certificate writes its chainRef, so they prove
    only that some key signed the payload and that a certificate claims the payload's account. ``verified`` and
    ``account_id`` mean the account signed only when ``rules.check`` proves the process certificate chains, through the
    device certificate, to that account's key chain. Rules that accept without that check make every forged post
    verify; never accept by default, and use :data:`RULES_NOT_PORTED` where the rules aren't available.
    """
    if not isinstance(content, (bytes, bytearray)) or not isinstance(envelope, (bytes, bytearray)):
        raise TypeError("The content and the envelope are bytes.")
    if rules is None or not callable(getattr(rules, "check", None)):
        raise TypeError("The rules have a check method.")
    content = bytes(content)
    # 1. The envelope and payload decode.
    try:
        decoded = decode_envelope(envelope)
        payload = decode_payload(decoded.payload)
    except ContentSignatureError as error:
        return ContentSignatureResult(error.refusal, str(error))
    # 2. The content matches.
    if len(content) != payload.length or hashlib.sha256(content).hexdigest() != payload.sha256:
        return ContentSignatureResult(Refusal.CONTENT_MISMATCH, "These bytes are not the content that was signed.", payload=payload)
    # 3. The signature verifies under the process certificate's key.
    if not is_canonical_signature(decoded.signature):
        return ContentSignatureResult(Refusal.NON_CANONICAL_SIGNATURE, "The signature is not strict DER with a low S.", payload=payload)
    process = read_certificate(decoded.process_certificate)
    key = _process_key(process.spki) if process else None
    if key is None:
        return ContentSignatureResult(Refusal.BAD_SIGNATURE, "The process certificate is not exactly one DER X.509 certificate with a P-256 key.",
                                      payload=payload)
    try:
        key.verify(decoded.signature, decoded.payload, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return ContentSignatureResult(Refusal.BAD_SIGNATURE, "The signature doesn't verify over the payload under the process certificate's key.",
                                      payload=payload)
    # The account the payload names is the one the process certificate's chainRef names.
    chain_ref, error = chain_ref_of(process)
    if chain_ref is None:
        return ContentSignatureResult(Refusal.ACCOUNT_MISMATCH, "The process certificate names no account: " + error, payload=payload)
    if chain_ref.account_id != payload.account_id:
        return ContentSignatureResult(Refusal.ACCOUNT_MISMATCH, "The process certificate's chainRef names another account than the payload.",
                                      payload=payload)
    # 4. The certificates and the chain.
    if read_certificate(decoded.device_certificate) is None:
        return ContentSignatureResult(Refusal.CERTIFICATE_REFUSED, "The device certificate is not exactly one DER X.509 certificate.",
                                      MALFORMED_CERTIFICATE, payload)
    verdict = rules.check(CertificateCheck(decoded, payload, decoded.process_certificate, decoded.device_certificate, chain_ref))
    if not isinstance(verdict, CertificateVerdict) or verdict.accepted is not True:
        code = getattr(verdict, "code", None)
        code = code if isinstance(code, str) and code.strip() else "Refused"
        message = getattr(verdict, "message", None) or "The certificates or the chain were refused."
        return ContentSignatureResult(Refusal.CERTIFICATE_REFUSED, message, code, payload)
    if not _is_whole_number(verdict.reference_time) or verdict.reference_time is None:
        return ContentSignatureResult(Refusal.CERTIFICATE_REFUSED, "The rules accepted without a reference time in Unix seconds.", "NoReferenceTime", payload)
    return ContentSignatureResult(Refusal.NONE, payload=payload, reference_time=verdict.reference_time, time_from_receipt=verdict.time_from_receipt is True)


def verify_inline(text: bytes, rules: CertificateRules) -> Optional[ContentSignatureResult]:
    """Verifies a text that may end with an inline signature line. Returns None when it has none."""
    read = read_inline(text)
    if read.kind == "None":
        return None
    if read.kind == "Malformed":
        return ContentSignatureResult(Refusal.MALFORMED_ENVELOPE, "The signature line is not strict base64url.")
    if read.kind == "TooLarge":
        return ContentSignatureResult(Refusal.ENVELOPE_TOO_LARGE, "The signature line is longer than any envelope's base64url.")
    return verify_content(read.content, read.envelope, rules)


class _NotDer(Exception):
    pass


@dataclass(frozen=True)
class _Element:
    tag: int
    offset: int
    start: int
    end: int


def _element(data: bytes, offset: int, limit: int) -> _Element:
    """One DER element's header inside [offset, limit): a one-byte tag and a minimal definite length."""
    if offset + 2 > limit:
        raise _NotDer()
    tag = data[offset]
    if tag & 0x1F == 0x1F:
        raise _NotDer()
    length = data[offset + 1]
    start = offset + 2
    if length == 0x80:
        raise _NotDer()
    if length > 0x80:
        count = length & 0x7F
        if count > 3 or start + count > limit or data[start] == 0:
            raise _NotDer()
        length = int.from_bytes(data[start:start + count], "big")
        if length < 0x80:
            raise _NotDer()
        start += count
    if length > limit - start:
        raise _NotDer()
    return _Element(tag, offset, start, start + length)


def _read_tbs(part: bytes, tbs: _Element) -> Optional[Certificate]:
    following = _element(part, tbs.start, tbs.end)
    if following.tag == 0xA0:
        version = _element(part, following.start, following.end)
        if version.tag != 0x02 or version.end != following.end:
            return None
        number = _der_integer(part[version.start:version.end])
        # version is DEFAULT v1, so DER leaves an explicit v1 (0) out: only 1 (v2) and 2 (v3) may be written.
        if number not in (1, 2):
            return None
        following = _element(part, following.end, tbs.end)
    if following.tag != 0x02 or _der_integer(part[following.start:following.end]) is None:
        return None
    algorithm = _element(part, following.end, tbs.end)
    if part[algorithm.offset:algorithm.end] != _ECDSA_WITH_SHA256:
        return None
    issuer = _element(part, algorithm.end, tbs.end)
    if not _is_name(part, issuer):
        return None
    validity = _element(part, issuer.end, tbs.end)
    if not _is_validity(part, validity):
        return None
    subject = _element(part, validity.end, tbs.end)
    if not _is_name(part, subject):
        return None
    spki = _element(part, subject.end, tbs.end)
    if not _is_subject_public_key_info(part, spki):
        return None
    position = spki.end
    extensions: tuple = ()
    last = 0
    while position < tbs.end:
        item = _element(part, position, tbs.end)
        # The unique ids are IMPLICIT BIT STRINGs, so primitive in DER; extensions are an explicit [3].
        order = {0x81: 1, 0x82: 2, 0xA3: 3}.get(item.tag)
        if not order or order <= last:
            return None
        last = order
        if order != 3 and not _is_der_bit_string(part, item):
            return None
        if order == 3:
            read = _read_extensions(part, item)
            if read is None:
                return None
            extensions = read
        position = item.end
    return Certificate(part[spki.offset:spki.end], extensions)


def _read_extensions(part: bytes, explicit: _Element) -> Optional[tuple]:
    sequence = _element(part, explicit.start, explicit.end)
    if sequence.tag != 0x30 or sequence.end != explicit.end or sequence.start == sequence.end:
        return None
    extensions = []
    position = sequence.start
    while position < sequence.end:
        extension = _element(part, position, sequence.end)
        if extension.tag != 0x30:
            return None
        oid = _element(part, extension.start, extension.end)
        if oid.tag != 0x06:
            return None
        item = _element(part, oid.end, extension.end)
        critical = False
        if item.tag == 0x01:
            # DER leaves out a FALSE critical (its default), so a BOOLEAN here is one byte of 0xff.
            if item.end - item.start != 1 or part[item.start] != 0xFF:
                return None
            critical = True
            item = _element(part, item.end, extension.end)
        if item.tag != 0x04 or item.end != extension.end:
            return None
        name = _oid_text(part[oid.start:oid.end])
        if name is None:
            return None
        extensions.append(Extension(name, critical, part[item.start:item.end]))
        position = extension.end
    return tuple(extensions)


def _is_name(part: bytes, name: _Element) -> bool:
    """A Name: a SEQUENCE of SETs, each of SEQUENCEs holding an OID and one primitive value. Read three levels, flat."""
    if name.tag != 0x30:
        return False
    position = name.start
    while position < name.end:
        rdn = _element(part, position, name.end)
        if rdn.tag != 0x31 or rdn.start == rdn.end:
            return False
        inner = rdn.start
        while inner < rdn.end:
            pair = _element(part, inner, rdn.end)
            if pair.tag != 0x30:
                return False
            kind = _element(part, pair.start, pair.end)
            value = _element(part, kind.end, pair.end)
            if kind.tag != 0x06 or value.end != pair.end or value.tag & 0x20 or _oid_text(part[kind.start:kind.end]) is None:
                return False
            inner = pair.end
        position = rdn.end
    return True


def _is_validity(part: bytes, validity: _Element) -> bool:
    if validity.tag != 0x30:
        return False
    not_before = _element(part, validity.start, validity.end)
    not_after = _element(part, not_before.end, validity.end)
    return not_after.end == validity.end and _is_time(part, not_before) and _is_time(part, not_after)


def _is_time(part: bytes, time: _Element) -> bool:
    """A Time as RFC 5280 has it in DER: UTCTime YYMMDDHHMMSSZ or GeneralizedTime YYYYMMDDHHMMSSZ, a real date."""
    length = time.end - time.start
    if not ((time.tag == 0x17 and length == 13) or (time.tag == 0x18 and length == 15)) or part[time.end - 1] != 0x5A:
        return False
    digits = part[time.start:time.end - 1]
    if not all(0x30 <= byte <= 0x39 for byte in digits):
        return False
    text = digits.decode("ascii")
    year = 2000 + int(text[:2]) if time.tag == 0x17 else int(text[:4])
    tail = text[-10:]
    month, day, hour, minute, second = (int(tail[offset:offset + 2]) for offset in (0, 2, 4, 6, 8))
    if not 1 <= month <= 12 or hour > 23 or minute > 59 or second > 59 or year < 1:
        return False
    return 1 <= day <= calendar.monthrange(year, month)[1]


def _is_subject_public_key_info(part: bytes, spki: _Element) -> bool:
    """SubjectPublicKeyInfo's shape: SEQUENCE { AlgorithmIdentifier SEQUENCE { OID, optional parameters }, BIT STRING }."""
    if spki.tag != 0x30:
        return False
    algorithm = _element(part, spki.start, spki.end)
    key = _element(part, algorithm.end, spki.end)
    if algorithm.tag != 0x30 or key.tag != 0x03 or key.end != spki.end or not _is_der_bit_string(part, key):
        return False
    oid = _element(part, algorithm.start, algorithm.end)
    if oid.tag != 0x06 or _oid_text(part[oid.start:oid.end]) is None:
        return False
    return oid.end == algorithm.end or _element(part, oid.end, algorithm.end).end == algorithm.end


def _is_der_bit_string(part: bytes, bit_string: _Element) -> bool:
    if bit_string.start == bit_string.end:
        return False
    unused = part[bit_string.start]
    if unused > 7 or (unused > 0 and bit_string.end - bit_string.start == 1):
        return False
    return unused == 0 or part[bit_string.end - 1] & ((1 << unused) - 1) == 0


def _der_integer(contents: bytes) -> Optional[int]:
    """A DER INTEGER's contents as a signed int, or None when not minimal."""
    if not contents:
        return None
    if len(contents) > 1 and ((contents[0] == 0x00 and not contents[1] & 0x80) or (contents[0] == 0xFF and contents[1] & 0x80)):
        return None
    return int.from_bytes(contents, "big", signed=True)


def _oid_text(contents: bytes) -> Optional[str]:
    """An OID's dotted text from its contents, or None when the arcs aren't minimal base-128."""
    if not contents or contents[-1] & 0x80:
        return None
    arcs = []
    value = 0
    first = True
    arc_bytes = 0
    for byte in contents:
        if value == 0 and byte == 0x80:
            return None
        arc_bytes += 1
        if arc_bytes > _MAXIMUM_ARC_BYTES:
            return None
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            if first:
                top = 0 if value < 40 else 1 if value < 80 else 2
                arcs.extend((top, value - top * 40))
                first = False
            else:
                arcs.append(value)
            value = 0
            arc_bytes = 0
    return ".".join(str(arc) for arc in arcs)


def _signature_integer(der: bytes, position: int):
    """An ECDSA-Sig-Value integer: positive, minimal, 1 to 33 bytes, not zero. Returns (value, end) or None."""
    if position + 2 > len(der) or der[position] != 0x02:
        return None
    length = der[position + 1]
    start = position + 2
    if length == 0 or length > 33 or start + length > len(der):
        return None
    if der[start] & 0x80 or (der[start] == 0 and (length == 1 or not der[start + 1] & 0x80)):
        return None
    value = int.from_bytes(der[start:start + length], "big")
    return None if value == 0 else (value, start + length)


def _process_key(spki: bytes) -> Optional[ec.EllipticCurvePublicKey]:
    """The process certificate's key, only when it is the canonical 91-byte P-256 SubjectPublicKeyInfo on the curve."""
    if len(spki) != len(_SPKI_PREFIX) + 64 or not spki.startswith(_SPKI_PREFIX):
        return None
    try:
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), spki[len(_SPKI_PREFIX) - 1:])
    except ValueError:
        return None


def _strict_base64url(text: bytes) -> Optional[bytes]:
    """Strict base64url, at C speed: the alphabet only, no padding, a length that isn't 1 mod 4, and the one encoding
    of its bytes (the final character's unused bits zero), which the re-encode compare checks."""
    # fullmatch must run before urlsafe_b64decode, which discards characters outside the alphabet instead of refusing.
    if not text or len(text) % 4 == 1 or not _BASE64URL.fullmatch(text):
        return None
    decoded = base64.urlsafe_b64decode(text + b"=" * (-len(text) % 4))
    return decoded if base64.urlsafe_b64encode(decoded).rstrip(b"=") == text else None


def _decimal(text: str) -> Optional[int]:
    if not text or len(text) > 19 or (len(text) > 1 and text[0] == "0") or not _DIGITS.fullmatch(text) or not text.isascii():
        return None
    value = int(text)
    return None if value > 2 ** 63 - 1 else value


def _payload_problem(payload: Payload) -> Optional[str]:
    if not isinstance(payload.account_id, str) or not _HEX64.fullmatch(payload.account_id):
        return "account is 64 lowercase hex digits."
    if not is_media_type(payload.type):
        return 'type is a lowercase media type with no parameters (spec/content-signature.md, "Payload").'
    if not _is_whole_number(payload.length):
        return "length is 0 to 2^53 - 1."
    if not isinstance(payload.sha256, str) or not _HEX64.fullmatch(payload.sha256):
        return "sha256 is 64 lowercase hex digits."
    if not _is_whole_number(payload.signed):
        return "signed is 0 to 2^53 - 1 Unix seconds."
    return None


def _is_whole_number(value) -> bool:
    """0 to 2^53 - 1, as an int (a bool is not one)."""
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= _MAXIMUM_INTEGER


def _is_lower_alphanumeric(c: str) -> bool:
    return "a" <= c <= "z" or "0" <= c <= "9"
