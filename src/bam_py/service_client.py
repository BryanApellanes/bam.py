"""Typed service clients built at run time from a bam-service-description/1 description.

A host that serves clients publishes each service's description at /clients/<service>.json, signed with a
BAM-CLIENT-STATEMENT-1 statement (client_statement). A client is built only from a description that passed that check:

    pins = FileHostPins("~/.bam/host-pins.json")         # the operator pins the host key
    pins.pin("https://api.contoso.com", "<fingerprint>")
    verified = fetch_service_description(actor, "SampleService", pins)
    sample = create_service_client(actor, verified)
    order = sample.GetOrder(number=42)                    # actor.invoke with Format "bam-wire/1"

create_service_client takes only a VerifiedServiceDescription, which fetch_service_description and
verify_service_description return. There is no path that builds a client from a parsed object.

Values travel in bam-wire/1: camelCase names, enums by name, flags as a list of names, decimal as text
(decimal.Decimal here, never float), 64-bit and wider integers as decimal text (int here), dates in ISO-8601 (datetime,
date and time here; Python keeps six digits of a second, so a seventh from .NET is dropped), bytes as padded base64.
Each described object type becomes a frozen dataclass and each enum a str Enum, under client.types.

A dateTime is written the way .NET's "O" format writes it. A UTC datetime (any time zone whose offset is zero) ends
in Z, which .NET reads as a UTC DateTime. A naive datetime is written with no offset, which .NET reads as an
Unspecified DateTime. A datetime with another offset keeps it (+02:00), and .NET converts that to the host's local
time. Pass UTC datetimes when the service compares times. A dateTimeOffset always keeps its offset (+00:00 for UTC,
as "O" writes it). An offset with seconds (some zones before 1900 have one) isn't an offset ISO-8601 or .NET
writes, so such a datetime is refused before sending. A timeOnly is a time with no time zone; a time with tzinfo is
refused.

Errors say whether the call was sent. WireValueError means an argument doesn't fit, and nothing was sent.
WireReplyError (from client, an OperationOutcomeUnknown) means the host answered 200 and the result can't be read or
doesn't fit the description: the operation may have run, and the call is never retried.
"""
import base64
import dataclasses
import datetime as _datetime
import enum
import inspect
import json
import keyword
import math
import re
import time
import types as _types
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from typing import Any, Callable, Iterable

from .client import ActorClient, BamError, OperationOutcomeUnknown, WireReplyError, _error
from .client_statement import (
    ClientStatementRefused,
    HostPins,
    StatementCheck,
    StatementExpectation,
    verify_client_statement,
)

DESCRIPTION_FORMAT = "bam-service-description/1"
WIRE_FORMAT = "bam-wire/1"

_INTEGER_RANGES = {
    "byte": (0, 2 ** 8 - 1), "sbyte": (-2 ** 7, 2 ** 7 - 1),
    "short": (-2 ** 15, 2 ** 15 - 1), "ushort": (0, 2 ** 16 - 1),
    "int": (-2 ** 31, 2 ** 31 - 1), "uint": (0, 2 ** 32 - 1),
    "long": (-2 ** 63, 2 ** 63 - 1), "ulong": (0, 2 ** 64 - 1),
    "int128": (-2 ** 127, 2 ** 127 - 1), "uint128": (0, 2 ** 128 - 1),
}
# Integers bam-wire/1 always writes as decimal text, never as a JSON number.
_TEXT_INTEGERS = frozenset(("long", "ulong", "int128", "uint128"))
_TEXT_PRIMITIVES = frozenset(("string", "guid", "uri", "timeSpan"))
PRIMITIVES = frozenset(_INTEGER_RANGES) | _TEXT_PRIMITIVES | frozenset((
    "bool", "char", "float", "double", "decimal", "dateTime", "dateTimeOffset", "dateOnly", "timeOnly", "bytes"))
_REFERENCE_KINDS = ("primitive", "object", "enum", "flags", "array", "map")
_DECLARED_KINDS = ("object", "enum", "flags")
# Attributes of a built client that an operation can't be named. Parameters can take any name: the generated method
# takes the client positionally under a name no description can use.
_RESERVED = frozenset(("types", "description", "verified", "self"))

# Number text as .NET's invariant ToString writes it: an optional -, no +, no leading zeros, no exponent.
_INTEGER_TEXT = re.compile(r"0|-?[1-9][0-9]*")
_DECIMAL_TEXT = re.compile(r"-?(0|[1-9][0-9]*)(\.[0-9]+)?")
_DATE = r"([0-9]{4})-([0-9]{2})-([0-9]{2})"
_TIME = r"([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,7}))?"
_DATE_TIME = re.compile(_DATE + "T" + _TIME + r"(Z|[+-][0-9]{2}:[0-9]{2})?")
_DATE_ONLY = re.compile(_DATE)
_TIME_ONLY = re.compile(_TIME)
# A CLR full type name, '+', the method, ', ' and the simple assembly name.
_OPERATION_IDENTIFIER = re.compile(r"([^+,\s][^,\s]*)\+([^+,\s]+), ([^,\s]+)")
_SERVICE_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


class ServiceDescriptionRefused(ValueError):
    """A description a client won't build from. reason: malformed, format, wire-format, kind, name,
    operation-identifier, identifier, type or audience (the description was signed for another host than the actor
    client's; raised by create_service_client)."""

    def __init__(self, reason: str, message: str):
        super().__init__(message)
        self.reason = reason
        self.message = message


class WireValueError(ValueError):
    """An argument that doesn't fit the described type. Raised before the call is sent: nothing reached the host, so
    the call can be corrected and made again."""


# --- The description ----------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class TypeReference:
    kind: str
    nullable: bool
    type: str | None = None
    element: "TypeReference | None" = None
    value: "TypeReference | None" = None


@dataclass(frozen=True)
class MemberDescription:
    name: str
    type: TypeReference


@dataclass(frozen=True)
class TypeDescription:
    name: str
    kind: str
    members: tuple[MemberDescription, ...] = ()
    values: tuple[str, ...] = ()


@dataclass(frozen=True)
class OperationDescription:
    name: str
    operation_identifier: str
    access: str | None
    proof: str | None
    parameters: tuple[MemberDescription, ...]
    returns: TypeReference | None


@dataclass(frozen=True)
class ServiceDescription:
    name: str
    kind: str
    transports: tuple[str, ...]
    operations: tuple[OperationDescription, ...]
    types: tuple[TypeDescription, ...]
    format: str
    wire_format: str
    proof_required_at_or_above: str | None = None


def _refuse(reason: str, message: str):
    raise ServiceDescriptionRefused(reason, message)


def _object(value, what) -> dict:
    if not isinstance(value, dict):
        _refuse("malformed", "%s is not an object." % what)
    return value


def _string(value, what) -> str:
    if not isinstance(value, str) or not value:
        _refuse("malformed", "%s is not a non-empty string." % what)
    return value


def _list(value, what) -> list:
    if not isinstance(value, list):
        _refuse("malformed", "%s is not a list." % what)
    return value


def is_python_name(name: str) -> bool:
    """Whether a name from a description can be a Python attribute, parameter or class name here: an identifier
    that is not a keyword and doesn't start with an underscore (which Python and this module keep for themselves)."""
    return isinstance(name, str) and name.isidentifier() and not keyword.iskeyword(name) and not name.startswith("_")


def _name(name, what) -> str:
    _string(name, what)
    if not is_python_name(name):
        _refuse("identifier", "%s %r can't be a Python name." % (what, name))
    return name


def _reference(value, what) -> TypeReference:
    document = _object(value, what)
    kind = document.get("kind")
    nullable = document.get("nullable")
    if kind not in _REFERENCE_KINDS:
        _refuse("type", "%s has an unknown kind %r." % (what, kind))
    if not isinstance(nullable, bool):
        _refuse("malformed", "%s has no nullable flag." % what)
    if kind == "array":
        return TypeReference(kind, nullable, element=_reference(document.get("element"), what + " element"))
    if kind == "map":
        return TypeReference(kind, nullable, value=_reference(document.get("value"), what + " value"))
    name = _string(document.get("type"), what + " type")
    if kind == "primitive" and name not in PRIMITIVES:
        _refuse("type", "%s names an unknown primitive %r." % (what, name))
    return TypeReference(kind, nullable, type=name)


def _members(value, what) -> tuple[MemberDescription, ...]:
    found = []
    for index, entry in enumerate(_list(value, what)):
        document = _object(entry, "%s %d" % (what, index))
        name = _name(document.get("name"), "%s %d's name" % (what, index))
        found.append(MemberDescription(name, _reference(document.get("type"), "%s %s" % (what, name))))
    names = [member.name for member in found]
    if len(set(names)) != len(names):
        _refuse("malformed", "%s repeats a name." % what)
    return tuple(found)


def _check_identifier(operation: OperationDescription, service: str) -> None:
    match = _OPERATION_IDENTIFIER.fullmatch(operation.operation_identifier)
    if match is None:
        _refuse("operation-identifier", "The operation id of %s is not \"<type>+<method>, <assembly>\"."
                % operation.name)
    type_name, method = match.group(1), match.group(2)
    simple_name = re.split(r"[.+]", type_name)[-1]
    if simple_name != service or method != operation.name:
        _refuse("operation-identifier", "The operation id of %s names %s.%s, not %s.%s."
                % (operation.name, simple_name, method, service, operation.name))


def read_service_description(body: bytes, service: str | None = None) -> ServiceDescription:
    """Reads and checks a description's bytes; with service, its name must be that service (reason name). Raises
    ServiceDescriptionRefused. Used by verify_service_description after the statement check; it is not a way to build
    a client. A description nested too deeply to read is refused as malformed."""
    try:
        return _read_description(body, service)
    except RecursionError:
        raise ServiceDescriptionRefused("malformed", "The description nests too deeply to read.") from None


def _read_description(body: bytes, service: str | None) -> ServiceDescription:
    if body.startswith(b"\xef\xbb\xbf"):
        _refuse("malformed", "The description starts with a byte-order mark.")

    def unique(pairs):
        names = [name for name, _ in pairs]
        if len(set(names)) != len(names):
            _refuse("malformed", "The description repeats a property name.")
        return dict(pairs)

    def no_constant(name):
        _refuse("malformed", "The description holds %s, which isn't JSON." % name)

    try:
        document = json.loads(body.decode("utf-8"), object_pairs_hook=unique, parse_constant=no_constant)
    except (UnicodeDecodeError, ValueError) as error:
        if isinstance(error, ServiceDescriptionRefused):
            raise
        raise ServiceDescriptionRefused("malformed", "The description is not UTF-8 JSON.") from None
    document = _object(document, "The description")
    if document.get("format") != DESCRIPTION_FORMAT:
        _refuse("format", "The description's format is %r; this client reads %s."
                % (document.get("format"), DESCRIPTION_FORMAT))
    if document.get("wireFormat") != WIRE_FORMAT:
        _refuse("wire-format", "The description's wire format is %r; this client speaks %s."
                % (document.get("wireFormat"), WIRE_FORMAT))
    kind = document.get("kind")
    if kind == "peer":
        _refuse("kind", "Peer clients aren't supported yet: this description is for a peer service.")
    if kind != "web":
        _refuse("kind", "The description's kind is %r; this client builds web clients only." % kind)
    transports = tuple(_string(entry, "A transport") for entry in _list(document.get("transports"), "transports"))
    if "http" not in transports:
        _refuse("kind", "A web service description lists the http transport.")
    name = _string(document.get("name"), "The service name")
    if service is not None and name != service:
        _refuse("name", "The description is for %s, not %s." % (name, service))
    service = name

    declared = []
    for index, entry in enumerate(_list(document.get("types"), "types")):
        entry = _object(entry, "type %d" % index)
        name = _name(entry.get("name"), "The type name")
        type_kind = entry.get("kind")
        if type_kind == "object":
            declared.append(TypeDescription(name, type_kind, members=_members(entry.get("members"), name)))
        elif type_kind in ("enum", "flags"):
            values = tuple(_string(value, "A value of " + name) for value in _list(entry.get("values"), name))
            if len(set(values)) != len(values) or any(value.startswith("_") for value in values):
                _refuse("identifier", "The values of %s repeat or start with an underscore." % name)
            if type_kind == "enum":
                try:
                    enum.Enum(name, [(value, value) for value in values], type=str)
                except (ValueError, TypeError):
                    _refuse("identifier", "A value of %s is a name Python's Enum keeps for itself." % name)
            declared.append(TypeDescription(name, type_kind, values=values))
        else:
            _refuse("type", "The type %s has an unknown kind %r." % (name, type_kind))
    kinds = {entry.name: entry.kind for entry in declared}
    if len(kinds) != len(declared):
        _refuse("malformed", "The description declares a type twice.")

    operations = []
    for index, entry in enumerate(_list(document.get("operations"), "operations")):
        entry = _object(entry, "operation %d" % index)
        name = _name(entry.get("name"), "The operation name")
        if name in _RESERVED:
            _refuse("identifier", "An operation can't be named %s here." % name)
        parameters = _members(entry.get("parameters"), name + "'s parameters")
        returns = entry.get("returns")
        operation = OperationDescription(
            name, _string(entry.get("operationIdentifier"), name + "'s operation id"),
            entry.get("access") if isinstance(entry.get("access"), str) else None,
            entry.get("proof") if isinstance(entry.get("proof"), str) else None,
            parameters, None if returns is None else _reference(returns, name + "'s result"))
        _check_identifier(operation, service)
        operations.append(operation)
    if len({operation.name for operation in operations}) != len(operations):
        _refuse("malformed", "The description lists an operation twice.")

    def resolve(reference: TypeReference, what: str):
        if reference.kind in _DECLARED_KINDS and kinds.get(reference.type) != reference.kind:
            _refuse("type", "%s names the %s %s, which the description doesn't declare." % (what, reference.kind,
                                                                                           reference.type))
        for inner in (reference.element, reference.value):
            if inner is not None:
                resolve(inner, what)

    for declaration in declared:
        for member in declaration.members:
            resolve(member.type, declaration.name + "." + member.name)
    for operation in operations:
        for parameter in operation.parameters:
            resolve(parameter.type, operation.name + "(" + parameter.name + ")")
        if operation.returns is not None:
            resolve(operation.returns, operation.name + "'s result")

    proof_threshold = document.get("proofRequiredAtOrAbove")
    return ServiceDescription(service, kind, transports, tuple(operations), tuple(declared), DESCRIPTION_FORMAT,
                              WIRE_FORMAT, proof_threshold if isinstance(proof_threshold, str) else None)


# --- The check ----------------------------------------------------------------------------------------------------

_VERIFIED = object()


class VerifiedServiceDescription:
    """A description whose statement passed every check, with the result of that check. Made only by
    verify_service_description (and fetch_service_description, which calls it)."""

    def __init__(self, description: ServiceDescription, body: bytes, check: StatementCheck, _token=None):
        if _token is not _VERIFIED:
            raise TypeError("A VerifiedServiceDescription comes from verify_service_description or "
                            "fetch_service_description.")
        self.description = description
        self.body = body
        self.check = check

    @property
    def audience(self) -> str:
        return self.check.statement.audience

    @property
    def list(self) -> str:
        """Whose list the description is: an access level name, or all."""
        return self.check.list

    @property
    def list_change(self):
        """Set when the client had last accepted another list for this host and service; it names both."""
        return self.check.list_change


def verify_service_description(body: bytes, header: str | None, service: str, audience: str, host_keys: Iterable,
                               pins: HostPins, expected_list: str | None = None,
                               now: float | None = None) -> VerifiedServiceDescription:
    """Checks a description's statement (client_statement.verify_client_statement, language json), then the
    description itself. Raises ClientStatementRefused or ServiceDescriptionRefused."""
    check = verify_client_statement(header, body, StatementExpectation(audience, service, "json", expected_list),
                                    host_keys, pins, time.time() if now is None else now)
    description = read_service_description(body, service)
    return VerifiedServiceDescription(description, body, check, _token=_VERIFIED)


def fetch_service_description(actor: ActorClient, service: str, pins: HostPins, expected_list: str | None = None,
                              clients_path: str = "/clients",
                              clock: Callable[[], float] | None = None) -> VerifiedServiceDescription:
    """Fetches GET <clients_path>/<service>.json as the actor, and the host keys from /actor/server-key, and returns
    the description once it passes verify_service_description. The statement must name the actor's host
    (actor.host_audience). A refusal by the host is BamError."""
    if not isinstance(service, str) or _SERVICE_NAME.fullmatch(service) is None:
        raise ValueError("A service name is letters, digits and underscores.")
    if actor.host_audience is None:
        raise ValueError("The actor client's host has no canonical origin to check the statement against.")
    response = actor.send("GET", "%s/%s.json" % (clients_path.rstrip("/"), service), headers={"Accept": "application/json"})
    if response.status != 200:
        raise _error(response)
    keys = actor.host_keys()
    return verify_service_description(response.body, response.header("Bam-Client-Statement"), service,
                                      actor.host_audience, keys, pins, expected_list,
                                      (clock or time.time)())


# --- bam-wire/1 values --------------------------------------------------------------------------------------------

def _wire_error(path: str, message: str) -> WireValueError:
    return WireValueError("%s: %s" % (path, message))


def _is_integer(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _fraction(digits: str | None) -> int:
    return int((digits or "")[:6].ljust(6, "0"))


def _time_text(value: _datetime.time) -> str:
    text = "%02d:%02d:%02d" % (value.hour, value.minute, value.second)
    return text + ("." + ("%06d" % value.microsecond).rstrip("0") if value.microsecond else "")


class _Codec:
    """Turns Python values into bam-wire/1 JSON values and back, by the description's types."""

    def __init__(self, description: ServiceDescription, classes: dict):
        self._declared = {declaration.name: declaration for declaration in description.types}
        self._classes = classes

    def encode(self, reference: TypeReference, value, path: str):
        if value is None:
            if reference.nullable:
                return None
            raise _wire_error(path, "is required.")
        kind = reference.kind
        if kind == "array":
            if isinstance(value, (str, bytes, dict)) or not isinstance(value, (list, tuple)):
                raise _wire_error(path, "is a list.")
            return [self.encode(reference.element, item, "%s[%d]" % (path, index)) for index, item in enumerate(value)]
        if kind == "map":
            if not isinstance(value, dict) or not all(isinstance(key, str) for key in value):
                raise _wire_error(path, "is a dict with str keys.")
            return {key: self.encode(reference.value, item, "%s[%r]" % (path, key)) for key, item in value.items()}
        if kind == "enum":
            declaration = self._declared[reference.type]
            name = value.value if isinstance(value, enum.Enum) else value
            if not isinstance(name, str) or name not in declaration.values or \
                    (isinstance(value, enum.Enum) and not isinstance(value, self._classes[reference.type])):
                raise _wire_error(path, "is one of %s." % ", ".join(declaration.values))
            return name
        if kind == "flags":
            # Single-bit names in declaration order; the zero value is [].
            declaration = self._declared[reference.type]
            if isinstance(value, str) or not isinstance(value, (list, tuple, set, frozenset)) \
                    or not all(isinstance(item, str) and item in declaration.values for item in value):
                raise _wire_error(path, "is a list of names from %s." % ", ".join(declaration.values))
            chosen = set(value)
            return [name for name in declaration.values if name in chosen]
        if kind == "object":
            return self._encode_object(reference.type, value, path)
        return self._encode_primitive(reference.type, value, path)

    def _encode_object(self, name, value, path):
        declaration = self._declared[name]
        cls = self._classes[name]
        if isinstance(value, cls):
            fields = {member.name: getattr(value, member.name) for member in declaration.members}
        elif isinstance(value, dict):
            unknown = set(value) - {member.name for member in declaration.members}
            if unknown:
                raise _wire_error(path, "%s has no member %s." % (name, ", ".join(sorted(map(str, unknown)))))
            fields = {member.name: value.get(member.name) for member in declaration.members}
        else:
            raise _wire_error(path, "is a %s or a dict of its members." % name)
        return {member.name: self.encode(member.type, fields[member.name], path + "." + member.name)
                for member in declaration.members}

    def _encode_primitive(self, name, value, path):
        if name in _INTEGER_RANGES:
            low, high = _INTEGER_RANGES[name]
            if not _is_integer(value) or not low <= value <= high:
                raise _wire_error(path, "is an int from %d to %d (%s)." % (low, high, name))
            return str(value) if name in _TEXT_INTEGERS else value
        if name in _TEXT_PRIMITIVES:
            if not isinstance(value, str):
                raise _wire_error(path, "is a str.")
            return value
        if name == "char":
            if not isinstance(value, str) or len(value) != 1 or ord(value) > 0xFFFF:
                raise _wire_error(path, "is one character.")
            return value
        if name == "bool":
            if not isinstance(value, bool):
                raise _wire_error(path, "is a bool.")
            return value
        if name in ("float", "double"):
            try:
                finite = (_is_integer(value) or isinstance(value, float)) and math.isfinite(float(value))
            except OverflowError:
                finite = False
            if not finite:
                raise _wire_error(path, "is a finite number.")
            return value
        if name == "decimal":
            if _is_integer(value):
                value = Decimal(value)
            if not isinstance(value, Decimal) or not value.is_finite():
                raise _wire_error(path, "is a decimal.Decimal (not a float, which loses digits).")
            return format(value, "f")
        if name in ("dateTime", "dateTimeOffset"):
            if not isinstance(value, _datetime.datetime):
                raise _wire_error(path, "is a datetime.")
            offset = value.utcoffset()
            if name == "dateTimeOffset" and offset is None:
                raise _wire_error(path, "is a datetime with a time zone.")
            if offset is not None and offset % _datetime.timedelta(minutes=1):
                raise _wire_error(path, "has an offset with seconds (%s), which ISO-8601 offsets don't have." % offset)
            if name == "dateTime" and offset == _datetime.timedelta(0):
                # .NET's "O" writes a UTC DateTime with Z; +00:00 would be read as local time.
                return value.replace(tzinfo=None).isoformat() + "Z"
            return value.isoformat()
        if name == "dateOnly":
            if not isinstance(value, _datetime.date) or isinstance(value, _datetime.datetime):
                raise _wire_error(path, "is a date.")
            return value.isoformat()
        if name == "timeOnly":
            if not isinstance(value, _datetime.time):
                raise _wire_error(path, "is a time.")
            if value.tzinfo is not None:
                raise _wire_error(path, "is a time with no time zone (timeOnly has none).")
            return _time_text(value)
        if name == "bytes":
            if not isinstance(value, (bytes, bytearray)):
                raise _wire_error(path, "is bytes.")
            return base64.b64encode(bytes(value)).decode("ascii")
        raise _wire_error(path, "has an unknown type %s." % name)

    def decode(self, reference: TypeReference, value, path: str):
        """Reads a result. Raises WireValueError for a value that doesn't fit; the client turns it into
        WireReplyError, since the call already ran."""
        if value is None:
            if reference.nullable:
                return None
            raise _wire_error(path, "is null, and the description says it can't be.")
        kind = reference.kind
        if kind == "array":
            if not isinstance(value, list):
                raise _wire_error(path, "is not a list.")
            return [self.decode(reference.element, item, "%s[%d]" % (path, index)) for index, item in enumerate(value)]
        if kind == "map":
            if not isinstance(value, dict):
                raise _wire_error(path, "is not an object.")
            return {key: self.decode(reference.value, item, "%s[%r]" % (path, key)) for key, item in value.items()}
        if kind == "enum":
            if not isinstance(value, str) or value not in self._declared[reference.type].values:
                raise _wire_error(path, "is not a value of %s." % reference.type)
            return self._classes[reference.type](value)
        if kind == "flags":
            values = self._declared[reference.type].values
            if not isinstance(value, list) or not all(isinstance(item, str) and item in values for item in value) \
                    or len(set(value)) != len(value):
                raise _wire_error(path, "is not a list of distinct values of %s." % reference.type)
            return [name for name in values if name in value]
        if kind == "object":
            if not isinstance(value, dict):
                raise _wire_error(path, "is not an object.")
            declaration = self._declared[reference.type]
            # Members the description doesn't name are left out, so a host can add one.
            fields = {member.name: self.decode(member.type, value.get(member.name), path + "." + member.name)
                      for member in declaration.members}
            return self._classes[reference.type](**fields)
        return self._decode_primitive(reference.type, value, path)

    def _decode_primitive(self, name, value, path):
        if name in _INTEGER_RANGES:
            low, high = _INTEGER_RANGES[name]
            if name in _TEXT_INTEGERS:
                if not isinstance(value, str) or not value.isascii() or _INTEGER_TEXT.fullmatch(value) is None:
                    raise _wire_error(path, "is not decimal text (%s travels as text in %s)." % (name, WIRE_FORMAT))
                if len(value) > 41:
                    # Wider than any described integer; also keeps int() under Python's digit limit.
                    raise _wire_error(path, "is outside the range of %s." % name)
                value = int(value)
            elif not _is_integer(value):
                raise _wire_error(path, "is not a whole number.")
            if not low <= value <= high:
                raise _wire_error(path, "is outside the range of %s." % name)
            return value
        if name in _TEXT_PRIMITIVES:
            if not isinstance(value, str):
                raise _wire_error(path, "is not a string.")
            return value
        if name == "char":
            if not isinstance(value, str) or len(value) != 1:
                raise _wire_error(path, "is not one character.")
            return value
        if name == "bool":
            if not isinstance(value, bool):
                raise _wire_error(path, "is not true or false.")
            return value
        if name in ("float", "double"):
            if not (_is_integer(value) or isinstance(value, float)):
                raise _wire_error(path, "is not a number.")
            try:
                number = float(value)
            except OverflowError:
                raise _wire_error(path, "is outside the range of %s." % name) from None
            if not math.isfinite(number):
                raise _wire_error(path, "is not a finite number.")
            return number
        if name == "decimal":
            if not isinstance(value, str) or not value.isascii() or _DECIMAL_TEXT.fullmatch(value) is None:
                raise _wire_error(path, "is not decimal text (decimal travels as text in %s)." % WIRE_FORMAT)
            try:
                return Decimal(value)
            except InvalidOperation:
                raise _wire_error(path, "is not a decimal.") from None
        if name in ("dateTime", "dateTimeOffset"):
            match = _DATE_TIME.fullmatch(value) if isinstance(value, str) else None
            if match is None or (name == "dateTimeOffset" and match.group(8) is None):
                raise _wire_error(path, "is not an ISO-8601 %s." % name)
            year, month, day, hour, minute, second = (int(part) for part in match.groups()[:6])
            offset = match.group(8)
            try:
                zone = None
                if offset == "Z":
                    zone = _datetime.timezone.utc
                elif offset is not None:
                    minutes = int(offset[1:3]) * 60 + int(offset[4:6])
                    zone = _datetime.timezone(_datetime.timedelta(minutes=-minutes if offset[0] == "-" else minutes))
                return _datetime.datetime(year, month, day, hour, minute, second, _fraction(match.group(7)), zone)
            except ValueError:
                raise _wire_error(path, "is not a valid date and time.") from None
        if name == "dateOnly":
            match = _DATE_ONLY.fullmatch(value) if isinstance(value, str) else None
            try:
                return _datetime.date(*(int(part) for part in match.groups()))
            except (AttributeError, ValueError):
                raise _wire_error(path, "is not an ISO-8601 date.") from None
        if name == "timeOnly":
            match = _TIME_ONLY.fullmatch(value) if isinstance(value, str) else None
            try:
                hour, minute, second = (int(part) for part in match.groups()[:3])
                return _datetime.time(hour, minute, second, _fraction(match.group(4)))
            except (AttributeError, ValueError):
                raise _wire_error(path, "is not an ISO-8601 time.") from None
        if name == "bytes":
            try:
                return base64.b64decode(value, validate=True)
            except (TypeError, ValueError):
                raise _wire_error(path, "is not padded base64.") from None
        raise _wire_error(path, "has an unknown type %s." % name)


def _annotation(reference: TypeReference | None) -> str:
    if reference is None:
        return "None"
    if reference.kind == "array":
        text = "list[%s]" % _annotation(reference.element)
    elif reference.kind == "map":
        text = "dict[str, %s]" % _annotation(reference.value)
    elif reference.kind == "flags":
        text = "list[str]"
    elif reference.kind in ("object", "enum"):
        text = reference.type
    else:
        text = {"bool": "bool", "float": "float", "double": "float", "decimal": "Decimal", "bytes": "bytes",
                "dateTime": "datetime", "dateTimeOffset": "datetime", "dateOnly": "date", "timeOnly": "time"}.get(
            reference.type, "int" if reference.type in _INTEGER_RANGES else "str")
    return text + " | None" if reference.nullable else text


# --- The client ---------------------------------------------------------------------------------------------------

class ServiceClient:
    """The base of every built client. Each operation is a method of the built class; the described types are in
    types; description and verified are what it was built from."""

    def __init__(self, actor: ActorClient, verified: VerifiedServiceDescription, codec: _Codec,
                 types_namespace: _types.SimpleNamespace):
        self._actor = actor
        self._codec = codec
        self.verified = verified
        self.description = verified.description
        self.types = types_namespace


def _method(operation: OperationDescription) -> Callable:
    parameters = [inspect.Parameter(parameter.name, inspect.Parameter.POSITIONAL_OR_KEYWORD,
                                    annotation=_annotation(parameter.type)) for parameter in operation.parameters]
    signature = inspect.Signature(parameters, return_annotation=_annotation(operation.returns))

    # The client is positional-only and its name starts with an underscore, which no described name can, so every
    # parameter name (self included) reaches the operation's arguments. Nothing of the client is read by name from
    # the arguments.
    def call(_client, /, *arguments, **named):
        bound = signature.bind(*arguments, **named)
        wire = {parameter.name: _client._codec.encode(parameter.type, bound.arguments[parameter.name],
                                                      "%s(%s)" % (operation.name, parameter.name))
                for parameter in operation.parameters}
        result = _client._actor.invoke(operation.operation_identifier, wire, wire_format=WIRE_FORMAT,
                                       expects_result=operation.returns is not None)
        if operation.returns is None:
            return None
        try:
            return _client._codec.decode(operation.returns, result, operation.name + "'s result")
        except (ValueError, TypeError, ArithmeticError, RecursionError) as error:
            raise WireReplyError(200, "The reply doesn't match the description, so the operation may have run; it "
                                 "was not retried. %s" % error) from error

    call.__name__ = call.__qualname__ = operation.name
    call.__doc__ = "Calls %s (%s access)." % (operation.operation_identifier, operation.access or "unstated")
    client_name = "_client" if any(parameter.name == "self" for parameter in operation.parameters) else "self"
    call.__signature__ = inspect.Signature(
        [inspect.Parameter(client_name, inspect.Parameter.POSITIONAL_ONLY)] + parameters,
        return_annotation=signature.return_annotation)
    return call


def create_service_client(actor: ActorClient, verified: VerifiedServiceDescription) -> ServiceClient:
    """Builds a typed client from a description that passed the statement check. Each operation becomes a method
    that calls actor.invoke(operation id, {name: value}, wire_format="bam-wire/1").

    Raises TypeError for anything but a VerifiedServiceDescription (a parsed description is never accepted), and
    ServiceDescriptionRefused (reason audience) for a description whose statement names another host than the
    actor's. A call raises WireValueError for an argument that doesn't fit (nothing is sent) and WireReplyError for
    a result that doesn't fit (the operation may have run)."""
    if not isinstance(verified, VerifiedServiceDescription):
        raise TypeError("create_service_client takes the result of fetch_service_description or "
                        "verify_service_description, never a parsed description.")
    if actor.host_audience is None or verified.audience != actor.host_audience:
        _refuse("audience", "The description was signed for %s, and this actor client calls %s."
                % (verified.audience, actor.host_audience))
    description = verified.description
    classes: dict = {}
    for declaration in description.types:
        if declaration.kind == "object":
            classes[declaration.name] = dataclasses.make_dataclass(
                declaration.name, [(member.name, _annotation(member.type)) for member in declaration.members],
                frozen=True)
        elif declaration.kind == "enum":
            classes[declaration.name] = enum.Enum(declaration.name, [(value, value) for value in declaration.values],
                                                  type=str)
    for cls in classes.values():
        cls.__module__ = "bam_py.service_client.%s" % description.name
    namespace = _types.SimpleNamespace(**classes)
    methods = {operation.name: _method(operation) for operation in description.operations}
    cls = type(description.name + "Client", (ServiceClient,), methods)
    return cls(actor, verified, _Codec(description, classes), namespace)


__all__ = [
    "DESCRIPTION_FORMAT", "WIRE_FORMAT", "PRIMITIVES", "ServiceDescriptionRefused", "WireValueError", "WireReplyError",
    "TypeReference", "MemberDescription", "TypeDescription", "OperationDescription", "ServiceDescription",
    "VerifiedServiceDescription", "ServiceClient", "ClientStatementRefused", "BamError",
    "read_service_description", "verify_service_description", "fetch_service_description", "create_service_client",
    "is_python_name",
]
