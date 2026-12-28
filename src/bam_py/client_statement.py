"""BAM-CLIENT-STATEMENT-1: the host's signed statement over a served description or client, and the pins it is checked
against.

A host that serves clients signs each body it serves with its host key (the key /actor/server-key publishes) and sends
the result in the Bam-Client-Statement header. The statement is eight lines of UTF-8 joined by a line feed, with no
line feed at the end:

    BAM-CLIENT-STATEMENT-1
    <audience>             the host's canonical origin
    <service>              the service's catalog name
    <language>             json, js, py or cs
    <list>                 whose list the body is: an access level name such as Execute, or all
    <body sha-256>         lower-case hex of the bytes served
    <description sha-256>  lower-case hex of the description the body was made from (the body hash for json)
    <signed at>            Unix seconds, plain decimal

The header is base64url(statement) "." base64url(DER signature), without padding; the signature is ECDSA P-256 with
SHA-256 over the statement bytes.

verify_client_statement runs the six client checks, in this order, and raises ClientStatementRefused naming the one
that failed:

1. the signature verifies with the key of a fingerprint pinned for the audience;
2. the audience is the one the client was configured with;
3. the service and language are the ones asked for, and the list is the one expected when the caller named one;
4. the body hash is the hash of the bytes received (and, for json, the description hash is the body hash);
5. the statement was signed no more than five minutes ahead of the local clock;
6. it was not signed before the newest statement already accepted for the same audience, service, language and
   list, unless its body is the one accepted then.

The signature is checked over the statement bytes as received, before they are read. The body is hashed as received
and never re-serialized.

Pins come from the operator, never from the host: a current fingerprint, and a next one only when the operator gives
it. Nothing is pinned on first use. HostPins keeps them in memory, FileHostPins in a file. Both keep, beside each
pin, the newest accepted signing time for every service, language and list (check 6), and the last list accepted for
every service and language. Removing a host's pin entry with remove() also forgets those times, so after that the
next statement from the host is judged as a first contact.
"""
import hashlib
import json
import os
import re
import tempfile
import threading
from dataclasses import dataclass
from typing import Iterable

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

from .canonical import canonical_audience
from .encoding import b64url_decode
from .keys import fingerprint_of, load_public_key, verify

STATEMENT_TAG = "BAM-CLIENT-STATEMENT-1"
STATEMENT_HEADER = "Bam-Client-Statement"
FUTURE_LIMIT_SECONDS = 300
LANGUAGES = ("json", "js", "py", "cs")
_FINGERPRINT = re.compile(r"[0-9a-f]{64}")
_SIGNED_AT = re.compile(r"0|[1-9][0-9]*")
_PINS_FORMAT = "bam-py-host-pins/1"


class ClientStatementRefused(Exception):
    """A statement a client refuses. reason names the check: missing-statement, malformed, signature, version,
    audience, service, language, list, body-hash, description-hash, future or older."""

    def __init__(self, reason: str, message: str):
        super().__init__(message)
        self.reason = reason
        self.message = message


@dataclass(frozen=True)
class StatementExpectation:
    """What the client was configured with and asked for. expected_list is None when the caller doesn't name the list
    it expects; the list is then reported, not refused."""

    audience: str
    service: str
    language: str
    expected_list: str | None = None


@dataclass(frozen=True)
class ClientStatement:
    """The eight lines, read."""

    audience: str
    service: str
    language: str
    list: str
    body_sha256: str
    description_sha256: str
    signed_at: int


@dataclass(frozen=True)
class ListChange:
    """The client had last accepted another list for this host, service and language: from_list is that list and
    to_list the new one (the shared vectors' "from" and "to"; from is a Python keyword)."""

    from_list: str
    to_list: str

    def as_dict(self) -> dict:
        """{"from": ..., "to": ...}, as the shared vectors write it."""
        return {"from": self.from_list, "to": self.to_list}


@dataclass(frozen=True)
class StatementCheck:
    """A statement that passed every check. list is always the statement's list; list_change is set when the client
    had last accepted another list for the same host, service and language."""

    statement: ClientStatement
    key_fingerprint: str
    list_change: ListChange | None = None

    @property
    def list(self) -> str:
        return self.statement.list


@dataclass(frozen=True)
class AcceptedStatement:
    """The newest statement accepted for one audience, service, language and list."""

    signed_at: int
    body_sha256: str


def _fingerprint(value: str, what: str) -> str:
    if not isinstance(value, str) or _FINGERPRINT.fullmatch(value.lower()) is None:
        raise ValueError("The %s fingerprint is 64 hex characters (the key fingerprint the host reports)." % what)
    return value.lower()


def _audience(audience: str) -> str:
    if canonical_audience(audience) != audience:
        raise ValueError("A pin's audience is the host's canonical origin: %s." % canonical_audience(audience))
    return audience


class HostPins:
    """The operator's pins for each host, with the remembered times beside them. Kept in memory.

    pin(audience, current, next) sets a host's pins; a host has no pin until its operator gives one. Changing the pins
    keeps the remembered times. remove(audience) deletes the host's entry, its remembered times with it.
    """

    def __init__(self):
        self.lock = threading.RLock()
        self._hosts: dict = {}

    # Storage. FileHostPins reads and writes the file here.
    def _load(self) -> dict:
        return self._hosts

    def _save(self, hosts: dict) -> None:
        self._hosts = hosts

    def pin(self, audience: str, current: str, next: str | None = None) -> None:
        entry = {"current": _fingerprint(current, "current"),
                 "next": None if next is None else _fingerprint(next, "next")}
        audience = _audience(audience)
        with self.lock:
            hosts = self._load()
            previous = hosts.get(audience, {})
            entry["accepted"] = previous.get("accepted", [])
            entry["lastLists"] = previous.get("lastLists", [])
            hosts[audience] = entry
            self._save(hosts)

    def remove(self, audience: str) -> bool:
        """Deletes the host's pins and the times remembered beside them. Returns whether there was an entry."""
        with self.lock:
            hosts = self._load()
            found = hosts.pop(audience, None) is not None
            if found:
                self._save(hosts)
            return found

    def fingerprints(self, audience: str) -> tuple[str, ...]:
        with self.lock:
            entry = self._load().get(audience)
        if entry is None:
            return ()
        return tuple(value for value in (entry.get("current"), entry.get("next")) if value)

    def accepted(self, audience: str, service: str, language: str, list_name: str) -> AcceptedStatement | None:
        with self.lock:
            entry = self._load().get(audience) or {}
        for record in entry.get("accepted", []):
            if (record["service"], record["language"], record["list"]) == (service, language, list_name):
                return AcceptedStatement(record["signedAt"], record["bodySha256"])
        return None

    def last_list(self, audience: str, service: str, language: str) -> str | None:
        with self.lock:
            entry = self._load().get(audience) or {}
        for record in entry.get("lastLists", []):
            if (record["service"], record["language"]) == (service, language):
                return record["list"]
        return None

    def _record(self, statement: ClientStatement) -> None:
        """Remembers an accepted statement. The remembered time only moves forward; the last list always follows."""
        with self.lock:
            hosts = self._load()
            entry = hosts.get(statement.audience)
            if entry is None:
                return
            key = (statement.service, statement.language, statement.list)
            accepted = [record for record in entry.get("accepted", [])
                        if (record["service"], record["language"], record["list"]) != key]
            kept = [record for record in entry.get("accepted", [])
                    if (record["service"], record["language"], record["list"]) == key]
            if kept and kept[0]["signedAt"] > statement.signed_at:
                accepted.append(kept[0])
            else:
                accepted.append({"service": statement.service, "language": statement.language, "list": statement.list,
                                 "signedAt": statement.signed_at, "bodySha256": statement.body_sha256})
            entry["accepted"] = accepted
            entry["lastLists"] = [record for record in entry.get("lastLists", [])
                                  if (record["service"], record["language"]) != key[:2]]
            entry["lastLists"].append({"service": statement.service, "language": statement.language,
                                       "list": statement.list})
            self._save(hosts)


class FileHostPins(HostPins):
    """The pins and remembered times in a JSON file, read on every use and replaced whole on every change.

    The file is created when the first pin is set. An operator may also write it by hand:

        {"format": "bam-py-host-pins/1",
         "hosts": {"https://api.contoso.com": {"current": "<64 hex>", "next": null}}}

    Deleting a host's entry (or calling remove) resets its remembered times. One process should write the file at a
    time.
    """

    def __init__(self, path: str | os.PathLike):
        super().__init__()
        self.path = os.path.expanduser(os.fspath(path))

    def _load(self) -> dict:
        try:
            with open(self.path, "rb") as handle:
                document = json.loads(handle.read().decode("utf-8"))
        except FileNotFoundError:
            return {}
        if not isinstance(document, dict) or document.get("format") != _PINS_FORMAT \
                or not isinstance(document.get("hosts"), dict):
            raise ValueError("%s is not a %s file." % (self.path, _PINS_FORMAT))
        hosts = {}
        for audience, entry in document["hosts"].items():
            if not isinstance(entry, dict):
                raise ValueError("%s: the entry for %s is not an object." % (self.path, audience))
            current = _fingerprint(entry.get("current"), "current")
            stated_next = entry.get("next")
            hosts[_audience(audience)] = {
                "current": current,
                "next": None if stated_next is None else _fingerprint(stated_next, "next"),
                "accepted": list(entry.get("accepted") or []),
                "lastLists": list(entry.get("lastLists") or []),
            }
        return hosts

    def _save(self, hosts: dict) -> None:
        data = json.dumps({"format": _PINS_FORMAT, "hosts": hosts}, indent=2, sort_keys=True).encode("utf-8")
        directory = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(directory, mode=0o700, exist_ok=True)
        descriptor, temporary = tempfile.mkstemp(dir=directory, prefix=".pins-", suffix=".tmp")
        try:
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, self.path)
        except BaseException:
            if os.path.exists(temporary):
                os.remove(temporary)
            raise


def _strict_der(signature: bytes) -> bool:
    try:
        return encode_dss_signature(*decode_dss_signature(signature)) == signature
    except (ValueError, TypeError):
        return False


def _public_key(key) -> ec.EllipticCurvePublicKey | None:
    if isinstance(key, ec.EllipticCurvePublicKey):
        return key
    try:
        return load_public_key(bytes(key))
    except (ValueError, TypeError):
        return None


def read_statement(text: str) -> ClientStatement:
    """Reads the eight lines. Raises ClientStatementRefused (malformed or version)."""
    lines = text.split("\n")
    if len(lines) != 8 or any("\r" in line for line in lines):
        raise ClientStatementRefused("malformed", "The statement is not eight lines joined by line feeds.")
    tag, audience, service, language, list_name, body_hash, description_hash, signed_at = lines
    if tag != STATEMENT_TAG:
        raise ClientStatementRefused("version", "The statement is not a %s statement." % STATEMENT_TAG)
    if not signed_at.isascii() or _SIGNED_AT.fullmatch(signed_at) is None:
        raise ClientStatementRefused("malformed", "The statement's signing time is not plain decimal Unix seconds.")
    return ClientStatement(audience, service, language, list_name, body_hash, description_hash, int(signed_at))


def verify_client_statement(header: str | None, body: bytes, expected: StatementExpectation,
                            host_keys: Iterable, pins: HostPins, now: float) -> StatementCheck:
    """Runs the six client checks on a Bam-Client-Statement header and the body it came with, and remembers the
    statement when it passes. host_keys are the host's public keys (keys or SPKI bytes, from /actor/server-key or the
    operator); only those whose fingerprint is pinned for expected.audience are used. Raises ClientStatementRefused."""
    if header is None:
        raise ClientStatementRefused("missing-statement", "The answer has no %s header." % STATEMENT_HEADER)
    parts = header.split(".")
    if len(parts) != 2:
        raise ClientStatementRefused("malformed", "The %s header is not <statement>.<signature>." % STATEMENT_HEADER)
    try:
        text_bytes, signature = b64url_decode(parts[0]), b64url_decode(parts[1])
    except ValueError:
        raise ClientStatementRefused("malformed", "The %s header is not base64url." % STATEMENT_HEADER) from None

    # 1. The signature, over the bytes as received, with a pinned key.
    pinned = set(pins.fingerprints(expected.audience))
    if not pinned:
        raise ClientStatementRefused("signature", "No host key is pinned for %s. Its operator gives the fingerprint."
                                     % expected.audience)
    signer = None
    if _strict_der(signature):
        for key in host_keys:
            public_key = _public_key(key)
            if public_key is None:
                continue
            fingerprint = fingerprint_of(public_key)
            if fingerprint in pinned and verify(public_key, text_bytes, signature):
                signer = fingerprint
                break
    if signer is None:
        raise ClientStatementRefused("signature", "The statement isn't signed by a key pinned for %s."
                                     % expected.audience)
    try:
        text = text_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise ClientStatementRefused("malformed", "The statement is not UTF-8.") from None
    statement = read_statement(text)

    # 2 and 3.
    if statement.audience != expected.audience:
        raise ClientStatementRefused("audience", "The statement was signed for %s, not %s."
                                     % (statement.audience, expected.audience))
    if statement.service != expected.service:
        raise ClientStatementRefused("service", "The statement is for the service %s, not %s."
                                     % (statement.service, expected.service))
    if statement.language != expected.language:
        raise ClientStatementRefused("language", "The statement is for %s, not %s."
                                     % (statement.language, expected.language))
    if expected.expected_list is not None and statement.list != expected.expected_list:
        raise ClientStatementRefused("list", "The statement is for the list %s, not the expected %s."
                                     % (statement.list, expected.expected_list))
    # 4. The bytes as received.
    if statement.body_sha256 != hashlib.sha256(body).hexdigest():
        raise ClientStatementRefused("body-hash", "The body received is not the body the host signed.")
    if statement.language == "json" and statement.description_sha256 != statement.body_sha256:
        raise ClientStatementRefused("description-hash", "A description's description hash is its body hash.")
    # 5. Never remembered when refused.
    if statement.signed_at > now + FUTURE_LIMIT_SECONDS:
        raise ClientStatementRefused("future", "The statement was signed at %d, more than %d seconds ahead of this "
                                     "clock (%d)." % (statement.signed_at, FUTURE_LIMIT_SECONDS, int(now)))
    # 6. Against what was accepted before, and remembered.
    with pins.lock:
        newest = pins.accepted(statement.audience, statement.service, statement.language, statement.list)
        if newest is not None and statement.signed_at < newest.signed_at \
                and statement.body_sha256 != newest.body_sha256:
            raise ClientStatementRefused("older", "The statement was signed at %d, before the newest accepted for this "
                                         "list (%d), and its body is another." % (statement.signed_at, newest.signed_at))
        previous_list = pins.last_list(statement.audience, statement.service, statement.language)
        pins._record(statement)
    change = ListChange(previous_list, statement.list) \
        if previous_list is not None and previous_list != statement.list else None
    return StatementCheck(statement, signer, change)
