"""The text a request proof signs. See "Request proof" in bam.protocol's spec/actor-auth.md."""
import hashlib
import ipaddress
import re

VERSION = "BAM-REQUEST-PROOF-1"
VERSION_2 = "BAM-REQUEST-PROOF-2"
PROOF_VERSIONS = (1, 2)
_DEFAULT_PORTS = {"http": 80, "https": 443}
_ORIGIN = re.compile(r"([A-Za-z][A-Za-z0-9+.\-]*)://([^/?#]*)(.*)", re.DOTALL)
_LABEL = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
_NUMERIC_LABEL = re.compile(r"0x[0-9a-f]*|[0-9]+")
_DECIMAL_OCTET = re.compile(r"0|[1-9][0-9]{0,2}")
MINIMUM_NONCE_LENGTH = 16
MAXIMUM_NONCE_LENGTH = 128
_NONCE_CHARACTERS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")


def is_origin_form(target: str) -> bool:
    """A proof covers only a target that starts with '/' and holds no fragment."""
    return bool(target) and target[0] == "/" and "#" not in target


def split_target(target: str) -> tuple[str, str]:
    """Splits a request target at its first '?'. The query keeps its '?'. Nothing is decoded or normalised."""
    if not is_origin_form(target):
        raise ValueError("A request proof covers only a target that starts with '/' and has no fragment.")
    question = target.find("?")
    if question < 0:
        return target, ""
    return target[:question] or "/", target[question:]


def body_digest(body: bytes) -> str:
    """Lowercase hex SHA-256 of the exact body bytes."""
    return hashlib.sha256(body).hexdigest()


def is_well_formed_nonce(nonce: str) -> bool:
    """16 to 128 characters of A-Z, a-z, 0-9, '-' and '_'."""
    return (
        isinstance(nonce, str)
        and MINIMUM_NONCE_LENGTH <= len(nonce) <= MAXIMUM_NONCE_LENGTH
        and all(character in _NONCE_CHARACTERS for character in nonce)
    )


def canonical_audience(origin: str) -> str:
    """The host's origin in the one form a version 2 proof signs ("Version 2: the proof names its host"):
    http or https and the host in lower case, the scheme's default port left out, nothing after the authority.

    Raises ValueError for anything else rather than rewriting it: a path, query, fragment or user information
    (even an empty one), a trailing dot, a port with a leading zero, a host in Unicode (give its xn-- form; this
    library never runs IDNA, whose 2003 and 2008 versions sign different bytes), and any IP address spelling but
    the standard one (four plain decimal numbers; IPv6 compressed as RFC 5952 says, with no zone id)."""
    if not isinstance(origin, str) or not origin.isascii() or any(ord(c) <= 0x20 or ord(c) == 0x7F for c in origin):
        raise ValueError("An audience is an ASCII origin with no spaces or control characters; give an "
                         "internationalised host in its xn-- form.")
    match = _ORIGIN.fullmatch(origin)
    if match is None:
        raise ValueError("An audience is an http or https origin, such as https://www.example.com.")
    scheme, authority, rest = match.group(1).lower(), match.group(2), match.group(3)
    if scheme not in _DEFAULT_PORTS:
        raise ValueError("An audience's scheme is http or https.")
    if rest not in ("", "/"):
        raise ValueError("An audience has no path, query or fragment.")
    if "@" in authority:
        raise ValueError("An audience has no user information.")
    if authority.startswith("["):
        close = authority.find("]")
        if close < 0:
            raise ValueError("An IPv6 audience closes its bracket.")
        host, after = _ipv6_host(authority[1:close]), authority[close + 1:]
    else:
        colon = authority.find(":")
        host, after = (authority, "") if colon < 0 else (authority[:colon], authority[colon:])
        host = _name_host(host.lower())
    port = ""
    if after:
        digits = after[1:]
        if not after.startswith(":") or not digits.isdigit() or (len(digits) > 1 and digits[0] == "0") \
                or not 0 < int(digits) <= 65535:
            raise ValueError("An audience's port is a number from 1 to 65535 with no leading zero.")
        if int(digits) != _DEFAULT_PORTS[scheme]:
            port = ":" + digits
    return "%s://%s%s" % (scheme, host, port)


def _ipv6_host(text: str) -> str:
    if "%" in text:
        raise ValueError("An IPv6 audience has no zone id.")
    try:
        address = ipaddress.IPv6Address(text)
    except ValueError:
        raise ValueError("The audience's IPv6 address doesn't read.") from None
    if "." in text or address.ipv4_mapped is not None or address.sixtofour is not None or address.teredo is not None:
        # Python versions write these differently (::ffff:1.2.3.4 or ::ffff:102:304), so no one form can be signed.
        raise ValueError("An IPv6 audience can't embed an IPv4 address; use the IPv4 address itself.")
    if text.lower() != address.compressed:
        raise ValueError("An IPv6 audience is written compressed, as RFC 5952 says: [%s]." % address.compressed)
    return "[%s]" % address.compressed


def _name_host(host: str) -> str:
    labels = host.split(".")
    if _NUMERIC_LABEL.fullmatch(labels[-1]):
        # A host whose last label is a number is an IPv4 address, written only as four plain decimal numbers.
        if len(labels) != 4 or not all(_DECIMAL_OCTET.fullmatch(label) and int(label) <= 255 for label in labels):
            raise ValueError("An IPv4 audience is four decimal numbers from 0 to 255 with no leading zeros.")
        return host
    if host.endswith("."):
        raise ValueError("An audience's host has no trailing dot.")
    if len(host) > 253 or not all(_LABEL.fullmatch(label) for label in labels):
        raise ValueError("An audience's host is letters, digits and hyphens in dot-separated labels.")
    return host


def compose(method: str, target: str, timestamp: int, nonce: str, body: bytes, version: int = 1,
            audience: str | None = None) -> str:
    """The text a proof signs, with no line feed at the end: version 1's seven fields, or for version 2 the version
    line, the audience (canonical_audience) and version 1's other six lines."""
    if isinstance(version, bool) or version not in PROOF_VERSIONS:
        raise ValueError("The proof version is 1 or 2.")
    if version == 1 and audience is not None:
        raise ValueError("A version 1 proof signs no audience.")
    if version == 2 and (audience is None or canonical_audience(audience) != audience):
        raise ValueError("A version 2 proof needs the host's canonical audience.")
    if not method or not method.strip():
        raise ValueError("A method is required.")
    if not is_well_formed_nonce(nonce):
        raise ValueError("The nonce must be 16 to 128 characters of A-Z, a-z, 0-9, '-' or '_'.")
    if any(mark in method or mark in target for mark in ("\n", "\r")):
        raise ValueError("The method and target must not contain line breaks.")
    path, query = split_target(target)
    lines = [method.upper(), path, query, str(int(timestamp)), nonce, body_digest(body)]
    return "\n".join([VERSION] + lines if version == 1 else [VERSION_2, audience] + lines)
