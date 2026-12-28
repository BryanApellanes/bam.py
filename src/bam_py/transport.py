"""Sends a request whose target reaches the wire exactly as it was signed."""
import http.client
import ipaddress
import ssl
from dataclasses import dataclass, field
from typing import Protocol
from urllib.parse import urlsplit


@dataclass
class Response:
    """What came back. Header names are lower case."""

    status: int
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""

    def header(self, name: str) -> str | None:
        return self.headers.get(name.lower())


DEFAULT_MAXIMUM_RESPONSE_BYTES = 16 * 1024 * 1024


class ResponseTooLarge(http.client.HTTPException):
    """The host's answer was bigger than the transport will read."""

    def __init__(self, limit: int):
        super().__init__(f"The host's answer is larger than {limit} bytes, the most this transport reads.")
        self.limit = limit


def status_received(error: BaseException) -> int | None:
    """The status the host had already answered with when error was raised while its body was being read, or None
    when the error came before any status (or from a transport that doesn't say). A transport marks such an error
    by setting its status_received attribute; HttpTransport does."""
    status = getattr(error, "status_received", None)
    return status if isinstance(status, int) and not isinstance(status, bool) else None


class Transport(Protocol):
    """Sends one request. The target must go on the request line unchanged.

    An error raised while reading the body, after the status arrived, should carry that status as its
    status_received attribute (see status_received), so a caller can tell that the host answered."""

    def send(self, method: str, target: str, headers: dict[str, str], body: bytes) -> Response: ...


def _is_loopback(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class HttpTransport:
    """Talks to one origin with the standard library.

    Plain http is accepted for a loopback address only, unless allow_plain_http is set.

    It reads at most maximum_response_bytes of an answer (16 MiB unless set), so a broken or hostile host can't make
    it hold an unbounded body in memory; a bigger answer raises ResponseTooLarge.

    An error while reading the body (the connection closing early, a cut-off chunked body, a timeout, an answer
    too large) is raised as it is, with status_received set to the status that had already arrived.

    http.client writes the target on the request line as given. A library that tidies the URL (resolves
    dot segments, re-encodes characters, drops an empty query) would break every request proof.
    """

    def __init__(self, origin: str, timeout: float = 30.0, context: ssl.SSLContext | None = None,
                 allow_plain_http: bool = False, maximum_response_bytes: int = DEFAULT_MAXIMUM_RESPONSE_BYTES):
        if isinstance(maximum_response_bytes, bool) or not isinstance(maximum_response_bytes, int) \
                or maximum_response_bytes < 1:
            raise ValueError("maximum_response_bytes is a whole number of bytes, at least 1.")
        parts = urlsplit(origin)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("The origin is a URL like https://api.example.com")
        if parts.scheme == "http" and not allow_plain_http and not _is_loopback(parts.hostname):
            raise ValueError("Plain http would send the tokens in the clear. Use https, or pass "
                             "allow_plain_http=True for a host on a network you trust.")
        if parts.path not in ("", "/") or parts.query or parts.fragment:
            raise ValueError("The origin has no path, query or fragment. Put the path in each request's target.")
        self._secure = parts.scheme == "https"
        self._host = parts.hostname
        self._port = parts.port
        self._timeout = timeout
        self._maximum = maximum_response_bytes
        self._context = (context or ssl.create_default_context()) if self._secure else None

    def send(self, method: str, target: str, headers: dict[str, str], body: bytes) -> Response:
        if self._secure:
            connection = http.client.HTTPSConnection(
                self._host, self._port, timeout=self._timeout, context=self._context
            )
        else:
            connection = http.client.HTTPConnection(self._host, self._port, timeout=self._timeout)
        try:
            connection.request(method, target, body=body, headers=headers)
            reply = connection.getresponse()
            headers = {name.lower(): value for name, value in reply.getheaders()}
            try:
                body = self._read(reply)
            except (OSError, http.client.HTTPException) as error:
                error.status_received = reply.status
                raise
            return Response(status=reply.status, headers=headers, body=body)
        finally:
            connection.close()

    def _read(self, reply: http.client.HTTPResponse) -> bytes:
        """The body, refused as soon as it's known to be bigger than the limit: from Content-Length when the host
        sends one, else once one byte more than the limit has arrived."""
        # http.client has already parsed Content-Length (None when absent, chunked or unreadable), and it never reads
        # past it; deciding on its number keeps an odd header such as a superscript digit from raising here.
        if reply.length is not None and reply.length > self._maximum:
            raise ResponseTooLarge(self._maximum)
        body = bytearray()
        while len(body) <= self._maximum:
            chunk = reply.read(min(65536, self._maximum + 1 - len(body)))
            if not chunk:
                if reply.length:  # the connection closed before the declared Content-Length arrived
                    raise http.client.IncompleteRead(bytes(body), reply.length)
                return bytes(body)
            body += chunk
        raise ResponseTooLarge(self._maximum)
