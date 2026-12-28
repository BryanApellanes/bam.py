"""The actor client: register, get and renew a token, and send signed requests."""
import json
import threading
import time
from typing import Any, Callable
from urllib.parse import urlsplit

from .canonical import canonical_audience
from .encoding import b64url_decode
from .keys import ActorKeyStore, load_public_key
from .proof import ProofSigner
from .token import client_token, decode_token
from .transport import HttpTransport, Response, Transport, status_received

_JSON = "application/json"
# Renew this long before the server token expires, so a request in flight is not caught by the expiry.
_RENEW_MARGIN_SECONDS = 60
# Headers the client writes itself. A caller's header of the same name, in any case, is dropped.
_OWN_HEADERS = ("authorization", "x-bam-body-signature", "x-bam-body-signature-algorithm", "x-bam-timestamp",
                "x-bam-proof-nonce", "x-bam-proof-version")


class BamError(Exception):
    """A request the host refused, or an answer the client could not read.

    status is the HTTP status; retry_after is in seconds when the host gave one.
    """

    def __init__(self, status: int, detail: str, retry_after: int | None = None):
        super().__init__(f"{status}: {detail}")
        self.status = status
        self.detail = detail
        self.retry_after = retry_after


class OperationOutcomeUnknown(BamError):
    """The host answered 200, but the answer can't be used: it doesn't say it is in the wire format the call asked
    for, or (WireReplyError) it can't be read.

    The operation may have run. The call is never retried automatically.
    """


class WireReplyError(OperationOutcomeUnknown):
    """The host answered 200 to a call that asked for a wire format, and the answer can't be read or doesn't match
    the description: the body isn't JSON, is cut off or empty where a result is described, the connection dropped
    or timed out while it was arriving, or a value doesn't fit its described type. The operation may have run; the
    call was not retried. Not a ValueError (nor service_client.WireValueError), so code that corrects an argument
    and resends never catches it by accident. status is 200; __cause__ is the original error when there was one."""


def _field(document: Any, name: str) -> Any:
    """Reads a property without regard to the case of its name. A host can change how it writes names."""
    if isinstance(document, dict):
        for key, value in document.items():
            if isinstance(key, str) and key.lower() == name.lower():
                return value
    return None


def _error(response: Response) -> BamError:
    """The error for a refusal. Never raises: a refusal's body may be JSON, text, or nothing."""
    text = response.body.decode("utf-8", errors="replace").strip()
    detail = text
    try:
        document = json.loads(text)
    except ValueError:
        document = None
    stated = _field(document, "detail")
    messages = _field(document, "messages")
    if isinstance(stated, str) and stated:
        detail = stated
    elif isinstance(messages, list) and any(isinstance(message, str) for message in messages):
        detail = " ".join(message for message in messages if isinstance(message, str))
    retry_after = response.header("Retry-After")
    seconds = int(retry_after) if retry_after and retry_after.isascii() and retry_after.isdigit() else None
    return BamError(response.status, detail or "The host gave no reason.", seconds)


def _origin_of(address: str) -> str:
    """The canonical audience for a host address: its scheme and authority. Raises ValueError, naming
    proof_audience, when they aren't an audience canonical_audience takes."""
    try:
        parts = urlsplit(address)
        return canonical_audience("%s://%s" % (parts.scheme, parts.netloc))
    except ValueError as error:
        # The address isn't repeated: it may carry user information, such as a password.
        raise ValueError("The request proof audience can't be taken from the host address (%s); pass proof_audience."
                         % error) from None


def _read_json(response: Response, what: str) -> Any:
    """The JSON in a 200 answer, or BamError when it is not JSON."""
    try:
        return json.loads(response.body)
    except ValueError:
        raise BamError(response.status, f"The host's answer to {what} was not JSON.") from None


class ActorClient:
    """Calls one Bam host as one actor.

    origin is the host's address, like https://api.example.com, with no path.
    audience is the value the host's operator gave for client tokens, usually the host's public origin.
    With server_tokens off, for a host in client-signed-only mode, each request carries a fresh
    client-signed token and /actor/token is never called.
    proof_version is the request proof version: 2 by default, which signs proof_audience, the host's origin
    as its operator configured it (RequestProofAudience); it defaults to the origin of origin. Set
    proof_version=1 for a host that doesn't accept version 2 yet; it signs no audience, so proof_audience is refused
    with it. A host in Unicode is given in its xn-- form.
    host_audience is the host's canonical origin: proof_audience when there is one, else the origin of origin (None
    when that isn't a canonical origin). A service description's statement must name it.
    """

    def __init__(
        self,
        origin: str,
        handle: str,
        key_store: ActorKeyStore,
        audience: str | None = None,
        transport: Transport | None = None,
        clock: Callable[[], float] = time.time,
        server_tokens: bool = True,
        register_path: str = "/actor/register",
        token_path: str = "/actor/token",
        invoke_path: str = "/invoke",
        proof_version: int = 2,
        proof_audience: str | None = None,
    ):
        if proof_version == 2 and proof_audience is None:
            proof_audience = _origin_of(origin)
        if proof_audience is not None:
            self.host_audience: str | None = proof_audience
        else:
            try:
                self.host_audience = _origin_of(origin)
            except ValueError:
                self.host_audience = None
        self.handle = handle
        self._key_store = key_store
        self._audience = audience
        self._transport = transport or HttpTransport(origin)
        self._clock = clock
        self._server_tokens = server_tokens
        self._register_path = register_path
        self._token_path = token_path
        self._invoke_path = invoke_path
        self._proofs = ProofSigner(key_store, clock, version=proof_version, audience=proof_audience)
        self._lock = threading.Lock()
        self._token: str | None = None
        self._token_expires = 0.0

    def register(self, rsa_public_key_pem: str = "") -> str:
        """Registers the actor's public key under its handle and returns the handle.

        Registering grants nothing by itself: the host's operator admits the handle, and until then
        every other call is refused with 401. The fingerprint to give the operator is
        key_store.fingerprint().
        """
        body = json.dumps({
            "KeySetHandle": self.handle,
            "PublicRsaKeyPem": rsa_public_key_pem,
            "PublicEccKeyPem": self._key_store.public_key_pem(),
        }).encode("utf-8")
        response = self._post_own(self._register_path, body, "the registration")
        if response.status != 200:
            raise _error(response)
        handle = _field(_read_json(response, "the registration"), "keySetHandle")
        return handle if isinstance(handle, str) and handle else self.handle

    def token(self, renew: bool = False, refused: str | None = None) -> str:
        """The bearer token for the next request, fetched or renewed when needed.

        With refused, the token is renewed only if the refused one is still the current one, so several
        threads refused on the same token fetch one new token between them.
        """
        if not self._server_tokens:
            return client_token(self._key_store, self.handle, self._audience, now=self._clock())
        with self._lock:
            stale = self._token is None or self._clock() >= self._token_expires - _RENEW_MARGIN_SECONDS
            if stale or (renew and (refused is None or refused == self._token)):
                self._token, self._token_expires = self._fetch_token()
            return self._token

    def _fetch_token(self) -> tuple[str, float]:
        proof = client_token(self._key_store, self.handle, self._audience, now=self._clock())
        body = json.dumps({"ClientToken": proof}).encode("utf-8")
        response = self._post_own(self._token_path, body, "the token request")
        if response.status != 200:
            raise _error(response)
        token = _field(_read_json(response, "the token request"), "token")
        if not isinstance(token, str):
            raise BamError(response.status, "The host answered without a token.")
        # The token's own exp claim says when it ends. It is read here only to know when to renew.
        try:
            return token, float(decode_token(token)["exp"])
        except ValueError:
            raise BamError(response.status, "The host answered with a token that cannot be read.") from None

    def _post_own(self, path: str, body: bytes, what: str) -> Response:
        """Posts one of the client's own requests (registration, token). A transport error raised after the status
        arrived becomes a BamError that names this reply, chained to the original, and carries no status_received
        mark: the mark stays the reply to the request a caller sent, so invoke never reports a cut-off token reply
        as the operation's own. An error before any status is the transport's, as it is."""
        try:
            return self._transport.send("POST", path, {"Content-Type": _JSON}, body)
        except Exception as error:
            status = status_received(error)
            if status is None:
                raise
            raise BamError(status, "The host's answer to %s couldn't be read (%s)." % (what, type(error).__name__)) \
                from error

    def send(
        self,
        method: str,
        target: str,
        body: bytes = b"",
        headers: dict[str, str] | None = None,
        proof: bool = True,
    ) -> Response:
        """Sends one request as the actor and returns the host's answer to it, whatever its status.

        target is the path and query exactly as it should go on the wire, starting with '/'.
        The method is sent in upper case, which is how it is signed.
        A 401 is tried once more with a new token and a new proof, which covers a token that expired
        or was replaced. If the host refuses to issue that new token, BamError is raised.
        Authorization and the proof headers are the client's: a header of the same name in headers is
        not sent.
        """
        method = method.upper()
        used, response = self._send_once(method, target, body, headers, proof, refused=None)
        if response.status == 401 and self._server_tokens:
            _, response = self._send_once(method, target, body, headers, proof, refused=used)
        return response

    def _send_once(self, method, target, body, headers, proof, refused) -> tuple[str, Response]:
        sent = {name: value for name, value in (headers or {}).items() if name.lower() not in _OWN_HEADERS}
        token = self.token(renew=refused is not None, refused=refused)
        sent["Authorization"] = "Bearer " + token
        if proof:
            sent.update(self._proofs.sign(method, target, body))
        return token, self._transport.send(method, target, sent, body)

    def invoke(self, operation: str, arguments: dict[str, Any] | None = None, wire_format: str | None = None,
               expects_result: bool = False) -> Any:
        """Calls an operation the host serves and returns its result.

        operation is "<type full name>+<method name>, <assembly name>", for example
        "Sample.Greeter+Greet, Sample". Raises BamError for any answer but 200, and for a 200 whose
        body is not JSON. An empty 200 body gives None.

        With wire_format (such as "bam-wire/1", which generated service clients ask for), the request carries it
        as Format, and a 200 is read only when the reply's Bam-Wire-Format header names the same format. A 200
        without it raises OperationOutcomeUnknown: the operation may have run, so it is not retried. A refusal is
        BamError with the host's status and reason whatever its headers.

        Also with wire_format, a 200 whose body can't be read raises WireReplyError (an OperationOutcomeUnknown),
        with the original error as __cause__: a body that isn't JSON or UTF-8, is cut off, nests too deeply or holds
        a number Python won't read; a connection that drops, or a read that times out, after the status arrived;
        and, with expects_result, an empty body. Without wire_format, /invoke's own reply is read as before.

        Only the reply to /invoke counts: a token reply that stalls, is cut off or is too big after its status,
        fetched before /invoke or again after a 401, is a plain BamError naming the token request, with the
        transport's error as __cause__, with or without wire_format; /invoke was not sent then.

        An error raised before any status arrived is whatever the transport raises; the operation may have run
        then too. A BamError's status says what the host answered, not that the operation didn't run.
        """
        envelope: dict[str, Any] = {"OperationIdentifier": operation, "Arguments": arguments or {}}
        if wire_format is not None:
            envelope["Format"] = wire_format
        body = json.dumps(envelope).encode("utf-8")
        if wire_format is None:
            response = self.send("POST", self._invoke_path, body, {"Content-Type": _JSON})
            if response.status != 200:
                raise _error(response)
            return _read_json(response, "the operation") if response.body.strip() else None
        try:
            response = self.send("POST", self._invoke_path, body, {"Content-Type": _JSON})
        except Exception as error:
            if status_received(error) == 200:
                raise WireReplyError(200, "The host answered 200, and its reply couldn't be read (%s), so the "
                                     "operation may have run. The call was not retried."
                                     % type(error).__name__) from error
            raise
        if response.status != 200:
            raise _error(response)
        if (response.header("Bam-Wire-Format") or "").strip() != wire_format:
            raise OperationOutcomeUnknown(200, "The host answered 200 without saying the reply is in %s, so the "
                                          "operation may have run. The reply was not read and the call was not "
                                          "retried." % wire_format)
        if not response.body.strip():
            if expects_result:
                raise WireReplyError(200, "The host answered 200 with an empty reply where a result is described, "
                                     "so the operation may have run. The call was not retried.")
            return None
        try:
            return json.loads(response.body)
        except (ValueError, RecursionError) as error:
            raise WireReplyError(200, "The host answered 200, and its reply isn't readable JSON (%s), so the "
                                 "operation may have run. The call was not retried."
                                 % type(error).__name__) from error

    def host_keys(self, path: str = "/actor/server-key") -> tuple:
        """The host keys /actor/server-key publishes (current, and next while a change is coming), as public keys.

        The answer is only as trustworthy as the connection; a caller uses only the keys whose fingerprint its
        operator pinned. The fingerprint the host states is not read: it is computed from each key.
        """
        response = self._transport.send("GET", path, {"Accept": _JSON}, b"")
        if response.status != 200:
            raise _error(response)
        document = _read_json(response, "the host key request")
        keys = []
        for name in ("current", "next"):
            entry = _field(document, name)
            encoded = _field(entry, "publicKey")
            if entry is None:
                continue
            try:
                keys.append(load_public_key(b64url_decode(encoded)))
            except (ValueError, TypeError):
                raise BamError(response.status, "The host published a %s key that cannot be read." % name) from None
        if not keys:
            raise BamError(response.status, "The host published no key.")
        return tuple(keys)
