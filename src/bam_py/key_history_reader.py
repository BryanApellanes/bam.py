"""Reads account key chains from a key repository (bam.protocol's spec/key-history.md, "Reading").

``HttpAccountChainSource`` answers "what chain does this account have?" for one level. It never trusts the
repository: it refuses another level's or another account's document, verifies the envelopes from genesis, refuses a
document whose head or key lines disagree with them, and never lets a chain replace one it already verified unless the
new chain extends it.

This mirrors bam.protocol's C# ``HttpAccountChainSource``. It is synchronous, like the rest of bam.py, and safe to
call from several threads at once.
"""
import http.client
import re
import ssl
import socket
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Callable, Optional, Protocol, Union
from urllib.parse import urlsplit

from .account_key_chain import AccountKeyChain, AccountKeyChainVerifier, AccountKeyState, AccountKeyVerification
from .key_history import KeyHistoryError, KeyHistoryProjection, RepositoryLevel, decode_key_history

_CHUNK_BYTES = 64 * 1024
_ETAG = re.compile(r'(W/)?"[\x21\x23-\x7e\x80-\xff]*"')


class AccountChainLookupRefusal:
    """Why a source refused what the repository sent."""

    NONE = "None"
    TOO_LARGE = "TooLarge"
    MALFORMED = "Malformed"
    WRONG_LEVEL = "WrongLevel"
    WRONG_ACCOUNT = "WrongAccount"
    UNVERIFIED = "Unverified"
    PROJECTION_DISAGREES = "ProjectionDisagrees"
    REWOUND = "Rewound"


class AccountChainLookup:
    """The four results of a lookup. A chain is only ever returned after it verified from genesis."""

    @dataclass(frozen=True)
    class Found:
        """A verified chain and its state. ``from_cache`` is True when it came from the cache, not this fetch.
        ``fetched_at`` is when the repository or the home domain last confirmed the chain, on the source's clock
        (time.monotonic by default): a fetch that served it or a 304 renews it; a cache hit, a fallback or an older
        chain served instead keeps it."""

        chain: AccountKeyChain
        state: AccountKeyState
        from_cache: bool
        fetched_at: Optional[float] = None

    @dataclass(frozen=True)
    class NotFound:
        """The repository has no chain for the account."""

    @dataclass(frozen=True)
    class Refused:
        """The repository sent something the source won't use. ``code`` is an AccountChainLookupRefusal."""

        code: str
        message: str

    @dataclass(frozen=True)
    class Unavailable:
        """The repository (and the home domain, when there is one) couldn't be reached or answered with an error, and
        no cached chain confirmed within ``maximum_stale_for`` reaches the seq. A verifier reads this as unverified,
        never as valid."""

        message: str


AccountChainLookupResult = Union[AccountChainLookup.Found, AccountChainLookup.NotFound, AccountChainLookup.Refused,
                                 AccountChainLookup.Unavailable]


@dataclass(frozen=True)
class HttpAccountChainSourceOptions:
    """Limits and cache rules. Times are in seconds.

    - ``cache_for``: how long a verified chain is used without asking again. A removal is seen within this long.
    - ``maximum_document_bytes``: the largest response read.
    - ``maximum_entries``: the most envelopes a chain may have.
    - ``maximum_cached_accounts``: the most accounts cached; the one fetched longest ago goes first.
    - ``maximum_cached_bytes``: the most envelope bytes cached across all accounts. At least three quarters of
      ``maximum_document_bytes``, the most envelope bytes a document can carry, so every chain accepted can be cached.
    - ``fetch_timeout``: how long one fetch may take, from sending the request to the last byte of the body. At most
      an hour.
    - ``refetch_after``: how long after asking the repository about an account the source answers again without asking,
      when the cached chain doesn't settle the lookup on its own: a lookup for a seq past the head the repository just
      served gets that head, and one after an error or a refused document gets the same answer. After a chain answer, a
      cached chain that reaches the seq is never replayed past ``cache_for``. After an error, a cached chain that reaches
      the seq is served for up to this long without asking, even past ``cache_for``, so a repository error can delay
      seeing a removal by up to this long. It keeps a caller who names a seq past the head from forcing one fetch per
      lookup (bam.protocol#260); a new entry is seen within this long of being published. At most an hour; zero turns it
      off.
    - ``not_found_for``: how long after a 404 the source answers not found for that account without asking again, so
      unknown account ids can't force one fetch per lookup; an account created meanwhile is found within this long. At
      most an hour; zero turns it off.
    - ``maximum_stale_for``: the oldest a cached chain may be and still answer a lookup (bam.protocol#249). When the
      repository is down, or a source answers with an older chain than the cached one, a cached chain older than this
      makes the lookup Unavailable instead, so an outage or a lagging source can't keep a removed device verifying for
      longer than this. The age counts from when the repository or the home domain last confirmed the chain
      (``Found.fetched_at``). None removes the bound, keeping a stale chain for as long as the outage lasts
      (threeheadz-tracker#62 Q13); a verifier open to the public should keep one. Default one day; it must not be
      shorter than ``cache_for``.
    """

    cache_for: float = 300.0
    maximum_document_bytes: int = 4 * 1024 * 1024
    maximum_entries: int = 1024
    maximum_cached_accounts: int = 10_000
    maximum_cached_bytes: int = 64 * 1024 * 1024
    fetch_timeout: float = 10.0
    refetch_after: float = 15.0
    not_found_for: float = 60.0
    maximum_stale_for: Optional[float] = 86400.0

    MAXIMUM_FETCH_TIMEOUT = 3600.0
    MAXIMUM_REPLAY_INTERVAL = 3600.0

    @property
    def smallest_cached_bytes(self) -> int:
        """The smallest maximum_cached_bytes allowed: three quarters of maximum_document_bytes."""
        return self.maximum_document_bytes * 3 // 4

    def problem(self) -> Optional[str]:
        """Why these options can't be used, or None when they can."""
        if not _is_number(self.cache_for) or self.cache_for < 0:
            return "cache_for must not be negative."
        if not _is_count(self.maximum_document_bytes):
            return "maximum_document_bytes must be positive."
        if not _is_count(self.maximum_entries):
            return "maximum_entries must be positive."
        if not _is_count(self.maximum_cached_accounts):
            return "maximum_cached_accounts must be positive."
        if not _is_count(self.maximum_cached_bytes) or self.maximum_cached_bytes < self.smallest_cached_bytes:
            return ("maximum_cached_bytes must be at least three quarters of maximum_document_bytes, so every chain "
                    "the source accepts can be cached.")
        if not _is_number(self.fetch_timeout) or not 0 < self.fetch_timeout <= self.MAXIMUM_FETCH_TIMEOUT:
            return "fetch_timeout must be positive and at most an hour."
        if not _is_number(self.refetch_after) or not 0 <= self.refetch_after <= self.MAXIMUM_REPLAY_INTERVAL:
            return "refetch_after must not be negative and at most an hour."
        if not _is_number(self.not_found_for) or not 0 <= self.not_found_for <= self.MAXIMUM_REPLAY_INTERVAL:
            return "not_found_for must not be negative and at most an hour."
        if self.maximum_stale_for is not None:
            if not _is_number(self.maximum_stale_for) or self.maximum_stale_for <= 0:
                return "maximum_stale_for must be positive, or None for no bound."
            if self.cache_for > self.maximum_stale_for:
                return ("cache_for must not be longer than maximum_stale_for, or the cache would answer with chains older "
                        "than the staleness limit without asking.")
        return None


class HttpReply(Protocol):
    """An answer whose body hasn't been read yet. Header names are lower case."""

    status: int
    headers: dict

    def read(self, size: int, timeout: float) -> bytes:
        """Up to size bytes of the body, b"" at its end. Waits at most timeout seconds, then raises TimeoutError.
        Raises OSError or http.client.HTTPException when the connection fails."""
        ...

    def close(self) -> None: ...


class ChainHttp(Protocol):
    """Sends the GET a source needs. It must not follow redirects, and must not wait past the timeout it's given:
    raise TimeoutError instead. Failures are OSError or http.client.HTTPException."""

    def open(self, url: str, headers: dict, timeout: float) -> HttpReply: ...


class _Watchdog:
    """The timer that ends a fetch at its deadline once a socket exists: when the time runs out it shuts the attached
    socket down, so the TLS handshake, the status line, headers, chunk sizes and the body all stop there, however slowly
    the repository sends them. Connecting is bounded separately (each address gets only the time left). After it fires,
    any failure of the fetch is reported as a timeout. Each fetch that goes to the network starts one timer thread, which
    is fine for a client making a handful of lookups but not for thousands at once."""

    def __init__(self, timeout: float):
        self._lock = threading.Lock()
        self._sock: Optional[socket.socket] = None
        self._closed = False
        self.fired = False
        self._timer = threading.Timer(timeout, self._fire)
        self._timer.daemon = True
        self._timer.start()

    def _fire(self) -> None:
        with self._lock:
            if self._closed:
                return
            self.fired = True
            if self._sock is not None:
                try:
                    self._sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def attach(self, sock: socket.socket) -> None:
        """Watches this socket from now on. Raises TimeoutError, after closing it, when the deadline has already passed."""
        with self._lock:
            if self.fired:
                sock.close()
                raise TimeoutError("The fetch timeout has passed.")
            self._sock = sock

    def check(self) -> None:
        """Raises TimeoutError once the deadline has passed."""
        with self._lock:
            if self.fired:
                raise TimeoutError("The fetch timeout has passed.")

    def translate(self, error: BaseException) -> BaseException:
        """The error to raise for a failure: a timeout once the watchdog has fired, else the failure itself. Anything
        that isn't an Exception (KeyboardInterrupt, SystemExit) passes through unchanged."""
        return TimeoutError("The fetch timeout has passed.") if self.fired and isinstance(error, Exception) else error

    def cancel(self) -> None:
        with self._lock:
            self._closed = True
            self._sock = None
        self._timer.cancel()


def _resolve(host: str, port: int) -> list:
    """The addresses to try for a host, as socket.getaddrinfo gives them."""
    return socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)


class StdlibChainHttp:
    """ChainHttp with the standard library. It never follows redirects. One deadline covers the whole fetch:
    - connecting: each address the host resolves to is tried with only the time left, so a host with several
      unreachable addresses still gives up at the deadline;
    - everything after (the TLS handshake, the status line, headers, chunk sizes, the body): a watchdog timer shuts the
      socket down at the deadline, so a repository that sends a byte at a time still ends there.
    Name resolution isn't covered: the operating system's resolver bounds it."""

    def __init__(self, context: Optional[ssl.SSLContext] = None, resolve: Callable[[str, int], list] = _resolve):
        self._context = context
        self._resolve = resolve

    def open(self, url: str, headers: dict, timeout: float) -> "_StdlibReply":
        parts = urlsplit(url)
        if parts.scheme == "https":
            port = parts.port or 443
            connection = http.client.HTTPSConnection(parts.hostname, port, timeout=timeout,
                                                     context=self._context or ssl.create_default_context())
        elif parts.scheme == "http":
            port = parts.port or 80
            connection = http.client.HTTPConnection(parts.hostname, port, timeout=timeout)
        else:
            raise ValueError("Only http and https addresses can be fetched.")
        started = time.monotonic()
        watchdog = _Watchdog(timeout)
        sock: Optional[socket.socket] = None
        try:
            # Connecting here rather than with connection.connect() puts it under the deadline. That skips http.client's
            # TCP_NODELAY and its connect audit event, neither of which matters for one GET with no body.
            sock = self._connect(parts.hostname, port, started, timeout, watchdog)
            if parts.scheme == "https":
                sock.settimeout(_left(started, timeout))
                sock = (self._context or ssl.create_default_context()).wrap_socket(sock, server_hostname=parts.hostname,
                                                                                    do_handshake_on_connect=False)
                watchdog.attach(sock)
                sock.do_handshake()
            connection.sock = sock
            sock.settimeout(_left(started, timeout))
            connection.request("GET", parts.path or "/", headers=headers)
            sock.settimeout(_left(started, timeout))
            response = connection.getresponse()
        except BaseException as error:
            watchdog.cancel()
            if sock is not None and sock is not connection.sock:
                sock.close()  # connected (or wrapped) but not yet handed to the connection, which can't close it
            connection.close()
            raise watchdog.translate(error) from error
        return _StdlibReply(connection, sock, response, watchdog)

    def _connect(self, host: str, port: int, started: float, timeout: float, watchdog: _Watchdog) -> socket.socket:
        """Connects to the first address that answers, in the order the resolver gives, each with only the time left
        before the deadline. An address that never answers can use the whole budget, so a client with a broken IPv6
        route may never reach an IPv4 address listed after it; the C# HttpClient connects the same way. Trying
        addresses in parallel (Happy Eyeballs) would fix that, for both readers together."""
        last: Optional[BaseException] = None
        for family, kind, protocol, _, address in self._resolve(host, port):
            left = _left(started, timeout)  # raises TimeoutError once the deadline has passed
            sock = socket.socket(family, kind, protocol)
            try:
                sock.settimeout(left)
                watchdog.attach(sock)
                sock.connect(address)
                return sock
            except TimeoutError:
                sock.close()
                raise  # this address had all the time left, so the deadline has passed
            except OSError as error:
                sock.close()
                last = error
        raise last if last is not None else OSError("%s resolved to no address." % host)


class _StdlibReply:
    def __init__(self, connection, sock, response, watchdog: _Watchdog):
        self._connection = connection
        self._sock = sock
        self._response = response
        self._watchdog = watchdog
        self.status = response.status
        self.headers = {name.lower(): value for name, value in response.getheaders()}

    def read(self, size: int, timeout: float) -> bytes:
        if timeout <= 0:
            raise TimeoutError("The fetch timeout has passed.")
        if self._response.isclosed():
            return b""  # http.client closes the response, and its socket, once the whole body is read
        self._watchdog.check()
        try:
            self._sock.settimeout(timeout)
            chunk = self._response.read1(size)
            if not chunk and self._response.length:
                # read1 returns b"" when the connection closes before the declared Content-Length; that's a broken
                # body, which falls back like any other, not the end of a document.
                raise http.client.IncompleteRead(b"", self._response.length)
            return chunk
        except BaseException as error:
            raise self._watchdog.translate(error) from error

    def close(self) -> None:
        self._watchdog.cancel()
        self._response.close()
        self._connection.close()


@dataclass(frozen=True)
class _CachedChain:
    chain: AccountKeyChain
    state: AccountKeyState
    etag: Optional[str]
    fetched_at: float
    size: int


@dataclass(frozen=True)
class _Asked:
    """When the repository was last asked about an account, and its answer when that wasn't a chain."""

    at: float
    miss: Optional["AccountChainLookupResult"]


class _SharedFetch:
    """The one fetch the lookups for an account share: the lookup that started it runs it, the others wait for it."""

    def __init__(self):
        self.done = threading.Event()
        self.outcome: Optional["AccountChainLookupResult"] = None
        self.error: Optional[BaseException] = None


class _FetchTimeout(Exception):
    pass


class HttpAccountChainSource:
    """Reads account key chains from one level's key repository, verifies them and caches them.

    A lookup that needs seq n (a certificate's chainRef) uses the cached chain when it reaches n and is younger than
    ``cache_for``; otherwise it asks the repository with the cached ETag. When the repository can't be reached, times
    out, breaks off or answers with another status (redirects included), the source asks the home domain when it was
    given one (bam.protocol#249), under the same checks and against the same cache. When neither answers, the chain
    cached now is used if it reaches n and the repository or the home domain confirmed it within ``maximum_stale_for``
    (it can't see a later removal; threeheadz-tracker#62 Q13); otherwise the answer is Unavailable. Every Found says when
    its chain was last confirmed, and a source that answers with an older chain than the cached one gets the cached chain
    only within the same limit.

    A caller can't make the source ask the repository once per lookup (bam.protocol#260). Lookups for one account share
    one request while it is in flight: the lookup that starts it runs it, and the others wait for its answer. After the
    repository answers, the source answers that account again without asking for ``refetch_after``, even for a seq past
    the head it was just served, and for ``not_found_for`` after a 404. These bounds are per account: a host that exposes
    lookups to anonymous callers still rate-limits them, since every new account id costs one fetch.

    The cached chain is also the anchor against rewinding: a 404 keeps it, a shorter chain is answered with it, and a
    chain that differs from it is refused as Rewound. The anchor lasts only as long as the cache entry.

    ``http`` sends the requests (StdlibChainHttp by default). ``clock`` gives the time in seconds that the cache ages by
    (time.monotonic by default). The fetch deadline runs on time.monotonic. ``home_domain`` is the account server's copy
    (the home domain, whoiam.is), asked only when the repository can't be reached, times out or answers with an error;
    None for none. It must be at the same level, at another address, and serve documents at ``keys/{accountId}`` like the
    repository. Its answers pass the same checks and settle against the same cache, so it can't rewind a chain the
    repository served, or the other way round. Its 404 counts as unavailable (only the repository is asked to hold every
    account), its refusals stand, and its ETags are never kept or sent. Raises ValueError when the level, the home domain
    or the options can't be used.
    """

    def __init__(self, level: RepositoryLevel, options: Optional[HttpAccountChainSourceOptions] = None,
                 http: Optional[ChainHttp] = None, clock: Optional[Callable[[], float]] = None, *,
                 home_domain: Optional[RepositoryLevel] = None):
        options = options or HttpAccountChainSourceOptions()
        problem = level.problem() or _home_problem(level, home_domain) or options.problem()
        if problem is not None:
            raise ValueError(problem)
        self.level = level
        self.home_domain = home_domain
        self._options = options
        self._http = http or StdlibChainHttp()
        self._clock = clock or time.monotonic
        self._verifier = AccountKeyChainVerifier(level.level, maximum_entries=options.maximum_entries)
        self._projection = KeyHistoryProjection()
        self._lock = threading.Lock()
        self._cache: dict = {}
        self._cached_bytes = 0
        self._in_flight: dict = {}
        self._asked: "OrderedDict[str, _Asked]" = OrderedDict()

    def find(self, account_id: str, minimum_head_seq: int = 0) -> Optional[AccountKeyChain]:
        """The verified chain, or None for every lookup that didn't find one. The chain may fall short of
        minimum_head_seq when the repository's head is behind."""
        lookup = self.lookup(account_id, minimum_head_seq)
        return lookup.chain if isinstance(lookup, AccountChainLookup.Found) else None

    def lookup(self, account_id: str, minimum_head_seq: int = 0) -> AccountChainLookupResult:
        """Looks an account's chain up, saying why when there is no chain to use. A Found chain may still fall short of
        minimum_head_seq when the repository's head is behind it.

        Raises ValueError when the account id isn't 64 lowercase hex digits. Never raises for what the repository
        sends, or for a network failure. An unexpected exception from the ``http`` layer reaches every lookup sharing
        that fetch."""
        address = self.level.document_uri(account_id)
        with self._lock:
            now = self._clock()
            cached = self._cache.get(account_id)
            if cached is not None and cached.state.head_seq >= minimum_head_seq and now - cached.fetched_at < self._options.cache_for:
                return _found_in(cached)
            shared = self._in_flight.get(account_id)
            started = shared is None
            if started:
                replayed = self._replay(account_id, cached, minimum_head_seq, now)
                if replayed is not None:
                    return replayed
                shared = _SharedFetch()
                self._in_flight[account_id] = shared

        if started:
            self._fetch_into(account_id, address, cached, shared)
        else:
            shared.done.wait()  # the fetch ends within fetch_timeout when the http layer keeps to the timeout it's given
        if shared.error is not None:
            if isinstance(shared.error, Exception):
                raise shared.error
            raise RuntimeError("The shared fetch was interrupted.") from shared.error
        outcome = shared.outcome
        if isinstance(outcome, AccountChainLookup.Unavailable):
            return self._fallback(account_id, minimum_head_seq, outcome.message)
        return outcome

    def _fetch_into(self, account_id: str, address: str, cached: Optional[_CachedChain], shared: _SharedFetch) -> None:
        """Runs the one fetch the lookups for an account share, then, under the lock, remembers its answer and clears the
        in-flight slot in one step, so a lookup that arrives afterwards replays the answer instead of fetching again. An
        exception clears the slot without remembering anything and reaches every waiting lookup; the lookup that ran
        the fetch re-raises it as it is."""
        try:
            outcome = self._fetch(account_id, address, cached)
        except BaseException as error:
            with self._lock:
                self._in_flight.pop(account_id, None)
            shared.error = error
            shared.done.set()
            raise
        with self._lock:
            miss = None if isinstance(outcome, AccountChainLookup.Found) else outcome
            self._remember(account_id, _Asked(self._clock(), miss))
            self._in_flight.pop(account_id, None)
        shared.outcome = outcome
        shared.done.set()

    def _fetch(self, account_id: str, address: str, cached: Optional[_CachedChain]) -> AccountChainLookupResult:
        """Asks the repository once and, when it is down and there is a home domain, the home domain once. An answer from
        neither comes back as Unavailable whatever is cached; each lookup then falls back for the seq it asked for. A
        refusal from the home domain stands (it fails closed); its 404 doesn't, since only the repository is asked to hold
        every account. Either source's older chain is answered with the cached one only within ``maximum_stale_for``
        (_unconfirmed)."""
        repository = self._fetch_from(self.level, account_id, address, cached)
        if not isinstance(repository, AccountChainLookup.Unavailable) or self.home_domain is None:
            return self._unconfirmed(repository, "The repository at %s served an older chain than the one held."
                                     % self.level.base_uri)
        home = self.home_domain
        answer = self._fetch_from(home, account_id, home.document_uri(account_id), None)
        if isinstance(answer, AccountChainLookup.NotFound):
            return AccountChainLookup.Unavailable("%s The home domain at %s has no chain for the account."
                                                  % (repository.message, home.base_uri))
        if isinstance(answer, AccountChainLookup.Unavailable):
            return AccountChainLookup.Unavailable("%s %s" % (repository.message, answer.message))
        return self._unconfirmed(answer, "%s The home domain at %s served an older chain than the one held."
                                 % (repository.message, home.base_uri))

    def _unconfirmed(self, outcome: AccountChainLookupResult, message: str) -> AccountChainLookupResult:
        """Holds a source's older chain to the staleness limit. When _settle answered a fetch with the cached chain
        because the source served a prefix of it, nothing confirmed the cached chain: the prefix says nothing about
        removals past its own head. So the cached chain stands in only while it is younger than ``maximum_stale_for``,
        as it would for a source that couldn't answer; past it the lookup is Unavailable. Any other answer passes
        through. A chain this fetch stored, a 304 included, carries this fetch's time and is never held back."""
        stale = self._options.maximum_stale_for
        if isinstance(outcome, AccountChainLookup.Found) and stale is not None and self._clock() - outcome.fetched_at >= stale:
            # Each lookup's fallback then applies the same limit to the chain cached at that moment, and says how old it is.
            return AccountChainLookup.Unavailable(message)
        return outcome

    def _fetch_from(self, source: RepositoryLevel, account_id: str, address: str,
                    revalidate: Optional[_CachedChain]) -> AccountChainLookupResult:
        """Asks one source once. ``revalidate`` is the cached entry whose ETag goes in If-None-Match, or None to send
        none; only the repository's ETags are kept, so the home domain is never sent one and its own isn't stored."""
        from_repository = source is self.level
        who = "The repository" if from_repository else "The home domain"
        now = self._clock()
        headers = {"Accept": "application/json"}
        if revalidate is not None and revalidate.etag is not None:
            headers["If-None-Match"] = revalidate.etag
        deadline = time.monotonic() + self._options.fetch_timeout
        body = None
        try:
            reply = self._http.open(address, headers, self._options.fetch_timeout)
            try:
                _check_deadline(deadline)
                status = reply.status
                etag = _etag(reply.headers.get("etag"))
                if status == 200:
                    body = self._read_capped(reply, deadline)
                    if body is None:
                        return AccountChainLookup.Refused(AccountChainLookupRefusal.TOO_LARGE,
                                                          "The document is over %d bytes." % self._options.maximum_document_bytes)
            finally:
                reply.close()
        except (_FetchTimeout, TimeoutError):
            return AccountChainLookup.Unavailable("%s at %s didn't answer within %s seconds."
                                                  % (who, source.base_uri, self._options.fetch_timeout))
        except (OSError, http.client.HTTPException) as error:
            return AccountChainLookup.Unavailable("%s at %s couldn't be reached: %s" % (who, source.base_uri, error))

        if status == 304 and revalidate is not None:
            return self._settle(account_id, _found_in(revalidate), revalidate.etag, now)
        if status == 404:
            # The cached chain stays as the rewind anchor: an honest repository keeps every chain it accepted.
            return AccountChainLookup.NotFound()
        if status != 200 or body is None:
            return AccountChainLookup.Unavailable("%s answered %s for %s." % (who, status, address))
        checked = self._check(account_id, body)
        if isinstance(checked, AccountChainLookup.Found):
            return self._settle(account_id, checked, etag if from_repository else None, now)
        return checked

    def _replay(self, account_id: str, cached: Optional[_CachedChain], minimum_head_seq: int,
                now: float) -> Optional[AccountChainLookupResult]:
        """Answers without asking when the repository was asked about this account within the last ``refetch_after``
        (``not_found_for`` after a 404). After a chain, only a lookup for a seq past the cached head is replayed, with
        the cached chain (which has no entry at that seq, so nothing verifies against it). A cached chain that reaches the
        seq only gets here once it is older than ``cache_for``, and then the lookup asks, so the replay never stretches
        ``cache_for`` (bam.protocol#261). After a refusal the same refusal is replayed, and after an error the cached chain
        is used when it reaches the seq, as _fallback would. A clock that stepped back ends the replay. None means ask.
        Called under the lock."""
        asked = self._asked.get(account_id)
        if asked is None:
            return None
        age = now - asked.at
        interval = self._options.not_found_for if isinstance(asked.miss, AccountChainLookup.NotFound) else self._options.refetch_after
        if age < 0 or age >= interval:
            return None
        if asked.miss is None:
            if cached is not None and cached.state.head_seq < minimum_head_seq:
                return _found_in(cached)
            return None
        if isinstance(asked.miss, AccountChainLookup.Unavailable):
            return self._usable(cached, minimum_head_seq, asked.miss.message, now)
        return asked.miss

    def _remember(self, account_id: str, asked: _Asked) -> None:
        """Remembers when the repository was last asked about an account and what it said, dropping answers too old to
        replay and then the oldest until fewer than ``maximum_cached_accounts`` remain, so unknown account ids can't grow
        it without bound. Called under the lock."""
        self._asked.pop(account_id, None)
        longest = max(self._options.not_found_for, self._options.refetch_after)
        if longest <= 0:
            return
        while self._asked:
            oldest = next(iter(self._asked.values()))
            if asked.at - oldest.at < longest and len(self._asked) < self._options.maximum_cached_accounts:
                break
            self._asked.popitem(last=False)
        self._asked[account_id] = asked

    def _check(self, account_id: str, body: bytes) -> AccountChainLookupResult:
        try:
            document = decode_key_history(body, self._options.maximum_entries)
        except KeyHistoryError as error:
            return AccountChainLookup.Refused(AccountChainLookupRefusal.MALFORMED, str(error))
        if document.level != self.level.level:
            return AccountChainLookup.Refused(AccountChainLookupRefusal.WRONG_LEVEL, "The document is for the %s level, not %s."
                                              % (document.level, self.level.level))
        if document.account_id != account_id:
            return AccountChainLookup.Refused(AccountChainLookupRefusal.WRONG_ACCOUNT, "The document is for another account.")
        chain = AccountKeyChain(document.envelopes)
        verification = self._verifier.verify(chain)
        if isinstance(verification, AccountKeyVerification.Refused):
            return AccountChainLookup.Refused(AccountChainLookupRefusal.UNVERIFIED, "The chain was refused at seq %d: %s. %s"
                                              % (verification.seq, verification.code, verification.message))
        state = verification.state
        if state.account_id != account_id:
            return AccountChainLookup.Refused(AccountChainLookupRefusal.WRONG_ACCOUNT, "The chain's genesis key is another account's.")
        if not KeyHistoryProjection.agrees(document, self._projection.project(chain, state)):
            return AccountChainLookup.Refused(AccountChainLookupRefusal.PROJECTION_DISAGREES,
                                              "The document's head or key lines disagree with its envelopes.")
        return AccountChainLookup.Found(chain, state, False)

    def _settle(self, account_id: str, found: AccountChainLookup.Found, etag: Optional[str], now: float) -> AccountChainLookupResult:
        """Decides what a verified chain does to the cache, against the entry cached now rather than the one the fetch
        started with. Fetches for one account don't overlap (they share one request), so this is defence in depth: a
        later change that lets them overlap still can't rewind the cache."""
        with self._lock:
            current = self._cache.get(account_id)
            if current is None or found.state.hash_at(current.state.head_seq) == current.state.head_hash:
                self._store(account_id, current, _CachedChain(found.chain, found.state, etag, now, _size(found.chain)))
                return AccountChainLookup.Found(found.chain, found.state, found.from_cache, now)
            if current.state.hash_at(found.state.head_seq) == found.state.head_hash:
                return _found_in(current)
            return AccountChainLookup.Refused(AccountChainLookupRefusal.REWOUND, "The chain doesn't extend the one already "
                                              "verified at seq %d." % current.state.head_seq)

    def _fallback(self, account_id: str, minimum_head_seq: int, message: str) -> AccountChainLookupResult:
        """Answers a lookup the repository couldn't, from the chain cached now when it reaches the seq asked for. Reading
        the cache now rather than when the fetch started is defence in depth, as in _settle."""
        return self._usable(self._cached(account_id), minimum_head_seq, message, self._clock())

    def _usable(self, cached: Optional[_CachedChain], minimum_head_seq: int, message: str,
                now: float) -> AccountChainLookupResult:
        """A cached chain standing in for a source that couldn't answer: used when it reaches the seq and the repository
        or the home domain confirmed it within ``maximum_stale_for``; otherwise the lookup is Unavailable, with
        ``message`` saying why."""
        if cached is None or cached.state.head_seq < minimum_head_seq:
            return AccountChainLookup.Unavailable(message)
        stale = self._options.maximum_stale_for
        if stale is not None and now - cached.fetched_at >= stale:
            return AccountChainLookup.Unavailable("%s The cached chain was last confirmed %s seconds ago, longer than "
                                                  "maximum_stale_for (%s seconds)." % (message, _seconds(now - cached.fetched_at), _seconds(stale)))
        return _found_in(cached)

    def _cached(self, account_id: str) -> Optional[_CachedChain]:
        with self._lock:
            return self._cache.get(account_id)

    def _read_capped(self, reply: HttpReply, deadline: float) -> Optional[bytes]:
        declared = reply.headers.get("content-length")
        if declared is not None and declared.strip().isascii() and declared.strip().isdigit() and int(declared) > self._options.maximum_document_bytes:
            return None
        body = bytearray()
        while True:
            chunk = reply.read(_CHUNK_BYTES, _check_deadline(deadline))
            _check_deadline(deadline)
            if not chunk:
                return bytes(body)
            if len(body) + len(chunk) > self._options.maximum_document_bytes:
                return None
            body += chunk

    def _store(self, account_id: str, replacing: Optional[_CachedChain], entry: _CachedChain) -> None:
        """Stores an entry, evicting the entries fetched longest ago until the count and byte limits hold. An entry over
        the byte budget isn't stored, and the one it would replace stays. Called under the lock."""
        if entry.size > self._options.maximum_cached_bytes:
            return
        if replacing is not None:
            del self._cache[account_id]
            self._cached_bytes -= replacing.size
        while self._cache and (len(self._cache) >= self._options.maximum_cached_accounts
                               or self._cached_bytes + entry.size > self._options.maximum_cached_bytes):
            oldest = min(self._cache, key=lambda key: self._cache[key].fetched_at)
            self._cached_bytes -= self._cache.pop(oldest).size
        self._cache[account_id] = entry
        self._cached_bytes += entry.size


def _found_in(cached: _CachedChain) -> AccountChainLookup.Found:
    return AccountChainLookup.Found(cached.chain, cached.state, True, cached.fetched_at)


def _home_problem(level: RepositoryLevel, home: Optional[RepositoryLevel]) -> Optional[str]:
    """Why a home domain can't be used with this repository, or None when it can (or there is none)."""
    if home is None:
        return None
    if not isinstance(home, RepositoryLevel):
        return "home_domain must be a RepositoryLevel."
    problem = home.problem()
    if problem is not None:
        return "home_domain: " + problem
    if home.level != level.level:
        return "The home domain must be at the repository's level."
    if home.base_uri == level.base_uri:
        return "The home domain must be at another address than the repository."
    return None


def _seconds(value: float) -> str:
    return "%g" % round(value, 3)


def _check_deadline(deadline: float) -> float:
    """The seconds left before the deadline; raises _FetchTimeout once it has passed."""
    left = deadline - time.monotonic()
    if left <= 0:
        raise _FetchTimeout()
    return left


def _left(started: float, timeout: float) -> float:
    left = timeout - (time.monotonic() - started)
    if left <= 0:
        raise TimeoutError("The fetch timeout has passed.")
    return left


def _etag(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    value = value.strip()
    return value if _ETAG.fullmatch(value) else None


def _size(chain: AccountKeyChain) -> int:
    return sum(len(envelope) for envelope in chain.envelopes)


def _is_count(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 1


def _is_number(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and value == value
