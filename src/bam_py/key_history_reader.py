"""Reads account key chains from a key repository (bam.protocol's spec/key-history.md, "Reading").

``HttpAccountChainSource`` answers "what chain does this account have?" for one level. It never trusts the
repository: it refuses another level's or another account's document, verifies the envelopes from genesis, refuses a
document whose head or key lines disagree with them, and judges every verified chain against the one it already holds
as a domain judges a push (spec/account-key-chain.md, "Pushing a chain"; bam.protocol#252), so only a chain that
extends it, or that a recovery passkey's settle decides for, replaces it.

This mirrors bam.protocol's C# ``HttpAccountChainSource``. It is synchronous, like the rest of bam.py, and safe to
call from several threads at once.
"""
import http.client
import logging
import math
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
from .account_key_push import AccountKeyChainPush, AccountKeyPushResult
from .key_history import KeyHistoryError, KeyHistoryProjection, RepositoryLevel, decode_key_history
from .webauthn import RelyingPartyPolicy

_CHUNK_BYTES = 64 * 1024
_MAXIMUM_SETTLE_ATTEMPTS = 4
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
        ``fetched_at`` is when the repository or the home domain last confirmed the chain, on the source's wall clock
        (time.time by default), for messages and logs: a fetch that served it or a 304 renews it; a cache hit, a
        fallback or an older chain served instead keeps it. Ages aren't measured from it (bam.protocol#283)."""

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
      longer than this. The age counts from when the repository or the home domain last confirmed the chain, as every
      age does (see HttpAccountChainSource). None removes the bound, keeping a stale chain for as long as the outage lasts
      (threeheadz-tracker#62 Q13); a verifier open to the public should keep one. Default one day; it must not be
      shorter than ``cache_for``.
    - ``relying_parties``: the relying parties whose passkeys may sign entries at this level (bam.protocol#251), such as
      a recovery passkey's ``settle`` (bam.protocol#252). None means ``RelyingPartyPolicy.NONE``: a chain carrying any
      passkey-signed entry is refused as Unverified, so a settled fork can't be read. A policy for another level makes
      the source's constructor raise ValueError.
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
    relying_parties: Optional[RelyingPartyPolicy] = None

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
        if self.relying_parties is not None and not isinstance(self.relying_parties, RelyingPartyPolicy):
            return "relying_parties must be a RelyingPartyPolicy, or None for none."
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
    confirmed: "_Reading"
    size: int


@dataclass(frozen=True)
class _Asked:
    """When the repository was last asked about an account, its answer when that wasn't a chain, and whether the chain it
    served was behind the cached one."""

    at: "_Reading"
    miss: Optional["AccountChainLookupResult"]
    behind: bool = False


@dataclass(frozen=True)
class _Fetched:
    """One fetch's answer, and whether it was the cached chain answering for a source that served an older one."""

    lookup: "AccountChainLookupResult"
    behind: bool = False
    confirmed: Optional["_Reading"] = None


@dataclass(frozen=True)
class _Undecided:
    """A judgement that couldn't be made; _apply answers it as Unavailable."""

    message: str
    accepted = False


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

    The cached chain is also the anchor against rewinding. Every verified chain is judged against it by
    AccountKeyChainPush.judge (spec/account-key-chain.md, "Pushing a chain"; bam.protocol#252): a chain that extends it,
    or settles a fork with a recovery passkey listed before the fork, replaces it; a shorter chain is answered with the
    cached one; any other chain that differs at or below the cached head (a fork nothing settles, or a removed device
    rewriting history) is refused as Rewound. A 404 keeps the anchor. It lasts only as long as the cache entry.
    Passkey-signed entries verify only under ``options.relying_parties``.

    ``http`` sends the requests (StdlibChainHttp by default). Every age (``cache_for``, ``maximum_stale_for``,
    ``refetch_after`` and ``not_found_for``) is the larger of the time elapsed on ``clock``, a clock that only moves
    forward (time.monotonic by default), and on ``wall_clock`` (time.time by default), counting from readings of both
    taken together; a wall clock that reads earlier than it did counts as no time elapsed (bam.protocol#283). So setting
    the system clock back neither stretches nor ends any of them, including after the clock catches up, and a monotonic
    clock that stops while the machine sleeps can't hold a chain past its limit either. Setting it forward only makes the
    source ask sooner. A ``clock`` that reads earlier than it did, which a monotonic clock never does, leaves the age
    unknown: nothing is fresh or within a limit, and the source asks again (bam.protocol#280). The fetch deadline runs on
    time.monotonic. ``home_domain`` is the account server's copy
    (the home domain, whoiam.is), asked only when the repository can't be reached, times out or answers with an error;
    None for none. It must be at the same level, at another address, and serve documents at ``keys/{accountId}`` like the
    repository. Its answers pass the same checks and settle against the same cache, so it can't rewind a chain the
    repository served, or the other way round. Its 404 counts as unavailable (only the repository is asked to hold every
    account), its refusals stand except Malformed and TooLarge, which count as the home domain being down and are logged
    as a warning (bam.protocol#268), and its ETags are never kept or sent. ``logger`` gets those warnings and the
    warnings about a cached chain that stopped verifying; None uses this module's logger. Raises ValueError when the
    level, the home domain or the options can't be used, or the relying-party policy is for another level.
    """

    def __init__(self, level: RepositoryLevel, options: Optional[HttpAccountChainSourceOptions] = None,
                 http: Optional[ChainHttp] = None, clock: Optional[Callable[[], float]] = None, *,
                 home_domain: Optional[RepositoryLevel] = None, logger: Optional[logging.Logger] = None,
                 wall_clock: Optional[Callable[[], float]] = None):
        options = options or HttpAccountChainSourceOptions()
        problem = level.problem() or _home_problem(level, home_domain) or options.problem()
        if problem is not None:
            raise ValueError(problem)
        self.level = level
        self.home_domain = home_domain
        self._options = options
        self._http = http or StdlibChainHttp()
        self._clock = clock or time.monotonic
        self._wall_clock = wall_clock or time.time
        self._verifier = AccountKeyChainVerifier(level.level, maximum_entries=options.maximum_entries,
                                                 relying_parties=options.relying_parties)
        self._push = AccountKeyChainPush(self._verifier)
        self._logger = logger or logging.getLogger(__name__)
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

    def _now(self) -> "_Reading":
        """Now, on both clocks."""
        return _Reading(self._clock(), self._wall_clock())

    def lookup(self, account_id: str, minimum_head_seq: int = 0) -> AccountChainLookupResult:
        """Looks an account's chain up, saying why when there is no chain to use. A Found chain may still fall short of
        minimum_head_seq when the repository's head is behind it.

        Raises ValueError when the account id isn't 64 lowercase hex digits. Never raises for what the repository
        sends, or for a network failure. An unexpected exception from the ``http`` layer reaches every lookup sharing
        that fetch."""
        address = self.level.document_uri(account_id)
        with self._lock:
            now = self._now()
            cached = self._cache.get(account_id)
            if cached is not None and cached.state.head_seq >= minimum_head_seq and _within(now, cached.confirmed, self._options.cache_for):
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
        the fetch re-raises it as it is. That includes an injected clock that raises when the answer's time is read, or
        reads something that isn't a number so that remembering the answer raises (bam.py#39): anything raised before
        ``done`` is set would otherwise leave the slot set and the waiting lookups blocked for ever."""
        try:
            fetched = self._fetch(account_id, address, cached)
            outcome = fetched.lookup
            miss = None if isinstance(outcome, AccountChainLookup.Found) else outcome
            asked = _Asked(self._now(), miss, fetched.behind)
            with self._lock:
                self._remember(account_id, asked)
                self._in_flight.pop(account_id, None)
        except BaseException as error:
            with self._lock:
                self._in_flight.pop(account_id, None)
            shared.error = error
            shared.done.set()
            raise
        shared.outcome = outcome
        shared.done.set()

    def _fetch(self, account_id: str, address: str, cached: Optional[_CachedChain]) -> _Fetched:
        """Asks the repository once and, when it is down and there is a home domain, the home domain once. An answer from
        neither comes back as Unavailable whatever is cached; each lookup then falls back for the seq it asked for. A
        refusal from the home domain stands (it fails closed); its 404 doesn't, since only the repository is asked to hold
        every account; nor does a home document that doesn't read or is too large, which says nothing about the account
        (bam.protocol#268): both are the same as the home domain being down, and the second is logged as a warning.
        Either source's older chain is answered with the cached one only within ``maximum_stale_for`` (_unconfirmed)."""
        repository = self._fetch_from(self.level, account_id, address, cached)
        if not isinstance(repository.lookup, AccountChainLookup.Unavailable) or self.home_domain is None:
            return self._unconfirmed(repository, "The repository at %s served an older chain than the one held."
                                     % self.level.base_uri)
        down = repository.lookup.message
        home = self.home_domain
        answer = self._fetch_from(home, account_id, home.document_uri(account_id), None)
        lookup = answer.lookup
        if isinstance(lookup, AccountChainLookup.NotFound):
            return _Fetched(AccountChainLookup.Unavailable("%s The home domain at %s has no chain for the account."
                                                           % (down, home.base_uri)))
        if isinstance(lookup, AccountChainLookup.Unavailable):
            return _Fetched(AccountChainLookup.Unavailable("%s %s" % (down, lookup.message)))
        if isinstance(lookup, AccountChainLookup.Refused) and lookup.code in (AccountChainLookupRefusal.MALFORMED,
                                                                              AccountChainLookupRefusal.TOO_LARGE):
            self._logger.warning("The home domain at %s answered 200 for account %s with a document it can't use (%s): %s",
                                 home.base_uri, account_id, lookup.code, lookup.message)
            return _Fetched(AccountChainLookup.Unavailable("%s The home domain at %s served a document it can't use (%s)."
                                                           % (down, home.base_uri, lookup.code)))
        return self._unconfirmed(answer, "%s The home domain at %s served an older chain than the one held."
                                 % (down, home.base_uri))

    def _unconfirmed(self, outcome: _Fetched, message: str) -> _Fetched:
        """Holds a source's older chain to the staleness limit. When _settle judged the fetched chain Behind and answered
        with the cached chain, nothing confirmed the cached chain: a prefix says nothing about removals past its own head.
        So the cached chain stands in only while it is younger than ``maximum_stale_for``, as it would for a source that
        couldn't answer; past it the lookup is Unavailable. Only a Behind answer is held back: a chain this fetch stored,
        a 304 included, is never held back, however long the fetch took."""
        stale = self._options.maximum_stale_for
        found = outcome.lookup
        if outcome.behind and isinstance(found, AccountChainLookup.Found) and stale is not None \
                and not _within(self._now(), outcome.confirmed, stale):
            # Each lookup's fallback then applies the same limit to the chain cached at that moment, and says how old it is.
            return _Fetched(AccountChainLookup.Unavailable(message), True)
        return outcome

    def _fetch_from(self, source: RepositoryLevel, account_id: str, address: str,
                    revalidate: Optional[_CachedChain]) -> _Fetched:
        """Asks one source once. ``revalidate`` is the cached entry whose ETag goes in If-None-Match, or None to send
        none; only the repository's ETags are kept, so the home domain is never sent one and its own isn't stored."""
        from_repository = source is self.level
        who = "The repository" if from_repository else "The home domain"
        now = self._now()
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
                        return _Fetched(AccountChainLookup.Refused(AccountChainLookupRefusal.TOO_LARGE,
                                                                   "The document is over %d bytes." % self._options.maximum_document_bytes))
            finally:
                reply.close()
        except (_FetchTimeout, TimeoutError):
            return _Fetched(AccountChainLookup.Unavailable("%s at %s didn't answer within %s seconds."
                                                           % (who, source.base_uri, self._options.fetch_timeout)))
        except (OSError, http.client.HTTPException) as error:
            return _Fetched(AccountChainLookup.Unavailable("%s at %s couldn't be reached: %s" % (who, source.base_uri, error)))

        if status == 304 and revalidate is not None:
            return self._settle(account_id, _found_in(revalidate), revalidate.etag, now)
        if status == 404:
            # The cached chain stays as the rewind anchor: an honest repository keeps every chain it accepted.
            return _Fetched(AccountChainLookup.NotFound())
        if status != 200 or body is None:
            return _Fetched(AccountChainLookup.Unavailable("%s answered %s for %s." % (who, status, address)))
        checked = self._check(account_id, body)
        if isinstance(checked, AccountChainLookup.Found):
            return self._settle(account_id, checked, etag if from_repository else None, now)
        return _Fetched(checked)

    def _replay(self, account_id: str, cached: Optional[_CachedChain], minimum_head_seq: int,
                now: "_Reading") -> Optional[AccountChainLookupResult]:
        """Answers without asking when the repository was asked about this account within the last ``refetch_after``
        (``not_found_for`` after a 404). After a chain, only a lookup for a seq past the cached head is replayed, with
        the cached chain (which has no entry at that seq, so nothing verifies against it), held to ``maximum_stale_for``
        (_past_head). A cached chain that reaches the
        seq only gets here once it is older than ``cache_for``, and then the lookup asks, so the replay never stretches
        ``cache_for`` (bam.protocol#261). After a chain judged Behind (a lagging source), a lookup the cached chain reaches
        is answered from it as _unconfirmed would, without asking again, so a lagging repository costs one request per
        interval rather than one per lookup (bam.protocol#266); the interval runs from the Behind answer, while the cached
        chain keeps the time it was last confirmed. After a refusal the same refusal is replayed, and after an error the
        cached chain is used when it reaches the seq, as _fallback would. The interval is an age like any other (_age):
        setting the clock back neither ends nor stretches the replay (bam.protocol#283). None means ask. Called under the
        lock."""
        asked = self._asked.get(account_id)
        if asked is None:
            return None
        age = _age(now, asked.at)
        interval = self._options.not_found_for if isinstance(asked.miss, AccountChainLookup.NotFound) else self._options.refetch_after
        if age is None or age >= interval:
            return None
        if asked.miss is None:
            if cached is not None and cached.state.head_seq < minimum_head_seq:
                return self._past_head(cached, now)
            if asked.behind:
                return self._usable(cached, minimum_head_seq, "An older chain than the one held was served %s seconds ago."
                                    % _seconds(age), now)
            return None
        if isinstance(asked.miss, AccountChainLookup.Unavailable):
            return self._usable(cached, minimum_head_seq, asked.miss.message, now)
        return asked.miss

    def _past_head(self, cached: _CachedChain, now: "_Reading") -> AccountChainLookupResult:
        """The replay's answer for a seq past the cached head: the cached chain (which has no entry at that seq), but only
        while it was confirmed within ``maximum_stale_for``, like every other answer from the cache. Past that the lookup
        is Unavailable without asking, as the replay is meant to save the request (bam.protocol#279). Called under the
        lock."""
        stale = self._options.maximum_stale_for
        if stale is not None and not _within(now, cached.confirmed, stale):
            return AccountChainLookup.Unavailable("The cached chain does not reach the seq asked for, and was last confirmed "
                                                  "%s, not within maximum_stale_for (%s seconds)."
                                                  % (_confirmed(now, cached.confirmed), _seconds(stale)))
        return _found_in(cached)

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
            age = _age(asked.at, oldest.at)
            if age is not None and age < longest and len(self._asked) < self._options.maximum_cached_accounts:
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

    def _settle(self, account_id: str, found: AccountChainLookup.Found, etag: Optional[str], now: "_Reading") -> _Fetched:
        """Decides what a verified chain does to the cache, by AccountKeyChainPush.judge against the entry cached now
        rather than the one the fetch started with.

        - Extended and Settled replace the cached chain, with this fetch's time and ETag.
        - AlreadyHeld (the same chain, a 304 included) renews it: the same chain and this fetch's time, with this fetch's
          ETag, or the cached one when this fetch has none (the home domain's are never kept), since the bytes are the
          same.
        - Behind is answered with the cached chain, left as it is, and marked behind for _unconfirmed and _replay.
        - Fork and ConflictBelowHead are Rewound, and the cached chain is kept.

        The cached chain is verified again first (_verifiable), on every fetch, a 304 included, so a chain that stopped
        verifying is never renewed. judge verifies chains too, so both run outside the lock, which every account shares;
        a fetched chain with the cached head short-cuts to AlreadyHeld without judge. The answer is applied under the
        lock only if the cached entry is still the one it was judged against, and otherwise judged again, up to four
        times. Fetches for one account share one request, so that doesn't happen today: it is defence in depth against a
        later change that lets them overlap."""
        for _ in range(_MAXIMUM_SETTLE_ATTEMPTS):
            current = self._cached(account_id)
            anchor = None if current is None else self._verifiable(account_id, current)
            if anchor is None:
                judged = self._fresh(current, found)
            elif _same(anchor, found):
                judged = AccountKeyPushResult.AlreadyHeld()
            else:
                judged = self._judge_or_undecided(anchor, found)
            with self._lock:
                if self._cache.get(account_id) is not current:
                    continue
                if anchor is not current:
                    current = self._replace(account_id, current, anchor)
                return self._apply(account_id, current, judged, found, etag, now)
        return _Fetched(AccountChainLookup.Unavailable("The cached chain kept changing while the fetched one was judged."))

    def _apply(self, account_id: str, current: Optional[_CachedChain], judged, found: AccountChainLookup.Found,
               etag: Optional[str], now: "_Reading") -> _Fetched:
        """Applies a judged answer to the cache. Called under the lock, with the entry the answer was judged against."""
        if isinstance(judged, (AccountKeyPushResult.Extended, AccountKeyPushResult.Settled, AccountKeyPushResult.AlreadyHeld)):
            kept = (etag if etag is not None else (current.etag if current is not None else None)) \
                if isinstance(judged, AccountKeyPushResult.AlreadyHeld) else etag
            self._store(account_id, current, _CachedChain(found.chain, found.state, kept, now, _size(found.chain)))
            return _Fetched(AccountChainLookup.Found(found.chain, found.state, found.from_cache, now.wall))
        if isinstance(judged, AccountKeyPushResult.Behind):
            return _Fetched(_found_in(current), True, current.confirmed)
        if isinstance(judged, AccountKeyPushResult.Fork):
            return _Fetched(AccountChainLookup.Refused(
                AccountChainLookupRefusal.REWOUND, "The chain forks from the one already verified (head %d) at seq %d, and "
                "no settle decides it." % (current.state.head_seq, judged.fork_seq)))
        if isinstance(judged, AccountKeyPushResult.ConflictBelowHead):
            return _Fetched(AccountChainLookup.Refused(
                AccountChainLookupRefusal.REWOUND, "The chain's entry at seq %d is signed by a device the chain already "
                "verified (head %d) removed." % (judged.seq, current.state.head_seq)))
        if isinstance(judged, AccountKeyPushResult.Refused):
            return _Fetched(AccountChainLookup.Refused(AccountChainLookupRefusal.UNVERIFIED,
                                                       "The chain was refused at seq %d: %s." % (judged.seq, judged.code)))
        if isinstance(judged, _Undecided):
            return _Fetched(AccountChainLookup.Unavailable(judged.message))
        raise RuntimeError("Unexpected push result %s." % type(judged).__name__)

    def _verifiable(self, account_id: str, cached: _CachedChain) -> Optional[_CachedChain]:
        """The cached chain as it verifies now. It verified when it was stored, under this source's verifier, but a
        relying-party policy can change what verifies (bam.protocol#252's repair handoff). A chain that no longer
        verifies is cut back to the entries before the one refused, which still verify and still anchor the account; the
        cut is logged as a warning. When genesis itself is refused nothing is left, and the fetched chain is judged as if
        none were cached. Runs outside the lock."""
        refused = self._verifier.verify(cached.chain)
        if not isinstance(refused, AccountKeyVerification.Refused):
            return cached
        if refused.seq > 0:
            prefix = AccountKeyChain(cached.chain.envelopes[:refused.seq])
            verified = self._verifier.verify(prefix)
            if isinstance(verified, AccountKeyVerification.Verified):
                self._logger.warning("The cached chain for account %s no longer verifies at seq %d (%s); it is cut back to "
                                     "the %d entries before it.", account_id, refused.seq, refused.code, refused.seq)
                return _CachedChain(prefix, verified.state, None, cached.confirmed, _size(prefix))
        self._logger.warning("The cached chain for account %s no longer verifies at seq %d (%s), and no part of it does; it "
                             "is dropped, and the account has no anchor until a chain verifies.",
                             account_id, refused.seq, refused.code)
        return None

    def _fresh(self, current: Optional[_CachedChain], found: AccountChainLookup.Found):
        """The answer when no cached chain anchors the fetched one: Extended when nothing was cached. When the cached chain
        was dropped (see _verifiable), the fetched chain is verified first, because a 304 or a same-head answer is the
        cached chain itself, which hasn't been checked under the verifier as it is now."""
        if current is None:
            return AccountKeyPushResult.Extended(found.state, 0)
        verification = self._verifier.verify(found.chain)
        if isinstance(verification, AccountKeyVerification.Refused):
            return AccountKeyPushResult.Refused(verification.code, verification.seq, verification.message)
        return AccountKeyPushResult.Extended(verification.state, 0)

    def _judge_or_undecided(self, anchor: _CachedChain, found: AccountChainLookup.Found):
        """AccountKeyChainPush.judge, which raises ValueError when the anchor doesn't verify. It just did in _verifiable,
        so this can only happen with a verifier or policy that answers differently from one call to the next; the lookup
        is then Unavailable and the cache is left as it is."""
        try:
            return self._push.judge(anchor.chain, found.chain)
        except ValueError as error:
            return _Undecided("The cached chain verified and then didn't, so the fetched chain couldn't be judged: %s" % error)

    def _replace(self, account_id: str, current: _CachedChain, anchor: Optional[_CachedChain]) -> Optional[_CachedChain]:
        """Puts the repaired anchor in place of the cached entry, or removes the entry when nothing of it verified.
        Called under the lock."""
        if anchor is not None:
            self._store(account_id, current, anchor)
            return anchor
        del self._cache[account_id]
        self._cached_bytes -= current.size
        return None

    def _fallback(self, account_id: str, minimum_head_seq: int, message: str) -> AccountChainLookupResult:
        """Answers a lookup the repository couldn't, from the chain cached now when it reaches the seq asked for. Reading
        the cache now rather than when the fetch started is defence in depth, as in _settle."""
        return self._usable(self._cached(account_id), minimum_head_seq, message, self._now())

    def _usable(self, cached: Optional[_CachedChain], minimum_head_seq: int, message: str,
                now: "_Reading") -> AccountChainLookupResult:
        """A cached chain standing in for a source that couldn't answer: used when it reaches the seq and the repository
        or the home domain confirmed it within ``maximum_stale_for``; otherwise the lookup is Unavailable, with
        ``message`` saying why."""
        if cached is None or cached.state.head_seq < minimum_head_seq:
            return AccountChainLookup.Unavailable(message)
        stale = self._options.maximum_stale_for
        if stale is not None and not _within(now, cached.confirmed, stale):
            return AccountChainLookup.Unavailable("%s The cached chain was last confirmed %s, not within "
                                                  "maximum_stale_for (%s seconds)." % (message, _confirmed(now, cached.confirmed), _seconds(stale)))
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
            oldest = min(self._cache, key=lambda key: self._cache[key].confirmed.forward)
            self._cached_bytes -= self._cache.pop(oldest).size
        self._cache[account_id] = entry
        self._cached_bytes += entry.size


def _same(cached: _CachedChain, found: AccountChainLookup.Found) -> bool:
    return cached.state.head_seq == found.state.head_seq and cached.state.head_hash == found.state.head_hash


def _found_in(cached: _CachedChain) -> AccountChainLookup.Found:
    return AccountChainLookup.Found(cached.chain, cached.state, True, cached.confirmed.wall)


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


@dataclass(frozen=True)
class _Reading:
    """One moment, read on both clocks: ``forward`` on the clock that only moves forward, ``wall`` on the wall clock."""

    forward: float
    wall: float


def _age(now: _Reading, at: Optional[_Reading]) -> Optional[float]:
    """How long ago ``at`` was, at ``now``: the larger of the time elapsed on the two clocks, where a wall clock that
    reads earlier than it did at ``at`` counts as no time elapsed (bam.protocol#283). Setting the clock back then can't
    make anything younger, and a monotonic clock that stopped while the machine slept can't either. None when the forward
    clock reads earlier than it did, which a monotonic clock never does: the age is unknown (bam.protocol#280). None too
    when ``at`` is missing, or either clock reads a value that isn't a finite number (nan, inf or -inf from an injected
    clock): nothing is then fresh, within a limit or replayed, and the source asks again (bam.py#36, bam.py#38)."""
    if at is None:
        return None
    forward = now.forward - at.forward
    wall = now.wall - at.wall
    if not math.isfinite(forward) or not math.isfinite(wall) or forward < 0:
        return None
    return max(forward, wall, 0.0)


def _within(now: _Reading, at: Optional[_Reading], limit: float) -> bool:
    """Whether something confirmed at ``at`` is younger than ``limit`` at ``now``. An unknown age is within no limit:
    a cached chain is then neither fresh nor within maximum_stale_for."""
    age = _age(now, at)
    return age is not None and age < limit


def _confirmed(now: _Reading, at: _Reading) -> str:
    """When a cached chain was confirmed, for a message: how long ago, or that its age is unknown, because a clock moved
    back or read a value that isn't a finite number (see ``_age``)."""
    age = _age(now, at)
    if age is None:
        # The age is unknown for more than one reason (bam.py#38): name every cause.
        return "at a time the reader can't measure an age from (a clock moved back or read no number), so its age is unknown"
    return "%s seconds ago" % _seconds(age)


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
