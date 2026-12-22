"""What the account key chain and key history tests share: the vectors, a chain writer that signs with the vector
keys, a clock the tests move, and scripted repositories that stand in for the HTTP layer."""
import base64
import contextlib
import json
import os
import threading

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from bam_py import (
    AccountKeyEnvelope,
    RepositoryLevel,
    canonicalize_signature,
    encode_account_key_entry,
    encode_account_key_envelope,
)
from bam_py import key_history_reader

VECTORS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors")
REPOSITORY = "https://dev.keys.example/"


def load(name):
    with open(os.path.join(VECTORS, name), encoding="utf-8") as handle:
        return json.load(handle)


CHAIN = load("account-key-chain.json")
HISTORY = load("key-history.json")
ACCOUNT_ID = HISTORY["accountId"]


def b64(text):
    return base64.b64decode(text)


def chain_envelopes():
    return [b64(entry["envelopeBase64"]) for entry in CHAIN["chain"]]


def document_at(head_seq):
    """The vector document at a head seq, as bytes."""
    for item in HISTORY["documents"]:
        if item["headSeq"] == head_seq:
            return item["documentJson"].encode("utf-8")
    raise KeyError(head_seq)


def forked_document():
    return HISTORY["forkedDocument"]["documentJson"].encode("utf-8")


def other_account_document():
    """A second account's document: the refused vector that serves device x's valid genesis under the vector account,
    with its account id set to its own (device x's fingerprint), which makes it valid."""
    item = next(item for item in HISTORY["refusedDocuments"] if item["name"].startswith("another account"))
    document = json.loads(item["documentJson"])
    document["accountId"] = document["keys"][0]["fingerprint"]
    return json.dumps(document, separators=(",", ":")).encode("utf-8")


def account_id_of(document):
    return json.loads(document)["accountId"]


def envelope_bytes(document):
    return sum(len(b64(item)) for item in json.loads(document)["envelopes"])


def dev_level():
    return RepositoryLevel("dev", REPOSITORY, ())


HOME = "https://dev.whoiam.example/"


def home_level():
    """The home domain the tests give a source: the account server's copy, at the dev level."""
    return RepositoryLevel("dev", HOME, ())


def to_home(url):
    """Whether a request went to the home domain rather than the repository."""
    return url.startswith(HOME)


class VectorKey:
    """A vector test key: its private scalar is public test data."""

    def __init__(self, name, vectors=None):
        item = next(item for item in (vectors or CHAIN)["keys"] if item["name"] == name)
        self.private = ec.derive_private_key(int(item["privateScalarHex"], 16), ec.SECP256R1())
        self.spki = base64.urlsafe_b64decode(item["spkiBase64Url"] + "=" * (-len(item["spkiBase64Url"]) % 4))
        self.fingerprint = item["fingerprint"]

    def envelope(self, entry):
        payload = encode_account_key_entry(entry)
        signature = canonicalize_signature(self.private.sign(payload, ec.ECDSA(hashes.SHA256())))
        return encode_account_key_envelope(AccountKeyEnvelope.der(payload, signature))


class ManualClock:
    """Two clocks the tests move by hand: calling it reads the one that only moves forward, ``wall`` reads the wall
    clock. ``advance`` moves both, as time passing does; ``move_wall_by`` moves only the wall clock, as setting the
    system clock does, or as a machine sleeping does to a monotonic clock that stops while it sleeps."""

    def __init__(self, now=1_798_329_600.0):
        self.now = now
        self.wall_now = now

    def __call__(self):
        return self.now

    def wall(self):
        return self.wall_now

    def advance(self, seconds):
        self.now += seconds
        self.wall_now += seconds

    def move_wall_by(self, seconds):
        self.wall_now += seconds


class FakeReply:
    """An answer: a status, headers, and a body that is either bytes or a stream with read(size, timeout)."""

    def __init__(self, status, body=b"", headers=None, stream=None):
        self.status = status
        self.headers = {name.lower(): value for name, value in (headers or {}).items()}
        self._original = body
        self._body = body
        self._stream = stream
        self.closed = False

    def fresh(self):
        """The same answer, unread, so a scripted answer can repeat."""
        return self if self._stream is not None else FakeReply(self.status, self._original, self.headers)

    def read(self, size, timeout):
        if self._stream is not None:
            return self._stream.read(size, timeout)
        chunk, self._body = self._body[:size], self._body[size:]
        return chunk

    def close(self):
        self.closed = True
        if self._stream is not None:
            self._stream.close()


def json_reply(document, etag=None):
    headers = {"Content-Type": "application/json"}
    if etag is not None:
        headers["ETag"] = etag
    return FakeReply(200, document, headers)


def status_reply(status, headers=None):
    return FakeReply(status, b"", headers)


class BrokenBody:
    """A body that sends 8 bytes and then either stalls until the timeout it's given, or fails like a dropped
    connection."""

    PREFIX_BYTES = 8

    def __init__(self, stall):
        self._stall = stall
        self._sent = 0
        self._closed = threading.Event()

    def read(self, size, timeout):
        if self._sent < self.PREFIX_BYTES:
            count = min(self.PREFIX_BYTES - self._sent, size)
            self._sent += count
            return b"{" * count
        if self._stall:
            self._closed.wait(timeout)
            raise TimeoutError("The body stalled.")
        raise ConnectionResetError("The connection was reset.")

    def close(self):
        self._closed.set()


class ScriptedHttp:
    """Answers each request with the next scripted answer (the last one repeats) and records what was asked. An answer
    of None fails as an unreachable host does."""

    def __init__(self, *answers):
        self._answers = list(answers)
        self._last = None
        self.seen = []

    def then(self, answer):
        self._answers.append(answer)
        return self

    def open(self, url, headers, timeout):
        self.seen.append((url, dict(headers)))
        if self._answers:
            self._last = self._answers.pop(0)
        reply = self._last() if callable(self._last) else self._last
        reply = reply.fresh() if isinstance(reply, FakeReply) else reply
        if reply is None:
            raise ConnectionRefusedError("The repository is unreachable.")
        return reply


class RoutedHttp:
    """Answers each request from route(url, headers), and records what was asked. A reply of None fails as an
    unreachable host does."""

    def __init__(self, route):
        self._route = route
        self.seen = []

    def open(self, url, headers, timeout):
        self.seen.append((url, dict(headers)))
        reply = self._route(url, headers)
        reply = reply.fresh() if isinstance(reply, FakeReply) else reply
        if reply is None:
            raise ConnectionRefusedError("The host is unreachable.")
        return reply


class GatedHttp:
    """A repository whose answers the test releases one by one, in any order, so lookups can overlap."""

    def __init__(self):
        self._lock = threading.Lock()
        self._pending = []
        self._arrived = threading.Semaphore(0)

    def wait_for_request(self):
        if not self._arrived.acquire(timeout=10):
            raise TimeoutError("No request arrived.")

    @property
    def arrived(self):
        """How many requests have arrived."""
        with self._lock:
            return len(self._pending)

    def answer(self, index, reply):
        """Releases a request with a reply, None for an unreachable host, or an exception the layer raises."""
        with self._lock:
            slot = self._pending[index]
        slot["reply"] = reply
        slot["ready"].set()

    def open(self, url, headers, timeout):
        slot = {"ready": threading.Event(), "reply": None}
        with self._lock:
            self._pending.append(slot)
        self._arrived.release()
        if not slot["ready"].wait(timeout):
            raise TimeoutError("No answer was released.")
        if slot["reply"] is None:
            raise ConnectionRefusedError("The repository is unreachable.")
        if isinstance(slot["reply"], BaseException):
            raise slot["reply"]
        return slot["reply"]


class _JoinWatch:
    def __init__(self):
        self._joined = threading.Semaphore(0)

    def joined(self):
        self._joined.release()

    def wait_for_join(self, count=1):
        """Waits until count lookups have started waiting on a fetch another lookup is running."""
        for _ in range(count):
            if not self._joined.acquire(timeout=10):
                raise TimeoutError("No lookup joined the shared fetch.")


@contextlib.contextmanager
def watching_joins():
    """Lets a test wait until lookups have joined a shared fetch before it answers, so the test doesn't race them."""
    watch = _JoinWatch()
    original = key_history_reader._SharedFetch

    class _SignallingEvent(threading.Event):
        def wait(self, timeout=None):
            watch.joined()
            return super().wait(timeout)

    class _WatchedFetch(original):
        def __init__(self):
            super().__init__()
            self.done = _SignallingEvent()

    key_history_reader._SharedFetch = _WatchedFetch
    try:
        yield watch
    finally:
        key_history_reader._SharedFetch = original


class Background:
    """Runs a call on its own thread and keeps what it returned."""

    def __init__(self, call):
        self.result = None
        self.error = None
        self._thread = threading.Thread(target=self._run, args=(call,), daemon=True)
        self._thread.start()

    def _run(self, call):
        try:
            self.result = call()
        except BaseException as error:  # handed to the test through get()
            self.error = error

    def get(self, timeout=10):
        self._thread.join(timeout)
        if self._thread.is_alive():
            raise TimeoutError("The call didn't finish.")
        if self.error is not None:
            raise self.error
        return self.result
