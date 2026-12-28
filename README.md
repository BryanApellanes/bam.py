# bam.py

Call a Bam host from Python as an authenticated actor.

A Bam host knows its callers by key. An actor registers a public key under a handle, the host's
operator admits it, and from then on every request is signed with the private key. bam.py does the
key handling, the tokens and the signing. The wire it speaks is written down in
[bam.protocol's `spec/actor-auth.md`](https://github.com/BryanApellanes/bam.protocol/blob/bam_protocol/spec/actor-auth.md).

Bodies are not encrypted by this library. Use HTTPS.

## Install

Not on PyPI yet (bam.py#10). Once it is, it installs as `bam-protocol`:

    pip install bam-protocol

The name `bam.py` is too close to an existing PyPI project, so the distribution is `bam-protocol`; the
repository stays bam.py. Until the release, install from a checkout:

    pip install .

The import name is `bam_py`. It needs Python 3.10 or later and the `cryptography` package.

## What 0.1 doesn't do

- **Encrypted bodies.** Requests and answers travel as plain JSON, so use HTTPS. Sealed frames come in
  their own release once bam.protocol#116 is settled.
- **Delayed account key chain entries.** A recovery passkey's `add-device`, and `reset-devices`, are
  refused as `NotYetSupported` until bam.protocol#253 defines their delays.
- **Content signature certificate rules.** Step 4 of checking a content signature isn't ported; pass
  `RULES_NOT_PORTED` (see below).
- **Connection reuse.** `HttpTransport` opens a connection per request (bam.py#3).

`HttpTransport` reads at most 16 MiB of an answer unless you pass `maximum_response_bytes`; a bigger
one raises `ResponseTooLarge` from `send`. A token or registration reply that stalls, is cut off or is too big
after its status arrived raises `BamError` naming that request, with the transport's error (such as `TimeoutError`,
`IncompleteRead` or `ResponseTooLarge`) as `__cause__`.

## A complete call

```python
from bam_py import ActorClient, FileActorKeyStore

keys = FileActorKeyStore("~/.bam/api.example.com.pem")    # created the first time; one key per host
client = ActorClient(
    "https://api.example.com",          # the host, with no path
    "ada",                              # your handle
    keys,
    audience="https://api.example.com", # the value the host's operator gave you
)

client.register()                       # once
print(keys.fingerprint())               # give this and your handle to the operator

# after the operator has admitted you:
result = client.invoke("Sample.Greeter+Greet, Sample", {"name": "Ada"})
```

`invoke` gets a token, renews it before it expires, and signs the request. To call any other
endpoint of the host:

```python
response = client.send("PUT", "/things/42?force=1", b'{"name":"x"}', {"Content-Type": "application/json"})
print(response.status, response.body)
```

## What you need to know

- **The key file.** `FileActorKeyStore` creates a P-256 key the first time and reads it afterwards.
  On Unix the file is owner-only (0600), and a key file that its group or others can reach is
  refused with `PermissionError`. On Windows it takes the access rules of its directory, so keep it
  in your user profile. Pass `password=` to encrypt it. Whoever can read the file can act as you.
- **Proof version 2 names the host.** Each request proof signs the host's origin (version 2,
  [bam.protocol#112](https://github.com/BryanApellanes/bam.protocol/issues/112)), so a request
  captured at one host fails at another host that knows the same key. The origin defaults to the
  one you build the client with. Pass `proof_audience=` when the host's operator configured another
  (its `RequestProofAudience`), and give a Unicode host in its `xn--` form. For a host that doesn't
  accept version 2 yet, pass `proof_version=1`: version 1 proofs don't name the host, so a request
  captured at one host can be replayed, for a few minutes, at another that knows the same key, and
  you should keep one key per host. The client never lowers the version because a host asks.
  As the specification says, until a host accepts only version 2, don't use one key at hosts that
  don't trust each other.
- **HTTPS.** Plain `http` is accepted for a loopback address only. For a host on a network you
  trust, build the transport yourself: `transport=HttpTransport(origin, allow_plain_http=True)`.
- **Registering is not being admitted.** Until the operator admits your handle, every call but
  `register` raises `BamError` with status 401, and the host does not say why.
- **The target is sent as you write it.** The path and query are signed and sent byte for byte.
  Encode them yourself; nothing is normalised for you.
- **Your clock matters.** A request signed more than five minutes from the host's time is refused
  with 401.
- **Errors.** `register`, `token` and `invoke` raise `BamError` for any answer but 200, and for a
  200 they cannot read. It carries `status`, `detail` and, when the host says to wait (429 or 503),
  `retry_after` in seconds. `send` returns the answer whatever its status. Network failures are the
  standard library's own (`OSError`). A retry needs no special
  handling: call again, and the request is signed again.
- **A host without server tokens.** For a host in client-signed-only mode, pass
  `server_tokens=False`.

## The parts

| Name | What it does |
|---|---|
| `ActorClient` | Registers, keeps a token, sends signed requests, invokes operations. |
| `FileActorKeyStore`, `MemoryActorKeyStore` | Hold the key pair and sign with it. |
| `ProofSigner` | Makes the proof headers for one request (version 2 by default, with `X-Bam-Proof-Version`). |
| `client_token`, `encode_token`, `decode_token`, `verify_token` | Tokens. |
| `compose`, `split_target`, `body_digest`, `canonical_audience` | The text a proof signs, and the host origin version 2 signs. |
| `der_to_raw`, `raw_to_der` | The two forms of an ECDSA signature. |
| `fingerprint_of` | The name of a public key, as the host reports it. |
| `HttpTransport` | Sends a request without changing its target. Replace it by passing `transport=`. |
| `HttpAccountChainSource` | Looks up an account's key chain in a key repository and verifies it. |
| `AccountKeyChainVerifier`, `verify_account_key_chain` | Verify an account key chain from genesis. |
| `decode_key_history`, `encode_key_history`, `KeyHistoryProjection` | Key history documents. |
| `fetch_service_description`, `create_service_client` | Fetch and check a service's description, and build a typed client from it. |
| `verify_client_statement`, `HostPins`, `FileHostPins` | The `BAM-CLIENT-STATEMENT-1` checks, and the operator's host key pins with the remembered times. |

Tokens here say `ES256` in their header but carry DER signatures, so a JWT library cannot make or
check them. Use the functions above.

## Service clients from a host's description

A host that serves clients publishes each service's `bam-service-description/1` description at
`/clients/<service>.json`, with a `Bam-Client-Statement` header: a `BAM-CLIENT-STATEMENT-1` statement signed with
the host key. `create_service_client` builds a typed client from a description only after that statement passed:

```python
from bam_py import FileHostPins, create_service_client, fetch_service_description

pins = FileHostPins("~/.bam/host-pins.json")
pins.pin("https://api.contoso.com", "<host key fingerprint from the operator>")   # next= only when given

verified = fetch_service_description(client, "SampleService", pins)   # client: an ActorClient for that host
print(verified.list, verified.list_change)                            # whose list it is, and any change
sample = create_service_client(client, verified)
order = sample.GetOrder(number=42)                                     # a sample.types.Order
```

- **The host key comes from the operator.** The pin is the key's fingerprint; add a `next` fingerprint only when
  the operator gives it. Nothing is pinned on first use. The client fetches `/actor/server-key` and uses only the
  keys whose fingerprint is pinned.
- **The checks**, refused with `ClientStatementRefused` and its `reason`: the signature verifies with a pinned key;
  the statement names the actor client's host, the service asked for and `json`; the list is the one you expect if
  you pass `expected_list=` (otherwise it is reported in `verified.list`); the body's SHA-256 is the bytes received;
  it was signed no more than five minutes ahead of your clock (later is refused and never remembered); and it isn't
  older than the newest statement already accepted for that host, service, language and list, unless its body is the
  same one.
- **A change of list is reported, not refused.** When you had last accepted another list for the same host and
  service, `verified.list_change` names both (`from_list` and `to_list`; `as_dict()` gives `{"from", "to"}`), and
  the remembered time for a list you haven't seen starts fresh.
- **The remembered times live beside the pin**, per host, service, language and list. `pins.remove(audience)`, or
  deleting the host's entry from the file, removes the pin and resets them: the next statement from that host is
  then judged as a first contact. Changing a host's pins keeps them.
- **One process writes the pin file.** Every accepted statement writes its remembered time to the file, and there is
  no lock: two processes sharing one file can lose an update (a pin changed by one can come back from the other).
  Give each process its own file, or have one process do the checks.
- **What is refused besides the statement** (`ServiceDescriptionRefused`): an unknown description or wire format, a
  `peer` description (peer clients aren't supported yet), an operation id that names another service or method, a
  name Python can't spell, a description nested too deeply to read (`malformed`), and a description signed for
  another host than the actor client's.
- **Calls** go through `ActorClient.invoke` with `Format: "bam-wire/1"`. An argument that doesn't fit raises
  `WireValueError` before anything is sent. A refusal is `BamError` with the host's status and reason. A 200 without
  `Bam-Wire-Format: bam-wire/1` raises `OperationOutcomeUnknown`. A 200 that can't be used raises `WireReplyError`
  (an `OperationOutcomeUnknown`, never a `WireValueError`), with the original error as `__cause__`: a body that isn't
  JSON, is cut off or nests too deeply, an empty body where a result is described, a connection that drops or a
  read that times out after the status arrived, or a result that doesn't fit the description. The operation may
  have run, so it isn't retried.
- **What an error doesn't promise.** A failure before any status arrived (a refused connection, a timeout while
  waiting) is whatever the transport raises, and the operation may have run then too. A plain `BamError`'s status is
  what the host answered, not a promise that the operation didn't run. A custom transport tells the client a status
  had arrived by setting `status_received` on the error it raises while reading the body.
- **Parameter names**: any name Python can spell works, `self`, `types` and `description` included.
- **Values**: enums are `str` enums, flags lists of single-bit names in declaration order (zero is `[]`), `decimal` is `decimal.Decimal` (a float is refused),
  64-bit and wider integers are `int` (sent as text, range-checked), and dates are `datetime`, `date` and `time`.
  Python keeps six digits of a second, so a seventh from .NET is dropped. A UTC `dateTime` is sent with `Z`, as
  .NET's `"O"` writes it, and .NET reads it as UTC. A naive one is sent with no offset (.NET: Unspecified), and one
  with another offset keeps it, which .NET converts to the host's local time; pass UTC when the service compares
  times. A `datetime` whose offset has seconds is refused before sending. A `timeOnly` with `tzinfo` is refused. A
  `double` or `float` result that isn't finite (`1e999`, `NaN`, `-Infinity`) is a `WireReplyError`.

A pin protects against someone between you and the host. It does not protect against a host that has been broken
into, which signs with the pinned key.

## Checking a content signature

A SKIP content signature says which account signed a post, a photo or a video, and when
(bam.protocol's `spec/content-signature.md`). `verify_content(content, envelope, rules)` checks a file
against its `.bamsig`, and `verify_inline(text, rules)` checks a post whose last line is
`bam-signature:` plus base64url. Both take the exact bytes and mirror bam.protocol's C#
`ContentSignatureVerifier`:

1. the envelope and payload decode (`MalformedEnvelope`, `EnvelopeTooLarge`, `MalformedPayload`);
2. the content's length and SHA-256 match (`ContentMismatch`);
3. the signature is strict DER with a low S and verifies under the process certificate's P-256 key
   (`NonCanonicalSignature`, `BadSignature`), and that certificate's critical `chainRef` names the
   payload's account (`AccountMismatch`);
4. your `rules.check(check)` decides the certificates and the chain, and the reference time
   (`CertificateRefused` with its code).

```python
from bam_py import RULES_NOT_PORTED, verify_inline

result = verify_inline(post_text.encode("utf-8"), rules)  # rules: the SKIP rules, or RULES_NOT_PORTED
if result is None:
    print("no signature line")
elif result.verified:
    print(result.account_id, result.type, result.reference_time, result.time_from_receipt)
else:
    print(result.refusal, result.certificate_code, result.message)
```

`rules.check` gets a `CertificateCheck` (`envelope`, `payload`, `process_certificate`,
`device_certificate` as DER bytes, `process_chain_ref`). It returns
`CertificateVerdict.accept(reference_time, time_from_receipt)` or
`CertificateVerdict.refuse(code, message)`. Anything else is a refusal, and so is an accept without a
whole-number reference time.

**Steps 1 to 3 don't establish the account.** Whoever makes a process certificate writes its `chainRef`,
so steps 1 to 3 prove only that some key signed the payload and that a certificate *claims* the
account. `verified` and `account_id` mean the account signed only when your `rules.check` proves the
process certificate chains, through the device certificate, to that account's key chain. Rules that
accept without that check make every forged post verify, so never accept by default. The SKIP rules
(socialkeyinfrastructure.io's `SkipContentCertificateRules`) aren't ported yet. Until they are, pass
`RULES_NOT_PORTED`: it refuses everything with the code `RulesNotPorted`, so nothing reads as verified.

**A known divergence from C#** (bam.protocol#202). This verifier reads tbsCertificate strictly as DER:
- minimal lengths;
- no explicit v1 version;
- RFC 5280 times;
- the SubjectPublicKeyInfo shape;
- OID arcs of at most 32 bytes.

It refuses what fails at step 3 (`BadSignature`), or for the device certificate with
`MalformedCertificate`. The C# verifier leaves DER inside tbsCertificate to its platform's X.509 loader
and the certificate rules, so for those certificates it can give a different refusal code. No valid
vector is affected.

## Looking up an account's keys

A key repository publishes each account's key chain (bam.protocol's `spec/key-history.md`). The
repository is a mirror, not a root of trust: `HttpAccountChainSource` checks every document it gets
and returns a chain only when it verified from genesis.

```python
from bam_py import AccountChainLookup, HttpAccountChainSource, RepositoryLevel

level = RepositoryLevel("dev", "https://dev.keys.example/")   # dev, test or prod; there is no default
source = HttpAccountChainSource(level)

lookup = source.lookup(account_id, minimum_head_seq=0)
if isinstance(lookup, AccountChainLookup.Found):
    state = lookup.state
    print(state.head_seq, sorted(state.devices))
    print(state.key_status_at(fingerprint))           # Current, Removed (and why) or Unknown
else:
    print(lookup)                                     # NotFound, Refused(code, message) or Unavailable(message)
```

What a lookup does:

1. It fetches `<base>keys/<accountId>`, with an `ETag` for the cached chain, and never follows a
   redirect. One timeout (`fetch_timeout`, 10 seconds) covers the request and the whole body.
2. It refuses a document over the size limit (`TooLarge`), one that doesn't read (`Malformed`),
   one for another level or account (`WrongLevel`, `WrongAccount`), one whose envelopes don't verify
   at its level (`Unverified`), and one whose head or key lines disagree with its envelopes
   (`ProjectionDisagrees`).
3. It keeps each verified chain for `cache_for` (5 minutes), and judges every chain it fetches against
   the cached one as a domain judges a push (`AccountKeyChainPush`). A chain that extends the cached
   one, or that settles a fork with a recovery passkey listed before the fork, replaces it. The same
   chain again renews it. A shorter chain gets the cached one back. Any other chain that differs from
   it (a fork nothing settles, or a removed device rewriting history) is `Rewound`, and a 404 keeps
   it. So a repository can hold back a removal, but can't undo one this reader has seen. The cached
   chain is verified again on every fetch: if part of it no longer verifies (say the relying-party
   policy changed), it is cut back to the entries that do, and a warning is logged.
4. When the repository can't be reached, times out or answers with any other status, it asks the
   home domain if you gave one (`home_domain=`, the account server's copy at the same level). The
   home domain's answers pass the same checks against the same cache. Its 404, and a document from
   it that doesn't read or is too large, count as unavailable (the last two log a warning). It is
   never sent an ETag, and its own are never kept. When neither answers, the reader uses the cached chain
   if that reaches `minimum_head_seq` and was confirmed within `maximum_stale_for` (1 day; `None`
   for no bound). Otherwise the answer is `Unavailable`. Read that as unverified, never as valid.
   A source that serves an older chain than the cached one gets the cached chain only within the
   same limit, and is asked again only after `refetch_after`. Every `Found` carries `fetched_at`:
   when its chain was last confirmed.
5. Lookups for one account share one request while it is in flight. After the repository answers,
   the reader answers that account again without asking for `refetch_after` (15 seconds), even for
   a seq past the head it was just served, and for `not_found_for` (1 minute) after a 404. So a
   caller can't force one fetch per lookup by naming a seq past the head or an unknown account.
   These bounds are per account: a host that runs lookups for anonymous callers still rate-limits
   them, since every new account id costs one fetch.

The cache is bounded by `maximum_cached_accounts` and `maximum_cached_bytes`, and the remembered
answers by `maximum_cached_accounts` (see `HttpAccountChainSourceOptions`); both are lost on restart. Pass `clock=` to move time in tests, and
`http=` to replace the HTTP layer (`StdlibChainHttp` by default).

To try it against a local stand-in, serve a vector document from a folder:

```sh
mkdir -p standin/keys
python -c "import json; d = json.load(open('tests/vectors/key-history.json')); \
open('standin/keys/' + d['accountId'], 'w').write(d['documents'][-1]['documentJson'])"
python -m http.server 8000 --bind 127.0.0.1 --directory standin
```

```python
from bam_py import HttpAccountChainSource, KeyHistoryProjection, RepositoryLevel

account_id = "df49599f403100c50c563c27e66a16c7c0e763596fcc66dd9973c0863fd2a837"
source = HttpAccountChainSource(RepositoryLevel("dev", "http://127.0.0.1:8000/"))
lookup = source.lookup(account_id)
for line in KeyHistoryProjection().project(lookup.chain, lookup.state).keys:
    print(line.role, line.name, line.fingerprint[:12], line.removal)
```

The chain verifier covers entries signed by device keys and by recovery passkeys (bam.protocol#251). A
recovery passkey's WebAuthn assertion is checked against a relying-party policy: the RP ids of the level and
the origins each may sign from. Without one, every passkey-signed entry is refused as `RpIdNotAllowed`:

```python
from bam_py import AccountKeyChainVerifier, RelyingPartyEntry, RelyingPartyPolicy

policy = RelyingPartyPolicy.for_level("dev", [RelyingPartyEntry("whoiam.is", ("https://dev.whoiam.is",))])
result = AccountKeyChainVerifier("dev", relying_parties=policy).verify(envelopes)
```

A passkey may sign `remove-device`, `mark-compromised` and `settle` (which decides a fork when a chain is
pushed). Its `add-device`, and `reset-devices`, are refused as `NotYetSupported` until bam.protocol#253.
`HttpAccountChainSource` takes the level's policy as `HttpAccountChainSourceOptions(relying_parties=...)`;
without one, a chain with any passkey-signed entry is refused as `Unverified`, so a settled fork can't be read. A
policy for another level raises `ValueError`. Pass `logger=` to collect the reader's warnings.

A domain that holds an accepted chain judges each chain pushed to it with `AccountKeyChainPush`
(bam.protocol#252). The judge never raises for a bad push. It raises `ValueError` only when the accepted
chain itself doesn't verify, since the domain's own record then needs repair.

```python
from bam_py import AccountKeyChainPush, AccountKeyPushResult

result = AccountKeyChainPush(verifier).judge(accepted_envelopes, pushed_envelopes)
if result.accepted:                      # Extended, or Settled: a recovery passkey decided a fork
    store(pushed_envelopes)
elif isinstance(result, AccountKeyPushResult.Fork):
    print("the chains split at", result.fork_seq)
```

The other results are `AlreadyHeld`, `Behind`, `Refused` (the push doesn't verify) and `ConflictBelowHead` (a
removed device key rewrote history).

## Tests

    pip install -e .
    cd tests
    python -m unittest

- `tests/test_vectors.py` holds the library to the known-answer vectors that the C# implementation
  is also tested against. They are copied from bam.protocol into `tests/vectors`;
  `tests/vectors/SOURCE.md` names the commit, and `tools/sync_vectors.py` refreshes them.
- `tests/test_client.py` runs the whole flow against a stand-in host on a loopback port. The
  stand-in's judgement of request proofs is itself held to the vectors.
- `tests/test_account_key_chain.py`, `tests/test_key_history.py` and `tests/test_key_history_reader.py`
  hold the chain verifier, the key history documents and the reader to the vectors and to
  bam.protocol's C# tests.
- `tests/test_service_client.py` holds the statement checks and the description reader to bam.protocol's
  service-client vectors (`tests/vectors/clients`, refreshed by `tools/sync_client_vectors.py`), and calls a built
  client through `ActorClient.invoke` against a stand-in host.
- `tests/test_wire.py` compares what the client writes with the recorded messages, and holds the
  stand-in to the answers the specification lists, so it refuses what a real host refuses.

## Not here yet

- Sealed frames (encrypted requests and responses). They are designed and get their own
  specification first.
- Key rotation, and the RSA possession check.
- A test against a real C# host.
- The SKIP certificate and chain rules for content signatures (step 4). Until they are ported, pass
  `RULES_NOT_PORTED`.
- The delayed account key chain entries: a recovery passkey's `add-device`, and `reset-devices`
  (bam.protocol#253).
