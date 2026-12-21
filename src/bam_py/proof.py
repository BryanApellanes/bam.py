"""The request proof: four headers that sign one request with the actor's key."""
import base64
import secrets
import time
from typing import Callable

from .canonical import PROOF_VERSIONS, canonical_audience, compose
from .keys import ActorKeyStore

SIGNATURE_HEADER = "X-Bam-Body-Signature"
ALGORITHM_HEADER = "X-Bam-Body-Signature-Algorithm"
TIMESTAMP_HEADER = "X-Bam-Timestamp"
NONCE_HEADER = "X-Bam-Proof-Nonce"
VERSION_HEADER = "X-Bam-Proof-Version"
ALGORITHM = "SHA256WITHECDSA"


class ProofSigner:
    """Signs requests for one actor key. Every call uses the current time and a nonce never used before.

    version is the proof version, 2 by default (bam.protocol#112): it signs the receiving host's audience, its
    canonical origin, so a proof made for one host fails at another. audience is required for version 2 and is
    held to canonical_audience. Version 1 signs no audience (passing one is refused) and sends no version header. The version is set
    here and never lowered because a host's Bam-Proof-Versions answer asks."""

    def __init__(
        self,
        key_store: ActorKeyStore,
        clock: Callable[[], float] = time.time,
        nonce_source: Callable[[], str] | None = None,
        version: int = 2,
        audience: str | None = None,
    ):
        if isinstance(version, bool) or version not in PROOF_VERSIONS:
            raise ValueError("The proof version is 1 or 2.")
        if version == 1 and audience is not None:
            raise ValueError("A version 1 proof signs no audience; drop it, or use version 2.")
        if version == 2:
            if audience is None:
                raise ValueError("A version 2 proof needs the host's audience, its origin, such as https://api.example.com.")
            audience = canonical_audience(audience)
        self._key_store = key_store
        self._clock = clock
        self._nonce_source = nonce_source or (lambda: secrets.token_hex(16))
        self.version = version
        self.audience = audience

    def sign(self, method: str, target: str, body: bytes = b"") -> dict[str, str]:
        """The proof headers for a request.

        target is the request target exactly as it will be sent: path and query, starting with '/'.
        body is the exact bytes that will be sent. A proof is good for one request; sign again to retry.
        """
        timestamp = int(self._clock())
        nonce = self._nonce_source()
        canonical = compose(method, target, timestamp, nonce, body, self.version, self.audience)
        signature = self._key_store.sign(canonical.encode("utf-8"))
        headers = {
            SIGNATURE_HEADER: base64.b64encode(signature).decode("ascii"),
            ALGORITHM_HEADER: ALGORITHM,
            TIMESTAMP_HEADER: str(timestamp),
            NONCE_HEADER: nonce,
        }
        if self.version == 2:
            headers[VERSION_HEADER] = "2"
        return headers
