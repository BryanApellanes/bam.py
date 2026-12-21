"""Recovery passkeys for tests: the vector recovery key signs real WebAuthn assertions, so a test can write any
passkey-signed entry and then bend one part of its assertion."""
import hashlib
import json

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from bam_py import (
    AccountKeyEntry,
    AccountKeyEnvelope,
    AccountKeySigner,
    AddRecoveryOperation,
    RelyingPartyEntry,
    RelyingPartyPolicy,
    account_key_envelope_hash,
    b64url_decode,
    canonicalize_signature,
    challenge_for,
    encode_account_key_entry,
    encode_account_key_envelope,
    rp_tag,
)
from chain_fixture import VectorKey, b64, load

PASSKEYS = load("account-key-chain-passkeys.json")
PUSH = load("account-key-chain-push.json")


def policy_of(vectors):
    """The relying-party policy a vector file says to verify with."""
    described = vectors["relyingPartyPolicy"]
    return RelyingPartyPolicy.for_level(described["level"], [RelyingPartyEntry(item["rpId"], tuple(item["origins"]))
                                                             for item in described["relyingParties"]])


POLICY = policy_of(PASSKEYS)
RP_ID = PASSKEYS["recovery"]["rpId"]
ORIGIN = PASSKEYS["recovery"]["origin"]


def cose_key_of(private_key) -> bytes:
    """An ES256 P-256 COSE_Key: {1: 2, 3: -7, -1: 1, -2: x, -3: y}."""
    numbers = private_key.public_key().public_numbers()
    return (bytes([0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]) + numbers.x.to_bytes(32, "big")
            + bytes([0x22, 0x58, 0x20]) + numbers.y.to_bytes(32, "big"))


class RecoveryPasskey:
    """A recovery passkey: a P-256 key listed under an RP id, a salt and a credential id."""

    def __init__(self, key_name="account passkey recovery", salt=None, credential_id=None, rp_id=RP_ID, origin=ORIGIN):
        self.private = VectorKey(key_name, PASSKEYS).private
        self.salt = bytes.fromhex(PASSKEYS["recovery"]["saltHex"]) if salt is None else salt
        self.credential_id = b64url_decode(PASSKEYS["recovery"]["credentialBase64Url"]) if credential_id is None else credential_id
        self.rp_id = rp_id
        self.origin = origin

    @property
    def rp_tag(self) -> str:
        return rp_tag(self.salt, self.rp_id)

    def listing(self) -> AddRecoveryOperation:
        return AddRecoveryOperation(self.rp_tag, self.credential_id, cose_key_of(self.private))

    def signer(self) -> AccountKeySigner:
        return AccountKeySigner.passkey(self.rp_id, self.credential_id)

    def envelope(self, entry: AccountKeyEntry, client_data=None, authenticator_data=None, flags=0x05, rp_id=None,
                 salt=None) -> bytes:
        """Signs an entry. client_data replaces the clientDataJSON members (None drops one); the rest bend the rest."""
        payload = encode_account_key_entry(entry)
        members = {"type": "webauthn.get", "challenge": challenge_for(payload), "origin": self.origin, "crossOrigin": False}
        if isinstance(client_data, (bytes, bytearray)):
            client_json = bytes(client_data)
        else:
            members.update(client_data or {})
            client_json = json.dumps({k: v for k, v in members.items() if v is not None}, separators=(",", ":")).encode("utf-8")
        if authenticator_data is None:
            authenticator_data = hashlib.sha256(self.rp_id.encode("ascii")).digest() + bytes([flags]) + bytes(4)
        signed = authenticator_data + hashlib.sha256(client_json).digest()
        signature = canonicalize_signature(self.private.sign(signed, ec.ECDSA(hashes.SHA256())))
        return encode_account_key_envelope(AccountKeyEnvelope.webauthn(
            payload, authenticator_data, client_json, signature, rp_id or self.rp_id, self.salt if salt is None else salt))


class PasskeyChain:
    """Writes the passkey vectors' account: the first `base` envelopes of their chain, then entries a test adds."""

    def __init__(self, base=4):
        self.envelopes = [b64(item["envelopeBase64"]) for item in PASSKEYS["chain"][:base]]
        self.account = PASSKEYS["accountId"]

    def entry(self, operation, signer) -> AccountKeyEntry:
        seq = len(self.envelopes)
        return AccountKeyEntry(self.account, seq, account_key_envelope_hash(self.envelopes[-1]), operation, signer)

    def by_device(self, key: VectorKey, operation) -> "PasskeyChain":
        self.envelopes.append(key.envelope(self.entry(operation, AccountKeySigner.device(key.fingerprint))))
        return self

    def by_passkey(self, passkey: RecoveryPasskey, operation, **bend) -> "PasskeyChain":
        self.envelopes.append(passkey.envelope(self.entry(operation, passkey.signer()), **bend))
        return self
