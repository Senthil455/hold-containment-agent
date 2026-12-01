"""Two-person co-signature for the human release plane.

The security boundary is deliberately split in two:

* a **signer** lives on the human plane and can create an approval token;
* a **verifier** lives in the runtime and can only check a token.

The reviewer finding that drove this change was that the old
``CosignAuthority`` held one symmetric HMAC key for both operations. A
compromised runtime could therefore mint the very human approval it was
supposed to enforce. The split makes that impossible by construction: the
runtime's verifier has no signing method and, in the deployed path, only an
IAM permission to call KMS ``Verify``. The human signer uses a separate
private key (local Ed25519 in the demo, KMS ``Sign`` in production).

Tokens are still bound to the exact payload digest, the requesting principal,
the action and the approver. They are single-use and short-lived (15 minutes
by default), and the approver must differ from the requester.
"""

from __future__ import annotations

import base64
import binascii
import hmac
import secrets
import threading
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from .util import canonical_json, iso, parse_iso, sha256_hex, utcnow

DEFAULT_TTL_SECONDS = 900
TOKEN_VERSION = 2


@dataclass(frozen=True, slots=True)
class CosignVerdict:
    ok: bool
    code: str
    reason: str

    def to_json(self) -> dict[str, Any]:
        return {"ok": self.ok, "code": self.code, "reason": self.reason}


def payload_digest(action: str, requester: str, payload: dict[str, Any]) -> str:
    """Digest of exactly what is being approved.

    ``payload`` must contain every semantically relevant argument. The kernel
    builds it from the validated arguments, not from raw model text.
    """
    return sha256_hex(canonical_json({"action": action, "requester": requester, "payload": payload}))


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(value: str) -> bytes:
    padded = value + "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


class CosignSigner:
    """Human-plane issuer. Never constructed by the containment runtime."""

    scheme = "abstract"

    def issue(
        self,
        *,
        action: str,
        requester: str,
        approver: str,
        payload: dict[str, Any],
        ttl_seconds: int = DEFAULT_TTL_SECONDS,
    ) -> dict[str, Any]:
        if approver == requester:
            raise ValueError("approver must differ from requester")
        now = utcnow()
        body = {
            "v": TOKEN_VERSION,
            "scheme": self.scheme,
            "action": action,
            "requester": requester,
            "approver": approver,
            "payload_hash": payload_digest(action, requester, payload),
            "nonce": secrets.token_hex(16),
            "issued_at": iso(now),
            "expires_at": iso(now + timedelta(seconds=ttl_seconds)),
        }
        signature = self._sign(canonical_json(body).encode("utf-8"))
        return {**body, "sig": _b64e(signature)}

    def _sign(self, body: bytes) -> bytes:
        raise NotImplementedError


class CosignVerifier:
    """Runtime-side verifier. It has no method that can create a token."""

    scheme = "abstract"

    def __init__(self) -> None:
        self._used: set[str] = set()
        self._lock = threading.RLock()

    def verify(
        self,
        token: Any,
        *,
        action: str,
        requester: str,
        payload: dict[str, Any],
    ) -> CosignVerdict:
        if not isinstance(token, dict):
            return CosignVerdict(False, "COSIGN_MISSING", "No co-signature token supplied.")
        required = {
            "v",
            "scheme",
            "action",
            "requester",
            "approver",
            "payload_hash",
            "nonce",
            "issued_at",
            "expires_at",
            "sig",
        }
        if not required <= set(token):
            return CosignVerdict(False, "COSIGN_MALFORMED", "Token is missing required fields.")
        if token["v"] != TOKEN_VERSION:
            return CosignVerdict(
                False, "COSIGN_UNSUPPORTED_VERSION", "Token version is not supported."
            )
        if token["scheme"] != self.scheme:
            return CosignVerdict(
                False, "COSIGN_WRONG_SCHEME", "Token was signed with a different scheme."
            )
        try:
            signature = _b64d(str(token["sig"]))
        except (ValueError, UnicodeError, binascii.Error):
            return CosignVerdict(False, "COSIGN_MALFORMED", "Signature is not valid base64url.")
        body = {k: v for k, v in token.items() if k != "sig"}
        if not self._verify_signature(canonical_json(body).encode("utf-8"), signature):
            return CosignVerdict(False, "COSIGN_BAD_SIGNATURE", "Signature does not verify.")
        if token["action"] != action:
            return CosignVerdict(False, "COSIGN_WRONG_ACTION", "Token was issued for a different action.")
        if token["requester"] != requester:
            return CosignVerdict(False, "COSIGN_WRONG_REQUESTER", "Token was issued to a different principal.")
        if token["approver"] == requester:
            return CosignVerdict(False, "COSIGN_SELF_APPROVAL", "Requester cannot approve their own action.")
        expected = payload_digest(action, requester, payload)
        if not hmac.compare_digest(str(token["payload_hash"]), expected):
            return CosignVerdict(
                False,
                "COSIGN_PAYLOAD_MISMATCH",
                "Arguments changed after approval; the signature no longer covers them.",
            )
        try:
            if parse_iso(str(token["expires_at"])) < utcnow():
                return CosignVerdict(False, "COSIGN_EXPIRED", "Approval window has expired.")
        except Exception:
            return CosignVerdict(False, "COSIGN_MALFORMED", "Unreadable expiry.")
        with self._lock:
            if token["nonce"] in self._used:
                return CosignVerdict(False, "COSIGN_REPLAYED", "This approval has already been used.")
        return CosignVerdict(True, "COSIGN_OK", f"Approved by {token['approver']}.")

    def _verify_signature(self, body: bytes, signature: bytes) -> bool:
        raise NotImplementedError

    def consume(self, token: dict[str, Any]) -> None:
        with self._lock:
            self._used.add(str(token.get("nonce")))

    # -- introspection for the UI ----------------------------------------

    def pending_approvers(self) -> list[str]:
        return ["human:qa-director"]

    def status(self) -> dict[str, Any]:
        return {"used_nonces": len(self._used), "ttl_seconds": DEFAULT_TTL_SECONDS}


class Ed25519Signer(CosignSigner):
    """Local human-plane signer used by the demo and the tests."""

    scheme = "ed25519"

    def __init__(self, private_key: Any) -> None:
        self._private_key = private_key

    def _sign(self, body: bytes) -> bytes:
        return self._private_key.sign(body)


class Ed25519Verifier(CosignVerifier):
    """Local runtime verifier. Holds a public key only."""

    scheme = "ed25519"

    def __init__(self, public_key: Any) -> None:
        super().__init__()
        self._public_key = public_key

    @classmethod
    def from_public_key_b64(cls, value: str) -> Ed25519Verifier:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        raw = _b64d(value)
        if len(raw) != 32:
            raise ValueError("Ed25519 public key must be 32 bytes")
        return cls(Ed25519PublicKey.from_public_bytes(raw))

    def public_key_b64(self) -> str:
        from cryptography.hazmat.primitives import serialization

        raw = self._public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return _b64e(raw)

    def _verify_signature(self, body: bytes, signature: bytes) -> bool:
        from cryptography.exceptions import InvalidSignature

        try:
            self._public_key.verify(signature, body)
            return True
        except InvalidSignature:
            return False


class CosignKeyPair:
    """Test/demo helper that owns both halves.

    Production code must pass ``pair.verifier`` to the runtime and keep
    ``pair.signer`` on the human plane. The pair exists so the test suite can
    exercise both sides without a KMS account.
    """

    def __init__(self, private_key: Any) -> None:
        self.signer = Ed25519Signer(private_key)
        self.verifier = Ed25519Verifier(private_key.public_key())

    @classmethod
    def generate(cls) -> CosignKeyPair:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        return cls(Ed25519PrivateKey.generate())

    def issue(self, **kwargs: Any) -> dict[str, Any]:
        return self.signer.issue(**kwargs)

    def verify(self, token: Any, **kwargs: Any) -> CosignVerdict:
        return self.verifier.verify(token, **kwargs)

    def consume(self, token: dict[str, Any]) -> None:
        self.verifier.consume(token)

    def pending_approvers(self) -> list[str]:
        return self.verifier.pending_approvers()

    def status(self) -> dict[str, Any]:
        return self.verifier.status()


class KmsCosignSigner(CosignSigner):
    """Human-plane signer backed by a KMS asymmetric key.

    The caller needs ``kms:Sign``. The containment runtime must never receive
    that permission.
    """

    scheme = "kms-ecdsa-p256"

    def __init__(
        self,
        key_id: str,
        *,
        client: Any = None,
        region: str | None = None,
        signing_algorithm: str = "ECDSA_SHA_256",
    ) -> None:
        self._key_id = key_id
        self._client = client
        self._region = region
        self._signing_algorithm = signing_algorithm

    def _kms(self) -> Any:
        if self._client is None:
            import boto3  # type: ignore

            self._client = boto3.client("kms", region_name=self._region)
        return self._client

    def _sign(self, body: bytes) -> bytes:
        response = self._kms().sign(
            KeyId=self._key_id,
            Message=body,
            MessageType="RAW",
            SigningAlgorithm=self._signing_algorithm,
        )
        return response["Signature"]


class KmsCosignVerifier(CosignVerifier):
    """Runtime verifier backed by ``kms:Verify`` only."""

    scheme = "kms-ecdsa-p256"

    def __init__(
        self,
        key_id: str,
        *,
        client: Any = None,
        region: str | None = None,
        signing_algorithm: str = "ECDSA_SHA_256",
    ) -> None:
        super().__init__()
        self._key_id = key_id
        self._client = client
        self._region = region
        self._signing_algorithm = signing_algorithm

    def _kms(self) -> Any:
        if self._client is None:
            import boto3  # type: ignore

            self._client = boto3.client("kms", region_name=self._region)
        return self._client

    def _verify_signature(self, body: bytes, signature: bytes) -> bool:
        try:
            response = self._kms().verify(
                KeyId=self._key_id,
                Message=body,
                MessageType="RAW",
                Signature=signature,
                SigningAlgorithm=self._signing_algorithm,
            )
        except Exception:
            return False
        return bool(response.get("SignatureValid"))


__all__ = [
    "DEFAULT_TTL_SECONDS",
    "TOKEN_VERSION",
    "CosignKeyPair",
    "CosignSigner",
    "CosignVerdict",
    "CosignVerifier",
    "Ed25519Signer",
    "Ed25519Verifier",
    "KmsCosignSigner",
    "KmsCosignVerifier",
    "payload_digest",
]
