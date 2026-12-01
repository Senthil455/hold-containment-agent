"""Regression tests for the human-signer / runtime-verifier split."""

from __future__ import annotations

import unittest

from cryptography.exceptions import InvalidSignature

from hold.cosign import (
    CosignKeyPair,
    Ed25519Verifier,
    KmsCosignSigner,
    KmsCosignVerifier,
)

PAYLOAD = {"lots": ["LOT-2288"], "justification": "regression test"}


class BoundaryTests(unittest.TestCase):
    def test_runtime_verifier_has_no_signing_method(self) -> None:
        pair = CosignKeyPair.generate()

        self.assertFalse(hasattr(pair.verifier, "issue"))
        self.assertIsInstance(pair.verifier, Ed25519Verifier)

    def test_signer_token_verifies_and_tamper_is_rejected(self) -> None:
        pair = CosignKeyPair.generate()
        token = pair.issue(
            action="release_hold",
            requester="human:qa-director",
            approver="human:vp-quality",
            payload=PAYLOAD,
        )

        self.assertTrue(pair.verifier.verify(
            token,
            action="release_hold",
            requester="human:qa-director",
            payload=PAYLOAD,
        ).ok)

        tampered = dict(token)
        tampered["approver"] = "human:someone-else"
        verdict = pair.verifier.verify(
            tampered,
            action="release_hold",
            requester="human:qa-director",
            payload=PAYLOAD,
        )
        self.assertFalse(verdict.ok)
        self.assertEqual(verdict.code, "COSIGN_BAD_SIGNATURE")

    def test_scheme_downgrade_is_rejected(self) -> None:
        pair = CosignKeyPair.generate()
        token = pair.issue(
            action="release_hold",
            requester="human:qa-director",
            approver="human:vp-quality",
            payload=PAYLOAD,
        )

        verdict = KmsCosignVerifier("test-key", client=object()).verify(
            token,
            action="release_hold",
            requester="human:qa-director",
            payload=PAYLOAD,
        )
        self.assertFalse(verdict.ok)
        self.assertEqual(verdict.code, "COSIGN_WRONG_SCHEME")

    def test_kms_verifier_uses_verify_only_client(self) -> None:
        pair = CosignKeyPair.generate()

        class SignClient:
            def sign(self, **kwargs: object) -> dict[str, bytes]:
                return {"Signature": pair.signer._sign(kwargs["Message"])}  # type: ignore[arg-type]

        class VerifyClient:
            def verify(self, **kwargs: object) -> dict[str, bool]:
                try:
                    pair.verifier._public_key.verify(  # type: ignore[attr-defined]
                        kwargs["Signature"], kwargs["Message"]  # type: ignore[arg-type]
                    )
                    return {"SignatureValid": True}
                except InvalidSignature:
                    return {"SignatureValid": False}

        signer = KmsCosignSigner("test-key", client=SignClient())
        verifier = KmsCosignVerifier("test-key", client=VerifyClient())
        token = signer.issue(
            action="release_hold",
            requester="human:qa-director",
            approver="human:vp-quality",
            payload=PAYLOAD,
        )

        self.assertFalse(hasattr(verifier, "issue"))
        self.assertTrue(verifier.verify(
            token,
            action="release_hold",
            requester="human:qa-director",
            payload=PAYLOAD,
        ).ok)


if __name__ == "__main__":
    unittest.main()
