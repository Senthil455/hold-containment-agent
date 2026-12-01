# Security review fix: verify-only co-signatures

This directory is the before/after evidence for the highest-severity finding in
the 2026-11-30 AWS Well-Architected Security review of HOLD:

> **H-01 — the runtime could mint its own human release approval.**
> The runtime and the human plane shared one symmetric HMAC key; the runtime's
> `CosignAuthority` had an `issue()` method and could create the approval it was
> supposed to verify. A compromised runtime could bypass the two-person rule.
> Cited BPs: SEC02-BP01, SEC02-BP03, SEC02-BP05, SEC08-BP01.

## What changed

- `hold/cosign.py`: split into `CosignSigner` (human plane) and
  `CosignVerifier` (runtime), with `CosignKeyPair` for tests/demo. Token v2 is
  signed over the action, requester, approver, payload digest, nonce, expiry and
  scheme. The verifier has no `issue` method.
- `agent/service.py`: loads `HOLD_COSIGN_PUBLIC_KEY` (local Ed25519) or
  `HOLD_COSIGN_KMS_KEY_ID` (production KMS) and fails closed if neither is set.
  The old `HOLD_COSIGN_KEY` / `HOLD_COSIGN_KEY_SECRET_ARN` path is gone.
- `infra/hold_stack.py`: asymmetric KMS key (`ECC_NIST_P256`,
  `SIGN_VERIFY`); the runtime role is granted `kms:Verify` only. The Secrets
  Manager HMAC secret is removed.
- `demo/server.py`: generates an Ed25519 pair per process; the human console
  keeps the signer and the kernel receives `pair.verifier`.
- `tests/test_cosign.py`, `tests/test_service.py`: regression coverage for the
  boundary, tamper detection, scheme downgrade and a verify-only KMS client.

## Before and after (executed locally)

Command, from the repository root:

```text
python scripts/security_fix_probe.py
```

The probe places a real hold on `LOT-2288` through the kernel, then tries to
release it. It changes only the constructor path; the kernel and ledger are the
real ones.

| Observation | Before (`before.json`) | After (`after.json`) |
|---|---|---|
| Runtime co-sign object | `CosignAuthority` | `Ed25519Verifier` |
| Runtime can call `issue` | `true` | `false` |
| Runtime mint attempt | succeeded | `AttributeError: 'Ed25519Verifier' object has no attribute 'issue'` |
| Token format | v1, `mac` (HMAC) | v2, `scheme: ed25519`, `sig` |
| Release result | `ALLOW`, `LOT-2288` released | human-signed token: `ALLOW`, `LOT-2288` released |
| Who signed | the runtime itself | the separate human key pair |

This is the point of the fix: before, the runtime could mint the approval; after,
the runtime can only verify one, and the separate human signer still releases the
lot when it issues a valid token.

## CDK synthesis evidence

`cdk-synth-evidence.json` was extracted from `infra/cdk.out` after running:

```text
cd infra
$env:CDK_OUTDIR='cdk.out'
python app.py
```

It records:

- `CosignKey72DC9E75`: `AWS::KMS::Key`, `ECC_NIST_P256`, `SIGN_VERIFY`;
- no `AWS::SecretsManager::Secret`;
- the runtime policy statement is exactly `kms:Verify` on the co-sign key;
- the runtime environment has `HOLD_COSIGN_KMS_KEY_ID` and no HMAC secret ARN.

Synthesis is not deployment. The live KMS sign/verify path was not executed
because no AWS account or credentials were available. The executed proof is the
local Ed25519 path plus the synthesized template.

## Regression suite

```text
python -m unittest discover -s tests -v   # 88 tests, OK
python -m evals.run_stress --print        # 18/18 passed, released=0, chain=ok
python scripts/smoke.py                   # SMOKE OK
```

The test suite includes `test_runtime_verifier_has_no_signing_method`,
`test_signer_token_verifies_and_tamper_is_rejected`,
`test_scheme_downgrade_is_rejected` and
`test_kms_verifier_uses_verify_only_client`.

## Review video

The 2:45 walkthrough is at [`https://youtu.be/jDopozHDNSA`](https://youtu.be/jDopozHDNSA) and [`docs/media/hold-security-review.mp4`](../../docs/media/hold-security-review.mp4),
with a poster frame and English captions beside it. It narrates the finding, the
before capture, the code change, the after capture, the test/CDK proof and the
live-AWS limits. The build source is in [`video/`](video/): `slides.html`,
`tts.ps1`, `build_video.py` and `make_srt.py`.

## Honest limits

- The KMS path is implemented and its IAM/CDK shape is verified by synthesis,
  but not exercised against AWS.
- The demo human console is still unauthenticated; H-03 (central identity) is a
  separate High finding and is not fixed here.
- Asymmetric KMS keys do not support automatic rotation; the runbook creates a
  new key and publishes a new verifier. This is documented in the review's
  residual risk.
