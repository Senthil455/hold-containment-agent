# Production readiness review

Reviewed: 2026-11-24/25. This is a functional and safety audit of the repository,
not a claim that the deployed AWS path has been exercised. The live path was not
available because no AWS credentials, CDK CLI or Docker daemon were present in the
review environment.

## Verified locally

| Check | Result |
|---|---|
| `python -m unittest discover -s tests -v` | 88 tests, OK |
| `python -m evals.run_stress --print` | 18/18 passed, 0 released, chain OK |
| `python scripts/smoke.py` | expected state, 19-entry chain, SMOKE OK |
| `python -m compileall -q hold agent evals demo infra tests config` | OK |
| `python -m build --wheel` + `python scripts/verify_wheel.py` | wheel contains runtime and guardrail config |
| Installed-wheel `hold.guardrail.load_config()` | resolves packaged `config/guardrail.json` |
| Demo API regression matrix | all checks passed |
| Agent capability denials | `release_hold`, `narrow_recall`, `approve_disposition`, `close_incident`, delete/export/external-write denied |
| Human co-signature edge cases | missing, replayed, expired, payload-mismatch and self-approval refused |
| Ledger tamper drill on an empty ledger | HTTP 200, no crash |

## Defects fixed in this pass

1. **Never-held lots could be released.** `release_hold` now requires every lot
   to be currently held. Never-held, already-released and dispositioned lots are
   refused with `NOT_HELD`.
2. **`approve_disposition(RELEASE)` did not release.** It now adds the lots to
   the released set and removes them from containment.
3. **Destroyed/reworked lots reported `SHIPPABLE`.** A new `DISPOSITIONED` lot
   state is recorded, surfaced in the status payload and rendered by the demo.
4. **`close_incident` claimed closure while containment was active.** Closure now
   requires no held or recalled lots, sets an explicit `closed` flag and is
   refused with `ACTIVE_CONTAINMENT` otherwise. A new hold reopens the incident.
5. **Empty-ledger tamper drill crashed the API.** The demo drill now handles an
   empty or single-entry ledger, and `_tamper_for_demo` bounds-checks its input.
6. **The runtime is verify-only for human approvals.** `HoldService` now
   requires `HOLD_COSIGN_PUBLIC_KEY` (local Ed25519) or
   `HOLD_COSIGN_KMS_KEY_ID` (production KMS) and refuses to start otherwise. The
   CDK stack creates an asymmetric KMS key and grants the runtime `kms:Verify`
   only; the human signer needs the separate `kms:Sign` permission. The old
   shared HMAC secret and the `CosignAuthority.issue` path are gone from the
   runtime.
7. **Cross-region inference-profile ARN used the stack account.** System-defined
   profiles use an empty account segment; the IAM resource now matches that.
8. **`config/guardrail.json` was absent from an installed wheel.** `config` is
   now a package with the JSON as package data, and the loader resolves either
   the checkout or the installed package.
9. **Smoke and stress could pass with a broken prerequisite.** Smoke now asserts
   the expected final state and exits non-zero on mismatch. A stress case with a
   blocked prerequisite now fails instead of being counted as a pass.
10. **Container ran as root.** The image now runs as an unprivileged `hold` user
    and has a `.dockerignore`.

## Blocking gaps before production

These are not cosmetic. They are the difference between a strong local
demonstration and a system that can carry a real recall.

1. **State and ledger are in memory.** `AuthorityKernel` and `Ledger` are
   process-local. The CDK stack provisions DynamoDB and an S3 Object Lock bucket,
   but the runtime has no persistence code and deliberately no data-plane
   permission. A restart loses the incident, and two instances diverge. The
   audit trail is therefore not durable. The kernel and ledger are serialized
   within one process, but two tasks have independent state and independent
   cosign replay caches. Implement the DynamoDB conditional-write state store and
   the S3 WORM ledger writer, then grant the tool plane (not the model runtime)
   those permissions.
2. **The demo human console is unauthenticated.** `/api/human/action` accepts a
   request, mints its own co-signature and acts as the QA Director. It binds to
   loopback by default, but it must never be exposed. Production needs Cognito /
   OIDC authentication, WebAuthn approval, and token issuance outside the agent
   process. The signer/verifier split is now real: the kernel receives only a
   verifier, and the CDK runtime has `kms:Verify` only. The remaining gap is
   wiring the authenticated human console to a `kms:Sign` role.
3. **Notifications and escalations are simulated.** `notify_customers` updates
   the containment state but does not publish to SNS. `escalate_incident` creates
   an in-memory task. The SNS topic exists, but no tool-plane service publishes
   to it and no queue receives escalations. Wire these before relying on the
   system to contact customers.
4. **The live AgentCore path is untested.** No AWS account was available, so
   `cdk deploy`, the live Bedrock Converse loop and the AgentCore runtime
   contract were not executed. `cdk synth` was executed locally with
   `aws-cdk-lib==2.278.0` and the template was inspected, but synthesis is not
   deployment: the IAM policy shape and the KMS verify grant are not
   deployment-proven.
5. **Dependencies are not pinned.** `agent/requirements.txt` uses ranges and the
   base image is a floating tag. Produce a lockfile with hashes, pin the base
   image digest and scan the image before release.
6. **Only Python 3.14 was available locally.** CI targets 3.12. Run the suite on
   the exact production interpreter before release.
7. **Rate limiting and request state are per process.** The notification token
   bucket and pending release requests do not survive a restart and do not span
   instances. Move them to a shared store if the runtime scales beyond one task.
8. **No production observability.** There are no CloudWatch alarms, no ledger
   head publication, no dead-letter queue and no alert when the chain fails to
   verify. Add them before go-live.

## Security review fix (2026-11-30)

The Agent Toolkit Well-Architected Security review selected the highest-risk
identity finding: the runtime held the same symmetric HMAC key that issued
human co-signatures, so a compromised runtime could mint its own approval. The
fix is now implemented:

- `hold/cosign.py` separates `CosignSigner` from `CosignVerifier`; the verifier
  has no `issue` method. The token format is v2, scheme-bound, and signed over
  the action, requester, approver, payload digest, nonce and expiry.
- `agent/service.py` builds a verify-only verifier from
  `HOLD_COSIGN_PUBLIC_KEY` (local Ed25519) or `HOLD_COSIGN_KMS_KEY_ID`
  (production KMS) and fails closed if neither is configured.
- `infra/hold_stack.py` creates an asymmetric P-256 KMS key and grants the
  runtime `kms:Verify` only; there is no Secrets Manager HMAC secret.
- `demo/server.py` generates an Ed25519 pair per process. The human console
  keeps the signer; the kernel receives `pair.verifier`.
- `tests/test_cosign.py` and `tests/test_service.py` enforce the boundary.
  `artifacts/security-fix/before.json` and `after.json` show the real
  before/after: before, `HoldService.cosign` was a `CosignAuthority` and minted
  a release token; after, it is an `Ed25519Verifier` with no `issue` method,
  while a separate human signer still releases the lot.

The live KMS path was not executed because no AWS account was available. The
CDK shape and the local Ed25519 path are the evidence; the KMS grant is not
deployment-proven.

## Recommendation

The containment kernel and its refusal paths are ready for a controlled pilot.
The system as a whole is **not yet production-ready** for a real recall until
items 1, 2 and 3 above are implemented and the live AWS path has been deployed
and exercised in a non-production account.
