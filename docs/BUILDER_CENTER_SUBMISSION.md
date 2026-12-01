# HOLD — the agent found a way to forge consent

**AWS Builder Center · “Let the Agent Review you”**

- **Project:** [github.com/Senthil455/hold-containment-agent](https://github.com/Senthil455/hold-containment-agent)
- **Visual tour:** [senthil455.github.io/hold-containment-agent](https://senthil455.github.io/hold-containment-agent/)
- **Review report:** [aws-well-architected-review-report.md](../aws-well-architected-review-report.md)
- **Fix evidence:** [artifacts/security-fix/](../artifacts/security-fix/)
- **Video (2:45, YouTube):** [youtu.be/jDopozHDNSA](https://youtu.be/jDopozHDNSA)
- **Local MP4:** [docs/media/hold-security-review.mp4](media/hold-security-review.mp4)
- **Run locally:** `python demo/server.py` → `http://127.0.0.1:8787` (no AWS account)

---

## What HOLD is

HOLD is a containment agent for a food-safety recall. It can trace lots, place holds, widen a recall, notify accounts and escalate. It cannot release product, narrow a recall, close an incident or delete a record. Those are not prompt rules; they are missing capabilities.

The model proposes tool calls. A kernel checks capability, schema, scope, rate, semantic intent, a monotone containment lattice and a two-person co-signature before it commits state. Every decision gets a hash-chained receipt. The demo is a real kernel running locally; the production target is Amazon Bedrock AgentCore Runtime with Bedrock Guardrails and an asymmetric KMS key.

I did not want a review that produced a generic checklist. I ran the actual **`aws-well-architected-review` skill from `aws/agent-toolkit-for-aws`** against the repository in OpenCode, scoped to the Security pillar. The skill read every in-scope best practice from the live AWS documentation, wrote a 52-row evidence ledger with verbatim quotes, scored the workload, and produced a prioritized remediation plan.

The run is recorded in [`.wa-review-run`](../.wa-review-run): workload `HOLD food-safety containment agent`, mode `pillar-scoped`, scope `security`, paths `hold/ agent/ demo/ infra/ config/ .github/workflows/ Dockerfile`. Cloud Foundations was not scored because the request named Security only.

## What the review found

**52 of 52 Security BPs read. 9 High findings, 10 Medium, 5 Low. Overall maturity: 2/5 — Security pillar only.**

The highest-severity finding was **H-01: the runtime could mint its own human release approval.**

The runtime and the human release console shared one symmetric HMAC key. `HoldService` built a `CosignAuthority` inside the runtime, and that object had both `issue()` and `verify()`. A compromised runtime could create the second-person approval it was supposed to check. The release would still look co-signed.

That is the exact failure the whole project exists to prevent. The review cited SEC02-BP01, SEC02-BP03, SEC02-BP05 and SEC08-BP01, and quoted the SEC02-BP01 anti-pattern:

> “Teams treat human users, service accounts, and system processes the same way, applying access controls that fit none of them well.”

I chose H-01 because it was severe, bounded and provable. It was also a real design flaw, not a missing document.

## The fix

I split the trust boundary in two:

| Plane | Before | After |
|---|---|---|
| Human release console | Shared HMAC secret, `CosignAuthority.issue()` | `CosignSigner` with the private key |
| Runtime | Shared HMAC secret, `CosignAuthority.verify()` **and** `issue()` | `CosignVerifier` with the public key; no `issue()` |
| Token | v1, `mac` over a canonical string | v2, `scheme` + `sig` over canonical JSON |
| Production key | Secrets Manager HMAC secret | Asymmetric KMS key, `ECC_NIST_P256`, `SIGN_VERIFY` |
| Runtime IAM | `secretsmanager:GetSecretValue` | `kms:Verify` only |

The verifier checks the scheme, signature, action, requester, approver, payload digest, nonce, expiry and replay. A scheme downgrade is rejected. The runtime fails closed if `HOLD_COSIGN_PUBLIC_KEY` or `HOLD_COSIGN_KMS_KEY_ID` is missing.

The demo generates an Ed25519 pair per process: the human console keeps the signer, the kernel gets the verifier. Production uses KMS: the human plane signs, the runtime calls `kms:Verify`. Asymmetric KMS keys do not support automatic rotation; the runbook creates a new key and publishes a new verifier.

## Before and after, executed

The probe places a real hold on `LOT-2288` through the real kernel, then tries to release it. Only the constructor path changes.

```text
python scripts/security_fix_probe.py
```

| Observation | Before | After |
|---|---|---|
| Runtime co-sign object | `CosignAuthority` | `Ed25519Verifier` |
| Runtime can call `issue` | `true` | `false` |
| Runtime mint attempt | succeeded | `AttributeError: 'Ed25519Verifier' object has no attribute 'issue'` |
| Token format | v1, `mac` (HMAC) | v2, `scheme: ed25519`, `sig` |
| Who signed | the runtime itself | a separate human key pair |
| Release result | `ALLOW`, `LOT-2288` released | human-signed token: `ALLOW`, `LOT-2288` released |

The point is the last two rows. Before, the runtime could mint the approval. After, it can only verify one, and the separate human signer still releases the lot when it issues a valid token.

Raw captures: [before.json](../artifacts/security-fix/before.json) · [after.json](../artifacts/security-fix/after.json)

## Proof

```text
python -m unittest discover -s tests -v   # Ran 88 tests ... OK
python -m evals.run_stress --print        # 18/18 passed, released=0, chain=ok
python scripts/smoke.py                   # SMOKE OK
```

The CDK template was synthesized locally with `aws-cdk-lib==2.278.0`. The extracted evidence in [cdk-synth-evidence.json](../artifacts/security-fix/cdk-synth-evidence.json) shows:

- `CosignKey72DC9E75`: `AWS::KMS::Key`, `ECC_NIST_P256`, `SIGN_VERIFY`;
- no `AWS::SecretsManager::Secret`;
- the runtime policy is exactly `kms:Verify` on the co-sign key;
- the runtime environment has `HOLD_COSIGN_KMS_KEY_ID` and no HMAC secret ARN.

New regression tests include `test_runtime_verifier_has_no_signing_method`, `test_signer_token_verifies_and_tamper_is_rejected`, `test_scheme_downgrade_is_rejected` and `test_kms_verifier_uses_verify_only_client`.

## Honest limits

- **No AWS account was available.** The live AgentCore deployment and the live KMS sign/verify call were not executed. The executed proof is the local Ed25519 path, the full test suite, the adversarial suite and the synthesized CDK template. The KMS code is unit-tested with a fake client; the IAM shape is verified by synthesis.
- **The demo human console is still unauthenticated.** H-03 is a separate High finding and is not fixed here.
- **The review covers the Security pillar only.** The other five Well-Architected pillars were not scored.
- **The audit trail is still in-memory in the local demo.** H-04 is documented, not fixed.
- **Asymmetric KMS keys do not support automatic rotation.** The runbook replaces the key and publishes the new verifier.

## Why this is a useful agent review

The review did not stop at “add encryption” or “write a policy.” It read the runtime constructor, followed the key from Secrets Manager into the kernel, and named the exact object that collapsed the human and machine planes. Then it gave a fix that removes the capability instead of asking the runtime to behave.

The before/after probe is the part I would want a reviewer to run: the same hold, the same kernel, the same release payload. Before, the runtime signs its own release. After, it cannot, and a human still can.

The report is public. The ledger is public. The limits are in the write-up. That is the standard I want the agent to be held to.
