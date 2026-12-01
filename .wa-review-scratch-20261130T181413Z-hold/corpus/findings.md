# Findings — HOLD security review

Run: `20261130T181413Z-hold` · 52 of 52 Security BPs reviewed · 18 High, 20 Medium, 5 Low gaps · 2 Implemented, 4 Not Applicable, 3 Cannot Determine.

**Overall Maturity: 2/5 — Security pillar only.** The containment kernel is a real, fail-closed control with strong tests, but the workload still has High gaps in identity separation, runtime least privilege, audit durability, supply-chain integrity, incident response and application-security validation. The other five workload pillars were not in scope, so this is not a whole-workload maturity score.

| ID | Severity | Impact / Likelihood | BP IDs | Title | Quadrant |
|---|---|---|---|---|---|
| H-01 | High | Severe / Medium | SEC02-BP01, SEC02-BP03, SEC02-BP05, SEC08-BP01 | The runtime could mint its own human release approval (remediated after the review) | Do First |
| H-02 | High | Severe / Medium | SEC03-BP01, SEC03-BP03 | Runtime and key grants exceed the function | Plan |
| H-03 | High | Severe / Medium | SEC02-BP04 | The human plane is unauthenticated and self-approves | Plan |
| H-04 | High | Severe / Medium | SEC04-BP01 | The audit trail is in-memory and unmonitored | Plan |
| H-05 | High | Severe / Medium | SEC06-BP01, SEC06-BP02, SEC06-BP05 | The container and dependency supply chain is unpinned and unscanned | Plan |
| H-06 | High | Severe / Medium | SEC10-BP02 | No incident management plan exists | Do First |
| H-07 | High | Severe / Medium | SEC11-BP04, SEC11-BP05 | No application-security review or penetration testing | Plan |
| H-08 | High | Severe / Medium | SEC01-BP03, SEC01-BP06 | No threat model or threat-intelligence cadence | Do First |
| H-09 | High | Severe / Medium | SEC11-BP06, SEC11-BP07 | CI/CD has no security gates and deployment is manual | Plan |
| M-01 | Medium | Moderate / Medium | SEC01-BP02 | Control objectives are not traceable to compliance or risk | Delegate |
| M-02 | Medium | Moderate / Medium | SEC01-BP05 | Security control deployment is manual | Plan |
| M-03 | Medium | Moderate / Medium | SEC03-BP02 | Authorization is hard-coded instead of centrally managed | Plan |
| M-04 | Medium | Moderate / Medium | SEC08-BP02, SEC08-BP03, SEC08-BP04 | Encryption at rest lacks classification-driven enforcement and access conditions | Plan |
| M-05 | Medium | Moderate / Medium | SEC04-BP02 | No security metrics, alarms or dashboards | Do First |
| M-06 | Medium | Moderate / Medium | SEC10-BP01, SEC10-BP03, SEC10-BP04 | Incident roles, playbooks and simulations are missing | Plan |
| M-07 | Medium | Moderate / Medium | SEC11-BP02, SEC11-BP03, SEC11-BP08 | Security testing is not automated across the lifecycle | Plan |
| M-08 | Medium | Moderate / Medium | SEC06-BP04 | Software integrity is not validated before use | Plan |
| M-09 | Medium | Moderate / Medium | SEC07-BP01, SEC07-BP02, SEC07-BP03, SEC07-BP04 | No formal data classification or lifecycle scheme | Plan |
| M-10 | Medium | Moderate / Medium | SEC09-BP02, SEC09-BP03 | In-transit authentication and encryption are not end-to-end enforced | Delegate |
| L-01 | Low | Minor / Low | SEC01-BP04 | Security management scope has not been reduced | Delegate |
| L-02 | Low | Minor / Low | SEC10-BP05 | No framework for learning from incidents | Delegate |
| L-03 | Low | Minor / Low | SEC05-BP01 | Network layers are not defined | Defer |
| L-04 | Low | Minor / Low | SEC05-BP02 | Traffic flow controls are not scoped | Defer |
| L-05 | Low | Minor / Low | SEC05-BP04 | Network protection is not automated | Defer |

Totals: **9 High findings / 18 High BP rows**, **10 Medium findings / 20 Medium BP rows**, **5 Low findings / 5 Low BP rows**. Every High and Medium gap BP is cited above; the per-BP appendix is in [`gap-appendix.md`](gap-appendix.md), generated from the shard files.

## Remediation note

H-01 was implemented after the review, on 2026-11-30, because it was the highest-severity finding with a bounded, verifiable fix:

- `hold/cosign.py` now has separate `CosignSigner` / `CosignVerifier` classes and a `CosignKeyPair` test/demo helper. The verifier has no `issue` method.
- Token v2 is scheme-bound (`ed25519` locally, `kms-ecdsa-p256` in production) and signed over the action, requester, approver, payload digest, nonce and expiry.
- `agent/service.py` loads a verify-only verifier from `HOLD_COSIGN_PUBLIC_KEY` or `HOLD_COSIGN_KMS_KEY_ID` and fails closed otherwise.
- `infra/hold_stack.py` creates an asymmetric `ECC_NIST_P256` KMS key and grants the runtime `kms:Verify` only.
- Before/after probe: `artifacts/security-fix/before.json` shows `HoldService.cosign` was a `CosignAuthority` and minted a token that released `LOT-2288`; `after.json` shows `Ed25519Verifier`, `runtime_can_issue: false`, an `AttributeError` on the mint attempt, and a human-signed token still releasing the lot.
- Regression coverage: `tests/test_cosign.py` and `tests/test_service.py`; the full suite is 88 tests.

The live KMS path was not executed because no AWS account was available. The local Ed25519 path and the synthesized CDK template are the executed evidence.
