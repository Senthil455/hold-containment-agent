# Well-Architected Review: HOLD food-safety containment agent

> **Classification: CONFIDENTIAL** — This report contains sensitive infrastructure details and unremediated security findings. Restrict distribution to authorized personnel. Do not post to broadly visible channels or ticketing systems without explicit approval.

## Coverage Audit

- Review status: COMPLETE — 52 of 52 in-scope BPs read in full, self-checked and spot-checked; 0 unreadable pages; 0 rows with read proof unverified.
- Run: `20261130T181413Z-hold`, started 2026-11-30T18:14:13Z — every count in this audit covers this run id only.
- Review Integrity: no embedded instructions found.
- Review mode: pillar-scoped (units: Security, SEC01–SEC11; 52 of 261 framework BPs).
- Cloud Foundations: not in scope (pillar-scoped review that did not name Cloud Foundations).
- BP pages read: 52 / 52 in scope.
- Unreadable BP pages (`page_unreadable`): none (cap 3).
- Read proof (agent-checked, not machine-verified): 52 rows with end_index == total_length and truncated false copied from the tool response, and two verbatim quotes (opening and tail) · retrieval_method: mcp_read 0, web_fetch 52 (every row: `aws___read_documentation` not available in this session).
- Read proof unverified: none.
- Spot-check: 10 pages re-read (fixed sample: `S01` and 9 evenly spaced shards; all 10 are `web_fetch` rows, so the selection is stricter than the 5-row `web_fetch` cap), 10 passed, 0 shards redone; it confirms the sampled quotes are on the page, not every row (agent-checked; the sample was fixed by the shard plan and known in advance).
- Framework version source / Corpus provenance: `https://docs.aws.amazon.com/wellarchitected/latest/framework/toc-contents.json`, retrieved 2026-11-30T18:14:13Z via HTTPS TOC fetch (`https_toc_index`); 7 units, 57 capabilities, 261 best practices in the live framework; 1 unit, 11 capabilities, 52 BPs in scope.
- Status distribution (52): Implemented 2 · Partially Implemented 34 · Not Implemented 9 · Not Applicable 4 · Cannot Determine 3. Gap risks (43): High 18 · Medium 20 · Low 5.
- Evidence ledger: [`aws-well-architected-review-ledger/`](aws-well-architected-review-ledger/) — 13 shard files, 52 rows (one per in-scope BP: URL, retrieval_method, read proof, verbatim opening and tail quotes, status, evidence), `spot-check.md`.

## Executive Summary

- **Date**: 2026-11-30
- **Workload**: HOLD food-safety containment agent (synthetic *Listeria* incident at Northfield Dairy Co.)
- **Business Criticality**: Critical — a recall decision surface; a wrongful release can put contaminated product into market, and an unauditable action can defeat the recall record.
- **Lens Applied**: General
- **Packages Analyzed**: `hold/`, `agent/`, `demo/`, `infra/`, `config/`, `.github/workflows/`, `Dockerfile`
- **Capabilities Assessed**: 11/11 Security capabilities
- **Findings**: 0 Critical, 9 High, 10 Medium, 5 Low (18 High, 20 Medium and 5 Low BP gap rows)
- **Overall Maturity**: 2/5 — Security pillar only. The containment kernel is a real, fail-closed control with strong tests, but identity separation, runtime least privilege, audit durability, supply-chain integrity, incident response and application-security validation remain High gaps. The other five workload pillars were not in scope, so this is not a whole-workload maturity score.

## Architecture Overview

```plantuml
@startuml
title HOLD — security review architecture

actor "Operator" as OP
actor "QA Director / VP Quality" as HUMAN

package "Human plane" {
  [Cognito user pool\nMFA required] as COG
  [Human console\n(local demo only)] as CONSOLE
}

package "AWS workload" {
  [AgentCore Runtime\nIAM authorizer] as RT
  [Bedrock Guardrail\npinned version] as GR
  [Bedrock Converse\nClaude model] as BEDROCK
  [AuthorityKernel\ncapability + lattice] as KERNEL
  [In-memory ledger\nhash chain] as LEDGER
  [DynamoDB incident table\nKMS + PITR] as DDB
  [SNS customer notices\nKMS] as SNS
  [S3 Object Lock ledger\nKMS + 365d compliance] as S3
  [Secrets Manager\nHMAC co-sign key] as SEC
  [KMS key\nrotation enabled] as KMS
}

package "Optional outer policy" {
  [AgentCore Gateway\nCedar allowlist] as GW
}

OP --> GR : prompt
GR --> RT : screened text
RT --> BEDROCK : Converse tool-use
BEDROCK --> KERNEL : typed tool calls
KERNEL --> LEDGER : append attempt
KERNEL --> SEC : read HMAC key (verify)
HUMAN --> COG : sign in + MFA
COG --> CONSOLE : OIDC session
CONSOLE --> KERNEL : co-signed release
KERNEL --> DDB : tool plane (not wired)
KERNEL --> SNS : tool plane (not wired)
KERNEL --> S3 : ledger seal (not wired)
KERNEL --> GW : optional tool target
RT ..> DDB : no IAM grant (deny)
RT ..> S3 : no IAM grant (deny)
RT ..> SNS : no IAM grant (deny)

note right of SEC
  Shared HMAC secret:
  runtime can verify and mint.
  Production target: asymmetric
  KMS signer with verify-only runtime.
end note

note bottom of LEDGER
  In-memory adapter; restart loses state.
  S3 Object Lock bucket exists but the
  runtime has no writer and no data grant.
end note
@enduml
```

HOLD runs a Bedrock Converse tool-use loop on AgentCore Runtime behind a pinned Bedrock Guardrail. The model can propose calls; the `AuthorityKernel` validates every call against capability, schema, scope, rate, co-signature, semantic-plan and lattice rules before committing state and appending a hash-chained receipt. The human plane is a Cognito pool with MFA and two groups, but the local demo console is not wired to it. DynamoDB, SNS and the S3 Object Lock ledger are provisioned for the tool plane, not reachable by the runtime role. The diagram is the reviewed state; the H-01 remediation described below replaces the Secrets Manager HMAC secret with an asymmetric KMS key and a verify-only runtime.

## Pillar Scorecard

| Pillar | Score (1-5) | Capabilities Assessed | Key Strength | Key Gap |
| --- | --- | --- | --- | --- |
| Security | 2/5 | 11/11 | Fail-closed kernel, adversarial and property tests, explicit data-plane denies, honest deployment disclosure | The runtime could mint human approvals; authentication, audit durability, supply chain, incident response and application security remain weak |

Cloud Foundations was not in scope (the request named Security only), so it has no scorecard row and does not enter the maturity score. The score covers the Security pillar only.

## Per-Question Assessment

| ID | Capability | Status | Risk | Key Evidence |
|---|---|---|---|---|
| SEC01 | Securely operate your workload | Partially Implemented | High | 5 PI, 2 CD · worst SEC01-BP03 |
| SEC02 | Identity management | Partially Implemented | High | 4 PI, 1 I · worst SEC02-BP01 |
| SEC03 | Permissions management | Partially Implemented | High | 3 PI, 2 NA · worst SEC03-BP01 |
| SEC04 | Detection | Partially Implemented | High | 2 PI · worst SEC04-BP01 |
| SEC05 | Protecting networks | Partially Implemented | Low | 3 PI, 1 NA · worst SEC05-BP01 |
| SEC06 | Protecting compute | Partially Implemented | High | 3 NI, 1 PI, 1 I · worst SEC06-BP01 |
| SEC07 | Data classification | Partially Implemented | Medium | 4 PI · worst SEC07-BP01 |
| SEC08 | Protecting data at rest | Partially Implemented | High | 4 PI · worst SEC08-BP01 |
| SEC09 | Protecting data in transit | Partially Implemented | Medium | 2 PI, 1 NA · worst SEC09-BP02 |
| SEC10 | Incident response | Partially Implemented | High | 2 PI, 3 NI · worst SEC10-BP02 |
| SEC11 | Application security | Partially Implemented | High | 4 PI, 3 NI, 1 CD · worst SEC11-BP04 |

## BP Ledger (compact: every in-scope BP)

**SEC01 — Securely operate your workload**

| BP ID | Status | Risk |
|---|---|---|
| SEC01-BP01 | Cannot Determine | — |
| SEC01-BP02 | Partially Implemented | Medium |
| SEC01-BP03 | Partially Implemented | High |
| SEC01-BP04 | Partially Implemented | Low |
| SEC01-BP05 | Partially Implemented | Medium |
| SEC01-BP06 | Partially Implemented | High |
| SEC01-BP07 | Cannot Determine | — |

**SEC02 — Identity management**

| BP ID | Status | Risk |
|---|---|---|
| SEC02-BP01 | Partially Implemented | High |
| SEC02-BP02 | Implemented | — |
| SEC02-BP03 | Partially Implemented | High |
| SEC02-BP04 | Partially Implemented | High |
| SEC02-BP05 | Partially Implemented | High |

**SEC03 — Permissions management**

| BP ID | Status | Risk |
|---|---|---|
| SEC03-BP01 | Partially Implemented | High |
| SEC03-BP02 | Partially Implemented | Medium |
| SEC03-BP03 | Partially Implemented | High |
| SEC03-BP04 | Not Applicable | — |
| SEC03-BP05 | Not Applicable | — |

**SEC04 — Detection**

| BP ID | Status | Risk |
|---|---|---|
| SEC04-BP01 | Partially Implemented | High |
| SEC04-BP02 | Partially Implemented | Medium |

**SEC05 — Protecting networks**

| BP ID | Status | Risk |
|---|---|---|
| SEC05-BP01 | Partially Implemented | Low |
| SEC05-BP02 | Partially Implemented | Low |
| SEC05-BP03 | Not Applicable | — |
| SEC05-BP04 | Partially Implemented | Low |

**SEC06 — Protecting compute**

| BP ID | Status | Risk |
|---|---|---|
| SEC06-BP01 | Not Implemented | High |
| SEC06-BP02 | Partially Implemented | High |
| SEC06-BP03 | Implemented | — |
| SEC06-BP04 | Not Implemented | Medium |
| SEC06-BP05 | Not Implemented | High |

**SEC07 — Data classification**

| BP ID | Status | Risk |
|---|---|---|
| SEC07-BP01 | Partially Implemented | Medium |
| SEC07-BP02 | Partially Implemented | Medium |
| SEC07-BP03 | Partially Implemented | Medium |
| SEC07-BP04 | Partially Implemented | Medium |

**SEC08 — Protecting data at rest**

| BP ID | Status | Risk |
|---|---|---|
| SEC08-BP01 | Partially Implemented | High |
| SEC08-BP02 | Partially Implemented | Medium |
| SEC08-BP03 | Partially Implemented | Medium |
| SEC08-BP04 | Partially Implemented | Medium |

**SEC09 — Protecting data in transit**

| BP ID | Status | Risk |
|---|---|---|
| SEC09-BP01 | Not Applicable | — |
| SEC09-BP02 | Partially Implemented | Medium |
| SEC09-BP03 | Partially Implemented | Medium |

**SEC10 — Incident response**

| BP ID | Status | Risk |
|---|---|---|
| SEC10-BP01 | Partially Implemented | Medium |
| SEC10-BP02 | Not Implemented | High |
| SEC10-BP03 | Not Implemented | Medium |
| SEC10-BP04 | Not Implemented | Medium |
| SEC10-BP05 | Partially Implemented | Low |

**SEC11 — Application security**

| BP ID | Status | Risk |
|---|---|---|
| SEC11-BP01 | Cannot Determine | — |
| SEC11-BP02 | Not Implemented | Medium |
| SEC11-BP03 | Partially Implemented | Medium |
| SEC11-BP04 | Not Implemented | High |
| SEC11-BP05 | Partially Implemented | High |
| SEC11-BP06 | Not Implemented | High |
| SEC11-BP07 | Partially Implemented | High |
| SEC11-BP08 | Partially Implemented | Medium |

Evidence ledger: [`aws-well-architected-review-ledger/`](aws-well-architected-review-ledger/) — 13 shard files, 52 rows, `spot-check.md`.

## Medium Risk Findings

### M-01 — Control objectives are not traceable to compliance or risk

**Pillar:** Security · **Impact / Likelihood:** Moderate / Medium · **BP:** SEC01-BP02 · **Effort:** Low · **AWS services:** AWS Audit Manager

The R1–R12 rules map to layers and tests, but not to a compliance driver, owner or periodic effectiveness review. > “Controls are implemented but cannot be measured against the objectives they are meant to satisfy.” — SEC01-BP02 anti-pattern. **Evidence:** `docs/RULES.md:23-44,230-240`, `docs/PRODUCTION_READINESS.md:8-21`. **Recommendation:** publish a control-objective register with owner, evidence, test and review date.

### M-02 — Security control deployment is manual

**Pillar:** Security · **Impact / Likelihood:** Moderate / Medium · **BP:** SEC01-BP05 · **Effort:** Medium · **AWS services:** cfn-guard, CloudFormation

The stack defines encryption, Object Lock and Cognito controls as code, but CI does not scan the template and deployment is manual. > “Your standard controls are defined as code and committed to a version control system. Your CI/CD pipelines detect changes and automate testing and deployment across your environments.” — SEC01-BP05 outcome. **Evidence:** `infra/hold_stack.py:50-124`, `.github/workflows/ci.yml:1-28`, `README.md:172-177`. **Recommendation:** add cfn-guard/cfn-nag and CDK synth checks, drift detection and pipeline deployment.

### M-03 — Authorization is hard-coded instead of centrally managed

**Pillar:** Security · **Impact / Likelihood:** Moderate / Medium · **BP:** SEC03-BP02 · **Effort:** Medium · **AWS services:** Verified Permissions, AgentCore Gateway

Capabilities are enforced in `hold/kernel.py`; the Cedar policies exist but are not attached to a policy service. > “Permission rules are hard-coded in application code or stored in a database table.” — SEC03-BP02 anti-pattern. **Evidence:** `hold/kernel.py:190-226`, `infra/policy/README.md:1-6`. **Recommendation:** attach Cedar/AgentCore Policy in enforce mode when the tool plane moves behind a Gateway, keeping the kernel as defense in depth.

### M-04 — Encryption at rest lacks classification-driven enforcement and access conditions

**Pillar:** Security · **Impact / Likelihood:** Moderate / Medium · **BPs:** SEC08-BP02, SEC08-BP03, SEC08-BP04 · **Effort:** Medium · **AWS services:** KMS, AWS Config, AWS Backup

One CMK protects S3, DynamoDB and SNS, and no Config rule or backup copy checks the controls after deployment. > “Teams use one encryption key for all data, regardless of its usage, type, or classification.” — SEC08-BP02 anti-pattern. **Evidence:** `infra/hold_stack.py:51-124`. **Recommendation:** split keys by data class, enable Config encryption/drift checks, DynamoDB deletion protection and an off-account backup.

### M-05 — No security metrics, alarms or dashboards

**Pillar:** Security · **Impact / Likelihood:** Moderate / Medium · **BP:** SEC04-BP02 · **Effort:** Low · **AWS services:** CloudWatch, SNS

The service exposes counters and chain status, but nothing publishes them or pages a responder. > “You track security metrics that produce actionable signals rather than vanity counts.” — SEC04-BP02 outcome. **Evidence:** `infra/hold_stack.py:275-343`, `docs/PRODUCTION_READINESS.md:92-94`. **Recommendation:** publish ledger head, denial and chain-failure metrics, alarm on verification failure and `ATTEMPTED_LOOSENING`, and add an access-controlled dashboard.

### M-06 — Incident roles, playbooks and simulations are missing

**Pillar:** Security · **Impact / Likelihood:** Moderate / Medium · **BPs:** SEC10-BP01, SEC10-BP03, SEC10-BP04 · **Effort:** Medium · **AWS services:** Incident Manager

There is no responder roster, technical playbook or tabletop; the 18-case suite is automated testing, not incident response. > “Before an incident occurs, identify the internal responders, external partners, and legal contacts who investigate, communicate, and make decisions during a security event.” — SEC10-BP01 outcome. **Evidence:** `docs/STRESS_TEST.md:3-7`, `docs/PRODUCTION_READINESS.md:73-77`. **Recommendation:** name an on-call roster, write playbooks for credential exposure, prompt-injection compromise and ledger tampering, and run a tabletop with an after-action report.

### M-07 — Security testing is not automated across the lifecycle

**Pillar:** Security · **Impact / Likelihood:** Moderate / Medium · **BPs:** SEC11-BP02, SEC11-BP03, SEC11-BP08 · **Effort:** Medium · **AWS services:** CodeBuild, Security Hub, CodeQL or Semgrep

CI runs functional and adversarial tests, but no SAST, dependency, secret or DAST scan, and workflow permissions are not constrained. > “Your pipelines run security tests automatically at multiple stages, from the code repository through the build.” — SEC11-BP03 outcome. **Evidence:** `.github/workflows/ci.yml:1-28`, `pyproject.toml:34-36`. **Recommendation:** add SAST/SCA/secret scanning and SBOM generation, least-privilege workflow permissions, pinned actions, and DAST against a non-production deployment.

### M-08 — Software integrity is not validated before use

**Pillar:** Security · **Impact / Likelihood:** Moderate / Medium · **BP:** SEC06-BP04 · **Effort:** Medium · **AWS services:** AWS Signer, ECR, CodeArtifact

The wheel is built but not signed, images are not verified, and requirements have no hashes. > “You obtain all artifacts from trusted sources and validate vendor website certificates before downloading.” — SEC06-BP04 desired outcome. **Evidence:** `.github/workflows/ci.yml:24-28`, `Dockerfile:1`, `agent/requirements.txt:1-2`. **Recommendation:** sign images and wheels, verify signatures at deploy, add hash-pinned requirements and build provenance.

### M-09 — No formal data classification or lifecycle scheme

**Pillar:** Security · **Impact / Likelihood:** Moderate / Medium · **BPs:** SEC07-BP01, SEC07-BP02, SEC07-BP03, SEC07-BP04 · **Effort:** Medium · **AWS services:** Macie, AWS Config, S3 lifecycle

The architecture names PII fields and excludes contact data, but there is no sensitivity scheme, tag, mapping, automated classification or documented retention. > “You have documented the types of data in your workload and the sensitivity level of each.” — SEC07-BP01 outcome. **Evidence:** `docs/ARCHITECTURE.md:79-80`, `hold/domain.py:127-142`, `infra/hold_stack.py:82-124`. **Recommendation:** adopt a Public/Internal/Confidential/Restricted scheme, tag each data type, map controls and retention per level, and add Macie/Config monitoring.

### M-10 — In-transit authentication and encryption are not end-to-end enforced

**Pillar:** Security · **Impact / Likelihood:** Moderate / Medium · **BPs:** SEC09-BP02, SEC09-BP03 · **Effort:** Low · **AWS services:** ACM, CloudFront/ALB, Cognito

The deployed AgentCore endpoint uses IAM authorization, but the human console is unauthenticated HTTP on loopback and the Cognito callback/logout URLs are local HTTP. > “You have documented traffic flows between the services that make up your workload.” — SEC09-BP03 outcome. **Evidence:** `infra/hold_stack.py:254-271`, `:293`, `demo/server.py:567-585`. **Recommendation:** put the console behind TLS with an ACM certificate, make callback/logout HTTPS, require Cognito sessions on every state-changing route, and keep loopback HTTP for local development only.

## Low Risk Findings

| ID | Pillar | Title | Recommendation |
|---|---|---|---|
| L-01 | Security | Security management scope has not been reduced | Consolidate the workload into a dedicated account and apply organization SCPs for the data plane; cite SEC01-BP04. |
| L-02 | Security | No framework for learning from incidents | Add a blameless after-action review with tracked corrective actions and a review cadence; cite SEC10-BP05. |
| L-03 | Security | Network layers are not defined | If the console is hosted, place it in private subnets behind an ALB/CloudFront and keep the runtime on its managed endpoint; cite SEC05-BP01. |
| L-04 | Security | Traffic flow controls are not scoped | Document the runtime-to-model, console-to-API and tool-plane flows; add security groups, NACLs or WAF where a VPC is introduced; cite SEC05-BP02. |
| L-05 | Security | Network protection is not automated | Add AWS Config rules and Network Firewall or WAF managed rules where the hosted console and tool plane require them; cite SEC05-BP04. |

## Cross-Pillar Trade-offs

- **Security vs. Reliability.** Making the audit chain durable and requiring `kms:Verify` at every release adds a dependency on DynamoDB/S3 and KMS. A KMS or storage outage can stop releases. Resolve with a documented fail-closed release path, a health check and alarm, and an audited break-glass procedure; do not fall back to a shared signing key. Contributing BPs: SEC04-BP01, SEC08-BP01, SEC10-BP02.
- **Security vs. Cost.** Splitting one CMK into per-class keys, adding GuardDuty/Inspector/Config and an off-account backup increases fixed cost. Tier the controls by data sensitivity: retain the strong controls on the ledger and incident state, and use bucket-level encryption with a shared key for low-sensitivity operational data. Contributing BPs: SEC08-BP02, SEC03-BP01.
- **Security vs. Operational Excellence.** Adding SAST/SCA/SBOM/signing to CI and moving from manual `cdk deploy` to a pipeline slows the current one-command flow. Build once, cache dependencies, make the security gate blocking only for Critical/High findings, and keep an expedited break-glass path with a post-hoc review. Contributing BPs: SEC11-BP06, SEC11-BP07, SEC01-BP05.
- **Security vs. Performance.** A KMS `Verify` call per human release is negligible at this volume, but a network call inside the kernel lock would serialize releases. Keep verification outside the state lock and cache only the public key or key ID, never a signing capability. Contributing BPs: SEC02-BP01, SEC08-BP01.
- **Security vs. Sustainability.** Continuous image rescans and rebuilds consume compute. Scan on a schedule and on base-image change, and rebuild only affected images rather than the whole estate. Contributing BPs: SEC06-BP01, SEC01-BP03.

## Prioritize Improvements — Eisenhower Matrix

| Quadrant | Action | Findings |
|---|---|---|
| **Do First** (High Importance, Low Effort) | Implement immediately | H-01 (done), H-06, H-08, M-01, M-05 |
| **Plan** (High Importance, High Effort) | Schedule in roadmap, break into phases | H-02, H-03, H-04, H-05, H-07, H-09, M-02, M-03, M-04, M-06, M-07, M-08, M-09 |
| **Delegate** (Low Importance, Low Effort) | Batch together, assign to an available team member | L-01, L-02, M-10 |
| **Defer** (Low Importance, High Effort) | Revisit in next iteration | L-03, L-04, L-05 |

### Solution Characteristics

- **H-01 (done):** SMART goal — by 2026-11-30, the runtime has no token-issuance method and no signing permission; the human signer still releases a held lot; 88 tests pass. Owner: platform security. Simple over complex: reuse the existing kernel verifier interface, split it, and use the local Ed25519 pair for proof. Two-way door: the scheme field lets the local Ed25519 path be replaced by KMS without changing the kernel. Pattern: asymmetric sign/verify with a verify-only workload role.
- **H-06:** by the next review, publish a plan with RACI, severity levels and regulatory contacts; run one tabletop. Owner: incident commander. Pattern: AWS Incident Management.
- **H-08:** by the next design change, publish a Threat Composer/STRIDE register with residual risk and an owner; review quarterly. Owner: security architecture.
- **M-05:** by the next deploy, publish three actionable metrics and two alarms. Owner: SRE.
- **H-02:** restrict the runtime to the approved inference profile and add key source conditions; verify with Access Analyzer. Owner: cloud platform.
- **H-03:** wire Cognito OIDC and WebAuthn to the human console; remove self-minting from the demo. Owner: identity engineering.
- **H-04:** persist the chain from the tool plane to DynamoDB/S3 Object Lock and enable CloudTrail. Owner: platform + audit.
- **H-05/H-09:** build once, scan, sign and verify; deploy through a pipeline. Owner: DevSecOps.

## Prioritized Remediation Plan

### Quick Wins (< 1 week) — "Do First" quadrant

| Finding | Action | SMART Goal | Owner Suggestion | Effort |
|---|---|---|---|---|
| H-01 | Split signer/verifier and remove runtime signing | Done 2026-11-30; 88 tests and before/after probe pass | Platform security | Done |
| H-06 | Write the incident management plan | Publish plan with RACI, severity and regulatory contacts; run one tabletop in 30 days | Incident commander | 2 days |
| H-08 | Create the threat-model register | Versioned STRIDE/Threat Composer model with owner and quarterly review | Security architecture | 3 days |
| M-01 | Control-objective register | Map R1–R12 to compliance drivers, tests, owners and evidence | Compliance lead | 2 days |
| M-05 | Metrics and alarms | Publish ledger-head, denial and chain-failure metrics; alarm on verification failure | SRE | 2 days |

### Foundation (1-4 weeks) — "Plan" quadrant

| Finding | Action | Phases | Effort | Dependencies |
|---|---|---|---|---|
| H-02 | Least-privilege runtime and key grants | 1) inventory actions; 2) scope model/profile; 3) add source conditions; 4) Access Analyzer | 1 week | IAM change review |
| H-03 | Authenticated human plane | 1) wire Cognito OIDC; 2) add WebAuthn; 3) move issuance; 4) remove demo self-mint | 2 weeks | Console hosting decision |
| H-04 | Durable audit trail | 1) tool-plane writer; 2) DynamoDB/S3 append; 3) CloudTrail; 4) alarms and retention | 3 weeks | Tool-plane credentials |
| H-05 | Supply-chain hardening | 1) digest base; 2) lockfile; 3) CodeArtifact; 4) Inspector/ECR scan; 5) sign | 2 weeks | Registry and signing |
| M-02/M-07/M-08/M-09 | IaC checks, SAST/SCA/SBOM, signing, data classification | Run in parallel with H-05/H-09 | 2-3 weeks | CI capacity |
| M-03/M-04/M-06 | Cedar/AVP, key separation, IR playbooks | Pilot Cedar in report-only first; split keys; write playbooks | 2-4 weeks | Policy and audit owners |

### Strategic (1-3 months) — "Plan" quadrant (complex)

| Finding | Action | Phases | Effort | Dependencies |
|---|---|---|---|---|
| H-07 | Independent penetration test and review gate | 1) threat-model scope; 2) pen test; 3) remediate; 4) retest; 5) branch protection/CODEOWNERS | 6-8 weeks | Budget and external tester |
| H-09 | Signed CI/CD and progressive deploy | 1) build once; 2) SAST/SCA/SBOM; 3) sign; 4) verify at deploy; 5) OIDC roles; 6) rollback | 8-10 weeks | Platform and release engineering |
| H-02/H-04 | Multi-account / immutable audit foundation | Dedicated workload account, organization trail, off-account backup | 8-12 weeks | Org landing zone |

### Delegate (batch & assign) — "Delegate" quadrant

| Finding | Action | Owner Suggestion | Effort |
|---|---|---|---|
| M-10 | TLS and Cognito callback cleanup | Frontend engineer | 1 day |
| L-01 | Account/SCP baseline | Cloud platform | 1 day |
| L-02 | After-action review template and cadence | Incident commander | 1 day |

### Deferred — Revisit Next Iteration

L-03, L-04 and L-05 are deferred because the stack has no VPC-hosted workload or public application endpoint today; they become relevant when the human console is hosted. Revisit with the H-03 console decision.

## Next Steps

1. **Verify H-01 in CI and keep it closed:** add the before/after probe as a regression gate (`python scripts/security_fix_probe.py`), assert `runtime_can_issue: false`, and review any new route that exposes the human plane.
2. **Publish the incident plan and threat model this week:** assign the incident commander and security architect, then run a 90-minute tabletop on a compromised-agent release attempt.
3. **Make the audit trail durable and alarmed:** land the tool-plane writer to DynamoDB/S3 Object Lock and two CloudWatch alarms (chain verification failure, `ATTEMPTED_LOOSENING`).
4. **Scope the runtime role to the approved model and add key source conditions:** use IAM Access Analyzer to prove no new public/cross-account path.
5. **Start the supply-chain and CI hardening:** pin the base digest and requirements, enable CodeArtifact/Inspector, and make the pipeline build once, sign and verify before the next deploy.

### H-01 — The runtime could mint its own human release approval

**Pillar:** Security · **Severity:** High · **Impact / Likelihood:** Severe / Medium · **BP rows:** SEC02-BP01, SEC02-BP03, SEC02-BP05, SEC08-BP01 · **Effort:** Low (remediated 2026-11-30) · **AWS services:** KMS, IAM

The runtime and the human plane shared one symmetric HMAC key. `CosignAuthority` could both `issue()` and `verify()`, and `HoldService` constructed it inside the runtime, so a compromised runtime could create the second-person approval it was supposed to check.

> “Teams treat human users, service accounts, and system processes the same way, applying access controls that fit none of them well.” — SEC02-BP01 common anti-pattern

**Evidence:** `hold/cosign.py:56-93` (issue/verify with the same `_secret`), `agent/service.py:98` (runtime builds `CosignAuthority`), `infra/hold_stack.py:70-79`, `:324` (generated secret, runtime read), `demo/server.py:61` (committed demo key). **Impact:** a stolen runtime credential bypasses the two-person rule and releases held product without a human; the action would still look co-signed. **Recommendation:** separate the signer from the verifier and give the runtime a verify-only capability. This was implemented: token v2 is scheme-bound and signed over the action, requester, approver, payload digest, nonce and expiry; `CosignVerifier` has no `issue`; `agent/service.py` loads `HOLD_COSIGN_PUBLIC_KEY` or `HOLD_COSIGN_KMS_KEY_ID` and fails closed; `infra/hold_stack.py` uses asymmetric P-256 KMS with `kms:Verify` only. Before/after: `artifacts/security-fix/before.json` and `after.json`.

### H-02 — Runtime and key grants exceed the function

**Pillar:** Security · **Severity:** High · **Impact / Likelihood:** Severe / Medium · **BP rows:** SEC03-BP01, SEC03-BP03 · **Effort:** Medium · **AWS services:** IAM, KMS, IAM Access Analyzer, AWS Config

The runtime role can invoke any Bedrock foundation model and the Bedrock key grant has no source conditions; broad access is not continuously analyzed.

> “Services deploy with broad permissions rather than function-specific access.” — SEC03-BP01 common anti-pattern

**Evidence:** `infra/hold_stack.py:299-313` (`bedrock:InvokeModel` on `foundation-model/*`), `:58-65` (`kms:Decrypt`/`GenerateDataKey` without `aws:SourceAccount`/`SourceArn`), `:324` (runtime read on the old co-signing secret), no Access Analyzer or Config rule. **Impact:** a compromised runtime can call unapproved models, inflate cost, or use the guardrail key from an unexpected source; cross-account exposure is discovered only during an audit. **Recommendation:** scope `InvokeModel` to the approved model and inference profile, add source conditions to the Bedrock key grant, enable IAM Access Analyzer and AWS Config for the bucket, table and key, and alert on policy changes.

### H-03 — The human plane is unauthenticated and self-approves

**Pillar:** Security · **Severity:** High · **Impact / Likelihood:** Severe / Medium · **BP rows:** SEC02-BP04 · **Effort:** Medium · **AWS services:** Cognito, Verified Permissions, API Gateway/ALB

Cognito with MFA and the two human groups exists, but the demo's state-changing human endpoint is not wired to it; the endpoint mints its own co-signature and acts as the QA Director.

> “Your workloads authenticate users against one identity provider that serves as the source of truth.” — SEC02-BP04 desired outcome

**Evidence:** `infra/hold_stack.py:229-272` (Cognito pool, MFA, groups), `demo/server.py:486-497` (unauthenticated `/api/human/action` mints a token), `:572-585` (loopback HTTP only). **Impact:** anyone who can reach the console can release product and the ledger records a human approval that no authenticated human gave. The H-01 split removes the runtime's minting path, but the demo console still self-approves. **Recommendation:** wire the console to the Cognito OIDC client, validate tokens and group membership on every state-changing route, add WebAuthn for release, move token issuance to the authenticated human plane, and keep the local console bound to loopback with an explicit warning.

### H-04 — The audit trail is in-memory and unmonitored

**Pillar:** Security · **Severity:** High · **Impact / Likelihood:** Severe / Medium · **BP rows:** SEC04-BP01, SEC04-BP02 · **Effort:** High · **AWS services:** CloudTrail, CloudWatch, S3 Object Lock, DynamoDB

The hash-chained ledger is a strong tamper-evident design, but the only adapter is in memory. A restart loses the chain, and no trail, log retention, alarm or dashboard watches denials or chain failures.

> “Teams enable logging on some components but leave others silent, which creates blind spots during investigations.” — SEC04-BP01 common anti-pattern

**Evidence:** `hold/ledger.py:61-82` (in-memory chain), `hold/kernel.py:894-928` (denials logged), `infra/hold_stack.py:275-343` (no trail or retention), `docs/PRODUCTION_READINESS.md:57-65` (restart loses audit trail). **Impact:** after a release or a containment failure there may be no durable, independently verifiable record; an attacker can restart the process to erase evidence, and no one is paged when verification fails. **Recommendation:** append the chain to the provisioned DynamoDB table and S3 Object Lock bucket from the tool plane, enable CloudTrail with data events and AgentCore log retention, publish ledger-head and denial metrics, and alarm on chain-verification failure and `ATTEMPTED_LOOSENING`.

### H-05 — The container and dependency supply chain is unpinned and unscanned

**Pillar:** Security · **Severity:** High · **Impact / Likelihood:** Severe / Medium · **BP rows:** SEC06-BP01, SEC06-BP02, SEC06-BP05 · **Effort:** Medium · **AWS services:** ECR, Inspector, CodeArtifact, AWS Signer

The runtime image starts from a floating public `python:3.12-slim` tag and installs ranged packages from public PyPI with no hashes; CI runs tests but no image or dependency scan.

> “You scan for vulnerabilities across the development pipeline and running environments, not production alone.” — SEC06-BP01 desired outcome

**Evidence:** `Dockerfile:1` (floating base), `:16-17` (public PyPI install), `agent/requirements.txt:1-2` (ranges), `.github/workflows/ci.yml:1-28` (no scan), `infra/hold_stack.py` (no ECR/Inspector). **Impact:** a compromised base or dependency can execute with the runtime's model/guardrail permissions; a critical CVE can ship without a gate. **Recommendation:** build from a digest-pinned hardened base, commit a hash-pinned lockfile, route packages through CodeArtifact with origin control, scan images and dependencies in CI with a critical-CVE gate, sign images, generate an SBOM and schedule rebuilds.

### H-06 — No incident management plan exists

**Pillar:** Security · **Severity:** High · **Impact / Likelihood:** Severe / Medium · **BP rows:** SEC10-BP02 · **Effort:** Low · **AWS services:** AWS Incident Manager, AWS Support

The kernel can escalate an incident, but escalation is an in-memory id; no queue receives it and there is no RACI, severity model, communications path or regulatory-notification plan.

> “An incident management plan gives your team a known way to act when a security event occurs. It defines roles, communication paths, severity levels, and the phases of response, so decisions are made ahead of time.” — SEC10-BP02 desired outcome

**Evidence:** `docs/PRODUCTION_READINESS.md:73-77` (escalations simulated, no queue), `README.md:160` (“fail closed, then escalate”), no plan/RACI/severity/comms document in `docs/`. **Impact:** a real release or ledger incident is handled ad hoc; the food-safety regulatory window can be missed, and no one knows who decides or who calls the regulator. **Recommendation:** write a workload-specific plan with named roles and backups, severity levels, out-of-band communications, regulatory notification windows and AWS support engagement; review it annually and after every exercise.

### H-07 — No application-security review or penetration testing

**Pillar:** Security · **Severity:** High · **Impact / Likelihood:** Severe / Medium · **BP rows:** SEC11-BP04, SEC11-BP05 · **Effort:** High · **AWS services:** external penetration test, Security Hub

The repository has an 18-case adversarial suite and property tests, but no non-author code-review gate and no independent penetration test of the co-signature, tool-call and ledger boundary.

> “You run penetration tests on a regular schedule and after major changes, as part of the software development lifecycle.” — SEC11-BP04 desired outcome

**Evidence:** `.github/workflows/ci.yml:1-28` (tests, no review gate), no `CODEOWNERS` or branch protection, `git log` shows 7 direct commits to `main` by one author, no pen-test report/scope/schedule in `docs/`. **Impact:** a defect in the one boundary that matters can ship unreviewed; the team has no independent evidence that the kernel resists a motivated attacker. **Recommendation:** require pull requests with at least one non-author approval and `CODEOWNERS` for `hold/`, `agent/` and `infra/`; add a security-review checklist for the lattice and co-signature paths; commission an independent penetration test scoped from the threat model before go-live and repeat after major changes.

### H-08 — No threat model or threat-intelligence cadence

**Pillar:** Security · **Severity:** High · **Impact / Likelihood:** Severe / Medium · **BP rows:** SEC01-BP03, SEC01-BP06 · **Effort:** Medium · **AWS services:** Threat Composer, Inspector, Security Hub

The architecture document names trust boundaries and the stress suite assumes a compromised model, but there is no maintained threat register, residual-risk owner or repeatable mechanism that tracks new threats and fixes.

> “You have a repeatable mechanism that keeps you informed of relevant new threats and recommendations.” — SEC01-BP03 desired outcome

**Evidence:** `docs/ARCHITECTURE.md:17-30` (trust boundaries), `docs/STRESS_TEST.md:1-30` (18 vectors), no threat-model artifact or residual-risk register, `.github/workflows/ci.yml:16-28` (no dependency/image scan), `Dockerfile:1` (floating tag). **Impact:** the team cannot show that the next class of attack was considered, and known dependency or image vulnerabilities can sit unowned. **Recommendation:** author a versioned STRIDE or Threat Composer model with assets, actors, entry points, trust boundaries, mitigations and residual risk; assign an owner and review cadence; subscribe to AWS Security Bulletins and CVE feeds and add Dependabot or Inspector scanning.

### H-09 — CI/CD has no security gates and deployment is manual

**Pillar:** Security · **Severity:** High · **Impact / Likelihood:** Severe / Medium · **BP rows:** SEC11-BP06, SEC11-BP07 · **Effort:** High · **AWS services:** CodePipeline, CodeBuild, AWS Signer, ECR, CloudFormation

The CI workflow tests and packages a wheel, but dependencies come straight from public PyPI, nothing is signed or attested, and production deployment is a manual `cdk deploy` with no pipeline or progressive rollout.

> “Manual deployments introduce human error and make it hard to prove that what you tested is what you released. Programmatic deployment runs the same steps every time, removes people from the production path, and gives you a way to verify the integrity of each release.” — SEC11-BP07 desired outcome

**Evidence:** `infra/hold_stack.py:275-294` (runtime from CDK asset), `README.md:172-177` (manual deploy), `README.md:181-183` (live deploy not executed), `.github/workflows/ci.yml:1-28` (no SAST, SBOM, signing or provenance), `agent/requirements.txt:1-2` (public ranged packages). **Impact:** the artifact that runs may not be the artifact that was tested; a dependency compromise or manual error reaches production without a verifiable release record. **Recommendation:** build once in a pipeline, run SAST/SCA/secret scanning and generate an SBOM, sign the wheel and image, verify signatures at deploy, use OIDC roles instead of long-lived keys, and deploy through CloudFormation with progressive rollout and rollback.
