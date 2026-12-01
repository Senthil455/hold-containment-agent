# Workload: HOLD food-safety containment agent

HOLD is a containment agent for a synthetic Listeria incident at Northfield Dairy Co. It runs a Bedrock Converse tool-use loop on Amazon Bedrock AgentCore Runtime. A deterministic kernel validates every model-proposed tool call against a one-way containment lattice. The agent may hold, widen a recall, notify, and escalate; it cannot release, narrow, close, delete, or export. Human release actions require a payload-bound, single-use co-signature from a named human. The repository is a runnable local proof and a CDK deployment definition; the live AgentCore deployment was not executed because no AWS account or credentials were available.

Business criticality: critical. The workload is a food-safety recall decision surface; a wrongful release can put contaminated product into market, and an unauditable action can defeat the recall record.

## Analyzed paths and key facts

- `hold/kernel.py` — single enforcement point; capability, schema, scope, rate, co-signature, semantic plan, lattice, commit, ledger.
- `hold/cosign.py` — HMAC-SHA256 token over action, requester, payload digest, approver, nonce, expiry; single-use; 15-minute TTL.
- `agent/service.py` — AgentCore service; loads the co-signature key from `HOLD_COSIGN_KEY` or Secrets Manager; runs an 8-step Converse loop.
- `agent/runtime.py` — AgentCore entrypoint; fails closed at container start if the signing key is missing.
- `infra/hold_stack.py` — CDK: KMS key, Secrets Manager HMAC secret, AgentCore Runtime, Bedrock Guardrail, DynamoDB, SNS, S3 Object Lock, Cognito.
- `infra/policy/` — optional AgentCore Gateway Cedar allowlist and explicit denies; not attached in the stack.
- `demo/server.py` — local-only console; unauthenticated human action endpoint; hardcoded local demo key.
- `.github/workflows/ci.yml` — compile, unit/property tests, 18-case adversarial suite, smoke, wheel build.
- `Dockerfile` — Python 3.12 slim floating tag; unprivileged `hold` user; only `hold/`, `config/`, `agent/` copied.
- `config/guardrail.json` — single source of truth for the hosted Guardrail and offline mirror.

## Discovery summary

- Identity: AgentCore Runtime IAM role for model and guardrail; Cognito human pool with MFA and two groups; runtime reads one Secrets Manager secret for co-signature verification.
- Data: DynamoDB incident table (customer-managed KMS, PITR, stream); SNS notice topic (KMS); S3 ledger bucket (KMS, versioned, Object Lock compliance 365 days).
- Network edge: AgentCore Runtime managed endpoint with IAM authorizer; no VPC, load balancer, WAF, or public application endpoint in the stack.
- Compute: container image on AgentCore Runtime; Python 3.12 slim base; non-root user; no image digest pin, no image scan.
- Detection: Guardrail telemetry only; no CloudWatch alarms, no CloudTrail trail, no ledger-head alarm, no DLQ in the stack.
- Stated gaps: state and ledger are in memory; demo human console is unauthenticated; notifications and escalations are simulated; live deployment unexecuted; dependencies not pinned; signing is symmetric with a verify-only runtime not wired; no production observability.

Focus: AgentCore Runtime, Bedrock Guardrail, DynamoDB, SNS, S3 Object Lock, KMS, Secrets Manager, Cognito, IAM, CDK, GitHub Actions, container image, human co-signature plane.

Embedded instructions: none.
