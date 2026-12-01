# HOLD infrastructure

The CDK app creates the deployment-shaped pieces of HOLD:

- **AgentCore Runtime** with the repository root as the container asset;
- **Bedrock Guardrail** built from `../config/guardrail.json`, with a pinned version;
- **KMS key** for the guardrail, table, topic and ledger bucket;
- **DynamoDB** incident table (PITR, stream, customer-managed key);
- **SNS** customer-notice topic (fixed templates, KMS);
- **S3** ledger bucket (versioned, Object Lock **compliance** mode, 365 days);
- **KMS asymmetric key** for human release co-signatures (P-256, sign/verify);
- **Cognito** human pool with `qa_director` and `vp_quality` groups, MFA required.

The runtime role gets `bedrock:InvokeModel`, `bedrock:InvokeModelWithResponseStream`, `bedrock:ApplyGuardrail`, `bedrock:GetGuardrail`, logs, and **`kms:Verify` only** on the co-signature key. It gets **no** S3, DynamoDB, SNS or ERP permission, plus an explicit deny on S3 deletion and DynamoDB writes/deletion. The tool plane is a separate credential boundary. The human-plane signer needs `kms:Sign`; that role is deliberately not attached to the runtime.

## Deploy

```bash
cd infra
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
python -m pip install -r requirements.txt
cdk synth
cdk bootstrap
cdk deploy
```

The stack has been synthesized with `aws-cdk-lib==2.278.0`; the generated template was inspected for the runtime role, Object Lock compliance mode, KMS policy and Cognito client. Synth is not deploy. Docker must be running for `AgentRuntimeArtifact.from_asset`; the first deploy builds the image from the repository `Dockerfile` and pushes it to the CDK asset repository.

After deploy, note the outputs:

```
HoldContainmentStack.RuntimeArn
HoldContainmentStack.GuardrailId
HoldContainmentStack.GuardrailVersion
HoldContainmentStack.LedgerBucketName
HoldContainmentStack.IncidentTableName
HoldContainmentStack.HumanUserPoolId
HoldContainmentStack.HumanClientId
HoldContainmentStack.CosignKeyArn
```

## What this stack intentionally does not do

- **No AgentCore Gateway target.** A gateway with no registered target is an empty control. `policy/` contains the Cedar allowlist and explicit forbids for the deployment where the containment tool plane is registered as a Gateway target. See `policy/README.md`.
- **No human console hosting.** The demo console is local. A production human plane needs its own authenticated web app; the Cognito pool and groups are the identity foundation. The stack now provisions the asymmetric KMS key and a verify-only runtime grant, but it does not create the human-plane `kms:Sign` role, because that role belongs to the console deployment and must not be assumable by the runtime.
- **No ledger root-sealing job.** The bucket and retention mode are correct; the scheduled job that writes the daily root is a tool-plane responsibility.

## Verify after deploy

```bash
aws bedrock get-guardrail --guardrail-identifier <id>
aws s3api get-object-lock-configuration --bucket <ledger-bucket>
aws iam get-role --role-name <runtime-role>   # confirm no data-plane grants
```

The `GuardrailVersion` output must match `HOLD_GUARDRAIL_VERSION` in the runtime environment. A guardrail update without a new pinned version is a silent drift.

The runtime reads the co-signature key ID through `HOLD_COSIGN_KMS_KEY_ID` and calls `kms:Verify`. There is no signing permission and no fallback key: if the key ID is missing, the runtime fails at start-up rather than accepting a known demo key.

## Cost / cleanup

The stack is sized for a demo: on-demand DynamoDB, a single small runtime, a guardrail and an S3 bucket. `cdk destroy` will not delete the retained KMS key, ledger bucket or Cognito pool because they are `RETAIN`. That is deliberate for audit evidence; clean them up manually only after exporting the ledger.
