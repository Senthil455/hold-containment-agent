Order: workload-first, security only; S01-S13 in relevance order

S01 | security | SEC02 | SEC02-BP01 SEC02-BP02 SEC02-BP03 SEC02-BP04 SEC02-BP05 | focus: IAM roles, Secrets Manager HMAC co-sign key, Cognito human identities, credential rotation
S02 | security | SEC03 | SEC03-BP01 SEC03-BP02 SEC03-BP03 SEC03-BP04 SEC03-BP05 | focus: runtime least privilege, secret read grant, public/cross-account access, optional Gateway
S03 | security | SEC08 | SEC08-BP01 SEC08-BP02 SEC08-BP03 SEC08-BP04 | focus: KMS key, S3/DynamoDB/SNS encryption, object lock, key separation
S04 | security | SEC04 | SEC04-BP01 SEC04-BP02 | focus: ledger, CloudWatch, alarms, CloudTrail, audit visibility
S05 | security | SEC10 | SEC10-BP01 SEC10-BP02 SEC10-BP03 SEC10-BP04 SEC10-BP05 | focus: incident roles, runbooks, simulations, learning
S06 | security | SEC11 | SEC11-BP01 SEC11-BP02 SEC11-BP03 SEC11-BP04 | focus: secure coding, automated testing, pen testing, ownership
S07 | security | SEC11 | SEC11-BP05 SEC11-BP06 SEC11-BP07 SEC11-BP08 | focus: code review, dependency centralization, deploy, pipeline security
S08 | security | SEC06 | SEC06-BP01 SEC06-BP02 SEC06-BP03 SEC06-BP04 SEC06-BP05 | focus: container image, patching, vulnerability management, software integrity
S09 | security | SEC07 | SEC07-BP01 SEC07-BP02 SEC07-BP03 SEC07-BP04 | focus: data classification, PII, retention, lifecycle
S10 | security | SEC09 | SEC09-BP01 SEC09-BP02 SEC09-BP03 | focus: TLS, Cognito callback, service authentication
S11 | security | SEC01 | SEC01-BP01 SEC01-BP02 SEC01-BP03 SEC01-BP04 | focus: accounts, control objectives, threat model, security scope
S12 | security | SEC01 | SEC01-BP05 SEC01-BP06 SEC01-BP07 | focus: automated controls, threat modeling, service updates
S13 | security | SEC05 | SEC05-BP01 SEC05-BP02 SEC05-BP03 SEC05-BP04 | focus: managed runtime network, VPC, WAF, inspection, auto-protection
