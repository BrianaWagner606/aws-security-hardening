# AWS Security Hardening Lab

Production-style AWS security setup covering threat detection, compliance rules, secrets management, network traffic auditing, and web application firewall — all provisioned with Terraform.

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                      AWS Account                                │
│                                                                 │
│  GuardDuty ──────────────────────────────────────────────────► │
│  (threat detection: S3, EC2 malware, network)                   │
│       │ HIGH/CRITICAL finding                                   │
│       ▼                                                         │
│  EventBridge Rule ──► SNS Topic ──► Email (alert_email)        │
│                                                                 │
│  AWS Config ─────────────────────────────────────────────────► │
│  Compliance Rules:                          Config logs → S3    │
│    ✓ Root MFA enabled                                          │
│    ✓ IAM users MFA enabled                                     │
│    ✓ S3 buckets block public access                            │
│                                                                 │
│  KMS CMK ────► Secrets Manager                                 │
│  (annual key  (db-password secret,                             │
│   rotation)    encrypted at rest)                              │
│                                                                 │
│  VPC Flow Logs ──► CloudWatch Log Group (30-day retention)     │
│  (ALL traffic: ACCEPT + REJECT)                                │
│                                                                 │
│  WAF Web ACL (REGIONAL)                                        │
│    Rule 1: AWS Managed Core Rule Set (OWASP Top 10)           │
│    Rule 2: Rate limit — block IPs > 1000 req/5min             │
│    Rule 3: AWS Known Bad Inputs (SQLi, XSS)                   │
│    └── Attach to ALB or API Gateway                           │
└─────────────────────────────────────────────────────────────────┘
```

## Security Controls Implemented

| Control | Service | What It Does |
|---|---|---|
| Threat detection | GuardDuty | Monitors VPC flow logs, DNS, CloudTrail for anomalies; HIGH/CRITICAL findings trigger email alert |
| Compliance auditing | AWS Config | Continuously checks: root MFA, IAM user MFA, S3 public access block |
| Secret storage | Secrets Manager + KMS | DB credentials stored encrypted with a CMK; no hardcoded secrets anywhere |
| Key management | KMS | Customer-managed key with annual automatic rotation |
| Network audit trail | VPC Flow Logs | Captures all accepted and rejected traffic in the VPC for 30 days |
| Web app firewall | WAF v2 | Blocks OWASP Top 10 attacks, SQLi/XSS patterns, and IP-based rate abuse |
| Alert routing | SNS + EventBridge | GuardDuty findings routed to email via EventBridge → SNS |

## AWS Well-Architected Pillars Covered

- **Security**: IAM for Config/Flow Logs (least-privilege), all logs private, KMS encryption
- **Reliability**: GuardDuty continuous monitoring, Config compliance enforcement
- **Operational Excellence**: CloudWatch log retention, Config delivery to S3 for audit history
- **Cost Optimization**: Retention policies limit log storage costs

## Technologies

![Terraform](https://img.shields.io/badge/Terraform-7B42BC?style=flat&logo=terraform&logoColor=white)
![GuardDuty](https://img.shields.io/badge/GuardDuty-FF9900?style=flat&logo=amazon-aws&logoColor=white)
![AWS Config](https://img.shields.io/badge/AWS_Config-FF9900?style=flat&logo=amazon-aws&logoColor=white)
![KMS](https://img.shields.io/badge/KMS-FF9900?style=flat&logo=amazon-aws&logoColor=white)
![WAF](https://img.shields.io/badge/WAF-FF9900?style=flat&logo=amazon-aws&logoColor=white)

## Prerequisites

- AWS account
- Terraform >= 1.5.0
- AWS CLI configured (`aws configure`)
- A VPC ID to attach Flow Logs and WAF to (use the `aws-vpc-from-scratch` lab VPC or the default VPC)

## Deploy

**Step 1:** Get your VPC ID:
```bash
aws ec2 describe-vpcs --query "Vpcs[?IsDefault==\`true\`].VpcId" --output text
```

**Step 2:** Create `terraform.tfvars`:
```hcl
alert_email = "bjw2577@gmail.com"
vpc_id      = "vpc-xxxxxxxxxxxxxxxxx"
```

**Step 3:** Deploy:
```bash
cd terraform/
terraform init
terraform plan
terraform apply
```

**Step 4:** Confirm the SNS email subscription (check your inbox).

**Step 5:** Attach the WAF Web ACL to an ALB or API Gateway stage using the `waf_web_acl_arn` output:
```bash
terraform output waf_web_acl_arn
```

## Key Findings This Lab Demonstrates

1. **Root account MFA** — AWS Config flags immediately if root MFA is disabled
2. **IAM user MFA gap** — Config evaluates every IAM user; any without MFA is NON_COMPLIANT
3. **S3 public exposure** — Config detects any bucket missing public access block
4. **Hardcoded credentials risk** — Secrets Manager + KMS eliminates this entirely
5. **Network blind spots** — VPC Flow Logs surface unexpected traffic patterns (port scans, rejected connections)
6. **Rate-based attacks** — WAF rate limit rule blocks IPs exceeding 1000 req/5min automatically

## Tear Down

```bash
terraform destroy
```

> Note: GuardDuty has a 30-day free trial per account. AWS Config charges ~$0.003 per configuration item recorded.

## File Structure

```
aws-security-hardening/
└── terraform/
    ├── providers.tf    # AWS provider
    ├── variables.tf    # Region, email, VPC ID, project name
    ├── main.tf         # GuardDuty, Config, KMS, Secrets Manager, Flow Logs, WAF
    └── outputs.tf      # All resource ARNs and names
```
