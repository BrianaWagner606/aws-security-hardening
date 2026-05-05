locals {
  name_prefix = var.project_name
}

data "aws_caller_identity" "current" {}

# ---------------------------------------------------------------------------
# SNS Topic — security alerts
# ---------------------------------------------------------------------------

resource "aws_sns_topic" "security_alerts" {
  name = "${local.name_prefix}-security-alerts"
  tags = { Project = var.project_name }
}

resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.security_alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

# ---------------------------------------------------------------------------
# GuardDuty — threat detection
# ---------------------------------------------------------------------------

resource "aws_guardduty_detector" "main" {
  enable = true

  datasources {
    s3_logs { enable = true }
    kubernetes { audit_logs { enable = false } }
    malware_protection { scan_ec2_instance_with_findings { ebs_volumes { enable = true } } }
  }

  tags = { Project = var.project_name }
}

# CloudWatch event rule to forward GuardDuty HIGH/CRITICAL findings to SNS
resource "aws_cloudwatch_event_rule" "guardduty_findings" {
  name        = "${local.name_prefix}-guardduty-findings"
  description = "Forward HIGH and CRITICAL GuardDuty findings to SNS"

  event_pattern = jsonencode({
    source      = ["aws.guardduty"]
    detail-type = ["GuardDuty Finding"]
    detail = {
      severity = [{ numeric = [">=", 7] }]
    }
  })

  tags = { Project = var.project_name }
}

resource "aws_cloudwatch_event_target" "guardduty_sns" {
  rule      = aws_cloudwatch_event_rule.guardduty_findings.name
  target_id = "SendToSNS"
  arn       = aws_sns_topic.security_alerts.arn
}

resource "aws_sns_topic_policy" "allow_eventbridge" {
  arn = aws_sns_topic.security_alerts.arn

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid    = "AllowEventBridgePublish"
      Effect = "Allow"
      Principal = { Service = "events.amazonaws.com" }
      Action   = "sns:Publish"
      Resource = aws_sns_topic.security_alerts.arn
    }]
  })
}

# ---------------------------------------------------------------------------
# AWS Config — compliance rule: root MFA must be enabled
# ---------------------------------------------------------------------------

resource "aws_config_configuration_recorder" "main" {
  name     = "${local.name_prefix}-recorder"
  role_arn = aws_iam_role.config_role.arn

  recording_group {
    all_supported                 = true
    include_global_resource_types = true
  }
}

resource "aws_config_delivery_channel" "main" {
  name           = "${local.name_prefix}-delivery"
  s3_bucket_name = aws_s3_bucket.config_logs.bucket
  depends_on     = [aws_config_configuration_recorder.main]
}

resource "aws_config_configuration_recorder_status" "main" {
  name       = aws_config_configuration_recorder.main.name
  is_enabled = true
  depends_on = [aws_config_delivery_channel.main]
}

# Config compliance rule: root account must have MFA enabled
resource "aws_config_config_rule" "root_mfa" {
  name        = "${local.name_prefix}-root-mfa-enabled"
  description = "Checks that the root account has MFA enabled (AWS managed rule)"

  source {
    owner             = "AWS"
    source_identifier = "ROOT_ACCOUNT_MFA_ENABLED"
  }

  depends_on = [aws_config_configuration_recorder_status.main]
  tags       = { Project = var.project_name }
}

# Config compliance rule: IAM users must have MFA enabled
resource "aws_config_config_rule" "iam_user_mfa" {
  name        = "${local.name_prefix}-iam-user-mfa-enabled"
  description = "Checks that all IAM users have MFA enabled"

  source {
    owner             = "AWS"
    source_identifier = "MFA_ENABLED_FOR_IAM_CONSOLE_ACCESS"
  }

  depends_on = [aws_config_configuration_recorder_status.main]
  tags       = { Project = var.project_name }
}

# Config compliance rule: S3 buckets must block public access
resource "aws_config_config_rule" "s3_public_access_blocked" {
  name        = "${local.name_prefix}-s3-public-access-blocked"
  description = "Checks that all S3 buckets have public access block enabled"

  source {
    owner             = "AWS"
    source_identifier = "S3_BUCKET_LEVEL_PUBLIC_ACCESS_PROHIBITED"
  }

  depends_on = [aws_config_configuration_recorder_status.main]
  tags       = { Project = var.project_name }
}

# IAM role for AWS Config
resource "aws_iam_role" "config_role" {
  name = "${local.name_prefix}-config-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "config.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })

  tags = { Project = var.project_name }
}

resource "aws_iam_role_policy_attachment" "config_managed" {
  role       = aws_iam_role.config_role.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWS_ConfigRole"
}

resource "aws_iam_role_policy" "config_s3" {
  name = "${local.name_prefix}-config-s3-policy"
  role = aws_iam_role.config_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:PutObject", "s3:GetBucketAcl"]
      Resource = [
        aws_s3_bucket.config_logs.arn,
        "${aws_s3_bucket.config_logs.arn}/*",
      ]
    }]
  })
}

# ---------------------------------------------------------------------------
# S3 bucket — AWS Config logs
# ---------------------------------------------------------------------------

resource "aws_s3_bucket" "config_logs" {
  bucket        = "${local.name_prefix}-config-logs-${data.aws_caller_identity.current.account_id}"
  force_destroy = true
  tags          = { Project = var.project_name }
}

resource "aws_s3_bucket_public_access_block" "config_logs" {
  bucket                  = aws_s3_bucket.config_logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# ---------------------------------------------------------------------------
# KMS Customer Managed Key — for encrypting Secrets Manager secrets
# ---------------------------------------------------------------------------

resource "aws_kms_key" "secrets" {
  description             = "CMK for encrypting application secrets in Secrets Manager"
  deletion_window_in_days = 7
  enable_key_rotation     = true   # AWS rotates the key material annually

  tags = { Project = var.project_name }
}

resource "aws_kms_alias" "secrets" {
  name          = "alias/${local.name_prefix}-secrets-key"
  target_key_id = aws_kms_key.secrets.key_id
}

# ---------------------------------------------------------------------------
# Secrets Manager — store a sample DB password encrypted with the CMK
# ---------------------------------------------------------------------------

resource "aws_secretsmanager_secret" "db_password" {
  name                    = "${local.name_prefix}/db-password"
  description             = "Sample database password — demonstrates Secrets Manager + KMS CMK encryption"
  kms_key_id              = aws_kms_key.secrets.arn
  recovery_window_in_days = 7

  tags = { Project = var.project_name }
}

resource "aws_secretsmanager_secret_version" "db_password" {
  secret_id = aws_secretsmanager_secret.db_password.id
  secret_string = jsonencode({
    username = "app_user"
    password = "ReplaceMe-RotateViaSecretsManager!"
  })
}

# ---------------------------------------------------------------------------
# VPC Flow Logs — captures all accepted/rejected traffic in the VPC
# ---------------------------------------------------------------------------

resource "aws_cloudwatch_log_group" "vpc_flow_logs" {
  name              = "/aws/vpc/flow-logs/${var.vpc_id}"
  retention_in_days = 30
  tags              = { Project = var.project_name }
}

resource "aws_iam_role" "flow_logs_role" {
  name = "${local.name_prefix}-flow-logs-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "vpc-flow-logs.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })

  tags = { Project = var.project_name }
}

resource "aws_iam_role_policy" "flow_logs_policy" {
  name = "${local.name_prefix}-flow-logs-policy"
  role = aws_iam_role.flow_logs_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = [
        "logs:CreateLogGroup",
        "logs:CreateLogStream",
        "logs:PutLogEvents",
        "logs:DescribeLogGroups",
        "logs:DescribeLogStreams",
      ]
      Resource = "*"
    }]
  })
}

resource "aws_flow_log" "vpc" {
  vpc_id          = var.vpc_id
  traffic_type    = "ALL"   # captures ACCEPT + REJECT
  iam_role_arn    = aws_iam_role.flow_logs_role.arn
  log_destination = aws_cloudwatch_log_group.vpc_flow_logs.arn

  tags = { Project = var.project_name }
}

# ---------------------------------------------------------------------------
# WAF — rate-limit rule to block IPs sending > 1000 requests / 5 min
# ---------------------------------------------------------------------------

resource "aws_wafv2_web_acl" "main" {
  name  = "${local.name_prefix}-web-acl"
  scope = "REGIONAL"

  default_action {
    allow {}
  }

  # Rule 1: AWS Managed Core Rule Set (protects against OWASP Top 10)
  rule {
    name     = "AWSManagedRulesCommonRuleSet"
    priority = 1

    override_action { none {} }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesCommonRuleSet"
        vendor_name = "AWS"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${local.name_prefix}-common-rules"
      sampled_requests_enabled   = true
    }
  }

  # Rule 2: Rate limiting — block IPs that exceed 1000 req / 5 min
  rule {
    name     = "RateLimitRule"
    priority = 2

    action { block {} }

    statement {
      rate_based_statement {
        limit              = 1000
        aggregate_key_type = "IP"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${local.name_prefix}-rate-limit"
      sampled_requests_enabled   = true
    }
  }

  # Rule 3: AWS Managed Known Bad Inputs (SQLi, XSS patterns)
  rule {
    name     = "AWSManagedRulesKnownBadInputsRuleSet"
    priority = 3

    override_action { none {} }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesKnownBadInputsRuleSet"
        vendor_name = "AWS"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${local.name_prefix}-bad-inputs"
      sampled_requests_enabled   = true
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = "${local.name_prefix}-web-acl"
    sampled_requests_enabled   = true
  }

  tags = { Project = var.project_name }
}
