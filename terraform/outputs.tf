output "guardduty_detector_id" {
  description = "GuardDuty detector ID"
  value       = aws_guardduty_detector.main.id
}

output "kms_key_arn" {
  description = "ARN of the KMS CMK used to encrypt secrets"
  value       = aws_kms_key.secrets.arn
}

output "kms_key_alias" {
  description = "Alias for the KMS key"
  value       = aws_kms_alias.secrets.name
}

output "secrets_manager_secret_name" {
  description = "Name of the secret stored in Secrets Manager"
  value       = aws_secretsmanager_secret.db_password.name
}

output "vpc_flow_log_group" {
  description = "CloudWatch log group receiving VPC flow logs"
  value       = aws_cloudwatch_log_group.vpc_flow_logs.name
}

output "waf_web_acl_arn" {
  description = "ARN of the WAF Web ACL (attach this to an ALB or API Gateway)"
  value       = aws_wafv2_web_acl.main.arn
}

output "config_s3_bucket" {
  description = "S3 bucket storing AWS Config snapshots"
  value       = aws_s3_bucket.config_logs.bucket
}

output "sns_security_alerts_arn" {
  description = "SNS topic ARN for security finding alerts"
  value       = aws_sns_topic.security_alerts.arn
}
