variable "aws_region" {
  description = "AWS region to deploy into"
  type        = string
  default     = "us-east-1"
}

variable "project_name" {
  description = "Prefix applied to all resource names"
  type        = string
  default     = "security-hardening"
}

variable "alert_email" {
  description = "Email address for security finding notifications"
  type        = string
}

variable "vpc_id" {
  description = "VPC ID to attach WAF and Flow Logs to (use vpc from aws-vpc-from-scratch or default VPC)"
  type        = string
}
