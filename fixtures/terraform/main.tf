terraform {
  required_version = "= 1.17.2"
  required_providers {
    aws = { source = "hashicorp/aws", version = "= 6.74.0" }
  }
}

# Local plan fixture only. Every AWS endpoint is deliberately unreachable.
# No account credentials, refresh, apply, or real infrastructure is used.
provider "aws" {
  region                      = "ca-central-1"
  access_key                  = "LOCAL_PLAN_FIXTURE"
  secret_key                  = "LOCAL_PLAN_FIXTURE_NOT_A_SECRET"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  skip_region_validation     = true
  endpoints {
    iam = "http://127.0.0.1:9"
    sts = "http://127.0.0.1:9"
    ec2 = "http://127.0.0.1:9"
  }
}

variable "hardened" { type = bool }

locals {
  scoped_trust = jsondecode(file("${path.module}/scoped-trust.json"))
  broad_trust = {
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Principal = { Federated = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com" }
      Action = "sts:AssumeRoleWithWebIdentity"
      Condition = { StringLike = {
        "token.actions.githubusercontent.com:aud" = "*"
        "token.actions.githubusercontent.com:sub" = "repo:example-org@10001/*"
      } }
    }]
  }
}

resource "aws_iam_role" "release" {
  name               = "policy-weave-local-release"
  assume_role_policy = jsonencode(var.hardened ? local.scoped_trust : local.broad_trust)
}

resource "aws_iam_policy" "release" {
  name = "policy-weave-local-release"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = var.hardened ? ["s3:GetObject", "s3:PutObject"] : ["s3:*"]
      Resource = var.hardened ? ["arn:aws:s3:::policy-weave-fixture/releases/*"] : ["*"]
    }]
  })
}

resource "aws_iam_access_key" "legacy" {
  count = var.hardened ? 0 : 1
  user = "policy-weave-local-fixture"
}

resource "aws_vpc_security_group_ingress_rule" "admin" {
  security_group_id = "sg-00000000000000000"
  cidr_ipv4 = var.hardened ? "10.42.0.0/16" : "0.0.0.0/0"
  from_port = 22
  to_port = 22
  ip_protocol = "tcp"
}
