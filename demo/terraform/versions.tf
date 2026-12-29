terraform {
  required_version = ">= 1.9"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.80, < 7.0"
    }
  }
}

provider "aws" {
  region = var.region

  # Every resource gets these tags, so the demo is easy to find and remove.
  default_tags {
    tags = {
      Project   = "ecs-health-checker-demo"
      Purpose   = "insecure on purpose - destroy after use"
      ManagedBy = "terraform"
    }
  }
}
