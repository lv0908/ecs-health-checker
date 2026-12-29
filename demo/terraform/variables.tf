variable "region" {
  description = "AWS region to deploy the demo into."
  type        = string
  default     = "eu-west-1"
}

variable "name" {
  description = "Prefix for every resource name."
  type        = string
  default     = "ehc-demo"
}

variable "create_alb" {
  description = "Also create an Application Load Balancer, so the load balancer checks have something to find. Costs more (see README)."
  type        = bool
  default     = false
}

variable "image" {
  description = "Container image. The :latest tag is a deliberate finding."
  type        = string
  default     = "public.ecr.aws/nginx/nginx:latest"
}
