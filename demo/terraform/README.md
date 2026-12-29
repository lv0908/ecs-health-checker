# Insecure-on-purpose ECS Fargate demo

This Terraform builds a small ECS Fargate service with deliberate security mistakes,
so `ecs-health-checker` has something real to find. **Do not copy it for real work.**

```bash
terraform init
terraform apply                       # or: terraform apply -var create_alb=true
ecs-health-checker --region eu-west-1 --cluster ehc-demo-cluster
terraform destroy
```

| Variable | Default | Meaning |
|---|---|---|
| `region` | `eu-west-1` | Region to deploy into |
| `name` | `ehc-demo` | Prefix for every resource name |
| `create_alb` | `false` | Add an Application Load Balancer (turns on the load balancer checks, costs more) |
| `image` | `public.ecr.aws/nginx/nginx:latest` | Container image |

Cost: roughly 2 US cents an hour, or 5 to 6 cents with the ALB. Destroy it when done.
Each mistake is marked with `MISTAKE ON PURPOSE` and its check ID in the `.tf` files.
Full steps, including AWS CloudShell, are in the [main README](../../README.md#try-it-terraform-demo).
