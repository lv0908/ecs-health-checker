output "region" {
  value = var.region
}

output "cluster_name" {
  value = aws_ecs_cluster.demo.name
}

output "service_name" {
  value = aws_ecs_service.web.name
}

output "scan_command" {
  description = "Run this to scan the demo."
  value       = "ecs-health-checker --region ${var.region} --cluster ${aws_ecs_cluster.demo.name}"
}

output "alb_url" {
  description = "Only set when create_alb = true."
  value       = var.create_alb ? "http://${aws_lb.web[0].dns_name}" : null
}
