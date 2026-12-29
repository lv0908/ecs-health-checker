# MISTAKE ON PURPOSE (ECS-CL-001): Container Insights is off.
resource "aws_ecs_cluster" "demo" {
  name = "${var.name}-cluster"

  setting {
    name  = "containerInsights"
    value = "disabled"
  }
}

# Task role so ECS Exec works (ECS Exec itself is a deliberate finding).
data "aws_iam_policy_document" "ecs_tasks_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "task" {
  name               = "${var.name}-task"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_assume.json
}

data "aws_iam_policy_document" "exec" {
  statement {
    actions = [
      "ssmmessages:CreateControlChannel",
      "ssmmessages:CreateDataChannel",
      "ssmmessages:OpenControlChannel",
      "ssmmessages:OpenDataChannel",
    ]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "exec" {
  name   = "ecs-exec"
  role   = aws_iam_role.task.id
  policy = data.aws_iam_policy_document.exec.json
}

# MISTAKES ON PURPOSE in this task definition:
#   ECS-TD-001  plaintext secret-like environment variables (fake values)
#   ECS-TD-002  no logConfiguration
#   ECS-TD-004  no user set, so nginx starts as root
#   ECS-TD-005  writable root filesystem
#   ECS-TD-006  no container health check
#   ECS-TD-007  image uses the :latest tag
resource "aws_ecs_task_definition" "web" {
  family                   = "${var.name}-web"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = "256" # smallest Fargate size: 0.25 vCPU
  memory                   = "512" # 0.5 GB
  task_role_arn            = aws_iam_role.task.arn

  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = "X86_64"
  }

  container_definitions = jsonencode([
    {
      name      = "web"
      image     = var.image
      essential = true
      portMappings = [
        { containerPort = 80, protocol = "tcp" }
      ]
      environment = [
        # Fake values. Never put real secrets in environment variables.
        { name = "DB_PASSWORD", value = "demo-not-a-real-password" },
        { name = "API_TOKEN", value = "demo-not-a-real-token" },
        { name = "APP_ENV", value = "demo" },
      ]
    }
  ])
}

# MISTAKES ON PURPOSE in this service:
#   ECS-SVC-002  tasks get a public IP
#   ECS-SVC-005  no deployment circuit breaker
#   ECS-SVC-006  ECS Exec is on
#   ECS-SVC-007  a single task
resource "aws_ecs_service" "web" {
  name                   = "${var.name}-web"
  cluster                = aws_ecs_cluster.demo.id
  task_definition        = aws_ecs_task_definition.web.arn
  desired_count          = 1
  launch_type            = "FARGATE"
  platform_version       = "LATEST"
  enable_execute_command = true

  enable_ecs_managed_tags = true
  propagate_tags          = "SERVICE"

  network_configuration {
    subnets          = aws_subnet.public[*].id
    security_groups  = [aws_security_group.app.id]
    assign_public_ip = true
  }

  dynamic "load_balancer" {
    for_each = var.create_alb ? [1] : []
    content {
      target_group_arn = aws_lb_target_group.web[0].arn
      container_name   = "web"
      container_port   = 80
    }
  }

  depends_on = [aws_lb_listener.http, aws_route_table_association.public]
}
