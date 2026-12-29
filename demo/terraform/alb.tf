# Optional (create_alb = true). Adds the load balancer findings:
#   ECS-LB-001  load balancer open to the internet on port 80
#   ECS-LB-002  HTTP listener with no redirect to HTTPS
#   ECS-LB-004  access logs off

resource "aws_security_group" "alb" {
  count = var.create_alb ? 1 : 0

  name        = "${var.name}-alb"
  description = "Demo ALB"
  vpc_id      = aws_vpc.demo.id

  tags = { Name = "${var.name}-alb" }
}

resource "aws_vpc_security_group_ingress_rule" "alb_http" {
  count = var.create_alb ? 1 : 0

  security_group_id = aws_security_group.alb[0].id
  description       = "HTTP from anywhere"
  ip_protocol       = "tcp"
  from_port         = 80
  to_port           = 80
  cidr_ipv4         = "0.0.0.0/0"
}

resource "aws_vpc_security_group_egress_rule" "alb_to_app" {
  count = var.create_alb ? 1 : 0

  security_group_id            = aws_security_group.alb[0].id
  description                  = "To the app tasks"
  ip_protocol                  = "tcp"
  from_port                    = 80
  to_port                      = 80
  referenced_security_group_id = aws_security_group.app.id
}

resource "aws_lb" "web" {
  count = var.create_alb ? 1 : 0

  name               = "${var.name}-alb"
  load_balancer_type = "application"
  internal           = false
  subnets            = aws_subnet.public[*].id
  security_groups    = [aws_security_group.alb[0].id]
}

resource "aws_lb_target_group" "web" {
  count = var.create_alb ? 1 : 0

  name        = "${var.name}-tg"
  port        = 80
  protocol    = "HTTP"
  target_type = "ip"
  vpc_id      = aws_vpc.demo.id

  health_check {
    path = "/"
  }
}

resource "aws_lb_listener" "http" {
  count = var.create_alb ? 1 : 0

  load_balancer_arn = aws_lb.web[0].arn
  port              = 80
  protocol          = "HTTP"

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.web[0].arn
  }
}
