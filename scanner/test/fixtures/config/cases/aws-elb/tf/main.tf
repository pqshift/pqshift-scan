# pqshift:expect-next config.aws.elb-policy-default
resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.main.arn
  port              = 443
  protocol          = "HTTPS"
  certificate_arn   = var.cert_arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }
}

resource "aws_lb_listener" "http" {
  load_balancer_arn = aws_lb.main.arn
  port              = 80
  protocol          = "HTTP"
  default_action {
    type = "redirect"
    redirect {
      port        = "443"
      protocol    = "HTTPS"
      status_code = "HTTP_301"
    }
  }
}

resource "aws_lb_listener" "api" {
  load_balancer_arn = aws_lb.main.arn
  port              = 8443
  protocol          = "HTTPS"
  # pqshift:expect-next config.aws.elb-policy-classical
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = var.cert_arn
  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }
}

module "alb" {
  source = "terraform-aws-modules/alb/aws"
  listeners = {
    https = {
      port     = 443
      protocol = "HTTPS"
      # pqshift:expect-next config.aws.elb-policy-classical-manual
      ssl_policy = "ELBSecurityPolicy-FS-1-2-Res-2020-10"
    }
  }
}
