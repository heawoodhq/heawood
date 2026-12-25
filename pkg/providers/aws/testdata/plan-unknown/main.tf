# The change in plan.json: values that are not known until apply, because they
# come from other new resources, are in nested blocks, or both. Regenerate as for
# ../plan/main.tf.

terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "6.70.0" }
  }
}

provider "aws" {
  region                      = "eu-west-1"
  access_key                  = "fake"
  secret_key                  = "fake"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
}

# An instance that is only exposed by the inline route to a new gateway.
resource "aws_vpc" "new" {
  cidr_block = "10.1.0.0/16"
}

resource "aws_internet_gateway" "new" {
  vpc_id = aws_vpc.new.id
}

resource "aws_subnet" "new" {
  count      = 2
  vpc_id     = aws_vpc.new.id
  cidr_block = "10.1.${count.index}.0/24"
}

resource "aws_route_table" "new" {
  vpc_id = aws_vpc.new.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.new.id
  }
}

resource "aws_route_table_association" "new" {
  subnet_id      = aws_subnet.new[1].id
  route_table_id = aws_route_table.new.id
}

resource "aws_security_group" "web" {
  name   = "web"
  vpc_id = aws_vpc.new.id
  ingress {
    protocol    = "tcp"
    from_port   = 22
    to_port     = 22
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group" "app" {
  name   = "app"
  vpc_id = aws_vpc.new.id
  ingress {
    protocol        = "tcp"
    from_port       = 8080
    to_port         = 8080
    security_groups = [aws_security_group.web.id]
  }
}

resource "aws_instance" "web" {
  ami                         = "ami-12345678"
  instance_type               = "t3.micro"
  subnet_id                   = aws_subnet.new[1].id
  associate_public_ip_address = true
  vpc_security_group_ids      = [aws_security_group.web.id]
}

# Policies that mention a new resource.
resource "aws_s3_bucket" "public" {
  bucket = "acme-new"
}

resource "aws_s3_bucket_policy" "public" {
  bucket = aws_s3_bucket.public.id
  policy = jsonencode({
    Statement = [{ Effect = "Allow", Principal = "*", Action = "s3:GetObject", Resource = "${aws_s3_bucket.public.arn}/*" }]
  })
}

resource "aws_iam_role" "app" {
  count = 1
  name  = "app"
  assume_role_policy = jsonencode({
    Statement = [{ Effect = "Allow", Principal = { Service = "lambda.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
  inline_policy {
    name = "data"
    policy = jsonencode({
      Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "${aws_s3_bucket.public.arn}/*" }]
    })
  }
}

resource "aws_lambda_function" "app" {
  function_name = "app"
  role          = aws_iam_role.app[0].arn
  handler       = "index.handler"
  runtime       = "python3.12"
  s3_bucket     = "code"
  s3_key        = "app.zip"
  vpc_config {
    subnet_ids         = aws_subnet.new[*].id
    security_group_ids = [aws_security_group.app.id]
  }
}

# Sources that can't be followed: another service's address, and a dynamic block.
resource "aws_eip" "office" {}

resource "aws_security_group_rule" "office" {
  type              = "ingress"
  security_group_id = aws_security_group.app.id
  protocol          = "tcp"
  from_port         = 443
  to_port           = 443
  cidr_blocks       = ["${aws_eip.office.public_ip}/32", "0.0.0.0/0"]
}

resource "aws_security_group" "dynamic" {
  name   = "dynamic"
  vpc_id = aws_vpc.new.id
  dynamic "ingress" {
    for_each = [443]
    content {
      protocol        = "tcp"
      from_port       = ingress.value
      to_port         = ingress.value
      security_groups = [aws_security_group.web.id]
    }
  }
}
