variable "web_acl_arn" {
    description = "Web acl arn"
    type        = string
}
variable "certificate_arn" {
    description = "Certificate arn"
    type        = string
}
variable "name_load_balancer" {
    default = "load_balancer_default"
    description = "Name of the load balancer"
    type        = string
}
variable "account_id" {
    description = "Account id"
    type = string
}
variable "vpc_id" {
    description = "VPC id"
    type = string
}
variable "public_subnets" {
    description = "Public subnets of VPC"
    type = list(string)
}
variable "private_subnets" {
    default = null
    description = "Private Subnets of VPC"
    type = list(string)
}
variable "name_main" {
    description = "Name main"
    type        = string
}
variable "key_pair" {
    default = "default_key"
    description = "Key pair of EC2"
    type = string
}
variable "instance_type" {
    default     = "t3.medium"
    description = "EC2 instance type for the ECS Auto Scaling Group. t4g types use the ARM64 ECS-optimized AMI."
    type        = string
}
variable "role_ec2" {
    default     = "ROLE_PRIMARY"
    description = "EC2 instance profile role. Only used when launch_type = 'EC2'"
    type        = string
}
variable "name_cluster_ecs" {
    default     = null
    description = "Name of the ECS cluster. Required when ecs_connect is true."
    type        = string
}

variable "ecs_connect" {
    default     = true
    description = "When true, creates the ECS capacity provider and associates the Auto Scaling Group with the ECS cluster. When false, only creates ALB and EC2/ASG resources."
    type        = bool

    validation {
        condition     = !var.ecs_connect || var.name_cluster_ecs != null
        error_message = "name_cluster_ecs is required when ecs_connect is true."
    }
}

variable "user_data" {
    default     = null
    description = "Custom bash script for EC2 instances in the Auto Scaling Group. Takes precedence over user_data_file."
    type        = string
}

variable "user_data_file" {
    default     = null
    description = "Path to an external bash script file for EC2 instances. Used when user_data is not provided."
    type        = string
}
variable "launch_type" {
    default     = "EC2"
    description = "ECS launch type. Allowed values: 'EC2', 'FARGATE'"
    type        = string

    validation {
        condition     = contains(["EC2", "FARGATE"], var.launch_type)
        error_message = "launch_type must be 'EC2' or 'FARGATE'."
    }
}

variable "asg_desired_capacity" {
    default     = 2
    description = "Desired number of EC2 instances in the Auto Scaling Group. Only used when launch_type = 'EC2'"
    type        = number
}

variable "asg_min_size" {
    default     = 1
    description = "Minimum number of EC2 instances in the Auto Scaling Group. ECS-connected groups are always kept at 1 or more."
    type        = number
}

variable "asg_max_size" {
    default     = 4
    description = "Maximum number of EC2 instances in the Auto Scaling Group. Only used when launch_type = 'EC2'"
    type        = number
}

variable "load_balancing_algorithm_type" {
    default     = "least_outstanding_requests"
    description = "Load balancing algorithm for the target group. Allowed values: 'round_robin', 'least_outstanding_requests', 'weighted_random'"
    type        = string

    validation {
        condition     = contains(["round_robin", "least_outstanding_requests", "weighted_random"], var.load_balancing_algorithm_type)
        error_message = "load_balancing_algorithm_type must be 'round_robin', 'least_outstanding_requests', or 'weighted_random'."
    }
}

variable "type_project" {
    default     = "laravel"
    description = "Project type. Defines container port and target group port. Allowed values: 'laravel' (port 80), 'django' (port 8000)"
    type        = string

    validation {
        condition     = contains(["laravel", "django"], var.type_project)
        error_message = "type_project must be 'laravel' or 'django'."
    }
}

variable "bucket_name_log" {
    default     = null
    description = "Name of the S3 bucket for ALB access logs. If not provided, a default name is generated using name_main and account_id. This bucket is exclusively for ALB access logs: it is versioned (to protect logs on buckets that may already be in use) and can still be destroyed normally (force_destroy = true)."
    type        = string
}

variable "bucket_exists" {
    default     = false
    description = "Set to true when bucket_name_log refers to an S3 bucket that already exists. The module will adopt/update it (ownership controls, ACL, public access block, policy) instead of creating a new one."
    type        = bool
}

variable "tags" {
    description = "A map of tags to assign to all resources"
    type        = map(string)
    default     = {}
}

variable "hc_timeout" {
    default     = 15
    description = "Health check timeout in seconds for the target group"
    type        = number
}

variable "hc_unhealthy_threshold" {
    default     = 6
    description = "Number of consecutive health check failures before marking a target as unhealthy"
    type        = number
}

variable "hc_healthy_threshold" {
    default     = 2
    description = "Number of consecutive successful health checks before marking a target as healthy"
    type        = number
}
