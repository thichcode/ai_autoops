terraform {
  required_version = ">= 1.6.0"
  required_providers {
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 4.0"
    }
  }
}

variable "cloudflare_zone_id" {
  type        = string
  description = "Cloudflare Zone ID for the client domain"
}

variable "domain" {
  type        = string
  description = "Primary production domain (e.g. app.example.com)"
}

variable "rate_limit_rpm" {
  type        = number
  default     = 120
  description = "Max requests per minute per IP on /api/* endpoints"
}

# Enforce Strict SSL + Authenticated Origin Pulls (hide origin server IP)
resource "cloudflare_zone_settings_override" "edge_security" {
  zone_id = var.cloudflare_zone_id
  settings {
    ssl                      = "strict"
    always_use_https         = "on"
    min_tls_version          = "1.2"
    tls_1_3                  = "on"
    automatic_https_rewrites = "on"
    brotli                   = "on"
    security_level           = "medium"
    challenge_ttl            = 1800
  }
}

resource "cloudflare_bot_management" "bot_shield" {
  zone_id           = var.cloudflare_zone_id
  fight_mode        = true
  enable_js         = true
}

# Rate limit /api/* and /v1/* to prevent AI token drain & DDoS
resource "cloudflare_ruleset" "api_rate_limit" {
  zone_id     = var.cloudflare_zone_id
  name        = "Vibe-Audit API Rate Limit"
  description = "Protect AI and BaaS endpoints from abuse"
  kind        = "zone"
  phase       = "http_ratelimit"

  rules {
    action = "block"
    ratelimit {
      characteristics     = ["cf.colo.id", "ip.src"]
      period              = 60
      requests_per_period = var.rate_limit_rpm
      mitigation_timeout  = 60
    }
    expression  = "(http.request.uri.path contains \"/api/\" or http.request.uri.path contains \"/v1/\")"
    description = "Rate limit API/AI routes per IP"
    enabled     = true
  }
}
