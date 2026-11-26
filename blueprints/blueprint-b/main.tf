terraform {
  required_version = ">= 1.6.0"
  required_providers {
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "~> 2.30"
    }
  }
}

variable "namespace" {
  type    = string
  default = "vibe-prod"
}

variable "app_image" {
  type = string
}

variable "worker_image" {
  type = string
}

resource "kubernetes_namespace" "prod" {
  metadata {
    name = var.namespace
  }
}

resource "kubernetes_deployment" "web" {
  metadata {
    name      = "vibe-web"
    namespace = kubernetes_namespace.prod.metadata[0].name
  }
  spec {
    replicas = 2
    selector {
      match_labels = { app = "vibe-web" }
    }
    template {
      metadata {
        labels = { app = "vibe-web" }
      }
      spec {
        container {
          name  = "web"
          image = var.app_image
          port { container_port = 3000 }
          resources {
            requests = { cpu = "250m", memory = "256Mi" }
            limits   = { cpu = "1000m", memory = "1Gi" }
          }
          liveness_probe {
            http_get { path = "/api/health"; port = 3000 }
            initial_delay_seconds = 15
            period_seconds        = 15
          }
        }
      }
    }
  }
}

resource "kubernetes_deployment" "worker" {
  metadata {
    name      = "vibe-worker"
    namespace = kubernetes_namespace.prod.metadata[0].name
  }
  spec {
    replicas = 1
    selector {
      match_labels = { app = "vibe-worker" }
    }
    template {
      metadata {
        labels = { app = "vibe-worker" }
      }
      spec {
        container {
          name  = "worker"
          image = var.worker_image
          resources {
            requests = { cpu = "250m", memory = "256Mi" }
            limits   = { cpu = "1000m", memory = "1Gi" }
          }
        }
      }
    }
  }
}

resource "kubernetes_horizontal_pod_autoscaler_v2" "web_hpa" {
  metadata {
    name      = "vibe-web-hpa"
    namespace = kubernetes_namespace.prod.metadata[0].name
  }
  spec {
    scale_target_ref {
      api_version = "apps/v1"
      kind        = "Deployment"
      name        = kubernetes_deployment.web.metadata[0].name
    }
    min_replicas = 2
    max_replicas = 10
    metric {
      type = "Resource"
      resource {
        name = "cpu"
        target {
          type                = "Utilization"
          average_utilization = 70
        }
      }
    }
  }
}
