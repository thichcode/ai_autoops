# Vibe-Audit Kit — Module 2: Production Blueprints Design Spec

**Date:** 2026-11-26
**Status:** Approved
**Target Directory:** `blueprints/`

## 1. Overview
Standardized Infrastructure-as-Code templates for deploying Vibe-coded apps safely to production in under 30 minutes, with 4 built-in protection layers.

## 2. Structure
- `blueprints/shared/edge-shield/`: Cloudflare WAF + Bot Fight Mode + Rate Limit Terraform module + `cloudflared` Tunnel compose.
- `blueprints/shared/ai-cost-guard/`: LiteLLM Proxy + Redis semantic cache + daily hard budget cap (`litellm_config.yaml`, `docker-compose.cost-guard.yml`).
- `blueprints/shared/backup-rollback/`: `backup.sh` (`pg_dump` + `zstd` -> S3/R2 3-2-1), `restore.sh`, `rollback-10s.sh`, `verify-restore.sh`.
- `blueprints/shared/observability/`: Prometheus + Alertmanager + cAdvisor + Node Exporter + Telegram/Zalo webhook alert rules (`alerts.yml`, `alertmanager.yml`, `docker-compose.obs.yml`).
- `blueprints/blueprint-a/`: Solo/MVP stack (Docker Compose + Caddy auto-SSL/Brotli + tuned PostgreSQL & Redis + `bootstrap.sh`).
- `blueprints/blueprint-b/`: Scale stack (Terraform + K3s/Managed K8s manifests with HPA, separate Worker deployment, and Backup CronJob).
