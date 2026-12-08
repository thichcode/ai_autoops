# Hướng dẫn Triển khai Vibe-Audit Kit lên VM Docker mới

Tài liệu này hướng dẫn triển khai đầy đủ **Vibe-Scanner** (kèm OWASP ZAP daemon, CIS Hardening Kit, SBOM, DAST và API backend) lên một VM Linux mới (Ubuntu 22.04 / 24.04 — hỗ trợ cả `x86_64` và `arm64`).

---

## 1. Yêu cầu hạ tầng (VM đích)
- **OS**: Ubuntu 22.04 LTS hoặc 24.04 LTS.
- **CPU / RAM**: Tối thiểu **2 vCPU / 4 GB RAM** (khuyên dùng **4 vCPU / 8 GB RAM** nếu bật `zap` + `ENABLE_IMAGE_BUILD_SCAN=true` hoặc chạy thêm SonarQube).
- **Disk**: Tối thiểu 30 GB SSD (chứa image Docker, `trivy_cache`, `data/reports`).
- **Mạng / Firewall**: Mở cổng `80/tcp`, `443/tcp` (và `22/tcp` giới hạn theo IP quản trị). Không mở trực tiếp cổng `8000` ra Internet nếu đã dùng reverse proxy (Caddy/Nginx).

---

## 2. Cài Docker & Docker Compose trên VM mới
```bash
sudo apt-get update && sudo apt-get install -y curl git ca-certificates
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker "$USER"
# Đăng xuất và SSH lại (hoặc chạy `newgrp docker`) để dùng docker không cần sudo
docker --version && docker compose version
```

---

## 3. Đưa mã nguồn & bộ CIS Hardening Kit lên VM
```bash
sudo mkdir -p /opt/vibe-audit && sudo chown "$USER:$USER" /opt/vibe-audit
git clone <URL_REPO_CUA_BAN> /opt/vibe-audit
cd /opt/vibe-audit

# Bắt buộc: đồng bộ blueprints & ci-guardrails vào data/hardening-kit
# để các endpoint /scripts/cis/*, /api/v1/cis/manifest.json và /downloads/hardening-kit.tar.gz hoạt động
mkdir -p vibe-scanner/data/hardening-kit
cp -r blueprints ci-guardrails vibe-scanner/data/hardening-kit/
```

---

## 4. Cấu hình biến môi trường (`.env`)
```bash
cd /opt/vibe-audit/vibe-scanner
cp .env.example .env
chmod 600 .env
```

Chỉnh các nhóm biến chính trong `.env`:

1. **AI Summarizer (OpenAI-compatible)**:
   ```env
   LLM_BASE_URL=https://api.openai.com/v1
   LLM_API_KEY=sk-...
   LLM_MODEL=gpt-4o-mini
   ```
2. **Xác thực Dashboard & Bảo vệ chống Bot**:
   - *Cách 1 (Khuyên dùng — Telegram OTP + Turnstile)*: điền `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, `SESSION_SECRET` (chuỗi ngẫu nhiên >= 32 ký tự), và `TURNSTILE_SITE_KEY` / `TURNSTILE_SECRET_KEY`.
   - *Cách 2 (Đơn giản — HTTP Basic Auth)*: để trống Telegram và điền `BASIC_AUTH_USER`, `BASIC_AUTH_PASS`.
3. **Tích hợp Frontend / CI ngoài (nếu có)**:
   ```env
   API_KEYS=vibe_live_key_thay_bang_chuoi_ngau_nhien
   CORS_ORIGINS=https://portal.example.com
   ```
4. **DAST (Nuclei / OWASP ZAP + Playwright)**:
   ```env
   ENABLE_DAST_SCAN=true
   ENABLE_ACTIVE_DAST=false
   DAST_TOOL=auto
   DAST_ALLOWLIST_HOSTS=app.client.com,staging.client.com
   ZAP_DAEMON_URL=http://zap:8080
   ```
5. **SonarQube (tùy chọn)**: nếu có server SonarQube riêng, điền `SONAR_HOST_URL` và `SONAR_TOKEN`.

---

## 5. Build & Khởi chạy Container
```bash
cd /opt/vibe-audit/vibe-scanner
docker compose up -d --build
```
Kiểm tra trạng thái container và health check:
```bash
docker compose ps
curl -sS http://localhost:8000/health
curl -sS http://localhost:8000/api/v1/cis/manifest.json
```
Kết quả `/health` chuẩn phải có `"status":"ok"` và toàn bộ 7 công cụ (`git`, `gitleaks`, `trufflehog`, `semgrep`, `trivy`, `sonar-scanner`, `docker`) đều `true`.

---

## 6. Bật HTTPS với Caddy Reverse Proxy (Khuyên dùng)
Cài Caddy trên host (hoặc chạy container Caddy trỏ vào `127.0.0.1:8000`):
```caddyfile
audit.yourdomain.com {
    reverse_proxy 127.0.0.1:8000
}
```
Sau đó khóa cổng `8000` ở UFW để chỉ cho phép `localhost` và chỉ mở `80, 443`:
```bash
sudo ufw allow 22/tcp
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw --force enable
```

---

## 7. Vận hành, Update & Backup
- **Deploy bản cập nhật không làm rớt scan đang chạy**:
  ```bash
  cd /opt/vibe-audit/vibe-scanner
  ./scripts/deploy.sh
  ```
  Script sẽ chờ `active_scans == 0` rồi mới rebuild & restart `vibe-scanner`.
- **Cập nhật rule CIS không cần restart container**:
  Chỉ cần copy file mới vào `/opt/vibe-audit/vibe-scanner/data/hardening-kit/blueprints/shared/cis-hardening/` — `cis-rules.json` và `manifest.json` tự nhận bản mới ngay.
- **Backup dữ liệu quan trọng**:
  Backup định kỳ thư mục `/opt/vibe-audit/vibe-scanner/data/` (chứa `scans.db`, `reports/`, `.session_secret`, `hardening-kit/`).
- **Hardening chính VM chạy `vibe-scanner`**:
  ```bash
  sudo bash /opt/vibe-audit/blueprints/shared/cis-hardening/auto-harden.sh --dry-run
  sudo bash /opt/vibe-audit/blueprints/shared/cis-hardening/auto-harden.sh --apply
  ```
