Có. Với mục tiêu kiểm tra hệ thống trước khi publishing, bạn không nên phát triển thêm một script CIS đơn lẻ. Nên xây thành Publishing Assessment Platform gồm runner, catalog kiểm soát, evidence store, policy engine và backend quản lý release gate.

Tôi chưa lấy được nội dung trực tiếp từ trang Publishing Portal tham khảo trong lần truy cập này, nên phần thiết kế dưới đây dựa trên yêu cầu publishing hiện có và hai tài liệu nội bộ Application_Publishing_SA_v1.3.docx và Publishing_Assessment_Master_Detail_Plan.html.

1. Kiến trúc nên xây
GitLab / Portal
      |
      v
Publishing Backend API
      |
      +-- Intake & Classification
      +-- Release/Candidate Manager
      +-- Gate Evaluator
      +-- Approval Workflow
      +-- Evidence Verification
      +-- Exception Management
      |
      +--------------------+
      |                    |
      v                    v
Job Queue              PostgreSQL
      |                    |
      v                    v
Assessment Runners     Evidence Metadata
      |
      +-- Source Runner
      +-- Image Runner
      +-- Linux Runner
      +-- Windows Runner
      +-- Docker Runner
      +-- Kubernetes Runner
      +-- Web/DAST Runner
      +-- Database Runner
      +-- Cloud/Network Runner
      |
      v
S3/MinIO Evidence Store

Stack phù hợp MVP
Backend: FastAPI + Python 3.12
Database: PostgreSQL 16
Queue: Redis + Celery
Evidence: MinIO/S3, bật versioning và object lock nếu có
Authentication: Keycloak hoặc Entra ID OIDC
Runner: Docker/Kubernetes Job hoặc GitLab Runner
Policy engine: Python deterministic rules ở MVP, sau đó chuyển sang OPA/Rego
Secret broker: HashiCorp Vault
Registry: Harbor, GitLab Container Registry hoặc registry nội bộ
Image signing: Cosign
SBOM: Syft, CycloneDX hoặc SPDX
Image/IaC scan: Trivy
SAST: Semgrep, SonarQube hoặc công cụ đã được phê duyệt
SCA: Black Duck ở môi trường của bạn
Secret scan: Gitleaks
DAST: OWASP ZAP baseline/full scan theo profile
Kubernetes checks: kube-bench, kubescape, custom kubectl collectors
CIS host checks: custom Bash/PowerShell kết hợp OpenSCAP hoặc Wazuh SCA
2. Không nên dùng một trạng thái PASS/FAIL duy nhất

Backend cần hỗ trợ tối thiểu:

PASS
FAIL
ERROR
NOT_RUN
NOT_APPLICABLE
UNKNOWN


Quy tắc:

FAIL: đã chạy và không đạt.
ERROR: runner hoặc công cụ lỗi.
NOT_RUN: chưa chạy.
NOT_APPLICABLE: policy xác định không áp dụng, phải có lý do.
UNKNOWN: không đủ quyền, không truy cập được, hoặc thiếu evidence.
ERROR, NOT_RUN, UNKNOWN trên control bắt buộc phải block publishing.
Không truy cập được mục tiêu thì không bao giờ tự chuyển thành PASS.

Tài liệu hiện có cũng yêu cầu evidence chứa checkId, trạng thái, applicability, severity/blocking, target, observedAt, checker version, release bundle ID, expected/actual và evidence reference. Mandatory ERROR hoặc NOT_RUN phải block; N/A phải có lý do được policy cho phép.

3. Luồng publishing chuẩn
G0: Intake và phân loại

Portal nhận:

application:
  app_id: APP-00125
  name: customer-portal
  owner: user@company
  business_unit: FSOFT
  repo_url: https://gitlab.example/group/project
  workload_type: http-api
  target_environment: production

publishing:
  exposure: internet
  domain: customer.example.com
  source_ips:
    - 10.10.10.0/24
  target_platform: kubernetes
  cluster: prod-rke2-01
  namespace: app-customer

data:
  classification: internal
  contains_pii: false
  uses_production_data_in_uat: false

technology:
  os: linux
  containerized: true
  database: postgresql
  ai_llm: false


Classification engine trả về:

FAST
STANDARD
STRICT
CUSTOM


FAST, STANDARD và STRICT hiện được định hướng theo phạm vi IP, mức dữ liệu, PII và mức public exposure. FAST nhắm tới kiểm tra máy tự động; STANDARD thêm DAST và pentest diff nếu API thay đổi; STRICT yêu cầu full evidence và pentest đầy đủ.

G1: DevSecOps gate

Chạy theo thứ tự:

Gitleaks
SAST
SCA
Unit test
Build image
Trivy image
SBOM
Cosign signing
Provenance generation
Gate aggregation

Không được đánh dấu image scan PASS trước khi image thực tế được build. DAST chỉ chạy sau khi UAT healthy và đúng authorized scope.

G2: UAT và infrastructure assessment
Deploy đúng image digest.
Kiểm tra CIS Level 1 theo target.
Kiểm tra EDR, SIEM, patching.
Kiểm tra DNS/TLS/WAF.
Kiểm tra Kubernetes/Docker.
Chạy ZAP trên UAT.
Chạy pentest nếu profile yêu cầu.
Freeze candidate trong thời gian pentest.
G3: Review và production authorization

Production chỉ được cấp credential triển khai khi:

Gate 1 PASS
AND Gate 2 PASS
AND ISM APPROVED
AND Owner/CAB APPROVED
AND candidate bundle hash matches
AND approvals are not expired
AND exceptions are valid
AND no deployment lock conflict


Luồng nội bộ đã xác định rõ: DevSecOps → Pentest UAT → Fix/Retest → ISM Review → Owner/CAB → Production → Post-verify.

4. Catalog script cần xây
A. Source-code assessment
Check ID	Công cụ	BlockingSRC-SECRET-001	Gitleaks	Có
SRC-SAST-001	Semgrep/SonarQube	Có
SRC-SCA-001	Black Duck	Có
SRC-IAC-001	Trivy config/Checkov	Có
SRC-PII-001	Custom regex/classifier	Theo profile
SRC-LICENSE-001	Black Duck license policy	Có
SRC-SBOM-001	Syft/CycloneDX	Có
SRC-PROVENANCE-001	Cosign attestation	Có

Mặc định nên block:

Critical > 0
High > 0
Secret finding > 0
Forbidden license > 0
SBOM missing
Image signature missing


Medium không nên auto-block MVP khi chưa có chính sách chính thức. Nên tạo SLA xử lý theo risk acceptance.

B. Linux CIS Level 1

Tách thành module:

LINUX-FS
LINUX-BOOT
LINUX-PACKAGE
LINUX-SERVICE
LINUX-SYSCTL
LINUX-FIREWALL
LINUX-SSH
LINUX-PAM
LINUX-AUDITD
LINUX-LOGGING
LINUX-PATCH
LINUX-EDR
LINUX-SIEM
LINUX-PORT


Không nên để policy hard-code hoàn toàn trong Bash:

id: LINUX-SSH-001
title: Disable root SSH login
profiles: [standard, strict]
severity: critical
blocking: true
expected:
  operator: eq
  value: "no"
collector:
  command: sshd -T
  parser: sshd_config
remediation:
  automatic: false
  restart_required: sshd

C. Windows Server Level 1
WIN-FIREWALL
WIN-DEFENDER-EDR
WIN-UAC
WIN-SMB
WIN-RDP
WIN-ACCOUNT-POLICY
WIN-AUDIT-POLICY
WIN-BITLOCKER
WIN-PATCH
WIN-SIEM
WIN-LOCAL-ADMIN
WIN-PORT
WIN-SERVICE
WIN-TLS


Không buộc Microsoft Defender PASS nếu server đang dùng Trellix. Control nên là:

id: WIN-EDR-001
expected:
  any_of:
    - product: Microsoft Defender
      realtime: true
    - product: Trellix
      service: approved_process_name
      checkin_age_minutes_lte: 60

D. Docker
DOCKER-DAEMON
DOCKER-SOCKET
DOCKER-PRIVILEGED
DOCKER-ROOT-USER
DOCKER-CAPABILITIES
DOCKER-HOST-NETWORK
DOCKER-HOST-PID
DOCKER-HOST-IPC
DOCKER-READONLY-FS
DOCKER-SECCOMP
DOCKER-APPARMOR
DOCKER-RESOURCE-LIMIT
DOCKER-HEALTHCHECK
DOCKER-LOGGING
DOCKER-IMAGE-SIGNATURE


docker.sock được mount vào application container phải là blocker Critical. Trusted runner là trường hợp ngoại lệ riêng, không dùng chung exception với application workload.

E. Kubernetes/RKE2

Với môi trường RKE2 của bạn, cần hai nhóm:

Control plane/node
K8S-API-SERVER
K8S-CONTROLLER-MANAGER
K8S-SCHEDULER
K8S-ETCD
K8S-KUBELET
K8S-MANIFEST-PERMISSION
K8S-CERTIFICATE
K8S-AUDIT-LOG
K8S-NODE-CIS

Workload
K8S-PSA
K8S-RBAC
K8S-PRIVILEGED
K8S-HOST-NAMESPACE
K8S-RUN-AS-NONROOT
K8S-PRIVILEGE-ESCALATION
K8S-CAPABILITIES
K8S-SECCOMP
K8S-READONLY-FS
K8S-NETWORK-POLICY
K8S-RESOURCE-QUOTA
K8S-LIMIT-RANGE
K8S-SECRET
K8S-INGRESS
K8S-TLS
K8S-IMAGE-DIGEST
K8S-IMAGE-SIGNATURE


Shared Kubernetes cần negative tests cho PSA/admission, RBAC, network, ingress isolation; ResourceQuota và LimitRange cũng cần được kiểm tra để hạn chế noisy neighbor.

F. Web, DNS, TLS và public exposure
WEB-HTTPS
WEB-TLS-VERSION
WEB-CERTIFICATE-CHAIN
WEB-CERTIFICATE-EXPIRY
WEB-HSTS
WEB-CSP
WEB-X-CONTENT-TYPE
WEB-FRAME-ANCESTORS
WEB-DIRECTORY-LISTING
WEB-DEFAULT-PAGE
WEB-SERVER-BANNER
WEB-HTTP-METHODS
WEB-COOKIE-SECURITY
DNS-OWNER
DNS-RECORD
WAF-ENABLED
DDOS-ENABLED
PUBLIC-PORTS
ADMIN-PORT-EXPOSURE


Đề xuất ngưỡng:

Certificate còn ít nhất 30 ngày: PASS.
15–29 ngày: REVIEW.
Dưới 15 ngày: FAIL.
TLS 1.0/1.1 được chấp nhận: FAIL.
Port 22/3389 public: FAIL.
WAF bắt buộc với STANDARD/STRICT public Internet.
Chỉ scan đúng host/IP được khai, không tự quét subnet.

Kế hoạch nội bộ hiện mới đáp ứng một phần OS/web hardening, domain/TLS và secret management; database hardening, PAM/bastion, WAF và DDoS còn là khoảng trống cần bổ sung.

G. Database
DB-NETWORK-EXPOSURE
DB-TLS
DB-DEFAULT-ACCOUNT
DB-LEAST-PRIVILEGE
DB-ENCRYPTION-AT-REST
DB-AUDIT-LOG
DB-BACKUP
DB-RESTORE-TEST
DB-PATCH
DB-PASSWORD-POLICY
DB-MIGRATION-PLAN


Stateful workload không có backup/restore test và migration contract nên chuyển sang CUSTOM, không tự coi là STANDARD.

5. Backend data model

Nên tách các entity sau, không gom hết vào một bảng request:

applications
publishing_requests
releases
candidates
release_bundles
assessment_runs
check_results
evidence_objects
findings
exceptions
pentest_rounds
approvals
deployment_attempts
audit_events
outbox_events

Candidate
{
  "candidate_id": "cand_01J...",
  "release_id": "rel_01J...",
  "commit_sha": "abc123",
  "image_digest": "sha256:...",
  "chart_digest": "sha256:...",
  "uat_config_hash": "sha256:...",
  "prod_config_hash": "sha256:...",
  "status": "FROZEN"
}

Evidence result
{
  "schemaVersion": "1.0",
  "checkId": "K8S-PRIV-001",
  "status": "FAIL",
  "applicability": "APPLICABLE",
  "severity": "CRITICAL",
  "blocking": true,
  "target": {
    "type": "kubernetes-workload",
    "cluster": "prod-rke2-01",
    "namespace": "customer",
    "resource": "deployment/customer-api"
  },
  "releaseBundleId": "bundle_01J...",
  "subjectHash": "sha256:...",
  "observedAt": "2026-11-30T15:00:00Z",
  "checker": {
    "name": "k8s-workload-audit",
    "version": "1.0.0"
  },
  "expected": {
    "privileged": false
  },
  "actual": {
    "privileged": true
  },
  "evidenceRef": "s3://publishing-evidence/.../result.json",
  "evidenceSha256": "..."
}

Release bundle

Bundle phải chứa:

App ID
Environment
Release ID
Candidate ID
Commit SHA
Image digest
Chart/template digest
UAT config hash
PROD config hash
Secret reference/version metadata
Network/publishing profile
Catalog version
Policy version
Evidence manifest hash
Infrastructure plan hash


Approval không được nằm trong hash của chính bundle. Approval, deployment attempt và bổ sung evidence phải tham chiếu bundle hash từ bên ngoài; nếu manifest thay đổi thì tạo revision mới.

6. API cần có
POST   /api/v1/publishing-requests
GET    /api/v1/publishing-requests/{id}

POST   /api/v1/releases
POST   /api/v1/releases/{id}/candidates
POST   /api/v1/candidates/{id}/seal
POST   /api/v1/candidates/{id}/supersede

POST   /api/v1/assessment-runs
POST   /api/v1/assessment-runs/{id}/results
POST   /api/v1/evidence/presign
POST   /api/v1/evidence/verify

GET    /api/v1/gates/{candidate_id}
POST   /api/v1/gates/{candidate_id}/evaluate

POST   /api/v1/pentest-rounds
POST   /api/v1/pentest-rounds/{id}/findings
POST   /api/v1/pentest-rounds/{id}/complete

POST   /api/v1/approvals
POST   /api/v1/exceptions
POST   /api/v1/exceptions/{id}/close

POST   /api/v1/deployment-attempts
POST   /api/v1/deployment-attempts/{id}/complete
POST   /api/v1/deployment-attempts/{id}/rollback

GET    /api/v1/audit-events
GET    /healthz
GET    /readyz


Mọi state transition cần:

{
  "expectedStateVersion": 12,
  "eventId": "uuid",
  "idempotencyKey": "uuid",
  "actor": "user-or-service-principal",
  "subjectHash": "sha256:...",
  "reason": "Gate evaluation completed"
}


State và audit event phải ghi trong cùng transaction; notification dùng transactional outbox; callback stale hoặc replay phải bị từ chối. Đây cũng là contract đã nêu trong Application_Publishing_SA_v1.3.docx.

7. Quy tắc quyết định Gate

Ví dụ deterministic, không dùng AI quyết định:

def evaluate_gate(required_controls, results, approvals, bundle):
    blockers = []

    for control in required_controls:
        result = results.get(control.id)

        if result is None:
            blockers.append((control.id, "NOT_RUN"))
            continue

        if result.subject_hash != bundle.bundle_hash:
            blockers.append((control.id, "BUNDLE_MISMATCH"))
            continue

        if result.expired:
            blockers.append((control.id, "EVIDENCE_EXPIRED"))
            continue

        if result.status in {"FAIL", "ERROR", "NOT_RUN", "UNKNOWN"}:
            if control.blocking:
                blockers.append((control.id, result.status))

        if result.status == "NOT_APPLICABLE":
            if not control.allow_na or not result.applicability_reason:
                blockers.append((control.id, "INVALID_NA"))

    if not approvals.ism_valid:
        blockers.append(("APPROVAL", "ISM_MISSING"))

    if not approvals.owner_cab_valid:
        blockers.append(("APPROVAL", "OWNER_CAB_MISSING"))

    return {
        "decision": "BLOCKED" if blockers else "PASS",
        "blockers": blockers,
    }


AI chỉ nên dùng để:

Gợi ý workload profile.
Tóm tắt findings.
Gợi ý control applicability.
Phân tích BRD/HLD/LLD.
Đề xuất remediation.

AI không được tự đổi FAIL thành PASS, tự phê duyệt exception, gọi Vault credential hoặc tự publish.

8. Roadmap triển khai thực tế
Sprint 1: Core backend, 2 tuần
FastAPI project.
PostgreSQL schema.
Release, Candidate, Bundle.
Assessment result API.
State machine.
Audit event và transactional outbox.
OIDC với Keycloak/Entra ID.
MinIO evidence storage.
Sprint 2: Runner framework, 2 tuần
Plugin contract.
Linux runner.
Windows runner.
Docker runner.
Kubernetes runner.
Signed evidence.
Retry và timeout.
Runner không được giữ production credential.
Sprint 3: DevSecOps, 2 tuần
Gitleaks.
SAST.
Black Duck SCA.
Trivy image/IaC.
Syft SBOM.
Cosign signing.
Gate 1 aggregation.
Sprint 4: Publishing controls, 2 tuần
DNS/TLS/security headers.
ZAP DAST.
WAF/DDoS attestation.
Database checks.
EDR/SIEM checks.
Exceptions.
FAST/STANDARD/STRICT policy.
Sprint 5: Approval và production, 2 tuần
Pentest rounds.
Fix/retest loop.
ISM review.
Owner/CAB approval.
Deployment lock.
Preflight.
Post-verify.
Rollback records.
9. Việc nên làm ngay

Ưu tiên đầu tiên không phải viết thêm hàng trăm check CIS. Hãy dựng backend contract và plugin interface trước, vì nếu output của Linux, Windows, K8s và Docker không có cùng schema thì sau này portal không thể verify evidence, freshness, bundle hash hoặc trạng thái UNKNOWN.

Cấu trúc repository nên bắt đầu như sau:

publishing-assessment/
├── backend/
│   ├── app/
│   │   ├── api/
│   │   ├── models/
│   │   ├── schemas/
│   │   ├── services/
│   │   ├── policy/
│   │   ├── state_machine/
│   │   └── workers/
│   ├── alembic/
│   └── tests/
├── runners/
│   ├── runner-sdk/
│   ├── linux-cis/
│   ├── windows-cis/
│   ├── docker-cis/
│   ├── kubernetes-cis/
│   ├── source-security/
│   ├── web-security/
│   └── database-security/
├── catalog/
│   ├── controls/
│   ├── profiles/
│   ├── exceptions/
│   └── schemas/
├── deploy/
│   ├── helm/
│   ├── docker-compose/
│   └── gitlab/
└── docs/
    ├── api/
    ├── evidence-contract/
    ├── threat-model/
    └── operations/


Điểm quan trọng nhất: hãy dùng bộ CIS script vừa tạo như collector plugin, không dùng trực tiếp kết quả của nó để tự quyết định publish. Quyết định phải nằm tại backend Gate Evaluator, dựa trên catalog version, workload profile, evidence freshness, bundle hash, exception và approval authority.