# System Design Document: CloudSentinel (AegisAudit)
## Autonomous Cloud Posture & DevSecOps Compliance Auditor

**Target Ecosystem:** Cloud Security Posture Management (CSPM), AppSec & Container Infrastructure  
**Classification:** Extensible Multi-Domain Security Assessment Engine ("Google Lighthouse for Security")  
**Author:** Gaurang Purohit (Computer Science & Cybersecurity Engineer)

---

## 1. Executive Summary & Design Problem

Modern engineering teams suffer from **Security Tool Fatigue**:
* To audit a single release, a security engineer must install and run **Prowler** (for AWS), **Gitleaks** (for secrets), **Trivy** (for Docker), and **SSLyze** (for web perimeter).
* Each tool outputs disparate, incompatible formats (massive 500-page JSON files, raw text, or noisy logs).
* Developers get overwhelmed and ignore security findings; leadership cannot determine whether their release is production-ready.

CloudSentinel provides a unified, single-command security assessment engine that aggregates **Cloud Posture (AWS CIS Benchmarks)**, **Container Hardening (Docker CIS Benchmarks)**, **Secret Leaks (High-Entropy Regex)**, and **Web Perimeter (OWASP Top 10)** into an actionable **0–100 Security Posture Score** and self-contained executive compliance reports.

---

## 2. System Architecture & Extensible Plugin Pipeline

```mermaid
flowchart TD
    subgraph Inputs & Inspection Targets
        A[AWS Infrastructure Config / Boto3]
        B[Local Repositories & Git History]
        C[Dockerfiles & Compose Specs]
        D[Web & API Endpoints]
    end

    subgraph Core Audit Engine
        E[Audit Runner & Dispatcher]
        A --> E
        B --> E
        C --> E
        D --> E

        subgraph Plugin Registry
            P1[Cloud Plugin: S3 Public Access, IAM Root MFA, SG Ports]
            P2[Secrets Plugin: AWS Keys, Stripe Tokens, DB URIs]
            P3[Container Plugin: Root UID, Mutable Tags, Sockets]
            P4[Web Plugin: CSP, HSTS, X-Frame-Options, SSL Health]
        end

        E --> P1
        E --> P2
        E --> P3
        E --> P4
    end

    subgraph Normalization & Scoring
        P1 --> F[Finding Aggregator & Deduplicator]
        P2 --> F
        P3 --> F
        P4 --> F
        F --> G[0-100 Score Normalizer]
    end

    subgraph Dual Presentation Layer
        G --> H[Interactive DevSecOps Web Dashboard :8002]
        G --> I[Self-Contained Executive HTML Report]
        G --> J[CI/CD Machine-Readable JSON Export]
    end
```

---

## 3. Mathematical Scoring Model (CVSS-Weighted Normalization)

CloudSentinel normalizes all findings into a deterministic **0–100 Security Posture Score**:

$$\text{Security Score} = \max\left(0, 100 - \sum \text{Deductions}\right)$$

Where deductions are calculated based on CVSS v3.1 severity weights:
$$\text{Deductions} = (20 \times N_{\text{CRITICAL}}) + (10 \times N_{\text{HIGH}}) + (4 \times N_{\text{MEDIUM}}) + (1 \times N_{\text{LOW}})$$

### Grade Mapping & Action SLAs:
* **90 – 100:** `EXCELLENT (A+)` — Ready for production deployment.
* **75 – 89:** `GOOD (B)` — Low/Medium findings; remediate within standard 30-day sprint.
* **50 – 74:** `NEEDS ATTENTION (C)` — High findings present; remediate within 7 days.
* **< 50:** `CRITICAL RISK (F)` — **Pipeline Blocked**. Immediate 24-hour remediation required.

---

## 4. The 4 Audit Verification Domains

### Domain 1: Cloud Posture Management (CSPM)
* **S3 Bucket Public Block (`CLOUD-S3-001`):** Flags missing `BlockPublicAcls` or `BlockPublicPolicy`, preventing data exfiltration of customer records.
* **IAM Least Privilege (`CLOUD-IAM-002`):** Identifies root account missing MFA and overly permissive wildcard statements (`Action: "*"` on `Resource: "*"`).
* **Security Group Perimeter (`CLOUD-NET-003`):** Detects administrative ports (SSH 22, Postgres 5432, Redis 6379) exposed to `0.0.0.0/0`.

### Domain 2: Secret & High-Entropy Token Scanner
* Scans repositories using high-precision regex and Shannon entropy to catch:
  * AWS Access Key IDs (`AKIA[0-9A-Z]{16}`)
  * Stripe Live Secret API Keys (`sk_live_...`)
  * Database connection passwords in URIs (`postgres://user:password@...`)
  * Cryptographic Private Keys (`-----BEGIN RSA/OPENSSH PRIVATE KEY-----`)

### Domain 3: Docker & Container Hardening
* **Default Root Execution (`CONT-DOC-001`):** Flags containers running as root (UID 0) to eliminate container-escape host compromise.
* **Daemon Socket Exposure:** Flags mounting `/var/run/docker.sock`.
* **Mutable Tags:** Enforces pinned immutable versions over mutable `:latest`.

### Domain 4: Web Perimeter & Security Headers
* **Content-Security-Policy (`WEB-HDR-001`):** Restricts unauthorized script execution to mitigate Cross-Site Scripting (XSS).
* **Anti-Clickjacking & HSTS:** Enforces `X-Frame-Options` and `Strict-Transport-Security`.
* **SSL Certificate Health (`WEB-SSL-002`):** Flags expired certificates and certificates expiring in <30 days.

---

## 5. Automated CI/CD Gating & Remediation Engine

CloudSentinel integrates directly into GitHub Actions or GitLab CI:

```bash
# Automated Pull-Request Security Gate
python aegisaudit/cli.py --path . --cloud-config aws_infra.json --html-out report.html
# Exit Code = 1 if any CRITICAL finding is detected (Blocks deployment)
# Exit Code = 0 if security baseline passes
```

Every finding outputs an exact copy-paste CLI remediation command (e.g., `aws s3api put-public-access-block...`), cutting developer remediation time from hours to seconds.

---

## 6. Performance & SLA Targets

* **Full Audit Execution Speed:** $\le 500\text{ ms}$ for standard repository & cloud config
* **Memory Footprint:** $\le 45\text{ MB}$ RAM
* **False Positive Filtering:** Built-in heuristics ignoring documentation example keys (`AKIAIOSFODNN7EXAMPLE`)
* **Zero External Network Dependencies:** $100\%$ local and offline capable
