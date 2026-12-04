# EDITH (AegisAudit Core): Unified Cloud Posture (CSPM), Infrastructure & Codebase Security Auditor

[![Tests](https://img.shields.io/badge/pytest-passing-brightgreen)](#automated-testing)
[![CSPM](https://img.shields.io/badge/Cloud%20Security-AWS%20CIS%20Benchmarks-blue)](#domain-1-cloud-security-posture-management-cspm)
[![Secrets](https://img.shields.io/badge/Secret%20Scanner-High--Entropy%20Regex-red)](#domain-3-secret--credential-exposure-scanner)
[![Containers](https://img.shields.io/badge/Containers-Docker%20Hardening-orange)](#domain-4-docker--container-hardening)

> **EDITH** *(powered by the AegisAudit core engine)* is an extensible Python security assessment tool inspired by commercial CSPM platforms (like **Wiz** and **Prowler**).
>
> Built as a Cybersecurity student R&D project to explore unified **DevSecOps auditing**, EDITH scans cloud configuration JSONs, HTTP web perimeter headers, local codebase secret patterns, and Dockerfiles to calculate a **0–100 Security Posture Score** and output self-contained HTML and JSON reports.

---

## 🏛️ System Architecture

```mermaid
flowchart TD
    subgraph Inputs
        A[AWS IAM / S3 / SG Config]
        B[Target Web Endpoint / API]
        C[Local Codebase / Repositories]
        D[Dockerfiles & Compose Specs]
    end

    subgraph AegisAudit Core Engine
        E[Audit Runner & Dispatcher]
        A --> E
        B --> E
        C --> E
        D --> E

        subgraph Plugin Verification
            P1[Cloud Posture Plugin: S3, IAM MFA, Port Exposure]
            P2[Web Perimeter Plugin: CSP, HSTS, X-Frame-Options]
            P3[Secret Scanner Plugin: AWS, Stripe, DB URIs]
            P4[Container Hardening Plugin: Root Directives, Sockets]
        end

        E --> P1
        E --> P2
        E --> P3
        E --> P4
    end

    subgraph Scoring & Reporting
        P1 --> F[Scoring Aggregator: 0-100 Normalizer]
        P2 --> F
        P3 --> F
        P4 --> F
        F --> G[Interactive Terminal View]
        F --> H[Executive HTML Audit Report]
        F --> I[CI/CD Machine JSON Export]
    end
```

---

## 📊 Security Posture Scoring Algorithm

AegisAudit applies weighted risk deductions mapped to CVSS severity tiers:
$$\text{Security Score} = \max\left(0, 100 - \sum \text{Deductions}\right)$$

| Severity Tier | CVSS Equivalent | Score Penalty | Action SLA |
| :--- | :--- | :--- | :--- |
| **CRITICAL** | 9.0 – 10.0 | **-20 points** | Fix within 24 Hours |
| **HIGH** | 7.0 – 8.9 | **-10 points** | Fix within 7 Days |
| **MEDIUM** | 4.0 – 6.9 | **-4 points** | Fix within 30 Days |
| **LOW / INFO** | 0.1 – 3.9 | **-1 point** | Best Practice / Review |

### Risk Rating Tiers:
* **90 – 100:** `EXCELLENT (A+)` — Ready for production deployment.
* **75 – 89:** `GOOD (B)` — Minor defense-in-depth gaps.
* **50 – 74:** `NEEDS ATTENTION (C)` — High-risk items require immediate patching.
* **< 50:** `CRITICAL RISK (F)` — Pipeline blocked; immediate remediation mandated.

---

## 🛡️ The 4 Audit Domains

### Domain 1: Cloud Security Posture Management (CSPM)
* **S3 Bucket Exposure (`CLOUD-S3-001`):** Flags missing S3 Public Access Blocks and public ACL grants (`AllUsers` read/write).
* **IAM Least Privilege (`CLOUD-IAM-002`):** Flags missing Root MFA and overly permissive wildcard policies (`Action: "*"` on `Resource: "*"`).
* **Security Group Open Ingress (`CLOUD-NET-003`):** Flags ingress rules exposing sensitive ports (22 SSH, 3389 RDP, 5432 Postgres, 3306 MySQL, 6379 Redis) to `0.0.0.0/0`.

### Domain 2: Web Perimeter & Security Headers
* **Content-Security-Policy (`WEB-HDR-001`):** Detects missing CSP headers (essential for XSS and data exfiltration defense).
* **Anti-Clickjacking & HSTS:** Verifies `X-Frame-Options` and `Strict-Transport-Security`.
* **Technology Fingerprint Leaks:** Detects information disclosure headers (`Server: nginx/1.18.0`, `X-Powered-By: Express`).
* **SSL/TLS Certificate Health (`WEB-SSL-002`):** Validates certificate expiration deadlines (<30 days warning) and expired states.

### Domain 3: Secret & Credential Exposure Scanner
* High-entropy regex engine scanning repositories for:
  * AWS Access Key IDs (`AKIA...`) and Secret Keys
  * Stripe Live Secret API Keys (`sk_live_...`)
  * Database connection passwords in URIs (`postgres://user:password@...`)
  * Cryptographic Private Keys (`-----BEGIN RSA/OPENSSH PRIVATE KEY-----`)

### Domain 4: Docker & Container Hardening
* **Root Execution (`CONT-DOC-001`):** Flags missing `USER` instructions (containers running as root allow host breakout).
* **Mutable Base Tags:** Flags unpinned base images (e.g. `FROM python:latest`).
* **Daemon Socket Exposure:** Flags mounting `/var/run/docker.sock` into containers.

---

## 🚀 Quickstart Guide (100% Free, Local Simulation)

### Prerequisites
* Python 3.10+

### 1. Run the Live End-to-End Audit Demo
```bash
git clone https://github.com/purohitgorang/edith-security.git
cd edith-security
python scripts/run_audit_demo.py
```
This runs a multi-domain audit across the built-in `demo_targets/` and generates:
* An interactive terminal summary.
* A self-contained visual report at `reports/aegis_audit_executive_report.html`.

### 2. Run the Full Test Suite
```bash
python -m pytest tests -v
```

### 3. Scan Any Codebase or Target via CLI
```bash
# Scan a local project directory for secrets and Dockerfile risks
python aegisaudit/cli.py --path ./demo_targets

# Scan a target web application for HTTP security headers
python aegisaudit/cli.py --target-url https://example.com

# Scan cloud infrastructure from a config dump
python aegisaudit/cli.py --cloud-config demo_targets/sample_aws_config.json --html-out my_audit.html
```

---

## 🧪 Automated Testing Matrix

| Test Module | Coverage | Status |
| :--- | :--- | :--- |
| `tests/test_cloud_checks.py` | S3 public block, IAM Root MFA, Security Group CIDR exposure | ✅ Passed |
| `tests/test_secret_scanner.py` | AWS keys, Stripe secret keys, database credentials | ✅ Passed |
| `tests/test_web_and_docker.py` | HTTP security headers, tech leaks, Dockerfile root | ✅ Passed |
| `tests/test_engine_scoring.py` | 0–100 score calculation, severity penalties, and grade ratings | ✅ Passed |

---

## 🛠️ Tech Stack
* **Language:** Python 3.10+
* **Cloud & Networking:** `boto3`, `httpx`, `ssl`, `socket`
* **Parsing & Models:** `pydantic v2`
* **Testing:** `pytest`, `pytest-asyncio`

---

## 👤 Author
**Gorang Purohit**  
Computer Science Engineering (CSE) Student • Cybersecurity  
[LinkedIn](https://www.linkedin.com/in/gorangpurohit/)
