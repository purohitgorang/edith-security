# EDITH (AegisAudit) — Operator & Learning Manual

> **Status:** Under Development (`v0.2.0-dev`)  
> **Web Console:** `http://127.0.0.1:8013`  
> **Repository:** `13-aegis-audit`

---

## 1. What EDITH Does
EDITH is an asynchronous multi-domain security posture auditor. Instead of running four separate tools, it inspects four security domains in one pass, calculates a deterministic `0–100` posture score, ranks risks from `CRITICAL` to `LOW`, and gives copy-paste remediation commands.

| Domain | Rules Checked | What It Reads |
|---|---|---|
| `CLOUD_POSTURE` | Public S3 buckets/ACLs, Root MFA disabled, IAM wildcard `*:*` policies, Security Groups open (`0.0.0.0/0` on SSH `22`, DB ports, or `-1` all-traffic rules) | AWS config JSON (`demo_targets/sample_aws_config.json` or custom JSON) |
| `SECRET_LEAKS` | Hardcoded AWS keys (`AKIA...`), OpenAI/LLM keys (`sk-...`), high-entropy tokens (`>= 3.7` bits/char), DB connection URIs with passwords, API tokens | Local files inside `--path` (automatically skipping `.git`, `.venv`, `node_modules`) |
| `CONTAINER_HARDENING` | Exposed `/var/run/docker.sock`, explicit `USER root`, missing non-root `USER`, mutable `:latest` base image, `docker-compose.yml` (`privileged: true`, `network_mode: host`, `0.0.0.0` port binds) | `Dockerfile`s & `docker-compose*.yml` inside `--path` |
| `WEB_PERIMETER` | Unencrypted `http://` URLs (`HIGH`), missing `Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options`, `X-Content-Type-Options`, server banner leaks (`Server`, `X-Powered-By`), async SSL/TLS expiry check | Live `--target-url` HTTP headers & TLS handshake on port `443` |

---

## 2. Correlated Attack Paths (Toxic Combinations)
Beyond single findings, EDITH correlates cross-domain weaknesses into realistic exploit chains:
- **`PATH-CLOUD-TAKEOVER`**: Public cloud ingress or S3 exposure + leaked cloud/LLM secrets in repo -> external credential abuse & lateral movement.
- **`PATH-HOST-ESCAPE`**: Exposed `docker.sock` or privileged container + leaked repository secret -> full host breakout & credential theft.
- **`PATH-WEB-CRED`**: Missing CSP / cleartext HTTP (`WEB_PERIMETER`) + hardcoded repository secrets (`SECRET_LEAKS`) -> elevated session hijack or credential exposure risk.

Any plugin error is surfaced as a non-silent **Scanner Telemetry Warning** banner instead of returning a false clean pass.

## 2. How the 0–100 Posture Score Works
Every scan starts at **100** and subtracts points per finding:

- **CRITICAL:** `-20` pts *(public S3, root MFA off, open `0.0.0.0/0` ports, mounted `docker.sock`, expired SSL, leaked credentials)*
- **HIGH:** `-10` pts *(IAM wildcard `*:*`, missing CSP, container running as root, SSL handshake failure)*
- **MEDIUM:** `-4` pts *(missing HSTS or `X-Frame-Options`, `:latest` Docker tag, SSL expiring soon)*
- **LOW:** `-1` pt *(missing `nosniff`, server fingerprint headers)*

**Grades:** `90–100` = **EXCELLENT (A+)** · `75–89` = **GOOD (B)** · `50–74` = **NEEDS ATTENTION (C)** · `0–49` = **CRITICAL RISK (F)**

---

## 3. Using the Web Console (`http://127.0.0.1:8013`)

### Launch the Server
```powershell
cd C:\Users\Animesh\Projects\13-aegis-audit
python -m uvicorn aegisaudit.web:app --host 127.0.0.1 --port 8013
```
Open **`http://127.0.0.1:8013`** in your browser.

### Reading the Home Screen
1. **Security Posture Card (Top Left):** Shows your `0–100` score, letter grade, proportional severity bar, and clickable `Critical / High / Medium / Low` filter counts.
2. **Priority Fix First Card (Top Right):** Highlights the single highest-impact finding and how many score points fixing it recovers (`+20 posture pts`). Click **View Remediation** to jump straight to it.
3. **Domain Tabs & Search:** Filter across `All`, `Cloud`, `Secrets`, `Containers`, and `Web`, or search by keyword/resource name.
4. **Findings List:** Sorted `CRITICAL → HIGH → MEDIUM → LOW`. Click any row to expand its description, compliance framework, and copy-paste **Remediation** box with a **Copy** button.
5. **Export:** Click **Export** in the top bar to open/save the self-contained Executive HTML report (or hit `/api/export/json` for JSON).

### Scanning Your Own Target (Not Just Demo Data)
1. Click **Target** in the top bar to open the slide-over drawer.
2. Switch from **Demo Baseline** to **Custom Target**.
3. Pick a **Real-World Quick Preset** (`Drone Hawk + Portfolio`, `Live Portfolio Only`, or `EDITH Repo + Localhost`) **or** fill in any combination of:
   - **Live Website URL** (e.g. `https://example.com`) — checks real HTTP headers & TLS certificate.
   - **Local Directory / Repo Path** (e.g. `C:\Users\Animesh\Projects\04-dronewatch`) — scans for secrets, `Dockerfile`s, and `docker-compose*.yml`.
   - **AWS Infrastructure JSON** — paste an S3/IAM/Security Group config JSON.
4. Uncheck any domain you want to skip, then click **Run Audit Now**.

---

## 4. Using the CLI (`aegisaudit.cli`)

### A. Run Against Included Demo Targets
```powershell
cd C:\Users\Animesh\Projects\13-aegis-audit
python -m aegisaudit.cli --path demo_targets --cloud-config demo_targets\sample_aws_config.json --html-out reports\demo_audit.html --json-out reports\demo_audit.json
```

### B. Audit a Live Website (Web Headers + SSL)
```powershell
python -m aegisaudit.cli --target-url https://example.com --domain WEB_PERIMETER --html-out reports\web_audit.html
```

### C. Audit Your Own Codebase for Secrets & Docker Issues
```powershell
python -m aegisaudit.cli --path C:\path\to\your\repo --domain SECRET_LEAKS CONTAINER_HARDENING
```

### D. CI/CD Gate Behavior
The CLI automatically exits with **code `1`** if any `CRITICAL` finding is detected (and `0` otherwise), so you can drop it into GitHub Actions or pre-merge checks to block insecure builds.

---

## 5. Running the Demo Script & Unit Tests
```powershell
cd C:\Users\Animesh\Projects\13-aegis-audit

# Standalone scripted demo (writes reports/aegis_audit_executive_report.*)
python scripts\run_audit_demo.py

# Unit test suite across cloud, secrets, web, docker, and scoring
pytest
```
