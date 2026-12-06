import os
import re
from pathlib import Path
from typing import List, Dict, Any
from aegisaudit.plugins.base import BaseCheck
from aegisaudit.core.model import Finding, Severity, Domain


IGNORED_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache", "reports"}
COMPOSE_NAMES = {"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}


class DockerfileHardeningCheck(BaseCheck):
    rule_id = "CONT-DOC-001"
    rule_name = "Dockerfile & Compose Configuration Hardening"
    domain = Domain.CONTAINER_HARDENING
    severity = Severity.HIGH
    compliance_framework = "CIS Docker Benchmark 4.1 & 4.6"

    async def run(self, context: Dict[str, Any]) -> List[Finding]:
        findings = []
        scan_path = context.get("scan_path", ".")
        target_path = Path(scan_path)

        dockerfiles_to_check = []
        compose_to_check = []

        # If direct content provided in context
        if "dockerfile_content" in context:
            self._audit_dockerfile("Dockerfile", context["dockerfile_content"], findings)
            return findings

        if target_path.is_file():
            lname = target_path.name.lower()
            if "dockerfile" in lname:
                dockerfiles_to_check.append(target_path)
            elif lname in COMPOSE_NAMES or "docker-compose" in lname:
                compose_to_check.append(target_path)
        elif target_path.is_dir():
            for root, dirs, files in os.walk(target_path):
                dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
                for f in files:
                    lf = f.lower()
                    if lf == "dockerfile" or lf.endswith(".dockerfile"):
                        dockerfiles_to_check.append(Path(root) / f)
                    elif lf in COMPOSE_NAMES or (lf.startswith("docker-compose") and lf.endswith((".yml", ".yaml"))):
                        compose_to_check.append(Path(root) / f)

        for df_path in dockerfiles_to_check:
            try:
                with open(df_path, "r", encoding="utf-8", errors="ignore") as f:
                    self._audit_dockerfile(str(df_path), f.read(), findings)
            except Exception:
                pass

        for cmp_path in compose_to_check:
            try:
                with open(cmp_path, "r", encoding="utf-8", errors="ignore") as f:
                    self._audit_compose(str(cmp_path), f.read(), findings)
            except Exception:
                pass

        return findings

    def _audit_compose(self, filepath: str, content: str, findings: List[Finding]) -> None:
        for line_num, raw_line in enumerate(content.splitlines(), 1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            low = line.lower()
            if re.match(r"^privileged:\s*true\b", low):
                findings.append(Finding(
                    id=f"{self.rule_id}-compose-privileged-{line_num}",
                    rule_name="Privileged Container Mode",
                    domain=self.domain,
                    severity=Severity.CRITICAL,
                    title=f"Compose Enables 'privileged: true' in {os.path.basename(filepath)}",
                    description=f"Line {line_num} grants full Linux host capabilities and device access to the container.",
                    resource=f"{filepath}:{line_num}",
                    remediation="Remove 'privileged: true' and grant only minimal Linux capabilities with cap_add if required.",
                    compliance_framework="CIS Docker Benchmark 5.4"
                ))
            if "/var/run/docker.sock" in low:
                findings.append(Finding(
                    id=f"{self.rule_id}-compose-sock-{line_num}",
                    rule_name="Docker Daemon Socket Mount",
                    domain=self.domain,
                    severity=Severity.CRITICAL,
                    title=f"Compose Mounts Host Docker Socket in {os.path.basename(filepath)}",
                    description=f"Line {line_num} mounts /var/run/docker.sock, giving the container root-equivalent control over the host.",
                    resource=f"{filepath}:{line_num}",
                    remediation="Remove the docker.sock volume mount or route through a restricted read-only socket proxy.",
                    compliance_framework="CIS Docker Benchmark 5.31"
                ))
            if re.match(r"^network_mode:\s*['\"]?host['\"]?", low):
                findings.append(Finding(
                    id=f"{self.rule_id}-compose-hostnet-{line_num}",
                    rule_name="Host Network Namespace Sharing",
                    domain=self.domain,
                    severity=Severity.HIGH,
                    title=f"Compose Uses 'network_mode: host' in {os.path.basename(filepath)}",
                    description=f"Line {line_num} disables container network isolation, exposing host interfaces directly.",
                    resource=f"{filepath}:{line_num}",
                    remediation="Use an isolated bridge network and publish only required ports.",
                    compliance_framework="CIS Docker Benchmark 5.9"
                ))
            if re.search(r"0\.0\.0\.0:\d+:\d+", low):
                findings.append(Finding(
                    id=f"{self.rule_id}-compose-bind-all-{line_num}",
                    rule_name="Wildcard Host Port Binding",
                    domain=self.domain,
                    severity=Severity.MEDIUM,
                    title=f"Compose Binds Service to 0.0.0.0 in {os.path.basename(filepath)}",
                    description=f"Line {line_num} exposes container port on all host interfaces (0.0.0.0).",
                    resource=f"{filepath}:{line_num}",
                    remediation="Bind internal services to 127.0.0.1 (e.g. '127.0.0.1:8080:8080') behind a reverse proxy.",
                    compliance_framework="CIS Docker Benchmark 5.13"
                ))

    def _audit_dockerfile(self, filepath: str, content: str, findings: List[Finding]) -> None:
        lines = content.splitlines()

        has_user_directive = False
        has_healthcheck = False

        for line_num, raw_line in enumerate(lines, 1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue

            # 1. Check for unpinned :latest tag
            if re.match(r"^FROM\s+[\w\./-]+:latest", line, re.IGNORECASE):
                findings.append(Finding(
                    id=f"{self.rule_id}-unpinned-latest-{line_num}",
                    rule_name="Unpinned Container Base Image (:latest)",
                    domain=self.domain,
                    severity=Severity.MEDIUM,
                    title="Dockerfile Uses Mutable ':latest' Base Image",
                    description=f"Line {line_num} ('{line}') specifies the mutable ':latest' tag, creating non-deterministic builds.",
                    resource=f"{filepath}:{line_num}",
                    remediation="Pin base images to an exact version tag or immutable SHA-256 digest (e.g. 'python:3.10.11-slim').",
                    compliance_framework="CIS Docker Benchmark 4.3"
                ))

            # 2. Check for root or custom user directive
            if re.match(r"^USER\s+", line, re.IGNORECASE):
                user_val = line.split()[1].strip()
                if user_val in ("root", "0"):
                    findings.append(Finding(
                        id=f"{self.rule_id}-explicit-root-{line_num}",
                        rule_name="Explicit Root Execution",
                        domain=self.domain,
                        severity=Severity.HIGH,
                        title="Container Explicitly Configured to Run as Root",
                        description=f"Line {line_num} explicitly declares 'USER root', allowing container-breakout escalation.",
                        resource=f"{filepath}:{line_num}",
                        remediation="Create a dedicated unprivileged user (e.g. 'RUN useradd -m appuser && USER appuser').",
                        compliance_framework="CIS Docker Benchmark 4.1"
                    ))
                else:
                    has_user_directive = True

            # 3. Check for mounting docker.sock in RUN commands
            if "/var/run/docker.sock" in line:
                findings.append(Finding(
                    id=f"{self.rule_id}-docker-sock-{line_num}",
                    rule_name="Docker Daemon Socket Exposure",
                    domain=self.domain,
                    severity=Severity.CRITICAL,
                    title="Exposed Host Docker Socket (/var/run/docker.sock)",
                    description="Mounting the Docker daemon socket gives the container full root control over the host OS.",
                    resource=f"{filepath}:{line_num}",
                    remediation="Remove docker.sock mounts and use Docker API proxies or unprivileged sidecars.",
                    compliance_framework="CIS Docker Benchmark 5.31"
                ))

            if line.upper().startswith("HEALTHCHECK"):
                has_healthcheck = True

        # If finished reading Dockerfile and never specified a non-root USER
        if not has_user_directive:
            findings.append(Finding(
                id=f"{self.rule_id}-missing-user-directive",
                rule_name="Default Root Execution",
                domain=self.domain,
                severity=Severity.HIGH,
                title="Dockerfile Lacks Unprivileged 'USER' Directive (Defaults to Root)",
                description=f"File '{os.path.basename(filepath)}' does not specify a non-root USER. By default, processes run with root UID 0.",
                resource=filepath,
                remediation="Add 'RUN useradd -u 10001 appuser && USER appuser' before CMD/ENTRYPOINT instructions.",
                compliance_framework="CIS Docker Benchmark 4.1"
            ))
