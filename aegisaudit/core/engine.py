import uuid
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional
from aegisaudit.core.model import AttackPath, AuditReport, Domain, Finding, Severity
from aegisaudit.plugins.cloud import (
    S3PublicAccessCheck,
    IAMRootMFAAndWildcardCheck,
    SecurityGroupOpenIngressCheck
)
from aegisaudit.plugins.web import (
    HTTPHeadersSecurityCheck,
    SSLCertificateCheck
)
from aegisaudit.plugins.secrets import SecretExposureCheck
from aegisaudit.plugins.containers import DockerfileHardeningCheck


class AuditEngine:

    def __init__(self):
        self.all_checks = [
            # Cloud Posture
            S3PublicAccessCheck(),
            IAMRootMFAAndWildcardCheck(),
            SecurityGroupOpenIngressCheck(),
            # Web Perimeter
            HTTPHeadersSecurityCheck(),
            SSLCertificateCheck(),
            # Secrets
            SecretExposureCheck(),
            # Containers
            DockerfileHardeningCheck()
        ]

    async def run_audit(
        self,
        cloud_context: Optional[Dict[str, Any]] = None,
        web_context: Optional[Dict[str, Any]] = None,
        scan_path: str = ".",
        domains: Optional[List[Domain]] = None
    ) -> AuditReport:
        all_findings: List[Finding] = []

        # Prepare unified execution contexts
        c_ctx = cloud_context or {}
        w_ctx = web_context or {}
        s_ctx = {"scan_path": scan_path}
        if "file_contents" in c_ctx:
            s_ctx["file_contents"] = c_ctx["file_contents"]
        cnt_ctx = {"scan_path": scan_path}
        if "dockerfile_content" in c_ctx:
            cnt_ctx["dockerfile_content"] = c_ctx["dockerfile_content"]

        warnings: List[str] = []

        for check in self.all_checks:
            if domains and check.domain not in domains:
                continue

            try:
                if check.domain == Domain.CLOUD_POSTURE:
                    findings = await check.run(c_ctx)
                elif check.domain == Domain.WEB_PERIMETER:
                    findings = await check.run(w_ctx)
                elif check.domain == Domain.SECRET_LEAKS:
                    findings = await check.run(s_ctx)
                elif check.domain == Domain.CONTAINER_HARDENING:
                    findings = await check.run(cnt_ctx)
                else:
                    findings = []

                all_findings.extend(findings)
            except Exception as e:
                warnings.append(f"{check.__class__.__name__}: {e}")

        # Calculate Summary & Score
        summary = {
            "CRITICAL": sum(1 for f in all_findings if f.severity == Severity.CRITICAL),
            "HIGH": sum(1 for f in all_findings if f.severity == Severity.HIGH),
            "MEDIUM": sum(1 for f in all_findings if f.severity == Severity.MEDIUM),
            "LOW": sum(1 for f in all_findings if f.severity == Severity.LOW),
            "TOTAL": len(all_findings)
        }

        # Calculate 0-100 Score
        # Deductions: Critical: -20, High: -10, Medium: -4, Low: -1
        deductions = (
            summary["CRITICAL"] * 20 +
            summary["HIGH"] * 10 +
            summary["MEDIUM"] * 4 +
            summary["LOW"] * 1
        )
        overall_score = max(0, min(100, 100 - deductions))

        if overall_score >= 90:
            rating = "EXCELLENT (A+)"
        elif overall_score >= 75:
            rating = "GOOD (B)"
        elif overall_score >= 50:
            rating = "NEEDS ATTENTION (C)"
        else:
            rating = "CRITICAL RISK (F)"

        # Domain breakdown
        domain_counts = {}
        for d in Domain:
            domain_counts[d.value] = sum(1 for f in all_findings if f.domain == d)

        attack_paths = self._detect_attack_paths(all_findings)

        return AuditReport(
            audit_id=f"audit_{uuid.uuid4().hex[:10]}",
            timestamp=datetime.now(timezone.utc),
            overall_score=overall_score,
            risk_rating=rating,
            summary=summary,
            domain_scores=domain_counts,
            findings=all_findings,
            attack_paths=attack_paths,
            warnings=warnings
        )

    @staticmethod
    def _detect_attack_paths(findings: List[Finding]) -> List[AttackPath]:
        """Correlate multi-domain findings into Wiz-style toxic combination attack paths."""
        paths: List[AttackPath] = []
        by_dom = {d: [f for f in findings if f.domain == d] for d in Domain}

        sec_crit = [
            f for f in by_dom[Domain.SECRET_LEAKS]
            if "AWS" in f.title or f.severity == Severity.CRITICAL
        ]
        cloud_priv = [f for f in by_dom[Domain.CLOUD_POSTURE] if f.severity in (Severity.CRITICAL, Severity.HIGH)]
        if sec_crit and cloud_priv:
            linked = sec_crit[:2] + cloud_priv[:2]
            paths.append(AttackPath(
                id="PATH-CLOUD-TAKEOVER",
                title="Toxic Combination: Leaked AWS Credentials + Permissive Cloud Posture",
                severity=Severity.CRITICAL,
                summary="Hardcoded AWS keys in the codebase combined with open cloud permissions (S3/IAM/SG) create a direct cloud account takeover path.",
                domains=[Domain.SECRET_LEAKS.value, Domain.CLOUD_POSTURE.value],
                finding_ids=[f.id for f in linked],
                remediation="1) Rotate exposed AWS keys immediately. 2) Enable Root MFA and block public S3/Security Group ingress."
            ))

        sock_or_priv = [f for f in by_dom[Domain.CONTAINER_HARDENING] if f.severity == Severity.CRITICAL]
        root_exec = [f for f in by_dom[Domain.CONTAINER_HARDENING] if "Root" in f.title]
        if sock_or_priv and root_exec:
            linked = sock_or_priv[:2] + root_exec[:1]
            paths.append(AttackPath(
                id="PATH-HOST-ESCAPE",
                title="Toxic Combination: Root Container + Privileged/Docker Socket Host Escape",
                severity=Severity.CRITICAL,
                summary="A container running as UID 0 with docker.sock or privileged access allows trivial container-to-host root escalation.",
                domains=[Domain.CONTAINER_HARDENING.value],
                finding_ids=[f.id for f in linked],
                remediation="Remove docker.sock / privileged mode and switch Dockerfile execution to a non-root USER."
            ))

        web_gaps = [f for f in by_dom[Domain.WEB_PERIMETER] if f.severity in (Severity.CRITICAL, Severity.HIGH)]
        if web_gaps and by_dom[Domain.SECRET_LEAKS]:
            linked = web_gaps[:1] + by_dom[Domain.SECRET_LEAKS][:1]
            paths.append(AttackPath(
                id="PATH-WEB-CRED",
                title="Exposed Web Perimeter + Hardcoded Credentials in Repo",
                severity=Severity.HIGH,
                summary="Weak web perimeter controls (missing CSP/HTTPS) alongside committed secrets increase credential compromise blast radius.",
                domains=[Domain.WEB_PERIMETER.value, Domain.SECRET_LEAKS.value],
                finding_ids=[f.id for f in linked],
                remediation="Enforce HTTPS + CSP headers on the endpoint and migrate repository credentials to a secret manager."
            ))

        return paths
