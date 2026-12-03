import uuid
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional
from aegisaudit.core.model import Finding, Severity, Domain, AuditReport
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
                # Keep engine resilient
                pass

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

        return AuditReport(
            audit_id=f"audit_{uuid.uuid4().hex[:10]}",
            timestamp=datetime.now(timezone.utc),
            overall_score=overall_score,
            risk_rating=rating,
            summary=summary,
            domain_scores=domain_counts,
            findings=all_findings
        )
