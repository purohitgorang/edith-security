from typing import List, Dict, Any
from aegisaudit.plugins.base import BaseCheck
from aegisaudit.core.model import Finding, Severity, Domain


class HTTPHeadersSecurityCheck(BaseCheck):
    rule_id = "WEB-HDR-001"
    rule_name = "HTTP Security Headers & Information Disclosure Audit"
    domain = Domain.WEB_PERIMETER
    severity = Severity.MEDIUM
    compliance_framework = "OWASP Secure Headers Project"

    async def run(self, context: Dict[str, Any]) -> List[Finding]:
        findings = []
        headers = context.get("headers")
        target_url = context.get("target_url")

        # Skip check if no web target or headers were supplied
        if not headers and not target_url:
            return findings

        headers = headers or {}
        target_url = target_url or "http://target"

        # Lowercase headers for consistent checking
        h_lower = {k.lower(): v for k, v in headers.items()}

        # 0. Plain HTTP Transport Check (non-localhost)
        if target_url.startswith("http://") and not any(h in target_url for h in ("localhost", "127.0.0.1")):
            findings.append(Finding(
                id=f"{self.rule_id}-http-cleartext",
                rule_name=self.rule_name,
                domain=self.domain,
                severity=Severity.HIGH,
                title="Unencrypted HTTP Transport (HTTPS Not Enforced)",
                description="Endpoint is served over plaintext HTTP, exposing session cookies, credentials, and payloads to interception.",
                resource=target_url,
                remediation="Enforce HTTPS via TLS 1.2+ and configure an automatic HTTP-to-HTTPS 301 redirect.",
                compliance_framework="OWASP Top 10 A02: Cryptographic Failures"
            ))

        # 1. Content-Security-Policy (CSP)
        if "content-security-policy" not in h_lower:
            findings.append(Finding(
                id=f"{self.rule_id}-csp",
                rule_name=self.rule_name,
                domain=self.domain,
                severity=Severity.HIGH,
                title="Missing Content-Security-Policy (CSP) Header",
                description="Without CSP, the browser cannot restrict unauthorized JavaScript execution, drastically increasing XSS and data exfiltration vulnerability.",
                resource=target_url,
                remediation="Add header: Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none';",
                compliance_framework=self.compliance_framework
            ))

        # 2. Strict-Transport-Security (HSTS)
        if "strict-transport-security" not in h_lower and target_url.startswith("https"):
            findings.append(Finding(
                id=f"{self.rule_id}-hsts",
                rule_name=self.rule_name,
                domain=self.domain,
                severity=Severity.MEDIUM,
                title="Missing Strict-Transport-Security (HSTS) Header",
                description="HSTS forces browsers to connect only via HTTPS, mitigating SSL-stripping and man-in-the-middle attacks.",
                resource=target_url,
                remediation="Add header: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
                compliance_framework=self.compliance_framework
            ))

        # 3. Anti-Clickjacking: X-Frame-Options
        if "x-frame-options" not in h_lower and "frame-ancestors" not in h_lower.get("content-security-policy", ""):
            findings.append(Finding(
                id=f"{self.rule_id}-xframe",
                rule_name=self.rule_name,
                domain=self.domain,
                severity=Severity.MEDIUM,
                title="Missing Anti-Clickjacking Header (X-Frame-Options)",
                description="The application does not restrict iframe embedding, allowing attackers to overlay invisible frames and hijack user clicks.",
                resource=target_url,
                remediation="Add header: X-Frame-Options: DENY (or SAMEORIGIN)",
                compliance_framework=self.compliance_framework
            ))

        # 4. MIME-Sniffing: X-Content-Type-Options
        if h_lower.get("x-content-type-options") != "nosniff":
            findings.append(Finding(
                id=f"{self.rule_id}-nosniff",
                rule_name=self.rule_name,
                domain=self.domain,
                severity=Severity.LOW,
                title="Missing X-Content-Type-Options: nosniff",
                description="Prevents MIME-type confusion attacks where browsers execute malicious scripts disguised as images or text.",
                resource=target_url,
                remediation="Add header: X-Content-Type-Options: nosniff",
                compliance_framework=self.compliance_framework
            ))

        # 5. Information Disclosure (X-Powered-By / Server)
        for leak in ["x-powered-by", "server"]:
            if leak in h_lower:
                val = h_lower[leak]
                display_leak = "X-Powered-By" if "powered" in leak else "Server"
                findings.append(Finding(
                    id=f"{self.rule_id}-leak-{leak}",
                    rule_name=self.rule_name,
                    domain=self.domain,
                    severity=Severity.LOW,
                    title=f"Server Technology Fingerprint Leak ({display_leak}: {val})",
                    description=f"Server exposes internal tech stack details ({val}), aiding attackers in fingerprinting version-specific vulnerabilities.",
                    resource=target_url,
                    remediation=f"Disable header emission in reverse proxy or web server config (e.g. app.disable('x-powered-by')).",
                    compliance_framework="OWASP Top 10 A05: Security Misconfiguration"
                ))

        return findings
