import asyncio
import ssl
import socket
from datetime import datetime, timezone
from typing import List, Dict, Any
from aegisaudit.plugins.base import BaseCheck
from aegisaudit.core.model import Finding, Severity, Domain


def _fetch_cert_sync(host: str, port: int) -> Dict[str, Any]:
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=3.0) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            return ssock.getpeercert()


class SSLCertificateCheck(BaseCheck):
    rule_id = "WEB-SSL-002"
    rule_name = "SSL/TLS Certificate Validity & Expiration Audit"
    domain = Domain.WEB_PERIMETER
    severity = Severity.HIGH
    compliance_framework = "NIST SP 800-52 Rev 2"

    async def run(self, context: Dict[str, Any]) -> List[Finding]:
        findings = []
        host = context.get("target_host")
        port = context.get("target_port", 443)

        # Allow passing mock cert data for testing
        cert_data = context.get("ssl_cert_data")

        if not cert_data and host:
            try:
                cert_data = await asyncio.to_thread(_fetch_cert_sync, host, port)
            except Exception as e:
                # Host may not have SSL or is unreachable
                findings.append(Finding(
                    id=f"{self.rule_id}-handshake-failed",
                    rule_name=self.rule_name,
                    domain=self.domain,
                    severity=Severity.HIGH,
                    title=f"SSL/TLS Handshake Failed for {host}:{port}",
                    description=f"Could not establish secure TLS connection: {str(e)}",
                    resource=f"https://{host}:{port}",
                    remediation="Verify that the port is listening for TLS and has a valid, non-self-signed certificate installed.",
                    compliance_framework=self.compliance_framework
                ))
                return findings

        if cert_data:
            not_after_str = cert_data.get("notAfter")
            if not_after_str:
                # SSL date format: 'May 10 12:00:00 2026 GMT'
                try:
                    exp_date = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    now = datetime.now(timezone.utc)
                    days_left = (exp_date - now).days

                    if days_left < 0:
                        findings.append(Finding(
                            id=f"{self.rule_id}-expired",
                            rule_name=self.rule_name,
                            domain=self.domain,
                            severity=Severity.CRITICAL,
                            title=f"SSL/TLS Certificate is EXPIRED ({abs(days_left)} days ago)",
                            description=f"Certificate for {host} expired on {not_after_str}. Browsers will block user access.",
                            resource=f"https://{host}:{port}",
                            remediation="Renew certificate immediately via Let's Encrypt / Certbot or Certificate Authority.",
                            compliance_framework=self.compliance_framework
                        ))
                    elif days_left < 30:
                        findings.append(Finding(
                            id=f"{self.rule_id}-expiring-soon",
                            rule_name=self.rule_name,
                            domain=self.domain,
                            severity=Severity.MEDIUM,
                            title=f"SSL/TLS Certificate Expiring Soon ({days_left} days remaining)",
                            description=f"Certificate for {host} will expire on {not_after_str}.",
                            resource=f"https://{host}:{port}",
                            remediation="Schedule automated certificate renewal before expiration.",
                            compliance_framework=self.compliance_framework
                        ))
                except Exception:
                    pass

        return findings
