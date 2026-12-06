from typing import List, Dict, Any
from aegisaudit.plugins.base import BaseCheck
from aegisaudit.core.model import Finding, Severity, Domain

DANGEROUS_PORTS = {
    22: ("SSH", Severity.HIGH),
    3389: ("RDP", Severity.HIGH),
    5432: ("PostgreSQL", Severity.CRITICAL),
    3306: ("MySQL", Severity.CRITICAL),
    6379: ("Redis", Severity.CRITICAL),
    27017: ("MongoDB", Severity.CRITICAL)
}


class SecurityGroupOpenIngressCheck(BaseCheck):
    rule_id = "CLOUD-NET-003"
    rule_name = "Security Group 0.0.0.0/0 Sensitive Port Exposure"
    domain = Domain.CLOUD_POSTURE
    severity = Severity.HIGH
    compliance_framework = "CIS AWS Benchmark 4.1 & 4.2"

    async def run(self, context: Dict[str, Any]) -> List[Finding]:
        findings = []
        sec_groups = context.get("security_groups", [])

        for sg in sec_groups:
            sg_id = sg.get("group_id", "sg-unknown")
            sg_name = sg.get("group_name", "unnamed")
            rules = sg.get("ingress_rules", [])

            for rule in rules:
                cidr = rule.get("cidr_ip", "")
                from_port = rule.get("from_port")
                to_port = rule.get("to_port")
                proto = str(rule.get("ip_protocol", "tcp")).lower()

                if cidr in ("0.0.0.0/0", "::/0"):
                    # Handle wildcard/all-traffic rules (IpProtocol="-1" or missing port range)
                    if proto == "-1" or from_port is None or to_port is None:
                        findings.append(Finding(
                            id=f"{self.rule_id}-{sg_id}-all-traffic",
                            rule_name=self.rule_name,
                            domain=self.domain,
                            severity=Severity.CRITICAL,
                            title=f"Security Group '{sg_name}' ({sg_id}) Allows ALL Traffic from {cidr}",
                            description=f"Security group {sg_id} permits unrestricted ingress across all ports/protocols from {cidr}.",
                            resource=f"arn:aws:ec2:::security-group/{sg_id}",
                            remediation=(
                                f"aws ec2 revoke-security-group-ingress --group-id {sg_id} --protocol all --cidr {cidr}\n"
                                "Replace with least-privilege port and CIDR rules."
                            ),
                            compliance_framework=self.compliance_framework
                        ))
                        continue

                    # Check if any dangerous ports are covered
                    for d_port, (svc_name, default_sev) in DANGEROUS_PORTS.items():
                        if int(from_port) <= d_port <= int(to_port):
                            findings.append(Finding(
                                id=f"{self.rule_id}-{sg_id}-{d_port}",
                                rule_name=self.rule_name,
                                domain=self.domain,
                                severity=default_sev,
                                title=f"Security Group '{sg_name}' ({sg_id}) Exposes {svc_name} (Port {d_port}) to the Entire Internet",
                                description=(
                                    f"Security group {sg_id} allows ingress from {cidr} on port range {from_port}-{to_port}. "
                                    f"Direct internet exposure of {svc_name} invites automated brute-force and zero-day attacks."
                                ),
                                resource=f"arn:aws:ec2:::security-group/{sg_id}",
                                remediation=(
                                    f"aws ec2 revoke-security-group-ingress --group-id {sg_id} "
                                    f"--protocol tcp --port {d_port} --cidr 0.0.0.0/0\n"
                                    f"Restrict access to a trusted bastion host or internal VPC CIDR."
                                ),
                                compliance_framework=self.compliance_framework
                            ))

        return findings
