from typing import List, Dict, Any
from aegisaudit.plugins.base import BaseCheck
from aegisaudit.core.model import Finding, Severity, Domain


class IAMRootMFAAndWildcardCheck(BaseCheck):
    rule_id = "CLOUD-IAM-002"
    rule_name = "IAM Root MFA & Wildcard Policy Audit"
    domain = Domain.CLOUD_POSTURE
    severity = Severity.HIGH
    compliance_framework = "CIS AWS Benchmark 1.5 & 1.16"

    async def run(self, context: Dict[str, Any]) -> List[Finding]:
        findings = []
        iam_data = context.get("iam", {})

        # 1. Check Root MFA
        if not iam_data.get("root_mfa_enabled", True):
            findings.append(Finding(
                id=f"{self.rule_id}-root-mfa",
                rule_name=self.rule_name,
                domain=self.domain,
                severity=Severity.CRITICAL,
                title="AWS Root Account MFA is Not Enabled",
                description="The AWS root account has full administrative privileges and does not require multi-factor authentication.",
                resource="arn:aws:iam::root",
                remediation="Log into AWS Console as Root user and enable virtual or hardware MFA immediately.",
                compliance_framework=self.compliance_framework
            ))

        # 2. Check Overly Permissive Policies
        policies = iam_data.get("policies", [])
        for pol in policies:
            name = pol.get("policy_name", "unnamed-policy")
            statements = pol.get("statements", [])
            for s in statements:
                if s.get("Effect") == "Allow" and s.get("Action") == "*" and s.get("Resource") == "*":
                    findings.append(Finding(
                        id=f"{self.rule_id}-wildcard-{name}",
                        rule_name=self.rule_name,
                        domain=self.domain,
                        severity=Severity.HIGH,
                        title=f"IAM Policy '{name}' Contains Dangerous Full Admin Wildcard (*:*)",
                        description=f"Policy '{name}' grants unrestricted Action '*' over Resource '*', violating the Principle of Least Privilege.",
                        resource=f"arn:aws:iam::policy/{name}",
                        remediation=f"Scope policy '{name}' to specific AWS service actions and designated resource ARNs.",
                        compliance_framework="CIS AWS Benchmark 1.16"
                    ))

        return findings
