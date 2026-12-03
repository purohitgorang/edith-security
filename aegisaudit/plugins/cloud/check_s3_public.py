from typing import List, Dict, Any
from aegisaudit.plugins.base import BaseCheck
from aegisaudit.core.model import Finding, Severity, Domain


class S3PublicAccessCheck(BaseCheck):
    rule_id = "CLOUD-S3-001"
    rule_name = "S3 Bucket Public Access Block & ACL Audit"
    domain = Domain.CLOUD_POSTURE
    severity = Severity.CRITICAL
    compliance_framework = "CIS AWS Benchmark 2.1.5"

    async def run(self, context: Dict[str, Any]) -> List[Finding]:
        findings = []
        buckets = context.get("s3_buckets", [])

        for b in buckets:
            name = b.get("name", "unknown-bucket")
            public_access_block = b.get("public_access_block", {})
            is_blocked = (
                public_access_block.get("BlockPublicAcls", False) and
                public_access_block.get("BlockPublicPolicy", False) and
                public_access_block.get("IgnorePublicAcls", False) and
                public_access_block.get("RestrictPublicBuckets", False)
            )
            is_public_acl = b.get("is_public_acl", False)

            if not is_blocked or is_public_acl:
                findings.append(Finding(
                    id=f"{self.rule_id}-{name}",
                    rule_name=self.rule_name,
                    domain=self.domain,
                    severity=self.severity,
                    title=f"S3 Bucket '{name}' is Publicly Accessible",
                    description=(
                        f"Bucket '{name}' does not have S3 Public Access Block fully enabled "
                        f"or contains public grant ACLs allowing arbitrary internet reads/writes."
                    ),
                    resource=f"arn:aws:s3:::{name}",
                    remediation=(
                        f"aws s3api put-public-access-block --bucket {name} "
                        f"--public-access-block-configuration \"BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true\""
                    ),
                    compliance_framework=self.compliance_framework
                ))

        return findings
