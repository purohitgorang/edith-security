import enum
from datetime import datetime, timezone
from typing import List, Dict, Optional
from pydantic import BaseModel, Field


class Severity(str, enum.Enum):
    CRITICAL = "CRITICAL"  # Immediate compromise / unauthenticated access
    HIGH = "HIGH"          # Severe misconfiguration or credential exposure
    MEDIUM = "MEDIUM"      # Missing defense-in-depth controls
    LOW = "LOW"            # Best practice violation
    INFO = "INFO"          # Informational check passed or non-actionable


class Domain(str, enum.Enum):
    CLOUD_POSTURE = "CLOUD_POSTURE"
    WEB_PERIMETER = "WEB_PERIMETER"
    SECRET_LEAKS = "SECRET_LEAKS"
    CONTAINER_HARDENING = "CONTAINER_HARDENING"


class Finding(BaseModel):
    id: str
    rule_name: str
    domain: Domain
    severity: Severity
    title: str
    description: str
    resource: str
    remediation: str
    compliance_framework: str = "CIS / OWASP Baseline"

    model_config = {"from_attributes": True}


class AttackPath(BaseModel):
    id: str
    title: str
    severity: Severity
    summary: str
    domains: List[str]
    finding_ids: List[str]
    remediation: str


class AuditReport(BaseModel):
    audit_id: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    overall_score: int
    risk_rating: str
    summary: Dict[str, int]
    domain_scores: Dict[str, int]
    findings: List[Finding]
    attack_paths: List[AttackPath] = Field(default_factory=list)
    warnings: List[str] = Field(default_factory=list)

    model_config = {"from_attributes": True}
